use super::blake2sp::Blake2spHasher;
use super::codec::{decompress_rar4_stream_to_writer, RarArchiveDecoderState, RAR5_DICT_UNKNOWN};
use super::crypto::{
    is_cancelled, rar4_derive_aes128_key_iv_cached, rar5_derive_keys_cached, rar5_mac_blake2,
    rar5_mac_crc32, AesCbcStreamReader, CancellableReader,
};
use super::headers::{
    MultiVolumeChunkReader, Rar5EncryptionInfo, RarChunkDiskSlice, RarMemberSpec,
};
use crate::error::NzbError;
use std::fs::File;
use std::io::{self, BufWriter, Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

pub struct RarFileStreamSpec<'a> {
    pub is_rar5: bool,
    pub unpacked_size: u64,
    pub unp_unknown: bool,
    pub expected_crc32: u32,
    pub has_crc32: bool,
    pub expected_blake2sp: Option<[u8; 32]>,
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
    /// Dictionary size in bytes the archiver declared for this file (RAR4: 4 MiB format maximum).
    pub dict_size: u64,
    pub encrypted: bool,
    pub rar4_salt: Option<[u8; 8]>,
    pub rar5_crypt: Option<&'a Rar5EncryptionInfo>,
    pub confirmed_rar350_mode: Option<bool>,
}

impl<'a> RarFileStreamSpec<'a> {
    #[inline]
    pub fn from_member(
        member: &'a RarMemberSpec,
        confirmed_rar350_mode: Option<bool>,
    ) -> RarFileStreamSpec<'a> {
        Self {
            is_rar5: member.is_rar5,
            unpacked_size: member.unpacked_size,
            unp_unknown: member.unp_unknown,
            expected_crc32: member.file_crc32,
            has_crc32: member.has_crc32,
            expected_blake2sp: member.blake2sp,
            method: member.method,
            unp_ver: member.unp_ver,
            is_solid: member.is_solid,
            use_large_dc: member.use_large_dc,
            dict_size: member.dict_size,
            encrypted: member.encrypted,
            rar4_salt: member.rar4_salt,
            rar5_crypt: member.rar5_crypt.as_ref(),
            confirmed_rar350_mode,
        }
    }
}

pub(in crate::archive) trait RarDecodeWriteObserver {
    fn on_attempt_start(&mut self, target: &Path);
    fn on_write_chunk(&mut self, chunk: &[u8]);
    fn on_verified_complete(&mut self, target: &Path);
    fn on_abort(&mut self, target: &Path);
}

struct TlsRarDecodeObserver;

impl RarDecodeWriteObserver for TlsRarDecodeObserver {
    fn on_attempt_start(&mut self, target: &Path) {
        crate::archive::extract_observer::notify_rar_attempt_start(target);
    }

    fn on_write_chunk(&mut self, chunk: &[u8]) {
        crate::archive::extract_observer::notify_rar_write_chunk(chunk);
    }

    fn on_verified_complete(&mut self, target: &Path) {
        crate::archive::extract_observer::notify_rar_verified_complete(target);
    }

    fn on_abort(&mut self, target: &Path) {
        crate::archive::extract_observer::invalidate_extract_observer_path(target);
    }
}

struct RarDecodeAttemptGuard<'t, 'r, 'o> {
    target: &'t Path,
    observer: Option<&'r mut (dyn RarDecodeWriteObserver + 'o)>,
    committed: bool,
}

impl<'t, 'r, 'o> RarDecodeAttemptGuard<'t, 'r, 'o> {
    fn new(target: &'t Path, observer: Option<&'r mut (dyn RarDecodeWriteObserver + 'o)>) -> Self {
        Self {
            target,
            observer,
            committed: false,
        }
    }

    fn as_observer_mut(&mut self) -> Option<&mut (dyn RarDecodeWriteObserver + 'o)> {
        match self.observer {
            Some(ref mut obs) => Some(&mut **obs),
            None => None,
        }
    }

    fn has_observer(&self) -> bool {
        self.observer.is_some()
    }

    fn commit(mut self) {
        self.committed = true;
        if let Some(obs) = self.observer.take() {
            obs.on_verified_complete(self.target);
        }
    }
}

impl Drop for RarDecodeAttemptGuard<'_, '_, '_> {
    fn drop(&mut self) {
        if !self.committed {
            if let Some(obs) = self.observer.take() {
                obs.on_abort(self.target);
            }
        }
    }
}

struct CrcCountingWriter<'a, 'o, W: Write> {
    inner: W,
    rolling: Option<u16>,
    hasher: crc32fast::Hasher,
    blake2sp: Option<Blake2spHasher>,
    written: u64,
    cancel: Option<&'a AtomicBool>,
    observer: Option<&'a mut (dyn RarDecodeWriteObserver + 'o)>,
}

impl<'a, 'o, W: Write> CrcCountingWriter<'a, 'o, W> {
    fn new(
        inner: W,
        spec: &RarFileStreamSpec<'_>,
        enable_blake2sp: bool,
        cancel: Option<&'a AtomicBool>,
        observer: Option<&'a mut (dyn RarDecodeWriteObserver + 'o)>,
    ) -> Self {
        Self {
            inner,
            rolling: (!spec.is_rar5 && spec.unp_ver == 13).then_some(0),
            hasher: crc32fast::Hasher::new(),
            blake2sp: enable_blake2sp.then(Blake2spHasher::new),
            written: 0,
            cancel,
            observer,
        }
    }

    fn finish_into_inner(mut self) -> io::Result<(W, u64, u32, Option<[u8; 32]>)> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.flush()?;
        Ok((
            self.inner,
            self.written,
            self.rolling
                .map_or_else(|| self.hasher.finalize(), u32::from),
            self.blake2sp.map(|b| b.finalize()),
        ))
    }

    /// Consume the writer on a decode error path, flushing any buffered partial output when
    /// `allow_keep_broken` is enabled and `> 0` bytes have already been emitted.
    fn try_flush_partial(mut self, allow_keep_broken: bool) -> bool {
        if allow_keep_broken && self.written > 0 {
            let _ = self.inner.flush();
            true
        } else {
            false
        }
    }
}

impl<W: Write> Write for CrcCountingWriter<'_, '_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        let n = self.inner.write(buf)?;
        if n > 0 {
            if let Some(sum) = &mut self.rolling {
                for &byte in &buf[..n] {
                    *sum = sum.wrapping_add(u16::from(byte)).rotate_left(1);
                }
            } else {
                self.hasher.update(&buf[..n]);
            }
            if let Some(ref mut b2) = self.blake2sp {
                b2.update(&buf[..n]);
            }
            if let Some(ref mut obs) = self.observer {
                obs.on_write_chunk(&buf[..n]);
            }
            self.written += n as u64;
            crate::logging::work_progress::advance(n as u64);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.flush()
    }
}

/// Upper bound for streaming RAR I/O buffers (1 MiB cuts read/write syscalls 16x vs 64 KiB
/// and lets `BufWriter` bypass intermediate copies on full 1 MiB stored chunks).
const RAR_STREAM_IO_BUF_MAX: usize = 1024 * 1024;
const RAR_STREAM_IO_BUF_MIN: usize = 64 * 1024;
/// Evict clean written pages of large non-archive extracted files (>= 64 MiB) after flush
/// so multi-GB stored unpacks do not bloat host page cache.
const RAR_OUTPUT_EVICT_MIN_BYTES: u64 = 64 * 1024 * 1024;

#[inline]
fn rar_io_buf_capacity(unpacked_size: u64, unp_unknown: bool) -> usize {
    if unp_unknown {
        RAR_STREAM_IO_BUF_MAX
    } else {
        unpacked_size.clamp(RAR_STREAM_IO_BUF_MIN as u64, RAR_STREAM_IO_BUF_MAX as u64) as usize
    }
}

fn is_ascii_digits_min(s: &str, min_len: usize) -> bool {
    s.len() >= min_len
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|n| n >= 1)
}

fn is_dedup_counter_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes[0] != b'0'
        && bytes.iter().all(|b| b.is_ascii_digit())
        && s.parse::<usize>().is_ok_and(|n| n >= 1)
}

fn has_archive_stem_ext(base: &str, ext_with_dot: &[u8]) -> bool {
    let bytes = base.as_bytes();
    bytes.len() > ext_with_dot.len()
        && bytes[bytes.len() - ext_with_dot.len()..].eq_ignore_ascii_case(ext_with_dot)
}

fn is_z_split_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 3 && matches!(bytes[0], b'z' | b'Z') && is_ascii_digits_min(&token[1..], 2)
}

/// Returns `true` if `path` looks like a nested archive, split volume (`.7z.001`/`.7z.002+`,
/// `.zip.001+`, `.z01+`, `.partNN.rar`, `.r00`–`.z99`, `.rev`), or PAR2/SFV file that should stay
/// hot in page cache for subsequent nested verification/extraction.
///
/// Mirrors `archive::io_helpers` / `archive::rar_recovery` volume-naming rules directly without
/// importing those sibling modules so `archive::io_helpers -> rar_recovery -> rar` stays acyclic.
fn is_potential_nested_archive_or_par2(path: &Path) -> bool {
    let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if crate::par2::is_par2_filename(fname) {
        return true;
    }
    if let Some((before_last, last)) = fname.rsplit_once('.') {
        if !before_last.is_empty() {
            // Split 7z (`<stem>.7z.<digits>`, `<stem>.7z.<N>.<digits>`) and byte-split ZIP
            // (`<stem>.zip.<digits>`, `<stem>.zip.<N>.<digits>`).
            if is_ascii_digits_min(last, 1) {
                if has_archive_stem_ext(before_last, b".7z")
                    || (last.len() >= 2 && has_archive_stem_ext(before_last, b".zip"))
                {
                    return true;
                }
                if last.len() >= 2 {
                    if let Some((base, mid)) = before_last.rsplit_once('.') {
                        if is_dedup_counter_token(mid)
                            && (has_archive_stem_ext(base, b".7z")
                                || has_archive_stem_ext(base, b".zip"))
                        {
                            return true;
                        }
                    }
                }
            }
            // PKWARE split-ZIP companion (`<stem>.z01`..`<stem>.zNN`, `<stem>.<N>.z01`).
            if is_z_split_token(last) {
                return true;
            }
            // Trailing dedup forms: `<stem>.(7z|zip).<digits>.<N>` and `<stem>.z<digits>.<N>`.
            if is_dedup_counter_token(last) {
                if let Some((base_or_stem, vol_tok)) = before_last.rsplit_once('.') {
                    if !base_or_stem.is_empty() && is_z_split_token(vol_tok) {
                        return true;
                    }
                    if is_ascii_digits_min(vol_tok, 2)
                        && (has_archive_stem_ext(base_or_stem, b".7z")
                            || has_archive_stem_ext(base_or_stem, b".zip"))
                    {
                        return true;
                    }
                }
            }
        }
    }

    let Some(ext) = path.extension().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "rar" | "zip" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "sfv" | "rev" | "001"
    ) || (lower.len() == 3
        && (b'r'..=b'z').contains(&lower.as_bytes()[0])
        && lower.as_bytes()[1].is_ascii_digit()
        && lower.as_bytes()[2].is_ascii_digit())
}

fn open_rar_output_writer<'a, 'o>(
    target: &Path,
    spec: &RarFileStreamSpec<'_>,
    enable_blake2sp: bool,
    cancel: Option<&'a AtomicBool>,
    mut observer: Option<&'a mut (dyn RarDecodeWriteObserver + 'o)>,
) -> std::result::Result<CrcCountingWriter<'a, 'o, BufWriter<File>>, RarDecodeFailure> {
    if let Some(ref mut obs) = observer {
        obs.on_attempt_start(target);
    }
    let f = File::create(target)
        .map_err(|e| RarDecodeFailure::Corrupt(format!("Create output file error: {e}")))?;
    if !spec.unp_unknown {
        crate::storage::try_preallocate_file(&f, spec.unpacked_size);
    }
    let buf_cap = rar_io_buf_capacity(spec.unpacked_size, spec.unp_unknown);
    Ok(CrcCountingWriter::new(
        BufWriter::with_capacity(buf_cap, f),
        spec,
        enable_blake2sp,
        cancel,
        observer,
    ))
}

fn stream_copy_stored<R: Read, W: Write>(
    reader: &mut R,
    unpacked_size: u64,
    unp_unknown: bool,
    treat_err_as_wrong_pw: bool,
    out: &mut W,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    let buf_len = rar_io_buf_capacity(unpacked_size, unp_unknown);
    let mut buf = vec![0u8; buf_len];
    let mut remaining = unpacked_size;
    loop {
        if is_cancelled(cancel) {
            return Err(RarDecodeFailure::Cancelled);
        }
        if !unp_unknown && remaining == 0 {
            break;
        }
        let max_read = if unp_unknown {
            buf.len()
        } else {
            (buf.len() as u64).min(remaining) as usize
        };
        let n = reader.read(&mut buf[..max_read]).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if treat_err_as_wrong_pw {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!("RAR stored read error: {e}"))
            }
        })?;
        if n == 0 {
            if !unp_unknown && remaining > 0 {
                return Err(if treat_err_as_wrong_pw {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt("Truncated stored RAR payload".into())
                });
            }
            break;
        }
        if is_cancelled(cancel) {
            return Err(RarDecodeFailure::Cancelled);
        }
        out.write_all(&buf[..n]).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else {
                RarDecodeFailure::Corrupt(format!("Output write error: {e}"))
            }
        })?;
        if !unp_unknown {
            remaining -= n as u64;
        }
    }
    Ok(())
}

fn stream_decode_rar5<R: Read, W: Write>(
    reader: &mut R,
    spec: &RarFileStreamSpec<'_>,
    treat_err_as_wrong_pw: bool,
    state: &mut RarArchiveDecoderState,
    out: &mut W,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    let expected_opt = (!spec.unp_unknown).then_some(spec.unpacked_size as usize);
    state.rar5.start_next_file(
        expected_opt,
        spec.is_solid,
        spec.use_large_dc,
        spec.dict_size,
    );
    let map_rar5_step = |res: crate::error::Result<()>,
                         write_err: Option<io::Error>|
     -> std::result::Result<(), RarDecodeFailure> {
        if let Some(e) = write_err {
            return Err(if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else {
                RarDecodeFailure::Corrupt(format!("Output write error: {e}"))
            });
        }
        res.map_err(|e| {
            if matches!(e, NzbError::Cancelled) || is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if treat_err_as_wrong_pw {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(e.to_string())
            }
        })
    };

    let mut buf = [0u8; 64 * 1024];
    loop {
        if is_cancelled(cancel) {
            return Err(RarDecodeFailure::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if treat_err_as_wrong_pw {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!("RAR5 read error: {e}"))
            }
        })?;
        if n == 0 {
            break;
        }
        state.rar5.feed(&buf[..n]);
        let mut write_err: Option<io::Error> = None;
        let res = state.rar5.decode_available_with(cancel, |chunk| {
            if let Err(e) = out.write_all(chunk) {
                write_err = Some(e);
                return Err(NzbError::Archive("RAR5 output write failed".into()));
            }
            Ok(())
        });
        map_rar5_step(res, write_err)?;
    }
    let mut write_err: Option<io::Error> = None;
    let res = state.rar5.finish_with(cancel, |chunk| {
        if let Err(e) = out.write_all(chunk) {
            write_err = Some(e);
            return Err(NzbError::Archive("RAR5 output write failed".into()));
        }
        Ok(())
    });
    map_rar5_step(res, write_err)
}

fn decode_reader_into_writer<R: Read, W: Write>(
    mut reader: R,
    spec: &RarFileStreamSpec<'_>,
    treat_err_as_wrong_pw: bool,
    state: &mut RarArchiveDecoderState,
    writer: &mut CrcCountingWriter<'_, '_, W>,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    if spec.is_rar5 {
        if spec.method == 0 {
            stream_copy_stored(
                &mut reader,
                spec.unpacked_size,
                spec.unp_unknown,
                treat_err_as_wrong_pw,
                writer,
                cancel,
            )
        } else {
            stream_decode_rar5(
                &mut reader,
                spec,
                treat_err_as_wrong_pw,
                state,
                writer,
                cancel,
            )
        }
    } else if spec.method == 0x30 {
        stream_copy_stored(
            &mut reader,
            spec.unpacked_size,
            spec.unp_unknown,
            treat_err_as_wrong_pw,
            writer,
            cancel,
        )
    } else {
        decompress_rar4_stream_to_writer(
            reader,
            spec.unpacked_size,
            spec.unp_ver,
            spec.is_solid,
            state,
            writer,
        )
        .map(|_| ())
        .map_err(|e| {
            if matches!(e, NzbError::Cancelled) || is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if treat_err_as_wrong_pw {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(e.to_string())
            }
        })
    }
}

fn verify_decoded_hashes(
    spec: &RarFileStreamSpec<'_>,
    written: u64,
    raw_crc: u32,
    raw_blake2sp: Option<[u8; 32]>,
    rar5_hash_key: Option<&[u8; 32]>,
    treat_mismatch_as_wrong_pw: bool,
    allow_keep_broken: bool,
) -> std::result::Result<(), RarDecodeFailure> {
    let fail = |msg: String| -> RarDecodeFailure {
        if treat_mismatch_as_wrong_pw {
            RarDecodeFailure::WrongPassword
        } else if allow_keep_broken && written > 0 {
            RarDecodeFailure::PartialCorrupt(msg)
        } else {
            RarDecodeFailure::Corrupt(msg)
        }
    };

    if !spec.unp_unknown && written != spec.unpacked_size {
        return Err(fail(format!(
            "RAR unpacked length mismatch: expected {}, got {written}",
            spec.unpacked_size
        )));
    }

    if spec.has_crc32 {
        let check_crc = match rar5_hash_key {
            Some(hk) => rar5_mac_crc32(hk, raw_crc),
            None => raw_crc,
        };
        if check_crc != spec.expected_crc32 {
            return Err(fail(format!(
                "RAR CRC32 mismatch: expected {:08x}, got {check_crc:08x}",
                spec.expected_crc32
            )));
        }
    }

    if let Some(expected_b2) = spec.expected_blake2sp {
        let computed = raw_blake2sp.unwrap_or_else(|| Blake2spHasher::new().finalize());
        let check_b2 = match rar5_hash_key {
            Some(hk) => rar5_mac_blake2(hk, &computed),
            None => computed,
        };
        if check_b2 != expected_b2 {
            return Err(fail("RAR5 BLAKE2sp file hash mismatch".to_string()));
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_decode_attempt<W: Write>(
    writer: CrcCountingWriter<'_, '_, W>,
    target_on_disk: Option<&Path>,
    disk_fault_msg: Option<String>,
    decode_res: std::result::Result<(), RarDecodeFailure>,
    spec: &RarFileStreamSpec<'_>,
    rar5_hash_key: Option<&[u8; 32]>,
    treat_err_as_wrong_pw: bool,
    allow_keep_broken: bool,
    fallback_err_msg: &'static str,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<W, RarDecodeFailure> {
    let cleanup_target = || {
        if let Some(p) = target_on_disk {
            let _ = std::fs::remove_file(p);
        }
    };

    if let Some(fault_msg) = disk_fault_msg {
        if is_cancelled(cancel) {
            drop(writer);
            cleanup_target();
            return Err(RarDecodeFailure::Cancelled);
        }
        if writer.try_flush_partial(allow_keep_broken) {
            return Err(RarDecodeFailure::PartialCorrupt(fault_msg));
        }
        cleanup_target();
        return Err(RarDecodeFailure::Corrupt(fault_msg));
    }

    if let Err(e) = decode_res {
        if matches!(e, RarDecodeFailure::Cancelled) || is_cancelled(cancel) {
            drop(writer);
            cleanup_target();
            return Err(RarDecodeFailure::Cancelled);
        }
        if matches!(e, RarDecodeFailure::WrongPassword) && treat_err_as_wrong_pw {
            drop(writer);
            cleanup_target();
            return Err(RarDecodeFailure::WrongPassword);
        }
        let reason = match e {
            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => m,
            RarDecodeFailure::WrongPassword => fallback_err_msg.to_string(),
            RarDecodeFailure::Cancelled => unreachable!(),
        };
        if writer.try_flush_partial(allow_keep_broken) {
            return Err(RarDecodeFailure::PartialCorrupt(reason));
        }
        cleanup_target();
        return Err(RarDecodeFailure::Corrupt(reason));
    }

    let (inner, written, raw_crc, raw_blake2sp) = match writer.finish_into_inner() {
        Ok(v) => v,
        Err(e) => {
            cleanup_target();
            if is_cancelled(cancel) {
                return Err(RarDecodeFailure::Cancelled);
            }
            return Err(RarDecodeFailure::Corrupt(format!(
                "Output flush error: {e}"
            )));
        }
    };

    if let Err(err) = verify_decoded_hashes(
        spec,
        written,
        raw_crc,
        raw_blake2sp,
        rar5_hash_key,
        treat_err_as_wrong_pw,
        allow_keep_broken,
    ) {
        if !matches!(err, RarDecodeFailure::PartialCorrupt(_)) {
            drop(inner);
            cleanup_target();
        }
        return Err(err);
    }

    Ok(inner)
}

fn rar4_modes_to_try(
    pw: &str,
    spec: &RarFileStreamSpec<'_>,
    state: &RarArchiveDecoderState,
) -> (&'static [bool], Option<bool>) {
    let effective_rar350 = spec.confirmed_rar350_mode.or(state.confirmed_rar350_mode);
    let modes: &'static [bool] = if let Some(m) = effective_rar350 {
        if m {
            &[true]
        } else {
            &[false]
        }
    } else if pw.encode_utf16().count() >= 28 {
        &[true, false]
    } else {
        &[true]
    };
    (modes, effective_rar350)
}

struct DerivedRar5FileKeys {
    aes_key_iv: Option<([u8; 32], [u8; 16])>,
    hash_key: Option<[u8; 32]>,
    pw_verified: bool,
}

fn uses_legacy_cipher(spec: &RarFileStreamSpec<'_>) -> bool {
    !spec.is_rar5
        && spec.encrypted
        && matches!(spec.unp_ver, 13 | 15 | 20 | 26)
        && spec.rar4_salt.is_none()
        && spec.confirmed_rar350_mode.is_none()
}

fn legacy_keys(
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
) -> std::result::Result<Option<super::crypto::Legacy>, RarDecodeFailure> {
    if !uses_legacy_cipher(spec) {
        return Ok(None);
    }
    let pw = password
        .filter(|p| !p.is_empty() && p.len() <= 255)
        .ok_or(RarDecodeFailure::WrongPassword)?;
    Ok(Some(super::crypto::Legacy::new(spec.unp_ver, pw)))
}

fn derive_rar5_file_keys(
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    password_confirmed: bool,
    cancel: Option<&AtomicBool>,
    state: &mut RarArchiveDecoderState,
) -> std::result::Result<DerivedRar5FileKeys, RarDecodeFailure> {
    if !spec.encrypted || uses_legacy_cipher(spec) {
        return Ok(DerivedRar5FileKeys {
            aes_key_iv: None,
            hash_key: None,
            pw_verified: password_confirmed,
        });
    }
    let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
    let ci = spec.rar5_crypt.ok_or_else(|| {
        RarDecodeFailure::Corrupt("Encrypted RAR5 entry missing crypto extra record".into())
    })?;
    let (aes_key, hash_key, pw_check, pw_check_csum) = rar5_derive_keys_cached(
        pw,
        &ci.salt,
        ci.lg2_count,
        cancel,
        Some(&mut state.key_cache),
    )
    .map_err(|_| RarDecodeFailure::Cancelled)?;
    let mut pw_verified = password_confirmed;
    if let Some((exp_chk, exp_csum)) = ci.pw_check {
        if pw_check != exp_chk || pw_check_csum != exp_csum {
            if password_confirmed {
                return Err(RarDecodeFailure::Corrupt(
                    "Corrupted RAR5 file encryption check header".into(),
                ));
            }
            return Err(RarDecodeFailure::WrongPassword);
        }
        pw_verified = true;
    }
    Ok(DerivedRar5FileKeys {
        aes_key_iv: Some((aes_key, ci.iv)),
        hash_key: ci.use_hash_key.then_some(hash_key),
        pw_verified,
    })
}

/// Stream-decrypt and stream-decompress a RAR4 or RAR5 entry from multi-volume disk slices
/// directly into `target` with O(1) bounded memory (~64 KiB for stored, 1–8 MiB for compressed).
/// Removes `target` if decoding or CRC32 verification fails.
pub fn decode_rar_file_to_file(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
) -> std::result::Result<(), RarDecodeFailure> {
    decode_rar_file_to_file_with_options(slices, spec, password, target, state, None, false)
}

/// Stream-decrypt and stream-decompress a RAR4 or RAR5 entry directly to disk with cooperative cancellation.
pub fn decode_rar_file_to_file_cancellable(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    decode_rar_file_to_file_with_options(slices, spec, password, target, state, cancel, false)
}

/// Stream-decrypt and stream-decompress a RAR4 or RAR5 entry directly to disk with cooperative
/// cancellation and optional retention of partial/corrupt output (`keep_broken`).
///
/// When `keep_broken` is `true` and decoding encounters truncation, decompression failure, or a
/// CRC/size mismatch after writing `> 0` bytes, `target` is flushed and retained on disk and
/// `Err(RarDecodeFailure::PartialCorrupt(reason))` is returned. Cancellation and wrong-password
/// failures always remove partial output and return `Cancelled` / `WrongPassword`.
pub fn decode_rar_file_to_file_with_options(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
    cancel: Option<&AtomicBool>,
    keep_broken: bool,
) -> std::result::Result<(), RarDecodeFailure> {
    decode_rar_file_to_file_confirmed(
        slices,
        spec,
        password,
        target,
        state,
        cancel,
        keep_broken,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_rar_file_to_file_confirmed(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
    cancel: Option<&AtomicBool>,
    keep_broken: bool,
    password_confirmed: bool,
) -> std::result::Result<(), RarDecodeFailure> {
    let mut tls_obs = TlsRarDecodeObserver;
    let obs_opt: Option<&mut dyn RarDecodeWriteObserver> =
        if crate::archive::extract_observer::is_extract_write_observer_active() {
            Some(&mut tls_obs)
        } else {
            None
        };
    decode_rar_file_to_file_observed(
        slices,
        spec,
        password,
        target,
        state,
        cancel,
        keep_broken,
        password_confirmed,
        obs_opt,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::archive) fn decode_rar_file_to_file_observed(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
    cancel: Option<&AtomicBool>,
    keep_broken: bool,
    password_confirmed: bool,
    observer: Option<&mut dyn RarDecodeWriteObserver>,
) -> std::result::Result<(), RarDecodeFailure> {
    let mut obs_guard = RarDecodeAttemptGuard::new(target, observer);
    if is_cancelled(cancel) {
        return Err(RarDecodeFailure::Cancelled);
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Create parent dir error: {e}")))?;
    }

    let enable_blake2sp = spec.expected_blake2sp.is_some();

    let legacy = legacy_keys(spec, password)?;
    if !spec.is_rar5 && spec.encrypted && legacy.is_none() {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let (modes, effective_rar350) = rar4_modes_to_try(pw, spec, state);
        let rar4_pw_verified = effective_rar350.is_some() || password_confirmed;
        let mut last_err = RarDecodeFailure::WrongPassword;

        for (mode_idx, &mode) in modes.iter().enumerate() {
            let is_last_mode = mode_idx + 1 == modes.len();
            if is_cancelled(cancel) {
                return Err(RarDecodeFailure::Cancelled);
            }
            let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                pw,
                spec.rar4_salt.as_ref(),
                mode,
                cancel,
                Some(&mut state.key_cache),
            )
            .map_err(|_| RarDecodeFailure::Cancelled)?;
            let chunk_reader =
                MultiVolumeChunkReader::with_evict_read_pages(slices.to_vec(), rar4_pw_verified);
            let disk_fault = chunk_reader.disk_fault_handle();
            let reader = AesCbcStreamReader::new(
                CancellableReader::new(chunk_reader, cancel),
                &aes_key,
                &iv,
            );
            let mut writer = open_rar_output_writer(
                target,
                spec,
                enable_blake2sp,
                cancel,
                obs_guard.as_observer_mut(),
            )?;
            let decode_res = decode_reader_into_writer(
                reader,
                spec,
                !rar4_pw_verified,
                state,
                &mut writer,
                cancel,
            );
            let disk_fault_msg = disk_fault.lock().unwrap_or_else(|e| e.into_inner()).take();
            let had_disk_fault = disk_fault_msg.is_some();
            let allow_kb = keep_broken && rar4_pw_verified && (is_last_mode || had_disk_fault);

            match finalize_decode_attempt(
                writer,
                Some(target),
                disk_fault_msg,
                decode_res,
                spec,
                None,
                !rar4_pw_verified,
                allow_kb,
                "RAR4 encrypted decode error",
                cancel,
            ) {
                Ok(out_writer) => {
                    if !spec.unp_unknown
                        && spec.unpacked_size >= RAR_OUTPUT_EVICT_MIN_BYTES
                        && !obs_guard.has_observer()
                        && !is_potential_nested_archive_or_par2(target)
                    {
                        let _ = crate::storage::advise_dontneed_safe(
                            out_writer.get_ref(),
                            0,
                            spec.unpacked_size,
                        );
                    }
                    if spec.unpacked_size > 0 {
                        state.confirmed_rar350_mode = Some(mode);
                    }
                    obs_guard.commit();
                    return Ok(());
                }
                Err(e @ (RarDecodeFailure::Cancelled | RarDecodeFailure::PartialCorrupt(_))) => {
                    return Err(e);
                }
                Err(e) if had_disk_fault => return Err(e),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }

    let DerivedRar5FileKeys {
        aes_key_iv: rar5_aes_key_iv,
        hash_key: rar5_hash_key,
        pw_verified: rar5_pw_verified,
    } = derive_rar5_file_keys(spec, password, password_confirmed, cancel, state)?;
    let mut writer = open_rar_output_writer(
        target,
        spec,
        enable_blake2sp,
        cancel,
        obs_guard.as_observer_mut(),
    )?;
    let treat_err_as_wrong_pw = spec.encrypted && !rar5_pw_verified;
    let chunk_reader =
        MultiVolumeChunkReader::with_evict_read_pages(slices.to_vec(), !treat_err_as_wrong_pw);
    let disk_fault = chunk_reader.disk_fault_handle();
    let decode_res = if let Some(cipher) = legacy {
        decode_reader_into_writer(
            cipher.reader(CancellableReader::new(chunk_reader, cancel)),
            spec,
            treat_err_as_wrong_pw,
            state,
            &mut writer,
            cancel,
        )
    } else if let Some((ref key, ref iv)) = rar5_aes_key_iv {
        let reader = AesCbcStreamReader::new(CancellableReader::new(chunk_reader, cancel), key, iv);
        decode_reader_into_writer(
            reader,
            spec,
            treat_err_as_wrong_pw,
            state,
            &mut writer,
            cancel,
        )
    } else {
        let reader = CancellableReader::new(chunk_reader, cancel);
        decode_reader_into_writer(reader, spec, false, state, &mut writer, cancel)
    };
    let disk_fault_msg = disk_fault.lock().unwrap_or_else(|e| e.into_inner()).take();
    let out_writer = finalize_decode_attempt(
        writer,
        Some(target),
        disk_fault_msg,
        decode_res,
        spec,
        rar5_hash_key.as_ref(),
        treat_err_as_wrong_pw,
        keep_broken && !treat_err_as_wrong_pw,
        "RAR decode error on encrypted stream",
        cancel,
    )?;
    if !spec.unp_unknown
        && spec.unpacked_size >= RAR_OUTPUT_EVICT_MIN_BYTES
        && !obs_guard.has_observer()
        && !is_potential_nested_archive_or_par2(target)
    {
        let _ = crate::storage::advise_dontneed_safe(out_writer.get_ref(), 0, spec.unpacked_size);
    }

    obs_guard.commit();
    Ok(())
}

pub(in crate::archive) fn decode_rar_file_payload_spec(
    member: &RarMemberSpec,
    raw_packed: &[u8],
    password: Option<&str>,
    state: &mut RarArchiveDecoderState,
) -> std::result::Result<Vec<u8>, RarDecodeFailure> {
    let mut stream_spec = RarFileStreamSpec::from_member(member, None);
    // Preserve in-memory API contract (`decode_rar_file_payload_ex` historically verifies size & CRC32 only).
    stream_spec.expected_blake2sp = None;
    let cap = if stream_spec.unp_unknown {
        raw_packed.len()
    } else {
        (stream_spec.unpacked_size as usize).min(64 * 1024 * 1024)
    };

    let legacy = legacy_keys(&stream_spec, password)?;
    if !stream_spec.is_rar5 && stream_spec.encrypted && legacy.is_none() {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let modes: &[bool] = if pw.encode_utf16().count() >= 28 {
            &[true, false]
        } else {
            &[true]
        };
        let mut last_err = RarDecodeFailure::WrongPassword;
        for &mode in modes {
            let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                pw,
                stream_spec.rar4_salt.as_ref(),
                mode,
                None,
                Some(&mut state.key_cache),
            )
            .map_err(|_| RarDecodeFailure::Cancelled)?;
            let reader = AesCbcStreamReader::new(Cursor::new(raw_packed), &aes_key, &iv);
            let mut writer =
                CrcCountingWriter::new(Vec::with_capacity(cap), &stream_spec, false, None, None);
            let decode_res =
                decode_reader_into_writer(reader, &stream_spec, true, state, &mut writer, None);
            match finalize_decode_attempt(
                writer,
                None,
                None,
                decode_res,
                &stream_spec,
                None,
                true,
                false,
                "RAR4 encrypted decode error",
                None,
            ) {
                Ok(plain) => return Ok(plain),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }

    let DerivedRar5FileKeys {
        aes_key_iv: rar5_aes_key_iv,
        hash_key: rar5_hash_key,
        ..
    } = derive_rar5_file_keys(&stream_spec, password, false, None, state)?;
    let treat_err_as_wrong_pw = stream_spec.encrypted;
    let mut writer =
        CrcCountingWriter::new(Vec::with_capacity(cap), &stream_spec, false, None, None);
    let decode_res = if let Some(cipher) = legacy {
        decode_reader_into_writer(
            cipher.reader(Cursor::new(raw_packed)),
            &stream_spec,
            treat_err_as_wrong_pw,
            state,
            &mut writer,
            None,
        )
    } else if let Some((ref key, ref iv)) = rar5_aes_key_iv {
        let reader = AesCbcStreamReader::new(Cursor::new(raw_packed), key, iv);
        decode_reader_into_writer(
            reader,
            &stream_spec,
            treat_err_as_wrong_pw,
            state,
            &mut writer,
            None,
        )
    } else {
        decode_reader_into_writer(
            Cursor::new(raw_packed),
            &stream_spec,
            false,
            state,
            &mut writer,
            None,
        )
    };
    finalize_decode_attempt(
        writer,
        None,
        None,
        decode_res,
        &stream_spec,
        rar5_hash_key.as_ref(),
        treat_err_as_wrong_pw,
        false,
        "RAR decode error on encrypted stream",
        None,
    )
}

/// Decrypt and decompress a reassembled RAR4 or RAR5 file stream with full support for
/// solid archives, `CHKSUM` HMAC-CRC32, RAR5 filters, and genuine RAR 2.9 / RAR 2.0 decompression.
#[allow(clippy::too_many_arguments)]
pub fn decode_rar_file_payload_ex(
    is_rar5: bool,
    raw_packed: &[u8],
    unpacked_size: u64,
    unp_unknown: bool,
    expected_crc32: u32,
    has_crc32: bool,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<&Rar5EncryptionInfo>,
    password: Option<&str>,
    state: &mut RarArchiveDecoderState,
) -> std::result::Result<Vec<u8>, RarDecodeFailure> {
    let member = RarMemberSpec {
        mtime: None,
        is_rar5,
        unpacked_size,
        unp_unknown,
        file_crc32: expected_crc32,
        has_crc32,
        blake2sp: None,
        method,
        unp_ver,
        is_solid,
        use_large_dc,
        dict_size,
        encrypted,
        rar4_salt,
        rar5_crypt: rar5_crypt.cloned(),
    };
    decode_rar_file_payload_spec(&member, raw_packed, password, state)
}

/// Decrypt and decompress a single non-solid RAR4 or RAR5 file stream.
#[allow(clippy::too_many_arguments)]
pub fn decode_rar_file_payload(
    is_rar5: bool,
    raw_packed: &[u8],
    unpacked_size: u64,
    expected_crc32: u32,
    method: u8,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<&Rar5EncryptionInfo>,
    password: Option<&str>,
) -> std::result::Result<Vec<u8>, RarDecodeFailure> {
    let mut state = RarArchiveDecoderState::new();
    decode_rar_file_payload_ex(
        is_rar5,
        raw_packed,
        unpacked_size,
        false,
        expected_crc32,
        true,
        method,
        29,
        false,
        false,
        RAR5_DICT_UNKNOWN,
        encrypted,
        rar4_salt,
        rar5_crypt,
        password,
        &mut state,
    )
}

#[derive(Debug, Clone)]
pub enum RarDecodeFailure {
    WrongPassword,
    Corrupt(String),
    /// Decoding failed (CRC/size mismatch, truncation, or decompression error) after writing
    /// partial output to disk that was flushed and retained because `keep_broken` is enabled.
    PartialCorrupt(String),
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::is_potential_nested_archive_or_par2;
    use std::path::Path;

    #[test]
    fn detects_nested_archives_split_volumes_and_par2_without_flagging_media() {
        for should_keep_hot in [
            "movie.7z.001",
            "movie.7z.002",
            "movie.7z.003",
            "Archive.7Z.041",
            "movie.7z.1.002",
            "movie.7z.002.1",
            "movie.zip.001",
            "movie.zip.002",
            "movie.zip.1.002",
            "movie.zip.002.1",
            "movie.part01.rar",
            "movie.part02.rar",
            "movie.rar",
            "movie.r00",
            "movie.r05",
            "movie.r99",
            "movie.s00",
            "movie.z01",
            "movie.z01.1",
            "movie.z99",
            "movie.zip",
            "movie.7z",
            "movie.tar.gz",
            "movie.tgz",
            "movie.tar.bz2",
            "movie.tbz2",
            "movie.tar.xz",
            "movie.par2",
            "movie.vol0+1.par2",
            "MOVIE.PAR2",
            "movie.rev",
            "movie.sfv",
            "generic.001",
        ] {
            assert!(
                is_potential_nested_archive_or_par2(Path::new(should_keep_hot)),
                "expected {should_keep_hot} to be classified as nested archive/par2"
            );
        }

        for should_evict in [
            "movie.mp4",
            "movie.mkv",
            "MOVIE.MKV",
            "movie.avi",
            "movie.iso",
            "readme.nfo",
            "movie.002",
            "no_extension",
        ] {
            assert!(
                !is_potential_nested_archive_or_par2(Path::new(should_evict)),
                "expected {should_evict} NOT to be classified as nested archive/par2"
            );
        }

        // Cross-check parity with archive::io_helpers split-7z / split-zip parsers.
        for split_7z in [
            "movie.7z.001",
            "movie.7z.002",
            "movie.7z.003",
            "Archive.7Z.041",
            "movie.7z.1.002",
            "movie.7z.002.1",
        ] {
            let p = Path::new(split_7z);
            assert!(crate::archive::parse_7z_volume_path(p).is_some());
            assert!(is_potential_nested_archive_or_par2(p));
        }
        assert!(crate::archive::is_7z_continuation_volume(Path::new(
            "movie.7z.002"
        )));
        assert!(is_potential_nested_archive_or_par2(Path::new(
            "movie.7z.002"
        )));
    }
}
