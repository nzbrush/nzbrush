use super::blake2sp::Blake2spHasher;
use super::codec::{
    decompress_rar4_stream_to_writer, decompress_rar4_stream_with_state, RarArchiveDecoderState,
    RAR5_DICT_UNKNOWN,
};
use super::crypto::{
    aes_cbc_decrypt, is_cancelled, rar4_derive_aes128_key_iv_cached, rar5_derive_keys_cached,
    rar5_mac_blake2, rar5_mac_crc32, AesCbcStreamReader, CancellableReader,
};
use super::headers::{MultiVolumeChunkReader, Rar5EncryptionInfo, RarChunkDiskSlice};
use crate::error::NzbError;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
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
    hasher: crc32fast::Hasher,
    blake2sp: Option<Blake2spHasher>,
    written: u64,
    cancel: Option<&'a AtomicBool>,
    observer: Option<&'a mut (dyn RarDecodeWriteObserver + 'o)>,
}

impl<'a, 'o, W: Write> CrcCountingWriter<'a, 'o, W> {
    fn new(
        inner: W,
        enable_blake2sp: bool,
        cancel: Option<&'a AtomicBool>,
        observer: Option<&'a mut (dyn RarDecodeWriteObserver + 'o)>,
    ) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
            blake2sp: if enable_blake2sp {
                Some(Blake2spHasher::new())
            } else {
                None
            },
            written: 0,
            cancel,
            observer,
        }
    }

    fn finish(mut self) -> io::Result<(u64, u32, Option<[u8; 32]>)> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.flush()?;
        Ok((
            self.written,
            self.hasher.finalize(),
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
            self.hasher.update(&buf[..n]);
            if let Some(ref mut b2) = self.blake2sp {
                b2.update(&buf[..n]);
            }
            if let Some(ref mut obs) = self.observer {
                obs.on_write_chunk(&buf[..n]);
            }
            self.written += n as u64;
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
    Ok(CrcCountingWriter::new(
        BufWriter::with_capacity(64 * 1024, f),
        enable_blake2sp,
        cancel,
        observer,
    ))
}

fn stream_copy_stored<R: Read, W: Write>(
    reader: &mut R,
    unpacked_size: u64,
    unp_unknown: bool,
    encrypted: bool,
    out: &mut W,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    let mut buf = [0u8; 64 * 1024];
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
            } else if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!("RAR stored read error: {e}"))
            }
        })?;
        if n == 0 {
            if !unp_unknown && remaining > 0 {
                return Err(if encrypted {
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
    let expected_opt = if spec.unp_unknown {
        None
    } else {
        Some(spec.unpacked_size as usize)
    };
    state.rar5.start_next_file(
        expected_opt,
        spec.is_solid,
        spec.use_large_dc,
        spec.dict_size,
    );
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
        let mut write_err: Option<std::io::Error> = None;
        let res = state.rar5.decode_available_with(cancel, |chunk| {
            if let Err(e) = out.write_all(chunk) {
                write_err = Some(e);
                return Err(NzbError::Archive("RAR5 output write failed".into()));
            }
            Ok(())
        });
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
        })?;
    }
    let mut write_err: Option<std::io::Error> = None;
    let res = state.rar5.finish_with(cancel, |chunk| {
        if let Err(e) = out.write_all(chunk) {
            write_err = Some(e);
            return Err(NzbError::Archive("RAR5 output write failed".into()));
        }
        Ok(())
    });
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
    })?;
    Ok(())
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

    if !spec.is_rar5 && spec.encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let pw_long = pw.encode_utf16().count() >= 28;
        let effective_rar350 = spec.confirmed_rar350_mode.or(state.confirmed_rar350_mode);
        let modes: &[bool] = if let Some(m) = effective_rar350 {
            if m {
                &[true]
            } else {
                &[false]
            }
        } else if pw_long {
            &[true, false]
        } else {
            &[true]
        };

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
            let chunk_reader = MultiVolumeChunkReader::new(slices.to_vec());
            let disk_fault = chunk_reader.disk_fault_handle();
            let mut reader = AesCbcStreamReader::new(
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
            let decode_res = if spec.method == 0x30 {
                stream_copy_stored(
                    &mut reader,
                    spec.unpacked_size,
                    spec.unp_unknown,
                    !rar4_pw_verified,
                    &mut writer,
                    cancel,
                )
            } else {
                decompress_rar4_stream_to_writer(
                    reader,
                    spec.unpacked_size,
                    spec.unp_ver,
                    spec.is_solid,
                    state,
                    &mut writer,
                )
                .map(|_| ())
                .map_err(|e| {
                    if matches!(e, NzbError::Cancelled) || is_cancelled(cancel) {
                        RarDecodeFailure::Cancelled
                    } else if rar4_pw_verified {
                        RarDecodeFailure::Corrupt(e.to_string())
                    } else {
                        RarDecodeFailure::WrongPassword
                    }
                })
            };

            let disk_fault_msg = disk_fault.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(fault_msg) = disk_fault_msg {
                if is_cancelled(cancel) {
                    drop(writer);
                    let _ = std::fs::remove_file(target);
                    return Err(RarDecodeFailure::Cancelled);
                }
                if writer.try_flush_partial(keep_broken && rar4_pw_verified) {
                    return Err(RarDecodeFailure::PartialCorrupt(fault_msg));
                }
                let _ = std::fs::remove_file(target);
                return Err(RarDecodeFailure::Corrupt(fault_msg));
            }

            match decode_res {
                Ok(()) => {
                    let (written, raw_crc, _) = match writer.finish() {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = std::fs::remove_file(target);
                            if is_cancelled(cancel) {
                                return Err(RarDecodeFailure::Cancelled);
                            }
                            return Err(RarDecodeFailure::Corrupt(format!("Flush error: {e}")));
                        }
                    };
                    if !spec.unp_unknown && written != spec.unpacked_size {
                        let msg = format!(
                            "RAR unpacked length mismatch: expected {}, got {written}",
                            spec.unpacked_size
                        );
                        if keep_broken && rar4_pw_verified && is_last_mode && written > 0 {
                            return Err(RarDecodeFailure::PartialCorrupt(msg));
                        }
                        let _ = std::fs::remove_file(target);
                        last_err = if rar4_pw_verified {
                            RarDecodeFailure::Corrupt(msg)
                        } else {
                            RarDecodeFailure::WrongPassword
                        };
                        continue;
                    }
                    if spec.has_crc32 && raw_crc != spec.expected_crc32 {
                        let msg = format!(
                            "RAR CRC32 mismatch: expected {:08x}, got {raw_crc:08x}",
                            spec.expected_crc32
                        );
                        if keep_broken && rar4_pw_verified && is_last_mode && written > 0 {
                            return Err(RarDecodeFailure::PartialCorrupt(msg));
                        }
                        let _ = std::fs::remove_file(target);
                        last_err = if rar4_pw_verified {
                            RarDecodeFailure::Corrupt(msg)
                        } else {
                            RarDecodeFailure::WrongPassword
                        };
                        continue;
                    }
                    if spec.unpacked_size > 0 {
                        state.confirmed_rar350_mode = Some(mode);
                    }
                    obs_guard.commit();
                    return Ok(());
                }
                Err(RarDecodeFailure::Cancelled) => {
                    drop(writer);
                    let _ = std::fs::remove_file(target);
                    return Err(RarDecodeFailure::Cancelled);
                }
                Err(e) => {
                    if is_cancelled(cancel) {
                        drop(writer);
                        let _ = std::fs::remove_file(target);
                        return Err(RarDecodeFailure::Cancelled);
                    }
                    if writer.try_flush_partial(keep_broken && rar4_pw_verified && is_last_mode) {
                        let msg = match e {
                            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => m,
                            _ => "RAR4 encrypted decode error".into(),
                        };
                        return Err(RarDecodeFailure::PartialCorrupt(msg));
                    }
                    let _ = std::fs::remove_file(target);
                    last_err = if rar4_pw_verified && matches!(e, RarDecodeFailure::WrongPassword) {
                        RarDecodeFailure::Corrupt("RAR4 encrypted decode error".into())
                    } else {
                        e
                    };
                }
            }
        }
        return Err(last_err);
    }

    let mut rar5_hash_key: Option<[u8; 32]> = None;
    let mut rar5_pw_verified = password_confirmed;
    let rar5_aes_key_iv: Option<([u8; 32], [u8; 16])> = if spec.encrypted {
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
        if let Some((exp_chk, exp_csum)) = ci.pw_check {
            if pw_check != exp_chk || pw_check_csum != exp_csum {
                if password_confirmed {
                    return Err(RarDecodeFailure::Corrupt(
                        "Corrupted RAR5 file encryption check header".into(),
                    ));
                }
                return Err(RarDecodeFailure::WrongPassword);
            }
            rar5_pw_verified = true;
        }
        if ci.use_hash_key {
            rar5_hash_key = Some(hash_key);
        }
        Some((aes_key, ci.iv))
    } else {
        None
    };

    let mut writer = open_rar_output_writer(
        target,
        spec,
        enable_blake2sp,
        cancel,
        obs_guard.as_observer_mut(),
    )?;
    let treat_rar5_err_as_wrong_pw = spec.encrypted && !rar5_pw_verified;
    let chunk_reader = MultiVolumeChunkReader::new(slices.to_vec());
    let disk_fault = chunk_reader.disk_fault_handle();
    let decode_res = if let Some((ref key, ref iv)) = rar5_aes_key_iv {
        let mut reader =
            AesCbcStreamReader::new(CancellableReader::new(chunk_reader, cancel), key, iv);
        if spec.method == 0 {
            stream_copy_stored(
                &mut reader,
                spec.unpacked_size,
                spec.unp_unknown,
                treat_rar5_err_as_wrong_pw,
                &mut writer,
                cancel,
            )
        } else {
            stream_decode_rar5(
                &mut reader,
                spec,
                treat_rar5_err_as_wrong_pw,
                state,
                &mut writer,
                cancel,
            )
        }
    } else {
        let mut reader = CancellableReader::new(chunk_reader, cancel);
        if spec.is_rar5 {
            if spec.method == 0 {
                stream_copy_stored(
                    &mut reader,
                    spec.unpacked_size,
                    spec.unp_unknown,
                    false,
                    &mut writer,
                    cancel,
                )
            } else {
                stream_decode_rar5(&mut reader, spec, false, state, &mut writer, cancel)
            }
        } else if spec.method == 0x30 {
            stream_copy_stored(
                &mut reader,
                spec.unpacked_size,
                spec.unp_unknown,
                false,
                &mut writer,
                cancel,
            )
        } else {
            decompress_rar4_stream_to_writer(
                reader,
                spec.unpacked_size,
                spec.unp_ver,
                spec.is_solid,
                state,
                &mut writer,
            )
            .map(|_| ())
            .map_err(|e| {
                if is_cancelled(cancel) {
                    RarDecodeFailure::Cancelled
                } else {
                    RarDecodeFailure::Corrupt(e.to_string())
                }
            })
        }
    };

    let disk_fault_msg = disk_fault.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(fault_msg) = disk_fault_msg {
        if is_cancelled(cancel) {
            drop(writer);
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Cancelled);
        }
        if writer.try_flush_partial(keep_broken && (!spec.encrypted || rar5_pw_verified)) {
            return Err(RarDecodeFailure::PartialCorrupt(fault_msg));
        }
        let _ = std::fs::remove_file(target);
        return Err(RarDecodeFailure::Corrupt(fault_msg));
    }

    if let Err(e) = decode_res {
        if matches!(e, RarDecodeFailure::Cancelled) || is_cancelled(cancel) {
            drop(writer);
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Cancelled);
        }
        if matches!(e, RarDecodeFailure::WrongPassword) && !rar5_pw_verified {
            drop(writer);
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::WrongPassword);
        }
        let reason = match e {
            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => m,
            RarDecodeFailure::WrongPassword => "RAR5 decode error on encrypted stream".into(),
            RarDecodeFailure::Cancelled => unreachable!(),
        };
        if writer.try_flush_partial(keep_broken) {
            return Err(RarDecodeFailure::PartialCorrupt(reason));
        }
        let _ = std::fs::remove_file(target);
        return Err(RarDecodeFailure::Corrupt(reason));
    }

    let (written, raw_crc, raw_blake2sp) = match writer.finish() {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(target);
            if is_cancelled(cancel) {
                return Err(RarDecodeFailure::Cancelled);
            }
            return Err(RarDecodeFailure::Corrupt(format!(
                "Output flush error: {e}"
            )));
        }
    };

    if !spec.unp_unknown && written != spec.unpacked_size {
        if spec.encrypted && !rar5_pw_verified {
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::WrongPassword);
        }
        let msg = format!(
            "RAR unpacked length mismatch: expected {}, got {written}",
            spec.unpacked_size
        );
        if keep_broken && written > 0 {
            return Err(RarDecodeFailure::PartialCorrupt(msg));
        }
        let _ = std::fs::remove_file(target);
        return Err(RarDecodeFailure::Corrupt(msg));
    }

    if spec.has_crc32 {
        let check_crc = match rar5_hash_key {
            Some(ref hk) => rar5_mac_crc32(hk, raw_crc),
            None => raw_crc,
        };
        if check_crc != spec.expected_crc32 {
            if spec.encrypted && !rar5_pw_verified {
                let _ = std::fs::remove_file(target);
                return Err(RarDecodeFailure::WrongPassword);
            }
            let msg = format!(
                "RAR CRC32 mismatch: expected {:08x}, got {check_crc:08x}",
                spec.expected_crc32
            );
            if keep_broken && written > 0 {
                return Err(RarDecodeFailure::PartialCorrupt(msg));
            }
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Corrupt(msg));
        }
    }

    if let Some(expected_b2) = spec.expected_blake2sp {
        let computed = raw_blake2sp.unwrap_or_else(|| Blake2spHasher::new().finalize());
        let check_b2 = match rar5_hash_key {
            Some(ref hk) => rar5_mac_blake2(hk, &computed),
            None => computed,
        };
        if check_b2 != expected_b2 {
            if spec.encrypted && !rar5_pw_verified {
                let _ = std::fs::remove_file(target);
                return Err(RarDecodeFailure::WrongPassword);
            }
            let msg = "RAR5 BLAKE2sp file hash mismatch".to_string();
            if keep_broken && written > 0 {
                return Err(RarDecodeFailure::PartialCorrupt(msg));
            }
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Corrupt(msg));
        }
    }

    obs_guard.commit();
    Ok(())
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
    if !is_rar5 && encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let pw_long = pw.encode_utf16().count() >= 28;
        let modes: &[bool] = if pw_long { &[true, false] } else { &[true] };
        let mut last_err = RarDecodeFailure::WrongPassword;
        for &mode in modes {
            let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                pw,
                rar4_salt.as_ref(),
                mode,
                None,
                Some(&mut state.key_cache),
            )
            .map_err(|_| RarDecodeFailure::Cancelled)?;
            let decrypted = aes_cbc_decrypt(&aes_key, &iv, raw_packed);
            let plain_res = if method == 0x30 {
                if decrypted.len() < unpacked_size as usize {
                    Err(RarDecodeFailure::WrongPassword)
                } else {
                    Ok(decrypted[..unpacked_size as usize].to_vec())
                }
            } else if unp_ver == 20 || unp_ver == 26 {
                state
                    .rar20
                    .decode_file(&decrypted, unpacked_size as usize, is_solid)
                    .map_err(|_| RarDecodeFailure::WrongPassword)
            } else {
                decompress_rar4_stream_with_state(
                    &decrypted,
                    unpacked_size as usize,
                    unp_ver,
                    is_solid,
                    &mut state.rar29,
                )
                .map_err(|_| RarDecodeFailure::WrongPassword)
            };
            match plain_res {
                Ok(plain) => {
                    if !unp_unknown && plain.len() as u64 != unpacked_size {
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    if has_crc32 && crc32fast::hash(&plain) != expected_crc32 {
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    return Ok(plain);
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        return Err(last_err);
    }

    let mut rar5_hash_key: Option<[u8; 32]> = None;
    let decrypted = if encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let ci = rar5_crypt.ok_or_else(|| {
            RarDecodeFailure::Corrupt("Encrypted RAR5 entry missing crypto extra record".into())
        })?;
        let (aes_key, hash_key, pw_check, pw_check_csum) =
            rar5_derive_keys_cached(pw, &ci.salt, ci.lg2_count, None, Some(&mut state.key_cache))
                .map_err(|_| RarDecodeFailure::Cancelled)?;
        if let Some((exp_chk, exp_csum)) = ci.pw_check {
            if pw_check != exp_chk || pw_check_csum != exp_csum {
                return Err(RarDecodeFailure::WrongPassword);
            }
        }
        if ci.use_hash_key {
            rar5_hash_key = Some(hash_key);
        }
        aes_cbc_decrypt(&aes_key, &ci.iv, raw_packed)
    } else {
        raw_packed.to_vec()
    };

    let expected_opt = if unp_unknown {
        None
    } else {
        Some(unpacked_size as usize)
    };

    let plain = if is_rar5 {
        if method == 0 {
            if !unp_unknown && decrypted.len() < unpacked_size as usize {
                return Err(if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt("Truncated stored RAR5 payload".into())
                });
            }
            if unp_unknown {
                decrypted
            } else {
                decrypted[..unpacked_size as usize].to_vec()
            }
        } else {
            state
                .rar5
                .start_next_file(expected_opt, is_solid, use_large_dc, dict_size);
            state.rar5.feed(&decrypted);
            state.rar5.finish().map_err(|e| {
                if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt(e.to_string())
                }
            })?
        }
    } else if method == 0x30 {
        if decrypted.len() < unpacked_size as usize {
            return Err(if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt("Truncated stored RAR4 payload".into())
            });
        }
        decrypted[..unpacked_size as usize].to_vec()
    } else if unp_ver == 20 || unp_ver == 26 {
        state
            .rar20
            .decode_file(&decrypted, unpacked_size as usize, is_solid)
            .map_err(|e| {
                if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt(e.to_string())
                }
            })?
    } else {
        decompress_rar4_stream_with_state(
            &decrypted,
            unpacked_size as usize,
            unp_ver,
            is_solid,
            &mut state.rar29,
        )
        .map_err(|e| {
            if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(e.to_string())
            }
        })?
    };

    if !unp_unknown && plain.len() as u64 != unpacked_size {
        return Err(if encrypted {
            RarDecodeFailure::WrongPassword
        } else {
            RarDecodeFailure::Corrupt(format!(
                "RAR unpacked length mismatch: expected {unpacked_size}, got {}",
                plain.len()
            ))
        });
    }

    if has_crc32 {
        let raw_crc = crc32fast::hash(&plain);
        let check_crc = match rar5_hash_key {
            Some(ref hk) => rar5_mac_crc32(hk, raw_crc),
            None => raw_crc,
        };
        if check_crc != expected_crc32 {
            return Err(if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!(
                    "RAR CRC32 mismatch: expected {expected_crc32:08x}, got {check_crc:08x}"
                ))
            });
        }
    }

    Ok(plain)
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
