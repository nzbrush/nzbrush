//! Single-set streaming Direct Unpack state machine for RAR4 and RAR5 volumes.

use super::super::io_helpers::{
    create_unique_rar_extract_file, prune_empty_ancestors_up_to, safe_join_extract_path,
    ArchiveFormat, DirectUnpackCompletedSet, PasswordCandidate,
};
use super::super::rar::lz::{Rar4StreamDecoder, Rar4StreamStatus};
use super::super::rar::{
    decode_rar_file_to_file_observed, parse_rar_volume_headers_from_file_cached,
    rar4_derive_aes128_key_iv_cached, rar5_derive_keys_cached, rar5_mac_blake2, rar5_mac_crc32,
    AesCbcStreamDecryptor, Blake2spHasher, Rar5EncryptionInfo, Rar5StreamDecoder,
    RarArchiveDecoderState, RarChunkDiskSlice, RarFileStreamSpec, RarKeyCache, RarVolumeHeaderInfo,
};
use super::direct_unpack_par2::{
    DirectUnpackFallbackObserver, DirectUnpackMemberPar2Observer, LatePar2BackfillBuffer,
};
use super::discovery::is_confirmed_rar_volume_duplicate;
use super::naming::{
    is_compatible_exact_split_continuation, is_compatible_renamed_split_continuation,
    parse_rar_volume_name, parse_rar_volume_name_stripping_dedup, path_basename, rar_format_label,
    strip_dedup_numeric_suffix, RarVolumeScheme,
};
use crate::error::{NzbError, Result};
use crate::par2::NestedPar2Cache;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

struct DirectUnpackActiveFile {
    is_rar5: bool,
    target: PathBuf,
    unpacked_size: u64,
    unp_unknown: bool,
    expected_crc32: u32,
    has_crc32: bool,
    expected_blake2sp: Option<[u8; 32]>,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
    rar5_hash_key: Option<[u8; 32]>,
    /// Incremental CRC32 + byte counter for stored AND streaming compressed RAR5 modes
    hasher: crc32fast::Hasher,
    blake2sp_hasher: Option<Blake2spHasher>,
    written: u64,
    /// Stateful streaming AES-CBC decryptor maintained across volume split boundaries
    aes_stream: Option<AesCbcStreamDecryptor>,
    /// Live incremental streaming decoder for compressed RAR5 multi-volume Direct Unpack
    rar5_stream: Option<Rar5StreamDecoder>,
    /// Live incremental streaming decoder for non-solid compressed RAR4 multi-volume Direct Unpack
    rar4_stream: Option<Rar4StreamDecoder>,
    /// Disk slice locations for compressed RAR4 multi-volume Direct Unpack fallback (zero RAM buffering)
    rar4_disk_chunks: Vec<RarChunkDiskSlice>,
    /// Buffered output writer kept open across chunks and flushed after each volume
    out_file: Option<BufWriter<File>>,
    /// Live nested PAR2 slice verifier / `.par2` registrar / bounded late-PAR2 retention state
    par2_obs: DirectUnpackMemberPar2Observer,
}

pub(super) struct SharedDirectUnpackCrypto {
    pub passwords: Vec<PasswordCandidate>,
    pub preferred_password: Option<PasswordCandidate>,
    pub confirmed_rar350_mode: Option<bool>,
    pub key_cache: RarKeyCache,
    pub nested_par2_cache: Arc<Mutex<NestedPar2Cache>>,
    pub late_par2_buffer: Arc<Mutex<LatePar2BackfillBuffer>>,
}

impl SharedDirectUnpackCrypto {
    pub fn new(passwords: Vec<PasswordCandidate>) -> Self {
        Self {
            passwords,
            preferred_password: None,
            confirmed_rar350_mode: None,
            key_cache: RarKeyCache::default(),
            nested_par2_cache: Arc::new(Mutex::new(NestedPar2Cache::new())),
            late_par2_buffer: Arc::new(Mutex::new(LatePar2BackfillBuffer::default())),
        }
    }
}

/// Per-archive-set streaming Direct Unpack state machine writing into an isolated staging slot
/// (`unpack_dir` for inline slot 0 or `unpack_dir/.du_set_<k>` for subsequent sets).
pub(super) struct SingleSetDirectUnpacker {
    slot_dir: PathBuf,
    unpack_root: PathBuf,
    inline_root_mode: bool,
    flat: bool,
    nested_par2_cache: Arc<Mutex<NestedPar2Cache>>,
    late_par2_buffer: Arc<Mutex<LatePar2BackfillBuffer>>,
    used_password: Option<PasswordCandidate>,
    any_encrypted: bool,
    started: bool,
    aborted: bool,
    format: ArchiveFormat,
    abort_reason: Option<String>,
    consumed_volumes: Vec<PathBuf>,
    duplicate_source_volumes: Vec<PathBuf>,
    active_files: HashMap<String, DirectUnpackActiveFile>,
    open_splits: Vec<(String, usize)>,
    started_is_multivolume: bool,
    started_rar_set: Option<(RarVolumeScheme, String)>,
    last_vol_number: Option<u64>,
    last_parsed_order: Option<usize>,
    last_vol_has_next_volume: bool,
    finished_files: Vec<PathBuf>,
    desired_targets: HashMap<PathBuf, PathBuf>,
    collision_renames: usize,
    expecting_more_volumes: bool,
}

impl SingleSetDirectUnpacker {
    pub fn new_slot(
        slot_dir: PathBuf,
        unpack_root: PathBuf,
        inline_root_mode: bool,
        flat: bool,
        nested_par2_cache: Arc<Mutex<NestedPar2Cache>>,
        late_par2_buffer: Arc<Mutex<LatePar2BackfillBuffer>>,
    ) -> Self {
        Self {
            slot_dir,
            unpack_root,
            inline_root_mode,
            flat,
            nested_par2_cache,
            late_par2_buffer,
            used_password: None,
            any_encrypted: false,
            started: false,
            aborted: false,
            format: ArchiveFormat::Rar4,
            abort_reason: None,
            consumed_volumes: Vec::new(),
            duplicate_source_volumes: Vec::new(),
            active_files: HashMap::new(),
            open_splits: Vec::new(),
            started_is_multivolume: false,
            started_rar_set: None,
            last_vol_number: None,
            last_parsed_order: None,
            last_vol_has_next_volume: false,
            finished_files: Vec::new(),
            desired_targets: HashMap::new(),
            collision_renames: 0,
            expecting_more_volumes: false,
        }
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted
    }

    pub fn is_complete(&self) -> bool {
        self.started
            && !self.aborted
            && !self.expecting_more_volumes
            && !self.last_vol_has_next_volume
            && self.active_files.is_empty()
    }

    pub fn abort_reason(&self) -> Option<&str> {
        self.abort_reason.as_deref()
    }

    pub fn consumed_volume_count(&self) -> usize {
        self.consumed_volumes.len()
    }

    pub fn find_consumed_basename(
        &self,
        parent: Option<&Path>,
        base_name: &str,
    ) -> Option<PathBuf> {
        self.consumed_volumes
            .iter()
            .find(|prev| {
                prev.parent() == parent
                    && prev
                        .file_name()
                        .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case(base_name))
            })
            .cloned()
    }

    pub fn try_record_confirmed_duplicate(
        &mut self,
        prev: &Path,
        volume_path: &Path,
        base_name: &str,
        crypto: &mut SharedDirectUnpackCrypto,
    ) -> bool {
        let base_is_multivol = parse_rar_volume_name(base_name)
            .is_some_and(|p| p.scheme == RarVolumeScheme::NewPart || p.order > 0)
            || self.started_is_multivolume
            || self.consumed_volumes.len() > 1
            || !self.open_splits.is_empty();
        let mut pws = Vec::new();
        if let Some(ref used) = self.used_password {
            pws.push(used.clone());
        } else if let Some(ref pref) = crypto.preferred_password {
            pws.push(pref.clone());
        }
        pws.extend(crypto.passwords.iter().cloned());
        if is_confirmed_rar_volume_duplicate(
            prev,
            volume_path,
            base_is_multivol,
            false,
            &pws,
            None,
            &mut crypto.key_cache,
        )
        .unwrap_or(false)
        {
            let dup_buf = volume_path.to_path_buf();
            if !self.duplicate_source_volumes.contains(&dup_buf) {
                self.duplicate_source_volumes.push(dup_buf);
            }
            tracing::debug!(
                component = "unpack",
                vol_index = self.consumed_volumes.len(),
                filename = %path_basename(volume_path),
                base_volume = %path_basename(prev),
                "DirectUnpack skipped confirmed duplicate RAR volume"
            );
            return true;
        }
        false
    }

    pub fn flush_active_files(&mut self) {
        for active in self.active_files.values_mut() {
            if let Some(ref mut w) = active.out_file {
                let _ = w.flush();
            }
        }
    }

    pub fn clear_active_handles(&mut self) {
        self.active_files.clear();
        self.open_splits.clear();
    }

    pub fn cleanup_set_files(&mut self) {
        let all_targets: Vec<PathBuf> = self
            .active_files
            .values()
            .map(|a| a.target.clone())
            .chain(self.finished_files.drain(..))
            .collect();
        self.active_files.clear();
        self.open_splits.clear();
        if !self.inline_root_mode {
            if self.slot_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.slot_dir);
            }
        } else {
            for p in &all_targets {
                let _ = std::fs::remove_file(p);
                prune_empty_ancestors_up_to(p.parent(), &self.slot_dir);
            }
        }
        if !all_targets.is_empty() {
            let mut late = self
                .late_par2_buffer
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut cache = self
                .nested_par2_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for p in &all_targets {
                late.remove_actual_path(p);
                cache.invalidate_path(p);
            }
        }
        self.finished_files.clear();
        self.desired_targets.clear();
        self.duplicate_source_volumes.clear();
    }

    fn active_member_snapshot(&self) -> (Option<String>, u64, u64) {
        if let Some((key, _)) = self.open_splits.last() {
            if let Some(active) = self.active_files.get(key) {
                return (Some(key.clone()), active.written, active.unpacked_size);
            }
            return (Some(key.clone()), 0, 0);
        }
        if let Some((key, active)) = self.active_files.iter().next() {
            return (Some(key.clone()), active.written, active.unpacked_size);
        }
        (None, 0, 0)
    }

    fn abort_inner(&mut self, reason: &str) {
        self.aborted = true;
        self.abort_reason = Some(reason.to_string());
        self.cleanup_set_files();
    }

    #[allow(clippy::too_many_arguments)]
    fn abort_with_context(
        &mut self,
        vol_index: usize,
        filename: &str,
        active_member: Option<&str>,
        written_bytes: u64,
        expected_bytes: u64,
        reason: &str,
        detail: Option<&str>,
    ) {
        let log_reason = detail.unwrap_or(reason);
        tracing::warn!(
            component = "unpack",
            vol_index,
            filename = %filename,
            active_member = %active_member.unwrap_or("<none>"),
            written_bytes,
            expected_bytes,
            reason = %log_reason,
            "DirectUnpack aborted"
        );
        self.abort_inner(reason);
    }

    fn scan_volume_headers(
        &mut self,
        volume_path: &Path,
        crypto: &mut SharedDirectUnpackCrypto,
    ) -> Option<RarVolumeHeaderInfo> {
        let vol_index = self.consumed_volumes.len();
        let vol_name = path_basename(volume_path).into_owned();
        let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
        if let Some(ref cached) = self.used_password {
            match parse_rar_volume_headers_from_file_cached(
                volume_path,
                Some(&cached.value),
                None,
                Some(&mut crypto.key_cache),
            ) {
                Ok(info) => {
                    if info.header_encrypted && !info.header_decrypted_ok && info.chunks.is_empty()
                    {
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            active_member.as_deref(),
                            written_bytes,
                            expected_bytes,
                            "Encrypted RAR volume header failed with cached password",
                            None,
                        );
                        return None;
                    }
                    if info.header_encrypted {
                        self.any_encrypted = true;
                    }
                    if crypto.confirmed_rar350_mode.is_none() {
                        crypto.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    }
                    return Some(info);
                }
                Err(e) => {
                    let msg = format!("Corrupt volume header: {e}");
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        active_member.as_deref(),
                        written_bytes,
                        expected_bytes,
                        &msg,
                        None,
                    );
                    return None;
                }
            }
        }

        let probe = match parse_rar_volume_headers_from_file_cached(
            volume_path,
            None,
            None,
            Some(&mut crypto.key_cache),
        ) {
            Ok(i) => i,
            Err(e) => {
                let msg = format!("Corrupt volume header: {e}");
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    active_member.as_deref(),
                    written_bytes,
                    expected_bytes,
                    &msg,
                    None,
                );
                return None;
            }
        };

        if !probe.header_encrypted {
            return Some(probe);
        }

        self.any_encrypted = true;
        if crypto.passwords.is_empty() && crypto.preferred_password.is_none() {
            self.abort_with_context(
                vol_index,
                &vol_name,
                active_member.as_deref(),
                written_bytes,
                expected_bytes,
                "Encrypted RAR archive requires password resolution",
                None,
            );
            return None;
        }

        if let Some(pref) = crypto.preferred_password.clone() {
            if let Ok(info) = parse_rar_volume_headers_from_file_cached(
                volume_path,
                Some(&pref.value),
                None,
                Some(&mut crypto.key_cache),
            ) {
                if info.header_decrypted_ok || !info.chunks.is_empty() {
                    if crypto.confirmed_rar350_mode.is_none() {
                        crypto.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    }
                    self.used_password = Some(pref);
                    return Some(info);
                }
            }
        }

        let cands = crypto.passwords.clone();
        for cand in cands {
            if let Ok(info) = parse_rar_volume_headers_from_file_cached(
                volume_path,
                Some(&cand.value),
                None,
                Some(&mut crypto.key_cache),
            ) {
                if info.header_decrypted_ok || !info.chunks.is_empty() {
                    if crypto.confirmed_rar350_mode.is_none() {
                        crypto.confirmed_rar350_mode = info.confirmed_rar350_mode;
                    }
                    self.used_password = Some(cand.clone());
                    crypto.preferred_password = Some(cand);
                    return Some(info);
                }
            }
        }

        self.abort_with_context(
            vol_index,
            &vol_name,
            active_member.as_deref(),
            written_bytes,
            expected_bytes,
            "Encrypted RAR header could not be decrypted with candidate passwords",
            None,
        );
        None
    }

    /// Feed the next completed RAR4 or RAR5 volume for this archive set in order.
    pub fn feed_volume(
        &mut self,
        volume_path: &Path,
        unpack_root: &Path,
        unpack_root_initialized: &mut bool,
        crypto: &mut SharedDirectUnpackCrypto,
    ) -> Result<bool> {
        if self.aborted {
            return Ok(false);
        }

        let vol_index = self.consumed_volumes.len();
        let vol_name = path_basename(volume_path).into_owned();

        if self.started {
            if let Some((base_name, _)) = strip_dedup_numeric_suffix(&vol_name) {
                if let Some(prev) = self.find_consumed_basename(volume_path.parent(), &base_name) {
                    if self.try_record_confirmed_duplicate(&prev, volume_path, &base_name, crypto) {
                        return Ok(true);
                    }
                }
            }
        }

        let Some(info) = self.scan_volume_headers(volume_path, crypto) else {
            return Ok(false);
        };
        let cur_parsed = parse_rar_volume_name_stripping_dedup(&vol_name);

        if !self.started {
            if (info.is_multivolume && !info.is_first_volume)
                || info.volume_number.is_some_and(|n| n > 0)
                || (!info.is_first_volume
                    && info.chunks.first().map(|c| c.split_before).unwrap_or(true))
            {
                let first_member = info.chunks.first().map(|c| c.filename.as_str());
                let first_expected = info.chunks.first().map(|c| c.unpacked_size).unwrap_or(0);
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    first_member,
                    0,
                    first_expected,
                    "First volume arrived out of order or obfuscated",
                    None,
                );
                return Ok(false);
            }
            if !*unpack_root_initialized {
                if unpack_root.exists() {
                    let _ = std::fs::remove_dir_all(unpack_root);
                }
                std::fs::create_dir_all(unpack_root)?;
                *unpack_root_initialized = true;
            }
            if !self.inline_root_mode && self.slot_dir.exists() {
                let _ = std::fs::remove_dir_all(&self.slot_dir);
            }
            std::fs::create_dir_all(&self.slot_dir)?;
            self.format = if info.is_rar5 {
                ArchiveFormat::Rar5
            } else {
                ArchiveFormat::Rar4
            };
            self.started_is_multivolume = info.is_multivolume;
            self.started_rar_set = cur_parsed.as_ref().map(|(sc, st, _)| (*sc, st.clone()));
            self.started = true;
        } else if !self.consumed_volumes.is_empty() {
            let cur_set_key = cur_parsed.as_ref().map(|(sc, st, _)| (*sc, st.as_str()));
            let started_set_key = self
                .started_rar_set
                .as_ref()
                .map(|(sc, st)| (*sc, st.as_str()));
            let is_dedup_sibling_of_started_single = !self.started_is_multivolume
                && !info.is_multivolume
                && strip_dedup_numeric_suffix(&vol_name).is_some()
                && cur_set_key.is_some()
                && cur_set_key == started_set_key;

            let is_different_set = !is_dedup_sibling_of_started_single
                && (!self.started_is_multivolume
                    || !info.is_multivolume
                    || info.is_first_volume
                    || info.volume_number == Some(0)
                    || info.is_rar5 != (self.format == ArchiveFormat::Rar5)
                    || ((started_set_key.is_some() || cur_set_key.is_some())
                        && started_set_key != cur_set_key)
                    || (self.open_splits.is_empty() && !self.last_vol_has_next_volume));
            if is_different_set {
                let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    active_member.as_deref(),
                    written_bytes,
                    expected_bytes,
                    "Interleaved or mismatched RAR set volume requires post-processing unpack",
                    None,
                );
                return Ok(false);
            }
        }

        if info.is_multivolume && vol_index > 0 {
            if let (Some(prev_vol_num), Some(next_vol_num)) =
                (self.last_vol_number, info.volume_number)
            {
                let expected_vol_num = prev_vol_num.saturating_add(1);
                if next_vol_num != expected_vol_num {
                    let fmt_label = rar_format_label(self.format);
                    let msg = if next_vol_num > expected_vol_num {
                        format!(
                            "Incomplete multi-volume {fmt_label} stream: missing volume(s) between {prev_vol_num} and {next_vol_num} (expected {expected_vol_num})"
                        )
                    } else {
                        format!(
                            "Out-of-order multi-volume {fmt_label} stream: got volume {next_vol_num} after {prev_vol_num} (expected {expected_vol_num})"
                        )
                    };
                    tracing::warn!(
                        component = "unpack",
                        volume = %vol_name,
                        vol_index,
                        prev_vol_num,
                        next_vol_num,
                        expected_vol_num,
                        member_name = "<volume>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %msg,
                        "DirectUnpack RAR volume sequence discontinuity detected"
                    );
                    let (active_member, written_bytes, expected_bytes) =
                        self.active_member_snapshot();
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        active_member.as_deref(),
                        written_bytes,
                        expected_bytes,
                        &msg,
                        None,
                    );
                    return Ok(false);
                }
            } else if let (Some(prev_order), Some((_, _, cur_order))) =
                (self.last_parsed_order, cur_parsed.as_ref())
            {
                let expected_order = prev_order.saturating_add(1);
                if *cur_order != expected_order {
                    let fmt_label = rar_format_label(self.format);
                    let msg = if *cur_order > expected_order {
                        format!(
                            "Incomplete multi-volume {fmt_label} stream: missing volume(s) between order {prev_order} and {cur_order} (expected {expected_order})"
                        )
                    } else {
                        format!(
                            "Out-of-order multi-volume {fmt_label} stream: got volume order {cur_order} after {prev_order} (expected {expected_order})"
                        )
                    };
                    let (active_member, written_bytes, expected_bytes) =
                        self.active_member_snapshot();
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        active_member.as_deref(),
                        written_bytes,
                        expected_bytes,
                        &msg,
                        None,
                    );
                    return Ok(false);
                }
            }
        }

        tracing::debug!(
            component = "unpack",
            vol_index,
            filename = %vol_name,
            format = rar_format_label(self.format),
            chunks = info.chunks.len(),
            "DirectUnpack feeding RAR volume"
        );

        let mut read_buf = vec![0u8; 64 * 1024];
        let mut plain_buf = Vec::with_capacity(64 * 1024 + 16);

        for ch in info.chunks {
            if ch.encrypted {
                self.any_encrypted = true;
            }

            let entry_key = if ch.split_before {
                let matched_active = if self.open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    if let Some(active) = self.active_files.get(&ch.filename) {
                        if !is_compatible_exact_split_continuation(
                            active.is_rar5,
                            active.method,
                            active.encrypted,
                            active.is_solid,
                            &ch,
                        ) {
                            let written = active.written;
                            let expected = active.unpacked_size;
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&ch.filename),
                                written,
                                expected,
                                "Incompatible RAR split continuation header in Direct Unpack stream",
                                None,
                            );
                            return Ok(false);
                        }
                        Some((ch.filename.clone(), false, active.written))
                    } else {
                        None
                    }
                } else if self.open_splits.len() == 1 {
                    let active_key = &self.open_splits[0].0;
                    self.active_files.get(active_key).and_then(|active| {
                        if is_compatible_renamed_split_continuation(
                            active.is_rar5,
                            active.method,
                            active.encrypted,
                            active.is_solid,
                            active.unpacked_size,
                            active.unp_unknown,
                            active.rar4_salt,
                            active.rar5_crypt.as_ref(),
                            &ch,
                        ) {
                            Some((active_key.clone(), true, active.written))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                match matched_active {
                    Some((key, renamed_continuation, bytes_so_far)) => {
                        if renamed_continuation {
                            tracing::debug!(
                                component = "unpack",
                                vol_index,
                                filename = %vol_name,
                                prev_member = %key,
                                header_filename = %ch.filename,
                                split_before = ch.split_before,
                                split_after = ch.split_after,
                                bytes_so_far,
                                "DirectUnpack attached renamed split continuation"
                            );
                        }
                        key
                    }
                    None => {
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&ch.filename),
                            0,
                            ch.unpacked_size,
                            "Missing preceding volume in Direct Unpack stream",
                            None,
                        );
                        return Ok(false);
                    }
                }
            } else {
                if self.open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    let (active_member, written_bytes, expected_bytes) =
                        self.active_member_snapshot();
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        active_member.as_deref(),
                        written_bytes,
                        expected_bytes,
                        "Incomplete multi-volume RAR stream: missing continuation chunk",
                        None,
                    );
                    return Ok(false);
                }
                ch.filename.clone()
            };

            if !self.active_files.contains_key(&entry_key) {
                let target = match safe_join_extract_path(&self.slot_dir, &entry_key, self.flat) {
                    Ok(t) => t,
                    Err(e) => {
                        let msg = e.to_string();
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            0,
                            ch.unpacked_size,
                            &msg,
                            None,
                        );
                        return Ok(false);
                    }
                };
                if ch.is_solid {
                    // Solid archives share dictionary across files; defer to full post-processing
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        Some(&entry_key),
                        0,
                        ch.unpacked_size,
                        "Solid RAR archive deferred to post-processing unpack",
                        None,
                    );
                    return Ok(false);
                }

                // Initialize streaming cipher if this entry is encrypted
                let mut aes_stream: Option<AesCbcStreamDecryptor> = None;
                let mut rar5_hash_key: Option<[u8; 32]> = None;
                if ch.encrypted {
                    if ch.is_rar5 {
                        let Some(ci) = ch.rar5_crypt.as_ref() else {
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                0,
                                ch.unpacked_size,
                                "Encrypted RAR5 entry missing crypto extra record",
                                None,
                            );
                            return Ok(false);
                        };
                        let mut resolved = None;
                        if let Some(cached) = self
                            .used_password
                            .as_ref()
                            .or(crypto.preferred_password.as_ref())
                        {
                            let (ak, hk, chk, csum) = rar5_derive_keys_cached(
                                &cached.value,
                                &ci.salt,
                                ci.lg2_count,
                                None,
                                Some(&mut crypto.key_cache),
                            )?;
                            let ok = ci
                                .pw_check
                                .map(|(ec, es)| chk == ec && csum == es)
                                .unwrap_or(true);
                            if ok {
                                resolved = Some((cached.clone(), ak, hk));
                            }
                        }
                        if resolved.is_none() && self.used_password.is_none() {
                            for cand in &crypto.passwords {
                                let (ak, hk, chk, csum) = rar5_derive_keys_cached(
                                    &cand.value,
                                    &ci.salt,
                                    ci.lg2_count,
                                    None,
                                    Some(&mut crypto.key_cache),
                                )?;
                                if let Some((ec, es)) = ci.pw_check {
                                    if chk == ec && csum == es {
                                        resolved = Some((cand.clone(), ak, hk));
                                        break;
                                    }
                                } else if crypto.passwords.len() == 1 {
                                    resolved = Some((cand.clone(), ak, hk));
                                    break;
                                }
                            }
                        }
                        let Some((pw_cand, aes_key, hash_key)) = resolved else {
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                0,
                                ch.unpacked_size,
                                "Encrypted RAR5 entry could not be unlocked with candidate passwords",
                                None,
                            );
                            return Ok(false);
                        };
                        self.used_password = Some(pw_cand.clone());
                        crypto.preferred_password = Some(pw_cand);
                        rar5_hash_key = Some(hash_key);
                        aes_stream = Some(AesCbcStreamDecryptor::new(&aes_key, &ci.iv));
                    } else {
                        let pw_cand = if let Some(ref cached) = self.used_password {
                            cached.clone()
                        } else if let Some(ref pref) = crypto.preferred_password {
                            self.used_password = Some(pref.clone());
                            pref.clone()
                        } else if let Some(first) = crypto.passwords.first() {
                            self.used_password = Some(first.clone());
                            crypto.preferred_password = Some(first.clone());
                            first.clone()
                        } else {
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                0,
                                ch.unpacked_size,
                                "Encrypted RAR4 archive requires password resolution",
                                None,
                            );
                            return Ok(false);
                        };
                        let mode = crypto.confirmed_rar350_mode.unwrap_or(true);
                        let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                            &pw_cand.value,
                            ch.rar4_salt.as_ref(),
                            mode,
                            None,
                            Some(&mut crypto.key_cache),
                        )?;
                        aes_stream = Some(AesCbcStreamDecryptor::new(&aes_key, &iv));
                    }
                }

                let desired_target = target;
                let (target, reserved_file) = match create_unique_rar_extract_file(&desired_target)
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        let msg = format!("Direct Unpack failed to create output file: {e}");
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            0,
                            ch.unpacked_size,
                            &msg,
                            None,
                        );
                        return Err(e.into());
                    }
                };
                if target != desired_target {
                    self.collision_renames += 1;
                    self.desired_targets.insert(target.clone(), desired_target);
                }
                let ch_is_stored =
                    (ch.is_rar5 && ch.method == 0) || (!ch.is_rar5 && ch.method == 0x30);
                let rar5_stream = if ch.is_rar5 && !ch_is_stored {
                    let exp = if ch.unp_unknown {
                        None
                    } else {
                        Some(ch.unpacked_size as usize)
                    };
                    Some(Rar5StreamDecoder::new(exp, ch.use_large_dc, ch.dict_size))
                } else {
                    None
                };
                let rar4_stream = if !ch.is_rar5
                    && !ch_is_stored
                    && !ch.is_solid
                    && !ch.unp_unknown
                    && ch.unpacked_size < u64::MAX
                    && ch.unp_ver >= 20
                {
                    Rar4StreamDecoder::new(ch.unpacked_size, ch.unp_ver).ok()
                } else {
                    None
                };
                let out_file = if ch_is_stored || ch.is_rar5 || rar4_stream.is_some() {
                    if !ch.unp_unknown {
                        crate::storage::try_preallocate_file(&reserved_file, ch.unpacked_size);
                    }
                    Some(BufWriter::with_capacity(64 * 1024, reserved_file))
                } else {
                    drop(reserved_file);
                    None
                };
                let par2_obs = DirectUnpackMemberPar2Observer::new(
                    &target,
                    &self.slot_dir,
                    &self.unpack_root,
                    self.inline_root_mode,
                    (!ch.unp_unknown).then_some(ch.unpacked_size),
                );
                self.active_files.insert(
                    entry_key.clone(),
                    DirectUnpackActiveFile {
                        is_rar5: ch.is_rar5,
                        target: target.clone(),
                        unpacked_size: ch.unpacked_size,
                        unp_unknown: ch.unp_unknown,
                        expected_crc32: ch.file_crc32,
                        has_crc32: ch.has_crc32,
                        expected_blake2sp: ch.blake2sp,
                        method: ch.method,
                        unp_ver: ch.unp_ver,
                        is_solid: ch.is_solid,
                        use_large_dc: ch.use_large_dc,
                        dict_size: ch.dict_size,
                        encrypted: ch.encrypted,
                        rar4_salt: ch.rar4_salt,
                        rar5_crypt: ch.rar5_crypt.clone(),
                        rar5_hash_key,
                        hasher: crc32fast::Hasher::new(),
                        blake2sp_hasher: if ch.is_rar5 && (ch.blake2sp.is_some() || !ch.has_crc32) {
                            Some(Blake2spHasher::new())
                        } else {
                            None
                        },
                        written: 0,
                        aes_stream,
                        rar5_stream,
                        rar4_stream,
                        rar4_disk_chunks: Vec::new(),
                        out_file,
                        par2_obs,
                    },
                );
            }

            let Some(entry) = self.active_files.get_mut(&entry_key) else {
                self.abort_with_context(
                    vol_index,
                    &vol_name,
                    Some(&entry_key),
                    0,
                    ch.unpacked_size,
                    "Missing active entry in Direct Unpack stream",
                    None,
                );
                return Ok(false);
            };
            // Update authoritative CRC32, BLAKE2sp, MAC flag & size from final/continuation chunk header
            if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                entry.expected_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
                entry.expected_blake2sp = ch.blake2sp;
                if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                    (&mut entry.rar5_crypt, &ch.rar5_crypt)
                {
                    dst_ci.use_hash_key = src_ci.use_hash_key;
                }
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
                if let Some(ref mut dec4) = entry.rar4_stream {
                    dec4.set_unpacked_size(ch.unpacked_size);
                }
            }

            let entry_is_stored =
                (entry.is_rar5 && entry.method == 0) || (!entry.is_rar5 && entry.method == 0x30);
            if entry_is_stored {
                let mut vf = File::open(&ch.volume_path)?;
                vf.seek(SeekFrom::Start(ch.data_offset))?;
                let mut remaining = ch.pack_size;
                let Some(out_w) = entry.out_file.as_mut() else {
                    let written = entry.written;
                    let expected = entry.unpacked_size;
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        Some(&entry_key),
                        written,
                        expected,
                        "Missing output handle for stored entry in Direct Unpack stream",
                        None,
                    );
                    return Ok(false);
                };
                while remaining > 0 {
                    let to_read = (read_buf.len() as u64).min(remaining) as usize;
                    let n = vf.read(&mut read_buf[..to_read])?;
                    if n == 0 {
                        let written = entry.written;
                        let expected = entry.unpacked_size;
                        let msg = format!("Truncated RAR volume chunk on '{}'", ch.filename);
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            written,
                            expected,
                            &msg,
                            None,
                        );
                        return Ok(false);
                    }
                    remaining -= n as u64;

                    let slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                        plain_buf.clear();
                        aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                        &plain_buf
                    } else {
                        &read_buf[..n]
                    };

                    if !slice.is_empty() {
                        let write_len = if entry.unp_unknown {
                            slice.len()
                        } else {
                            let rem_unp = entry.unpacked_size.saturating_sub(entry.written);
                            (slice.len() as u64).min(rem_unp) as usize
                        };
                        if write_len > 0 {
                            out_w.write_all(&slice[..write_len])?;
                            entry.hasher.update(&slice[..write_len]);
                            if let Some(ref mut b2) = entry.blake2sp_hasher {
                                b2.update(&slice[..write_len]);
                            }
                            entry
                                .par2_obs
                                .on_chunk(&slice[..write_len], &crypto.nested_par2_cache);
                            entry.written += write_len as u64;
                        }
                    }
                }
                out_w.flush()?;
            } else if entry.rar5_stream.is_some() {
                let mut vf = File::open(&ch.volume_path)?;
                vf.seek(SeekFrom::Start(ch.data_offset))?;
                let mut remaining = ch.pack_size;
                let mut decode_err: Option<String> = None;
                let written_at_err;
                let expected_at_err;
                {
                    let (Some(dec), Some(out_w)) =
                        (entry.rar5_stream.as_mut(), entry.out_file.as_mut())
                    else {
                        let written = entry.written;
                        let expected = entry.unpacked_size;
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            written,
                            expected,
                            "Missing RAR5 stream or output handle in Direct Unpack stream",
                            None,
                        );
                        return Ok(false);
                    };
                    while remaining > 0 {
                        let to_read = (read_buf.len() as u64).min(remaining) as usize;
                        let n = vf.read(&mut read_buf[..to_read])?;
                        if n == 0 {
                            decode_err = Some(format!(
                                "Truncated RAR5 compressed volume chunk on '{}'",
                                ch.filename
                            ));
                            break;
                        }
                        remaining -= n as u64;

                        let chunk_slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                            plain_buf.clear();
                            aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                            &plain_buf
                        } else {
                            &read_buf[..n]
                        };
                        if chunk_slice.is_empty() {
                            continue;
                        }
                        dec.feed(chunk_slice);
                        let mut io_err: Option<std::io::Error> = None;
                        let dec_res = dec.decode_available_with(None, |plain_chunk| {
                            if let Err(e) = out_w.write_all(plain_chunk) {
                                io_err = Some(e);
                                return Err(NzbError::Archive("Direct Unpack write failed".into()));
                            }
                            entry.hasher.update(plain_chunk);
                            if let Some(ref mut b2) = entry.blake2sp_hasher {
                                b2.update(plain_chunk);
                            }
                            entry
                                .par2_obs
                                .on_chunk(plain_chunk, &crypto.nested_par2_cache);
                            entry.written += plain_chunk.len() as u64;
                            Ok(())
                        });
                        if let Some(e) = io_err {
                            return Err(e.into());
                        }
                        if let Err(e) = dec_res {
                            decode_err = Some(format!(
                                "Direct Unpack RAR5 streaming decode failed on '{}': {e}",
                                ch.filename
                            ));
                            break;
                        }
                    }
                    if decode_err.is_none() {
                        out_w.flush()?;
                    }
                    written_at_err = entry.written;
                    expected_at_err = entry.unpacked_size;
                }
                if let Some(msg) = decode_err {
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        Some(&entry_key),
                        written_at_err,
                        expected_at_err,
                        &msg,
                        None,
                    );
                    return Ok(false);
                }
            } else {
                entry.rar4_disk_chunks.push(RarChunkDiskSlice {
                    volume_path: ch.volume_path.clone(),
                    data_offset: ch.data_offset,
                    pack_size: ch.pack_size,
                });
                if entry.rar4_stream.is_some() {
                    let rar4_ambiguous_key_mode = entry.encrypted
                        && crypto.confirmed_rar350_mode.is_none()
                        && self
                            .used_password
                            .as_ref()
                            .is_some_and(|p| p.value.encode_utf16().count() >= 28);
                    let mut vf = File::open(&ch.volume_path)?;
                    vf.seek(SeekFrom::Start(ch.data_offset))?;
                    let mut remaining = ch.pack_size;
                    let mut decode_err: Option<String> = None;
                    let mut fallback_to_disk = false;
                    let written_at_err;
                    let expected_at_err;
                    {
                        let (Some(dec), Some(out_w)) =
                            (entry.rar4_stream.as_mut(), entry.out_file.as_mut())
                        else {
                            let written = entry.written;
                            let expected = entry.unpacked_size;
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                written,
                                expected,
                                "Missing RAR4 stream or output handle in Direct Unpack stream",
                                None,
                            );
                            return Ok(false);
                        };
                        while remaining > 0 {
                            let to_read = (read_buf.len() as u64).min(remaining) as usize;
                            let n = vf.read(&mut read_buf[..to_read])?;
                            if n == 0 {
                                decode_err = Some(format!(
                                    "Truncated RAR4 compressed volume chunk on '{}'",
                                    ch.filename
                                ));
                                break;
                            }
                            remaining -= n as u64;

                            let chunk_slice: &[u8] = if let Some(ref mut aes) = entry.aes_stream {
                                plain_buf.clear();
                                aes.decrypt_into(&read_buf[..n], &mut plain_buf);
                                &plain_buf
                            } else {
                                &read_buf[..n]
                            };
                            if chunk_slice.is_empty() {
                                continue;
                            }
                            dec.feed(chunk_slice);
                            let mut io_err: Option<std::io::Error> = None;
                            let dec_res = dec.decode_available_with(None, |plain_chunk| {
                                if let Err(e) = out_w.write_all(plain_chunk) {
                                    io_err = Some(e);
                                    return Err(NzbError::Archive(
                                        "Direct Unpack write failed".into(),
                                    ));
                                }
                                entry.hasher.update(plain_chunk);
                                entry
                                    .par2_obs
                                    .on_chunk(plain_chunk, &crypto.nested_par2_cache);
                                entry.written += plain_chunk.len() as u64;
                                Ok(())
                            });
                            if let Some(e) = io_err {
                                return Err(e.into());
                            }
                            match dec_res {
                                Ok(Rar4StreamStatus::Ok) => {}
                                Ok(Rar4StreamStatus::FallbackPpmd) => {
                                    fallback_to_disk = true;
                                    break;
                                }
                                Err(e) => {
                                    if rar4_ambiguous_key_mode {
                                        fallback_to_disk = true;
                                    } else {
                                        decode_err = Some(format!(
                                            "Direct Unpack RAR4 streaming decode failed on '{}': {e}",
                                            ch.filename
                                        ));
                                    }
                                    break;
                                }
                            }
                        }
                        if fallback_to_disk {
                            entry.rar4_stream = None;
                            if let Some(w) = entry.out_file.take() {
                                if let Ok(f) = w.into_inner() {
                                    let _ = f.set_len(0);
                                }
                            }
                            entry.aes_stream = None;
                            entry.written = 0;
                            entry.hasher = crc32fast::Hasher::new();
                            entry.par2_obs.reset_and_invalidate(
                                &crypto.nested_par2_cache,
                                &crypto.late_par2_buffer,
                            );
                        } else if decode_err.is_none() {
                            out_w.flush()?;
                        }
                        written_at_err = entry.written;
                        expected_at_err = entry.unpacked_size;
                    }
                    if let Some(msg) = decode_err {
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            written_at_err,
                            expected_at_err,
                            &msg,
                            None,
                        );
                        return Ok(false);
                    }
                }
            }

            self.open_splits.retain(|(k, _)| k != &entry_key);
            if ch.split_after {
                self.open_splits.push((entry_key, vol_index));
                self.expecting_more_volumes = true;
            } else {
                self.expecting_more_volumes = !self.open_splits.is_empty();
                let Some(mut fin) = self.active_files.remove(&entry_key) else {
                    self.abort_with_context(
                        vol_index,
                        &vol_name,
                        Some(&entry_key),
                        0,
                        ch.unpacked_size,
                        "Missing finalized entry in Direct Unpack stream",
                        None,
                    );
                    return Ok(false);
                };
                let fin_is_stored =
                    (fin.is_rar5 && fin.method == 0) || (!fin.is_rar5 && fin.method == 0x30);
                let completed_bytes;
                if fin_is_stored {
                    if let Some(mut w) = fin.out_file.take() {
                        w.flush()?;
                    }
                    let raw_crc = fin.hasher.finalize();
                    let use_mac_crc = fin.rar5_crypt.as_ref().is_some_and(|ci| ci.use_hash_key);
                    let check_crc = match (use_mac_crc, fin.rar5_hash_key) {
                        (true, Some(ref hk)) => rar5_mac_crc32(hk, raw_crc),
                        _ => raw_crc,
                    };
                    let blake2_ok = if let Some(exp_b2) = fin.expected_blake2sp {
                        let computed = fin
                            .blake2sp_hasher
                            .take()
                            .map(|h| h.finalize())
                            .unwrap_or_else(|| Blake2spHasher::new().finalize());
                        let check_b2 = match (use_mac_crc, fin.rar5_hash_key) {
                            (true, Some(ref hk)) => rar5_mac_blake2(hk, &computed),
                            _ => computed,
                        };
                        check_b2 == exp_b2
                    } else {
                        true
                    };
                    let size_mismatch = !fin.unp_unknown && fin.written != fin.unpacked_size;
                    let crc_mismatch = fin.has_crc32 && check_crc != fin.expected_crc32;
                    if size_mismatch || crc_mismatch || !blake2_ok {
                        let msg =
                            format!("Direct Unpack CRC/hash/size mismatch on '{}'", ch.filename);
                        let detail = format!(
                            "{msg} (size_mismatch={size_mismatch}, crc_mismatch={crc_mismatch}, blake2_mismatch={})",
                            !blake2_ok
                        );
                        self.abort_with_context(
                            vol_index,
                            &vol_name,
                            Some(&entry_key),
                            fin.written,
                            fin.unpacked_size,
                            &msg,
                            Some(&detail),
                        );
                        return Ok(false);
                    }
                    fin.par2_obs
                        .finalize_verified(&crypto.nested_par2_cache, &crypto.late_par2_buffer);
                    completed_bytes = fin.written;
                } else if fin.rar5_stream.is_some() {
                    let mut out_file = fin.out_file.take();
                    let mut io_err: Option<std::io::Error> = None;
                    let fin_res = fin
                        .rar5_stream
                        .as_mut()
                        .expect("rar5_stream checked is_some")
                        .finish_with(None, |tail| {
                            if let Some(ref mut w) = out_file {
                                if let Err(e) = w.write_all(tail) {
                                    io_err = Some(e);
                                    return Err(NzbError::Archive(
                                        "Direct Unpack write failed".into(),
                                    ));
                                }
                                fin.hasher.update(tail);
                                if let Some(ref mut b2) = fin.blake2sp_hasher {
                                    b2.update(tail);
                                }
                                fin.par2_obs.on_chunk(tail, &crypto.nested_par2_cache);
                                fin.written += tail.len() as u64;
                            }
                            Ok(())
                        });
                    if let Some(e) = io_err {
                        return Err(e.into());
                    }
                    match fin_res {
                        Ok(()) => {
                            if let Some(mut w) = out_file {
                                w.flush()?;
                            }
                            let raw_crc = fin.hasher.finalize();
                            let use_mac_crc =
                                fin.rar5_crypt.as_ref().is_some_and(|ci| ci.use_hash_key);
                            let check_crc = match (use_mac_crc, fin.rar5_hash_key) {
                                (true, Some(ref hk)) => rar5_mac_crc32(hk, raw_crc),
                                _ => raw_crc,
                            };
                            let blake2_ok = if let Some(exp_b2) = fin.expected_blake2sp {
                                let computed = fin
                                    .blake2sp_hasher
                                    .take()
                                    .map(|h| h.finalize())
                                    .unwrap_or_else(|| Blake2spHasher::new().finalize());
                                let check_b2 = match (use_mac_crc, fin.rar5_hash_key) {
                                    (true, Some(ref hk)) => rar5_mac_blake2(hk, &computed),
                                    _ => computed,
                                };
                                check_b2 == exp_b2
                            } else {
                                true
                            };
                            let size_mismatch =
                                !fin.unp_unknown && fin.written != fin.unpacked_size;
                            let crc_mismatch = fin.has_crc32 && check_crc != fin.expected_crc32;
                            if size_mismatch || crc_mismatch || !blake2_ok {
                                let msg = format!(
                                    "Direct Unpack RAR5 final CRC/hash/size mismatch on '{}'",
                                    ch.filename
                                );
                                let detail = format!(
                                    "{msg} (size_mismatch={size_mismatch}, crc_mismatch={crc_mismatch}, blake2_mismatch={})",
                                    !blake2_ok
                                );
                                self.abort_with_context(
                                    vol_index,
                                    &vol_name,
                                    Some(&entry_key),
                                    fin.written,
                                    fin.unpacked_size,
                                    &msg,
                                    Some(&detail),
                                );
                                return Ok(false);
                            }
                            fin.par2_obs.finalize_verified(
                                &crypto.nested_par2_cache,
                                &crypto.late_par2_buffer,
                            );
                            completed_bytes = fin.written;
                        }
                        Err(e) => {
                            let msg = format!(
                                "Direct Unpack RAR5 finish failed on '{}': {e}",
                                ch.filename
                            );
                            self.abort_with_context(
                                vol_index,
                                &vol_name,
                                Some(&entry_key),
                                fin.written,
                                fin.unpacked_size,
                                &msg,
                                None,
                            );
                            return Ok(false);
                        }
                    }
                } else if fin.rar4_stream.is_some() {
                    let rar4_ambiguous_key_mode = fin.encrypted
                        && crypto.confirmed_rar350_mode.is_none()
                        && self
                            .used_password
                            .as_ref()
                            .is_some_and(|p| p.value.encode_utf16().count() >= 28);
                    let mut out_file = fin.out_file.take();
                    let mut io_err: Option<std::io::Error> = None;
                    let fin_res = fin
                        .rar4_stream
                        .as_mut()
                        .expect("rar4_stream checked is_some")
                        .finish_with(None, |tail| {
                            if let Some(ref mut w) = out_file {
                                if let Err(e) = w.write_all(tail) {
                                    io_err = Some(e);
                                    return Err(NzbError::Archive(
                                        "Direct Unpack write failed".into(),
                                    ));
                                }
                                fin.hasher.update(tail);
                                fin.par2_obs.on_chunk(tail, &crypto.nested_par2_cache);
                                fin.written += tail.len() as u64;
                            }
                            Ok(())
                        });
                    if let Some(e) = io_err {
                        return Err(e.into());
                    }
                    match fin_res {
                        Ok(Rar4StreamStatus::FallbackPpmd) => {
                            drop(out_file);
                            fin.rar4_stream = None;
                            let Some(bytes) = self.finalize_rar4_from_disk_chunks(
                                vol_index,
                                &vol_name,
                                &entry_key,
                                &ch.filename,
                                &mut fin,
                                crypto,
                            ) else {
                                return Ok(false);
                            };
                            completed_bytes = bytes;
                        }
                        Ok(Rar4StreamStatus::Ok) => {
                            if let Some(mut w) = out_file {
                                w.flush()?;
                            }
                            let raw_crc = fin.hasher.clone().finalize();
                            let size_mismatch =
                                !fin.unp_unknown && fin.written != fin.unpacked_size;
                            let crc_mismatch = fin.has_crc32 && raw_crc != fin.expected_crc32;
                            if size_mismatch || crc_mismatch {
                                if rar4_ambiguous_key_mode {
                                    fin.rar4_stream = None;
                                    let Some(bytes) = self.finalize_rar4_from_disk_chunks(
                                        vol_index,
                                        &vol_name,
                                        &entry_key,
                                        &ch.filename,
                                        &mut fin,
                                        crypto,
                                    ) else {
                                        return Ok(false);
                                    };
                                    completed_bytes = bytes;
                                } else {
                                    let msg = format!(
                                        "Direct Unpack RAR4 final CRC/size mismatch on '{}'",
                                        ch.filename
                                    );
                                    let detail = format!(
                                        "{msg} (size_mismatch={size_mismatch}, crc_mismatch={crc_mismatch})"
                                    );
                                    self.abort_with_context(
                                        vol_index,
                                        &vol_name,
                                        Some(&entry_key),
                                        fin.written,
                                        fin.unpacked_size,
                                        &msg,
                                        Some(&detail),
                                    );
                                    return Ok(false);
                                }
                            } else {
                                if fin.encrypted
                                    && fin.unpacked_size > 0
                                    && crypto.confirmed_rar350_mode.is_none()
                                {
                                    crypto.confirmed_rar350_mode = Some(true);
                                }
                                fin.par2_obs.finalize_verified(
                                    &crypto.nested_par2_cache,
                                    &crypto.late_par2_buffer,
                                );
                                completed_bytes = fin.written;
                            }
                        }
                        Err(e) => {
                            drop(out_file);
                            if rar4_ambiguous_key_mode {
                                fin.rar4_stream = None;
                                let Some(bytes) = self.finalize_rar4_from_disk_chunks(
                                    vol_index,
                                    &vol_name,
                                    &entry_key,
                                    &ch.filename,
                                    &mut fin,
                                    crypto,
                                ) else {
                                    return Ok(false);
                                };
                                completed_bytes = bytes;
                            } else {
                                let msg = format!(
                                    "Direct Unpack RAR4 finish failed on '{}': {e}",
                                    ch.filename
                                );
                                self.abort_with_context(
                                    vol_index,
                                    &vol_name,
                                    Some(&entry_key),
                                    fin.written,
                                    fin.unpacked_size,
                                    &msg,
                                    None,
                                );
                                return Ok(false);
                            }
                        }
                    }
                } else {
                    drop(fin.out_file.take());
                    let Some(bytes) = self.finalize_rar4_from_disk_chunks(
                        vol_index,
                        &vol_name,
                        &entry_key,
                        &ch.filename,
                        &mut fin,
                        crypto,
                    ) else {
                        return Ok(false);
                    };
                    completed_bytes = bytes;
                }
                tracing::debug!(
                    component = "unpack",
                    vol_index,
                    filename = %vol_name,
                    member = %entry_key,
                    bytes = completed_bytes,
                    expected_bytes = fin.unpacked_size,
                    "DirectUnpack member completed"
                );
                self.finished_files.push(fin.target);
            }
        }

        if let Some((dangling_key, _)) = self
            .open_splits
            .iter()
            .find(|(_, last_vol)| *last_vol < vol_index)
            .cloned()
        {
            let (written_bytes, expected_bytes) = self
                .active_files
                .get(&dangling_key)
                .map(|a| (a.written, a.unpacked_size))
                .unwrap_or((0, 0));
            self.abort_with_context(
                vol_index,
                &vol_name,
                Some(&dangling_key),
                written_bytes,
                expected_bytes,
                "Incomplete multi-volume RAR stream: missing continuation chunk",
                None,
            );
            return Ok(false);
        }

        if info.is_multivolume {
            self.last_vol_number = info.volume_number;
        }
        self.last_parsed_order = cur_parsed.map(|(_, _, ord)| ord);
        self.last_vol_has_next_volume = info.is_multivolume && info.has_next_volume;
        self.expecting_more_volumes = !self.open_splits.is_empty() || self.last_vol_has_next_volume;
        self.consumed_volumes.push(volume_path.to_path_buf());
        Ok(true)
    }

    fn finalize_rar4_from_disk_chunks(
        &mut self,
        vol_index: usize,
        vol_name: &str,
        entry_key: &str,
        ch_filename: &str,
        fin: &mut DirectUnpackActiveFile,
        crypto: &mut SharedDirectUnpackCrypto,
    ) -> Option<u64> {
        let mut dec_state = RarArchiveDecoderState::new();
        std::mem::swap(&mut dec_state.key_cache, &mut crypto.key_cache);
        let spec = RarFileStreamSpec {
            is_rar5: fin.is_rar5,
            unpacked_size: fin.unpacked_size,
            unp_unknown: fin.unp_unknown,
            expected_crc32: fin.expected_crc32,
            has_crc32: fin.has_crc32,
            expected_blake2sp: fin.expected_blake2sp,
            method: fin.method,
            unp_ver: fin.unp_ver,
            is_solid: fin.is_solid,
            use_large_dc: fin.use_large_dc,
            dict_size: fin.dict_size,
            encrypted: fin.encrypted,
            rar4_salt: fin.rar4_salt,
            rar5_crypt: fin.rar5_crypt.as_ref(),
            confirmed_rar350_mode: crypto.confirmed_rar350_mode,
        };
        let mut fallback_obs = DirectUnpackFallbackObserver {
            obs: &mut fin.par2_obs,
            cache: &crypto.nested_par2_cache,
            late_buf: &crypto.late_par2_buffer,
        };
        let decode_res = decode_rar_file_to_file_observed(
            &fin.rar4_disk_chunks,
            &spec,
            self.used_password.as_ref().map(|p| p.value.as_str()),
            &fin.target,
            &mut dec_state,
            None,
            false,
            false,
            Some(&mut fallback_obs),
        );
        std::mem::swap(&mut dec_state.key_cache, &mut crypto.key_cache);
        if crypto.confirmed_rar350_mode.is_none() {
            crypto.confirmed_rar350_mode = dec_state.confirmed_rar350_mode;
        }
        if let Err(e) = decode_res {
            let written = std::fs::metadata(&fin.target).map(|m| m.len()).unwrap_or(0);
            let msg = format!("Direct Unpack compressed decode failed on '{ch_filename}': {e:?}");
            self.abort_with_context(
                vol_index,
                vol_name,
                Some(entry_key),
                written,
                fin.unpacked_size,
                &msg,
                None,
            );
            return None;
        }
        Some(
            std::fs::metadata(&fin.target)
                .map(|m| m.len())
                .unwrap_or(fin.unpacked_size),
        )
    }

    pub fn abort_set(&mut self, trigger_filename: &str, reason: &str) {
        if self.aborted {
            return;
        }
        let vol_index = self.consumed_volumes.len();
        let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
        self.abort_with_context(
            vol_index,
            trigger_filename,
            active_member.as_deref(),
            written_bytes,
            expected_bytes,
            reason,
            None,
        );
    }

    pub fn discard_incomplete_at_finish(&mut self) {
        if self.started && !self.aborted && !self.is_complete() {
            let vol_index = self.consumed_volumes.len();
            let (active_member, written_bytes, expected_bytes) = self.active_member_snapshot();
            tracing::warn!(
                component = "unpack",
                vol_index,
                filename = "<finish>",
                active_member = %active_member.unwrap_or_else(|| "<none>".to_string()),
                written_bytes,
                expected_bytes,
                expecting_more_volumes = self.expecting_more_volumes,
                reason = "incomplete_stream_at_finish",
                "DirectUnpack discarded incomplete output on finish"
            );
        }
        self.cleanup_set_files();
    }

    pub fn into_completed_set(mut self) -> Option<DirectUnpackCompletedSet> {
        if !self.is_complete() {
            self.discard_incomplete_at_finish();
            return None;
        }
        let mut source_volumes = std::mem::take(&mut self.consumed_volumes);
        for dup in std::mem::take(&mut self.duplicate_source_volumes) {
            if !source_volumes.contains(&dup) {
                source_volumes.push(dup);
            }
        }
        Some(DirectUnpackCompletedSet {
            slot_dir: self.slot_dir,
            format: self.format,
            source_volumes,
            extracted_files: std::mem::take(&mut self.finished_files),
            desired_targets: std::mem::take(&mut self.desired_targets),
            collision_renames: self.collision_renames,
            used_password_source: self.used_password.take().map(|p| p.source),
            encrypted: self.any_encrypted,
        })
    }
}
