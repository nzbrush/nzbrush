//! RAR4 and RAR5 archive set extraction, alternate-volume fallback, and single-volume helpers.

use super::super::extract_observer::invalidate_extract_observer_path;
use super::super::io_helpers::{
    build_ranked_alternate_volume_plans, check_cancelled, create_unique_rar_extract_file,
    extract_with_alternate_volume_fallback, is_cancelled, map_write_io_error,
    safe_join_extract_path, ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport,
    PasswordCandidate, MAX_ALT_VOLUME_RETRIES,
};
use super::super::rar::{
    create_rar4_volumes_real, decode_rar_file_payload_spec, decode_rar_file_to_file_confirmed,
    parse_any_rar_volume, RarArchiveDecoderState, RarChunkDiskSlice, RarDecodeFailure,
    RarFileStreamSpec, RarKeyCache, RarMemberSpec,
};
use super::discovery::{compare_file_overlap, DiscoveredRarSet};
use super::naming::{
    is_header_unlocked, parse_rar_volume_name_stripping_dedup, parse_rar_volume_with_candidates,
    path_basename, rar_format_label, unlock_rar_volume_set_headers, UnlockRarVolumeSetOutcome,
};
use crate::error::{NzbError, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

/// Read entries from a single RAR4 or RAR5 archive in memory (stored or compressed, used by NZB container import).
pub fn read_rar_stored_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let info = parse_any_rar_volume(data)?;
    if info.header_encrypted {
        return Err(NzbError::Archive(
            "Encrypted RAR container not supported for NZB auto-import".into(),
        ));
    }
    let mut out = Vec::new();
    let mut dec_state = RarArchiveDecoderState::new();
    for ch in info.chunks {
        if ch.encrypted {
            return Err(NzbError::Archive(
                "Encrypted RAR container not supported for NZB auto-import".into(),
            ));
        }
        let plain = decode_rar_file_payload_spec(&ch.spec, &ch.data, None, &mut dec_state)
            .map_err(|e| match e {
                RarDecodeFailure::WrongPassword => NzbError::Archive("Encrypted RAR entry".into()),
                RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => {
                    NzbError::Archive(m)
                }
                RarDecodeFailure::Cancelled => NzbError::Cancelled,
            })?;
        out.push((ch.filename, plain));
    }
    Ok(out)
}

/// Convenience wrapper for creating RAR4 stored volumes with real RAR4 AES-128-CBC + SHA-1 encryption when password is set.
pub fn create_rar4_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    create_rar4_volumes_real(files, output_dir, volume_names, false, password)
}

struct StreamableRarFile {
    spec: RarMemberSpec,
    slices: Vec<RarChunkDiskSlice>,
    trailing_incomplete: bool,
}

/// Extract a discovered RAR volume set, falling back to attached dedup-suffixed alternate
/// volume copies if a primary volume is damaged (CRC error, corrupt header, or missing-segment
/// hole) and recording all primary, alternate, and damaged-sibling paths in `source_volumes`.
pub(in super::super) fn extract_rar_set_volumes(
    discovered: &DiscoveredRarSet,
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    let primary = discovered.primary_volumes();
    let all_sources = discovered.all_source_volumes();
    let has_alternates = discovered.has_alternates();

    let attach_sources = |outcome: ExtractOutcome| -> ExtractOutcome {
        match outcome {
            ExtractOutcome::Success(mut rep) => {
                rep.source_volumes = all_sources.clone();
                ExtractOutcome::Success(rep)
            }
            ExtractOutcome::PartialCorrupt { mut report, reason } => {
                report.source_volumes = all_sources.clone();
                ExtractOutcome::PartialCorrupt { report, reason }
            }
            other => other,
        }
    };

    extract_with_alternate_volume_fallback(
        &primary,
        has_alternates,
        options,
        cancel,
        |primary_outcome| {
            let retry_on_wrong_pw = matches!(
                primary_outcome,
                ExtractOutcome::WrongPassword { encrypted: true }
            ) && !passwords.is_empty()
                && discovered.first_slot_has_alternates();
            matches!(primary_outcome, ExtractOutcome::Corrupt(_)) || retry_on_wrong_pw
        },
        || {
            let distinct_slots = discovered.distinct_slot_candidates(cancel)?;
            // Score each differing slot by header parseability and zero-hole completeness dominance
            // so even multi-slot damage succeeds on the very first retry without exponential search.
            let mut key_cache = RarKeyCache::default();
            let mut ranked_slots: Vec<Vec<PathBuf>> = distinct_slots.clone();
            for (slot_idx, cands) in distinct_slots.iter().enumerate() {
                if cands.len() <= 1 {
                    continue;
                }
                let n = cands.len();
                let mut header_fail = vec![false; n];
                for (i, c) in cands.iter().enumerate() {
                    match parse_rar_volume_with_candidates(
                        c,
                        passwords,
                        None,
                        cancel,
                        &mut key_cache,
                    ) {
                        Ok((info, _)) => {
                            if info.header_encrypted
                                && !is_header_unlocked(&info)
                                && !passwords.is_empty()
                            {
                                header_fail[i] = true;
                            }
                        }
                        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                        Err(_) => header_fail[i] = true,
                    }
                }
                let mut dominance_losses = vec![0usize; n];
                for i in 0..n {
                    for j in (i + 1)..n {
                        match compare_file_overlap(&cands[i], &cands[j], cancel) {
                            Ok(stats) => {
                                if stats.b_strictly_dominates_a() {
                                    dominance_losses[i] += 1;
                                } else if stats.a_strictly_dominates_b() {
                                    dominance_losses[j] += 1;
                                }
                            }
                            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                            Err(_) => {}
                        }
                    }
                }
                let mut order: Vec<usize> = (0..n).collect();
                order.sort_by_key(|&i| (header_fail[i], dominance_losses[i], i));
                ranked_slots[slot_idx] = order.into_iter().map(|i| cands[i].clone()).collect();
            }
            Ok(build_ranked_alternate_volume_plans(
                &primary,
                &ranked_slots,
                MAX_ALT_VOLUME_RETRIES,
            ))
        },
        |plan, opts| {
            let outcome = extract_rar_volumes(plan, dest_dir, opts, passwords, fmt, cancel)?;
            Ok(attach_sources(outcome))
        },
        |attempt_idx, plan| {
            tracing::info!(
                component = "unpack",
                format = rar_format_label(fmt),
                first_volume = %path_basename(&plan[0]),
                retry_attempt = attempt_idx + 1,
                total_sources = all_sources.len(),
                "RAR extraction succeeded after substituting intact duplicate volume"
            );
        },
    )
}

fn extract_rar_volumes(
    volumes: &[PathBuf],
    dest_dir: &Path,
    options: ExtractOptions,
    passwords: &[PasswordCandidate],
    fmt: ArchiveFormat,
    cancel: Option<&AtomicBool>,
) -> Result<ExtractOutcome> {
    check_cancelled(cancel)?;
    if volumes.is_empty() {
        tracing::warn!(
            component = "unpack",
            volume = "<none>",
            vol_index = 0usize,
            member_name = "<archive>",
            method = 0u8,
            written_bytes = 0u64,
            expected_bytes = 0u64,
            reason = "No RAR volumes provided",
            "RAR extraction failed"
        );
        return Ok(ExtractOutcome::Corrupt("No RAR volumes provided".into()));
    }

    tracing::debug!(
        component = "unpack",
        format = rar_format_label(fmt),
        volumes = volumes.len(),
        first_volume = %path_basename(&volumes[0]),
        flat = options.flat,
        keep_broken = options.keep_broken,
        password_candidates = passwords.len(),
        "Starting RAR volume extraction"
    );

    let mut key_cache = RarKeyCache::default();
    let unlocked = match unlock_rar_volume_set_headers(
        volumes,
        passwords,
        options.keep_broken,
        true,
        cancel,
        &mut key_cache,
    )? {
        UnlockRarVolumeSetOutcome::Unlocked(set) => set,
        UnlockRarVolumeSetOutcome::FirstHeaderParseFailed(reason) => {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                reason = %reason,
                "RAR volume header parse failed"
            );
            return Ok(ExtractOutcome::Corrupt(reason));
        }
        UnlockRarVolumeSetOutcome::WrongPassword {
            no_candidates: true,
        } => {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                candidates_tried = 0usize,
                reason = "encrypted_header_requires_password",
                "RAR extraction failed: encrypted header requires password"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
        UnlockRarVolumeSetOutcome::WrongPassword {
            no_candidates: false,
        } => {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                candidates_tried = passwords.len(),
                reason = "wrong_password",
                "RAR encrypted header could not be unlocked with candidate passwords"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
        UnlockRarVolumeSetOutcome::ContinuationHeaderParseFailed {
            vol_index,
            reason,
            after_hp_unlock,
        } => {
            let vol_name = path_basename(&volumes[vol_index]);
            if after_hp_unlock {
                tracing::warn!(
                    component = "unpack",
                    volume = %vol_name,
                    vol_index,
                    member_name = "<header>",
                    method = 0u8,
                    written_bytes = 0u64,
                    expected_bytes = 0u64,
                    reason = %reason,
                    "RAR encrypted continuation volume corrupt"
                );
            } else {
                tracing::warn!(
                    component = "unpack",
                    volume = %vol_name,
                    vol_index,
                    member_name = "<header>",
                    method = 0u8,
                    written_bytes = 0u64,
                    expected_bytes = 0u64,
                    reason = %reason,
                    "RAR continuation volume header parse failed"
                );
            }
            return Ok(ExtractOutcome::Corrupt(reason));
        }
        UnlockRarVolumeSetOutcome::UnexpectedEncryptedContinuation { vol_index } => {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[vol_index]),
                vol_index,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                reason = "unexpected_encrypted_continuation_header",
                "RAR continuation volume has encrypted header"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    };

    let parsed_vols = unlocked.parsed_vols;
    let any_encrypted = unlocked.any_encrypted;
    let header_pw_used = unlocked.header_pw_used;
    let confirmed_rar350_mode = unlocked.confirmed_rar350_mode;
    let mut initial_error: Option<String> = None;
    if let Some((vol_index, err_str)) = unlocked.continuation_error {
        let vol_name = path_basename(&volumes[vol_index]);
        if header_pw_used.is_some() {
            tracing::warn!(
                component = "unpack",
                volume = %vol_name,
                vol_index,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                reason = %err_str,
                "RAR encrypted continuation volume header parse failed (keep_broken)"
            );
        } else {
            tracing::warn!(
                component = "unpack",
                volume = %vol_name,
                vol_index,
                member_name = "<header>",
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                reason = %err_str,
                "RAR continuation volume header parse failed (keep_broken)"
            );
        }
        initial_error = Some(err_str);
    }

    // A missing leading volume may end on a file boundary. In that case
    // the split-before check below has no continuation member to flag.
    if parsed_vols.first().is_some_and(|v| {
        v.is_multivolume
            && (!v.is_first_volume || v.volume_number.is_some_and(|n| n > 0))
            && !v.chunks.first().is_some_and(|c| c.split_before)
    }) {
        let msg = "Missing first volume of multi-volume RAR set".to_string();
        if options.keep_broken {
            initial_error.get_or_insert(msg);
        } else {
            return Ok(ExtractOutcome::Corrupt(msg));
        }
    }

    let mut file_order: Vec<String> = Vec::new();
    let mut file_entries: HashMap<String, StreamableRarFile> = HashMap::new();
    // Open split entries (`(entry_key, last_vol_index)`). Tracking per-volume allows both standard
    // sequential RAR sets and interleaved multi-file test volumes while still catching dangling
    // splits that fail to continue in the very next volume.
    let mut open_splits: Vec<(String, usize)> = Vec::new();

    for (vol_index, info) in parsed_vols.iter().enumerate() {
        check_cancelled(cancel)?;
        let vol_path_for_log = volumes.get(vol_index).unwrap_or(&volumes[0]);
        if vol_index > 0 && info.is_multivolume {
            if let (Some(prev_vol_num), Some(next_vol_num)) =
                (parsed_vols[vol_index - 1].volume_number, info.volume_number)
            {
                let expected_vol_num = prev_vol_num.saturating_add(1);
                if next_vol_num != expected_vol_num {
                    let fmt_label = rar_format_label(fmt);
                    let msg = if next_vol_num > expected_vol_num {
                        format!(
                            "Incomplete multi-volume {fmt_label} set: missing volume(s) between {prev_vol_num} and {next_vol_num} (expected {expected_vol_num})"
                        )
                    } else {
                        format!(
                            "Out-of-order multi-volume {fmt_label} set: got volume {next_vol_num} after {prev_vol_num} (expected {expected_vol_num})"
                        )
                    };
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(vol_path_for_log),
                        vol_index,
                        prev_vol_num,
                        next_vol_num,
                        expected_vol_num,
                        member_name = "<volume>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %msg,
                        "RAR volume sequence discontinuity detected"
                    );
                    if options.keep_broken {
                        initial_error.get_or_insert(msg);
                    } else {
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                }
            } else if let (Some(prev_path), Some(cur_path)) =
                (volumes.get(vol_index - 1), volumes.get(vol_index))
            {
                let prev_base = path_basename(prev_path);
                let cur_base = path_basename(cur_path);
                if let (Some((prev_sc, prev_st, prev_ord)), Some((cur_sc, cur_st, cur_ord))) = (
                    parse_rar_volume_name_stripping_dedup(&prev_base),
                    parse_rar_volume_name_stripping_dedup(&cur_base),
                ) {
                    if prev_sc == cur_sc && prev_st == cur_st {
                        let expected_ord = prev_ord.saturating_add(1);
                        if cur_ord != expected_ord {
                            let fmt_label = rar_format_label(fmt);
                            let msg = if cur_ord > expected_ord {
                                format!(
                                    "Incomplete multi-volume {fmt_label} set: missing volume(s) between '{prev_base}' and '{cur_base}'"
                                )
                            } else {
                                format!(
                                    "Out-of-order multi-volume {fmt_label} set: '{cur_base}' arrived after '{prev_base}'"
                                )
                            };
                            if options.keep_broken {
                                initial_error.get_or_insert(msg);
                            } else {
                                return Ok(ExtractOutcome::Corrupt(msg));
                            }
                        }
                    }
                }
            }
        }
        for ch in &info.chunks {
            check_cancelled(cancel)?;
            let entry_key = if ch.split_before {
                let matched_active = if open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    if let Some(active) = file_entries.get(&ch.filename) {
                        if !active.spec.is_compatible_exact_split_continuation(&ch.spec) {
                            open_splits.retain(|(k, _)| k != &ch.filename);
                            let written_bytes: u64 =
                                active.slices.iter().map(|s| s.pack_size).sum();
                            let expected_bytes = active.spec.unpacked_size;
                            let active_method = active.spec.method;
                            let msg = format!(
                                "Incompatible RAR split continuation header for '{}'",
                                ch.filename
                            );
                            tracing::warn!(
                                component = "unpack",
                                volume = %path_basename(&ch.volume_path),
                                vol_index,
                                member_name = %ch.filename,
                                method = ch.method,
                                active_method,
                                written_bytes,
                                expected_bytes,
                                reason = %msg,
                                "RAR split continuation header incompatible with active member"
                            );
                            if options.keep_broken {
                                initial_error.get_or_insert(msg);
                                continue;
                            }
                            return Ok(ExtractOutcome::Corrupt(msg));
                        }
                        Some((ch.filename.clone(), false, 0u64))
                    } else {
                        open_splits.retain(|(k, _)| k != &ch.filename);
                        None
                    }
                } else if open_splits.len() == 1 {
                    let active_key = &open_splits[0].0;
                    file_entries.get(active_key).and_then(|active| {
                        if active
                            .spec
                            .is_compatible_renamed_split_continuation(&ch.spec)
                        {
                            let bytes_so_far: u64 = active.slices.iter().map(|s| s.pack_size).sum();
                            Some((active_key.clone(), true, bytes_so_far))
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
                                volume = %path_basename(&ch.volume_path),
                                prev_member = %key,
                                header_filename = %ch.filename,
                                split_before = ch.split_before,
                                split_after = ch.split_after,
                                bytes_so_far,
                                "RAR renamed split continuation matched active member"
                            );
                        }
                        key
                    }
                    None => {
                        let msg = format!("Missing first volume for '{}'", ch.filename);
                        tracing::warn!(
                            component = "unpack",
                            volume = %path_basename(&ch.volume_path),
                            vol_index,
                            member_name = %ch.filename,
                            method = ch.method,
                            written_bytes = 0u64,
                            expected_bytes = ch.unpacked_size,
                            reason = %msg,
                            "RAR split continuation missing preceding volume"
                        );
                        if options.keep_broken {
                            initial_error.get_or_insert(msg);
                            continue;
                        }
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                }
            } else {
                if open_splits.iter().any(|(k, _)| k == &ch.filename) {
                    open_splits.retain(|(k, _)| k != &ch.filename);
                    let (prev_method, prev_expected, prev_packed) = file_entries
                        .get(&ch.filename)
                        .map(|e| {
                            (
                                e.spec.method,
                                e.spec.unpacked_size,
                                e.slices.iter().map(|s| s.pack_size).sum::<u64>(),
                            )
                        })
                        .unwrap_or((0, 0, 0));
                    let msg = format!(
                        "Incomplete multi-volume RAR set: missing continuation for '{}'",
                        ch.filename
                    );
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(&ch.volume_path),
                        vol_index,
                        member_name = %ch.filename,
                        method = prev_method,
                        written_bytes = prev_packed,
                        expected_bytes = prev_expected,
                        reason = %msg,
                        "RAR incomplete multi-volume continuation"
                    );
                    if options.keep_broken {
                        initial_error.get_or_insert(msg);
                    } else {
                        return Ok(ExtractOutcome::Corrupt(msg));
                    }
                }
                if !file_entries.contains_key(&ch.filename) {
                    file_order.push(ch.filename.clone());
                    file_entries.insert(
                        ch.filename.clone(),
                        StreamableRarFile {
                            spec: ch.spec.clone(),
                            slices: Vec::new(),
                            trailing_incomplete: false,
                        },
                    );
                }
                ch.filename.clone()
            };

            let entry = file_entries.get_mut(&entry_key).unwrap();
            entry.slices.push(ch.disk_slice());
            entry.spec.merge_continuation(&ch.spec, ch.split_after);
            entry.trailing_incomplete = ch.split_after;
            open_splits.retain(|(k, _)| k != &entry_key);
            if ch.split_after {
                open_splits.push((entry_key, vol_index));
            }
        }

        // Every split entry opened in an earlier volume must have received a continuation chunk in
        // this volume; otherwise the multi-volume chain is broken.
        let mut dangling = Vec::new();
        open_splits.retain(|(k, last_vol)| {
            if *last_vol < vol_index {
                dangling.push(k.clone());
                false
            } else {
                true
            }
        });
        for prev_key in dangling {
            let (prev_method, prev_expected, prev_packed) = file_entries
                .get(&prev_key)
                .map(|e| {
                    (
                        e.spec.method,
                        e.spec.unpacked_size,
                        e.slices.iter().map(|s| s.pack_size).sum::<u64>(),
                    )
                })
                .unwrap_or((0, 0, 0));
            let msg =
                format!("Incomplete multi-volume RAR set: missing continuation for '{prev_key}'");
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(vol_path_for_log),
                vol_index,
                member_name = %prev_key,
                method = prev_method,
                written_bytes = prev_packed,
                expected_bytes = prev_expected,
                reason = %msg,
                "RAR incomplete multi-volume continuation"
            );
            if options.keep_broken {
                initial_error.get_or_insert(msg);
            } else {
                return Ok(ExtractOutcome::Corrupt(msg));
            }
        }
    }

    if let Some((trailing_key, _)) = open_splits.first() {
        let (method, expected_bytes, packed_bytes) = file_entries
            .get(trailing_key)
            .map(|e| {
                (
                    e.spec.method,
                    e.spec.unpacked_size,
                    e.slices.iter().map(|s| s.pack_size).sum::<u64>(),
                )
            })
            .unwrap_or((0, 0, 0));
        let last_vol = volumes.last().unwrap_or(&volumes[0]);
        let msg = "Incomplete multi-volume RAR set: missing trailing volume".to_string();
        tracing::warn!(
            component = "unpack",
            volume = %path_basename(last_vol),
            vol_index = volumes.len().saturating_sub(1),
            member_name = %trailing_key,
            method,
            written_bytes = packed_bytes,
            expected_bytes,
            reason = %msg,
            "RAR set missing trailing volume"
        );
        if options.keep_broken {
            initial_error.get_or_insert(msg);
        } else {
            return Ok(ExtractOutcome::Corrupt(msg));
        }
    } else if parsed_vols
        .last()
        .is_some_and(|v| v.is_multivolume && v.has_next_volume)
    {
        let last_vol = volumes.last().unwrap_or(&volumes[0]);
        let msg = "Incomplete multi-volume RAR set: missing trailing volume".to_string();
        tracing::warn!(
            component = "unpack",
            volume = %path_basename(last_vol),
            vol_index = volumes.len().saturating_sub(1),
            member_name = "<endarc>",
            method = 0u8,
            written_bytes = 0u64,
            expected_bytes = 0u64,
            reason = %msg,
            "RAR set missing trailing volume at file boundary (EARC_NEXT_VOLUME)"
        );
        if options.keep_broken {
            initial_error.get_or_insert(msg);
        } else {
            return Ok(ExtractOutcome::Corrupt(msg));
        }
    }

    let mut try_pws: Vec<Option<&PasswordCandidate>> = Vec::new();
    if let Some(ref hpw) = header_pw_used {
        try_pws.push(Some(hpw));
    } else if !any_encrypted {
        try_pws.push(None);
    } else {
        for p in passwords {
            try_pws.push(Some(p));
        }
        if try_pws.is_empty() {
            tracing::warn!(
                component = "unpack",
                volume = %path_basename(&volumes[0]),
                vol_index = 0usize,
                member_name = %file_order.first().map(|s| s.as_str()).unwrap_or("<archive>"),
                method = 0u8,
                written_bytes = 0u64,
                expected_bytes = 0u64,
                candidates_tried = 0usize,
                reason = "encrypted_entry_requires_password",
                "RAR extraction failed: encrypted member requires password"
            );
            return Ok(ExtractOutcome::WrongPassword { encrypted: true });
        }
    }

    let total_pw_candidates = try_pws.len();
    for pw_opt in try_pws {
        check_cancelled(cancel)?;
        let mut all_ok = true;
        let mut extracted: Vec<PathBuf> = Vec::new();
        let mut corrupt_files: Vec<PathBuf> = Vec::new();
        let mut collision_renames = 0usize;
        let mut dec_state = RarArchiveDecoderState::new();
        std::mem::swap(&mut dec_state.key_cache, &mut key_cache);
        let mut first_error: Option<String> = initial_error.clone();
        let mut solid_chain_broken = false;
        let mut password_confirmed = header_pw_used.is_some();

        let total = file_order.iter().try_fold(0u64, |n, key| {
            n.checked_add(file_entries[key].spec.unpacked_size)
        });
        let _progress = crate::logging::work_progress::track("unpack", total);
        for fname in &file_order {
            if is_cancelled(cancel) {
                std::mem::swap(&mut dec_state.key_cache, &mut key_cache);
                for p in extracted.drain(..) {
                    invalidate_extract_observer_path(&p);
                    let _ = std::fs::remove_file(p);
                }
                return Err(NzbError::Cancelled);
            }
            let entry = &file_entries[fname];
            if solid_chain_broken && entry.spec.is_solid {
                continue;
            }
            let last_vol = entry
                .slices
                .last()
                .map(|s| s.volume_path.as_path())
                .unwrap_or(&volumes[0]);
            let vol_index = volumes.iter().position(|v| v == last_vol).unwrap_or(0);
            let desired_target = safe_join_extract_path(dest_dir, fname, options.flat)?;
            // Atomically reserve a unique output path via `create_new(true)` so we never
            // overwrite an existing file from an earlier archive or flat_unpack collision.
            let (target, reserved_handle) =
                create_unique_rar_extract_file(&desired_target).map_err(map_write_io_error)?;
            let was_renamed = target != desired_target;
            drop(reserved_handle);
            let spec = RarFileStreamSpec::from_member(&entry.spec, confirmed_rar350_mode);

            match decode_rar_file_to_file_confirmed(
                &entry.slices,
                &spec,
                pw_opt.map(|p| p.value.as_str()),
                &target,
                &mut dec_state,
                cancel,
                options.keep_broken,
                password_confirmed,
            ) {
                Ok(()) => {
                    if let Some(t) = entry.spec.mtime.filter(|_| options.preserve_rar_mtime) {
                        t.apply(&target);
                    }
                    if was_renamed {
                        collision_renames += 1;
                    }
                    if entry.spec.encrypted
                        && entry.spec.unpacked_size > 0
                        && (entry.spec.has_crc32 || entry.spec.blake2sp.is_some())
                    {
                        password_confirmed = true;
                    }
                    if entry.trailing_incomplete {
                        corrupt_files.push(target.clone());
                        first_error.get_or_insert_with(|| {
                            format!("Incomplete multi-volume RAR file '{fname}': missing trailing volume")
                        });
                    }
                    extracted.push(target);
                    solid_chain_broken = false;
                }
                Err(RarDecodeFailure::Cancelled) => {
                    invalidate_extract_observer_path(&target);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted.drain(..) {
                        invalidate_extract_observer_path(&p);
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(NzbError::Cancelled);
                }
                Err(RarDecodeFailure::WrongPassword) => {
                    tracing::debug!(
                        component = "unpack",
                        volume = %path_basename(last_vol),
                        vol_index,
                        member_name = %fname,
                        method = entry.spec.method,
                        password_source = %pw_opt.map(|p| p.source.as_str()).unwrap_or("none"),
                        reason = "wrong_password",
                        "RAR member password candidate rejected"
                    );
                    invalidate_extract_observer_path(&target);
                    let _ = std::fs::remove_file(&target);
                    for p in extracted.drain(..) {
                        invalidate_extract_observer_path(&p);
                        let _ = std::fs::remove_file(p);
                    }
                    all_ok = false;
                    break;
                }
                Err(RarDecodeFailure::PartialCorrupt(msg)) => {
                    let written_bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(last_vol),
                        vol_index,
                        member_name = %fname,
                        method = entry.spec.method,
                        written_bytes,
                        expected_bytes = entry.spec.unpacked_size,
                        reason = %msg,
                        "RAR member partially extracted with corruption"
                    );
                    if was_renamed {
                        collision_renames += 1;
                    }
                    corrupt_files.push(target.clone());
                    extracted.push(target);
                    first_error.get_or_insert(msg);
                    solid_chain_broken = true;
                }
                Err(RarDecodeFailure::Corrupt(msg)) => {
                    let written_bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(last_vol),
                        vol_index,
                        member_name = %fname,
                        method = entry.spec.method,
                        written_bytes,
                        expected_bytes = entry.spec.unpacked_size,
                        reason = %msg,
                        "RAR member extraction failed"
                    );
                    invalidate_extract_observer_path(&target);
                    let _ = std::fs::remove_file(&target);
                    if options.keep_broken {
                        first_error.get_or_insert(msg);
                        solid_chain_broken = true;
                        continue;
                    }
                    for p in extracted.drain(..) {
                        invalidate_extract_observer_path(&p);
                        let _ = std::fs::remove_file(p);
                    }
                    return Ok(ExtractOutcome::Corrupt(msg));
                }
            }
        }
        std::mem::swap(&mut dec_state.key_cache, &mut key_cache);

        if all_ok {
            if let Some(reason) = first_error {
                if !extracted.is_empty() {
                    return Ok(ExtractOutcome::PartialCorrupt {
                        report: ExtractReport {
                            format: fmt,
                            extracted_files: extracted,
                            corrupt_files,
                            collision_renames,
                            source_volumes: volumes.to_vec(),
                            used_password_source: pw_opt.map(|p| p.source.clone()),
                            encrypted: any_encrypted,
                            direct_unpack_multiset: None,
                            nested_par2_cache: None,
                        },
                        reason,
                    });
                }
                return Ok(ExtractOutcome::Corrupt(reason));
            }
            return Ok(ExtractOutcome::Success(ExtractReport {
                format: fmt,
                extracted_files: extracted,
                corrupt_files: Vec::new(),
                collision_renames,
                source_volumes: volumes.to_vec(),
                used_password_source: pw_opt.map(|p| p.source.clone()),
                encrypted: any_encrypted,
                direct_unpack_multiset: None,
                nested_par2_cache: None,
            }));
        }
    }

    tracing::warn!(
        component = "unpack",
        volume = %path_basename(&volumes[0]),
        vol_index = 0usize,
        member_name = %file_order.first().map(|s| s.as_str()).unwrap_or("<archive>"),
        method = 0u8,
        written_bytes = 0u64,
        expected_bytes = 0u64,
        candidates_tried = total_pw_candidates,
        reason = "wrong_password",
        "RAR archive extraction failed: all candidate passwords rejected"
    );
    Ok(ExtractOutcome::WrongPassword { encrypted: true })
}
