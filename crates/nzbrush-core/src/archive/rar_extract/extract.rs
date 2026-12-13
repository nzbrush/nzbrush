//! RAR4 and RAR5 archive set extraction, alternate-volume fallback, and single-volume helpers.

use super::super::extract_observer::invalidate_extract_observer_path;
use super::super::io_helpers::{
    check_cancelled, create_unique_rar_extract_file, is_cancelled, map_write_io_error,
    safe_join_extract_path, ArchiveFormat, ExtractOptions, ExtractOutcome, ExtractReport,
    PasswordCandidate,
};
use super::super::rar::{
    create_rar4_volumes_real, decode_rar_file_payload_ex, decode_rar_file_to_file_confirmed,
    parse_any_rar_volume, parse_rar_volume_headers_from_file_cached,
    parse_rar_volume_headers_from_file_cancellable, Rar5EncryptionInfo, RarArchiveDecoderState,
    RarChunkDiskSlice, RarDecodeFailure, RarFileStreamSpec, RarKeyCache, RarVolumeHeaderInfo,
};
use super::discovery::{compare_file_overlap, DiscoveredRarSet};
use super::naming::{
    is_compatible_exact_split_continuation, is_compatible_renamed_split_continuation,
    is_header_unlocked, parse_rar_volume_name_stripping_dedup, parse_rar_volume_with_candidates,
    path_basename, rar_format_label,
};
use crate::error::{NzbError, Result};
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
        let plain = decode_rar_file_payload_ex(
            ch.is_rar5,
            &ch.data,
            ch.unpacked_size,
            ch.unp_unknown,
            ch.file_crc32,
            ch.has_crc32,
            ch.method,
            ch.unp_ver,
            ch.is_solid,
            ch.use_large_dc,
            ch.dict_size,
            false,
            ch.rar4_salt,
            ch.rar5_crypt.as_ref(),
            None,
            &mut dec_state,
        )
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
    is_rar5: bool,
    slices: Vec<RarChunkDiskSlice>,
    unpacked_size: u64,
    unp_unknown: bool,
    file_crc32: u32,
    has_crc32: bool,
    blake2sp: Option<[u8; 32]>,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    dict_size: u64,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<Rar5EncryptionInfo>,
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
    const MAX_ALT_RETRIES: usize = 16;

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

    if !has_alternates {
        let outcome = extract_rar_volumes(&primary, dest_dir, options, passwords, fmt, cancel)?;
        return Ok(attach_sources(outcome));
    }

    // Run primary cleanly (`keep_broken: false`) first so a damaged primary does not leave
    // partial files in `dest_dir` before intact alternate volume candidates are tried.
    let clean_opts = ExtractOptions {
        flat: options.flat,
        keep_broken: false,
    };
    let primary_outcome =
        extract_rar_volumes(&primary, dest_dir, clean_opts, passwords, fmt, cancel)?;
    if matches!(primary_outcome, ExtractOutcome::Success(_)) {
        return Ok(attach_sources(primary_outcome));
    }

    let retry_on_wrong_pw = matches!(
        primary_outcome,
        ExtractOutcome::WrongPassword { encrypted: true }
    ) && !passwords.is_empty()
        && discovered.first_slot_has_alternates();
    if !matches!(primary_outcome, ExtractOutcome::Corrupt(_)) && !retry_on_wrong_pw {
        return Ok(primary_outcome);
    }

    let distinct_slots = discovered.distinct_slot_candidates(cancel)?;

    let diff_slot_indices: Vec<usize> = distinct_slots
        .iter()
        .enumerate()
        .filter(|(_, cands)| cands.len() > 1)
        .map(|(i, _)| i)
        .collect();

    if diff_slot_indices.is_empty() {
        if options.keep_broken {
            let outcome = extract_rar_volumes(&primary, dest_dir, options, passwords, fmt, cancel)?;
            return Ok(attach_sources(outcome));
        }
        return Ok(primary_outcome);
    }

    // Score each differing slot by header parseability and zero-hole completeness dominance so
    // even multi-slot damage (e.g. 2+ damaged volumes with intact `.1` copies) succeeds on the
    // very first retry without exponential search.
    let mut key_cache = RarKeyCache::default();
    let mut ranked_slots: Vec<Vec<PathBuf>> = distinct_slots.clone();
    for &slot_idx in &diff_slot_indices {
        let cands = &distinct_slots[slot_idx];
        let n = cands.len();
        let mut header_fail = vec![false; n];
        for (i, c) in cands.iter().enumerate() {
            match parse_rar_volume_with_candidates(c, passwords, None, cancel, &mut key_cache) {
                Ok((info, _)) => {
                    if info.header_encrypted && !is_header_unlocked(&info) && !passwords.is_empty()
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

    let best_plan: Vec<PathBuf> = ranked_slots
        .iter()
        .filter_map(|cands| cands.first().cloned())
        .collect();

    let mut tried: std::collections::HashSet<Vec<PathBuf>> = std::collections::HashSet::new();
    tried.insert(primary.clone());
    let mut plans: Vec<Vec<PathBuf>> = Vec::new();
    let mut push_plan = |plan: Vec<PathBuf>| {
        if plans.len() < MAX_ALT_RETRIES && tried.insert(plan.clone()) {
            plans.push(plan);
        }
    };

    // 1. Best-ranked combination across all differing slots.
    push_plan(best_plan.clone());

    // 2. Single-slot substitutions from primary and from best_plan.
    for &slot_idx in &diff_slot_indices {
        for cand in &ranked_slots[slot_idx] {
            let mut from_primary = primary.clone();
            from_primary[slot_idx] = cand.clone();
            push_plan(from_primary);

            let mut from_best = best_plan.clone();
            from_best[slot_idx] = cand.clone();
            push_plan(from_best);
        }
    }
    drop(push_plan);

    // 3. Bounded Cartesian combinations across differing slots (e.g. non-zero bitflips in 2+ slots).
    if plans.len() < MAX_ALT_RETRIES && diff_slot_indices.len() >= 2 {
        fn gen_combos(
            diff_pos: usize,
            diff_slot_indices: &[usize],
            ranked_slots: &[Vec<PathBuf>],
            cur: &mut Vec<PathBuf>,
            tried: &mut std::collections::HashSet<Vec<PathBuf>>,
            plans: &mut Vec<Vec<PathBuf>>,
            cap: usize,
        ) {
            if plans.len() >= cap {
                return;
            }
            if diff_pos == diff_slot_indices.len() {
                if tried.insert(cur.clone()) {
                    plans.push(cur.clone());
                }
                return;
            }
            let slot_idx = diff_slot_indices[diff_pos];
            for cand in &ranked_slots[slot_idx] {
                if plans.len() >= cap {
                    return;
                }
                cur[slot_idx] = cand.clone();
                gen_combos(
                    diff_pos + 1,
                    diff_slot_indices,
                    ranked_slots,
                    cur,
                    tried,
                    plans,
                    cap,
                );
            }
        }
        let mut cur = best_plan.clone();
        gen_combos(
            0,
            &diff_slot_indices,
            &ranked_slots,
            &mut cur,
            &mut tried,
            &mut plans,
            MAX_ALT_RETRIES,
        );
    }

    for (attempt_idx, plan) in plans.iter().enumerate() {
        check_cancelled(cancel)?;
        let outcome = extract_rar_volumes(plan, dest_dir, clean_opts, passwords, fmt, cancel)?;
        if matches!(outcome, ExtractOutcome::Success(_)) {
            tracing::info!(
                component = "unpack",
                format = rar_format_label(fmt),
                first_volume = %path_basename(&plan[0]),
                retry_attempt = attempt_idx + 1,
                total_sources = all_sources.len(),
                "RAR extraction succeeded after substituting intact duplicate volume"
            );
            return Ok(attach_sources(outcome));
        }
    }

    if options.keep_broken {
        let outcome = extract_rar_volumes(&best_plan, dest_dir, options, passwords, fmt, cancel)?;
        return Ok(attach_sources(outcome));
    }

    Ok(primary_outcome)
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

    // Probe volume 0 headers only from disk (never loads payloads into RAM)
    let mut key_cache = RarKeyCache::default();
    let probe = match parse_rar_volume_headers_from_file_cached(
        &volumes[0],
        None,
        cancel,
        Some(&mut key_cache),
    ) {
        Ok(i) => i,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(e) => {
            let reason = e.to_string();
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
    };

    let mut parsed_vols: Vec<RarVolumeHeaderInfo> = Vec::with_capacity(volumes.len());
    let mut any_encrypted = probe.header_encrypted;
    let mut header_pw_used: Option<PasswordCandidate> = None;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut initial_error: Option<String> = None;

    if probe.header_encrypted {
        if passwords.is_empty() {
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
        struct RarHeaderFallback {
            vols: Vec<RarVolumeHeaderInfo>,
            pw: PasswordCandidate,
            mode_hint: Option<bool>,
            err: Option<String>,
        }
        let mut unlocked = false;
        let mut partial_fallback: Option<RarHeaderFallback> = None;
        let mut corrupt_after_hp_unlock: Option<(usize, String, String)> = None;
        for cand in passwords {
            check_cancelled(cancel)?;
            let first_info = match parse_rar_volume_headers_from_file_cached(
                &volumes[0],
                Some(&cand.value),
                cancel,
                Some(&mut key_cache),
            ) {
                Ok(info)
                    if info.header_decrypted_ok
                        || !info.chunks.is_empty()
                        || !info.header_encrypted =>
                {
                    info
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                _ => continue,
            };
            let mode_hint = first_info.confirmed_rar350_mode;
            let mut attempt_vols = Vec::with_capacity(volumes.len());
            attempt_vols.push(first_info);
            let mut ok = true;
            let mut cand_error: Option<String> = None;
            for (idx, v) in volumes[1..].iter().enumerate() {
                let vol_index = idx + 1;
                check_cancelled(cancel)?;
                match parse_rar_volume_headers_from_file_cached(
                    v,
                    Some(&cand.value),
                    cancel,
                    Some(&mut key_cache),
                ) {
                    Ok(info)
                        if info.header_decrypted_ok
                            || !info.chunks.is_empty()
                            || !info.header_encrypted =>
                    {
                        attempt_vols.push(info);
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    Err(e) if options.keep_broken => {
                        let err_str = e.to_string();
                        tracing::warn!(
                            component = "unpack",
                            volume = %path_basename(v),
                            vol_index,
                            member_name = "<header>",
                            method = 0u8,
                            written_bytes = 0u64,
                            expected_bytes = 0u64,
                            reason = %err_str,
                            "RAR encrypted continuation volume header parse failed (keep_broken)"
                        );
                        cand_error.get_or_insert(err_str);
                        break;
                    }
                    Err(e) => {
                        // Volume 1 already decrypted cleanly with this password, so a subsequent
                        // volume parse error indicates volume corruption, not a wrong password.
                        corrupt_after_hp_unlock.get_or_insert_with(|| {
                            (vol_index, path_basename(v).into_owned(), e.to_string())
                        });
                        ok = false;
                        break;
                    }
                    Ok(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && attempt_vols.iter().any(|v| !v.chunks.is_empty()) {
                if cand_error.is_none() {
                    parsed_vols = attempt_vols;
                    header_pw_used = Some(cand.clone());
                    confirmed_rar350_mode = mode_hint;
                    initial_error = None;
                    unlocked = true;
                    break;
                }
                if partial_fallback.is_none() {
                    partial_fallback = Some(RarHeaderFallback {
                        vols: attempt_vols,
                        pw: cand.clone(),
                        mode_hint,
                        err: cand_error,
                    });
                }
            }
        }
        if !unlocked {
            if let Some(fb) = partial_fallback {
                parsed_vols = fb.vols;
                header_pw_used = Some(fb.pw);
                confirmed_rar350_mode = fb.mode_hint;
                initial_error = fb.err;
                unlocked = true;
            }
        }
        if !unlocked {
            if let Some((vol_index, vol_name, err)) = corrupt_after_hp_unlock {
                tracing::warn!(
                    component = "unpack",
                    volume = %vol_name,
                    vol_index,
                    member_name = "<header>",
                    method = 0u8,
                    written_bytes = 0u64,
                    expected_bytes = 0u64,
                    reason = %err,
                    "RAR encrypted continuation volume corrupt"
                );
                return Ok(ExtractOutcome::Corrupt(err));
            }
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
    } else {
        if probe.chunks.iter().any(|c| c.encrypted) {
            any_encrypted = true;
        }
        parsed_vols.push(probe);
        for (idx, v) in volumes[1..].iter().enumerate() {
            let vol_index = idx + 1;
            check_cancelled(cancel)?;
            match parse_rar_volume_headers_from_file_cancellable(v, None, cancel) {
                Ok(info) => {
                    if info.header_encrypted {
                        tracing::warn!(
                            component = "unpack",
                            volume = %path_basename(v),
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
                    if info.chunks.iter().any(|c| c.encrypted) {
                        any_encrypted = true;
                    }
                    parsed_vols.push(info);
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(e) if options.keep_broken => {
                    let err_str = e.to_string();
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(v),
                        vol_index,
                        member_name = "<header>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %err_str,
                        "RAR continuation volume header parse failed (keep_broken)"
                    );
                    initial_error.get_or_insert(err_str);
                    break;
                }
                Err(e) => {
                    let err_str = e.to_string();
                    tracing::warn!(
                        component = "unpack",
                        volume = %path_basename(v),
                        vol_index,
                        member_name = "<header>",
                        method = 0u8,
                        written_bytes = 0u64,
                        expected_bytes = 0u64,
                        reason = %err_str,
                        "RAR continuation volume header parse failed"
                    );
                    return Ok(ExtractOutcome::Corrupt(err_str));
                }
            }
        }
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
    let mut file_entries: std::collections::HashMap<String, StreamableRarFile> =
        std::collections::HashMap::new();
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
                        if !is_compatible_exact_split_continuation(
                            active.is_rar5,
                            active.method,
                            active.encrypted,
                            active.is_solid,
                            ch,
                        ) {
                            open_splits.retain(|(k, _)| k != &ch.filename);
                            let written_bytes: u64 =
                                active.slices.iter().map(|s| s.pack_size).sum();
                            let expected_bytes = active.unpacked_size;
                            let active_method = active.method;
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
                        if is_compatible_renamed_split_continuation(
                            active.is_rar5,
                            active.method,
                            active.encrypted,
                            active.is_solid,
                            active.unpacked_size,
                            active.unp_unknown,
                            active.rar4_salt,
                            active.rar5_crypt.as_ref(),
                            ch,
                        ) {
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
                                e.method,
                                e.unpacked_size,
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
                            is_rar5: ch.is_rar5,
                            slices: Vec::new(),
                            unpacked_size: ch.unpacked_size,
                            unp_unknown: ch.unp_unknown,
                            file_crc32: ch.file_crc32,
                            has_crc32: ch.has_crc32,
                            blake2sp: ch.blake2sp,
                            method: ch.method,
                            unp_ver: ch.unp_ver,
                            is_solid: ch.is_solid,
                            use_large_dc: ch.use_large_dc,
                            dict_size: ch.dict_size,
                            encrypted: ch.encrypted,
                            rar4_salt: ch.rar4_salt,
                            rar5_crypt: ch.rar5_crypt.clone(),
                            trailing_incomplete: false,
                        },
                    );
                }
                ch.filename.clone()
            };

            let entry = file_entries.get_mut(&entry_key).unwrap();
            entry.slices.push(RarChunkDiskSlice {
                volume_path: ch.volume_path.clone(),
                data_offset: ch.data_offset,
                pack_size: ch.pack_size,
            });
            // Authoritative whole-file CRC32 / BLAKE2sp (and RAR5 MAC-CRC32 flag
            // `RAR5_FHCRYPT_CHKSUM`) in multi-volume RAR4 & RAR5 lives on the final chunk (`!split_after`).
            if ch.has_crc32 || ch.blake2sp.is_some() || !ch.split_after {
                entry.file_crc32 = ch.file_crc32;
                entry.has_crc32 = ch.has_crc32;
                entry.blake2sp = ch.blake2sp;
                if let (Some(ref mut dst_ci), Some(ref src_ci)) =
                    (&mut entry.rar5_crypt, &ch.rar5_crypt)
                {
                    dst_ci.use_hash_key = src_ci.use_hash_key;
                }
            }
            if !ch.unp_unknown && ch.unpacked_size > entry.unpacked_size {
                entry.unpacked_size = ch.unpacked_size;
                entry.unp_unknown = false;
            }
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
                        e.method,
                        e.unpacked_size,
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
                    e.method,
                    e.unpacked_size,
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
            if solid_chain_broken && entry.is_solid {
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
            let spec = RarFileStreamSpec {
                is_rar5: entry.is_rar5,
                unpacked_size: entry.unpacked_size,
                unp_unknown: entry.unp_unknown,
                expected_crc32: entry.file_crc32,
                has_crc32: entry.has_crc32,
                expected_blake2sp: entry.blake2sp,
                method: entry.method,
                unp_ver: entry.unp_ver,
                is_solid: entry.is_solid,
                use_large_dc: entry.use_large_dc,
                dict_size: entry.dict_size,
                encrypted: entry.encrypted,
                rar4_salt: entry.rar4_salt,
                rar5_crypt: entry.rar5_crypt.as_ref(),
                confirmed_rar350_mode,
            };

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
                    if was_renamed {
                        collision_renames += 1;
                    }
                    if entry.encrypted
                        && entry.unpacked_size > 0
                        && (entry.has_crc32 || entry.blake2sp.is_some())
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
                        method = entry.method,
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
                        method = entry.method,
                        written_bytes,
                        expected_bytes = entry.unpacked_size,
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
                        method = entry.method,
                        written_bytes,
                        expected_bytes = entry.unpacked_size,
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
