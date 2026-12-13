//! RAR volume filename parsing, ordering, and unified `-hp` encrypted-header unlocking helpers.

use super::super::io_helpers::{check_cancelled, ArchiveFormat, PasswordCandidate};
use super::super::rar::{
    is_plausible_rar4_file_chunk_fields, parse_rar_volume_headers_from_file,
    parse_rar_volume_headers_from_file_cached, RarKeyCache, RarVolumeHeaderInfo,
};
use crate::error::{NzbError, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub use super::super::rar_recovery::{
    parse_rar_volume_name, rar_volume_order, strip_dedup_numeric_suffix, ParsedRarVolume,
    RarVolumeScheme,
};

pub(super) fn rar_format_label(fmt: ArchiveFormat) -> &'static str {
    match fmt {
        ArchiveFormat::Rar5 => "RAR5",
        ArchiveFormat::Rar4 => "RAR4",
        _ => "RAR",
    }
}

pub(super) fn path_basename(path: &Path) -> std::borrow::Cow<'_, str> {
    path.file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| path.to_string_lossy())
}

pub(super) fn is_header_unlocked(info: &RarVolumeHeaderInfo) -> bool {
    if !info.header_encrypted {
        return true;
    }
    if !info.header_decrypted_ok {
        return false;
    }
    if !info.is_rar5 {
        return info
            .chunks
            .iter()
            .all(|c| is_plausible_rar4_file_chunk_fields(c.unp_ver, c.method, &c.filename));
    }
    true
}

#[inline]
fn is_volume_header_usable(info: &RarVolumeHeaderInfo) -> bool {
    info.header_decrypted_ok || !info.chunks.is_empty() || !info.header_encrypted
}

pub(super) enum SingleVolumeHeaderProbe {
    Unencrypted(RarVolumeHeaderInfo),
    Unlocked {
        info: RarVolumeHeaderInfo,
        password: PasswordCandidate,
    },
    Locked(RarVolumeHeaderInfo),
}

/// Probe a single RAR volume's headers without password first; if `-hp` encrypted, test
/// `preferred` (when provided) followed by deduplicated `passwords`.
pub(super) fn probe_rar_volume_header(
    path: &Path,
    passwords: &[PasswordCandidate],
    preferred: Option<&PasswordCandidate>,
    require_strict_unlock: bool,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<SingleVolumeHeaderProbe> {
    check_cancelled(cancel)?;
    let info =
        parse_rar_volume_headers_from_file_cached(path, None, cancel, Some(&mut *key_cache))?;
    if !info.header_encrypted {
        return Ok(SingleVolumeHeaderProbe::Unencrypted(info));
    }

    let accepted = |dec: &RarVolumeHeaderInfo| -> bool {
        if require_strict_unlock {
            is_header_unlocked(dec)
        } else {
            is_volume_header_usable(dec)
        }
    };

    let mut tried: HashSet<&str> = HashSet::new();
    if let Some(pref) = preferred {
        tried.insert(pref.value.as_str());
        check_cancelled(cancel)?;
        match parse_rar_volume_headers_from_file_cached(
            path,
            Some(&pref.value),
            cancel,
            Some(&mut *key_cache),
        ) {
            Ok(dec) if accepted(&dec) => {
                return Ok(SingleVolumeHeaderProbe::Unlocked {
                    info: dec,
                    password: pref.clone(),
                });
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            _ => {}
        }
    }

    for cand in passwords {
        if !tried.insert(cand.value.as_str()) {
            continue;
        }
        check_cancelled(cancel)?;
        match parse_rar_volume_headers_from_file_cached(
            path,
            Some(&cand.value),
            cancel,
            Some(&mut *key_cache),
        ) {
            Ok(dec) if accepted(&dec) => {
                return Ok(SingleVolumeHeaderProbe::Unlocked {
                    info: dec,
                    password: cand.clone(),
                });
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            _ => {}
        }
    }

    Ok(SingleVolumeHeaderProbe::Locked(info))
}

pub(super) fn parse_rar_volume_with_candidates(
    path: &Path,
    passwords: &[PasswordCandidate],
    preferred_pw: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<(RarVolumeHeaderInfo, Option<String>)> {
    let pref_cand = preferred_pw.map(|pw| PasswordCandidate {
        source: String::new(),
        value: pw.to_string(),
    });
    match probe_rar_volume_header(
        path,
        passwords,
        pref_cand.as_ref(),
        true,
        cancel,
        key_cache,
    )? {
        SingleVolumeHeaderProbe::Unencrypted(info) | SingleVolumeHeaderProbe::Locked(info) => {
            Ok((info, None))
        }
        SingleVolumeHeaderProbe::Unlocked { info, password } => Ok((info, Some(password.value))),
    }
}

pub(in crate::archive) struct UnlockedRarVolumeSet {
    pub parsed_vols: Vec<RarVolumeHeaderInfo>,
    pub any_encrypted: bool,
    pub header_pw_used: Option<PasswordCandidate>,
    pub confirmed_rar350_mode: Option<bool>,
    pub continuation_error: Option<(usize, String)>,
}

pub(in crate::archive) enum UnlockRarVolumeSetOutcome {
    Unlocked(UnlockedRarVolumeSet),
    FirstHeaderParseFailed(String),
    ContinuationHeaderParseFailed {
        vol_index: usize,
        reason: String,
        after_hp_unlock: bool,
    },
    UnexpectedEncryptedContinuation {
        vol_index: usize,
    },
    WrongPassword {
        no_candidates: bool,
    },
}

/// Shared multi-volume RAR set header parser & `-hp` password unlock driver used by full
/// extraction (`extract_rar_volumes`) and inner-PAR2 pre-scan (`prescan_rar_par2`).
pub(in crate::archive) fn unlock_rar_volume_set_headers(
    volumes: &[PathBuf],
    passwords: &[PasswordCandidate],
    allow_partial_continuation: bool,
    require_nonempty_chunks: bool,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<UnlockRarVolumeSetOutcome> {
    check_cancelled(cancel)?;
    let probe = match parse_rar_volume_headers_from_file_cached(
        &volumes[0],
        None,
        cancel,
        Some(&mut *key_cache),
    ) {
        Ok(i) => i,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(e) => {
            return Ok(UnlockRarVolumeSetOutcome::FirstHeaderParseFailed(
                e.to_string(),
            ));
        }
    };

    if !probe.header_encrypted {
        let mut any_encrypted = probe.chunks.iter().any(|c| c.encrypted);
        let mut parsed_vols = Vec::with_capacity(volumes.len());
        parsed_vols.push(probe);
        let mut continuation_error: Option<(usize, String)> = None;
        for (idx, v) in volumes[1..].iter().enumerate() {
            let vol_index = idx + 1;
            check_cancelled(cancel)?;
            match parse_rar_volume_headers_from_file_cached(v, None, cancel, Some(&mut *key_cache))
            {
                Ok(info) => {
                    if info.header_encrypted {
                        if !require_nonempty_chunks && allow_partial_continuation {
                            break;
                        }
                        return Ok(
                            UnlockRarVolumeSetOutcome::UnexpectedEncryptedContinuation {
                                vol_index,
                            },
                        );
                    }
                    if info.chunks.iter().any(|c| c.encrypted) {
                        any_encrypted = true;
                    }
                    parsed_vols.push(info);
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(e) if allow_partial_continuation => {
                    continuation_error = Some((vol_index, e.to_string()));
                    break;
                }
                Err(e) => {
                    return Ok(UnlockRarVolumeSetOutcome::ContinuationHeaderParseFailed {
                        vol_index,
                        reason: e.to_string(),
                        after_hp_unlock: false,
                    });
                }
            }
        }
        return Ok(UnlockRarVolumeSetOutcome::Unlocked(UnlockedRarVolumeSet {
            parsed_vols,
            any_encrypted,
            header_pw_used: None,
            confirmed_rar350_mode: None,
            continuation_error,
        }));
    }

    if passwords.is_empty() {
        return Ok(UnlockRarVolumeSetOutcome::WrongPassword {
            no_candidates: true,
        });
    }

    let mut partial_fallback: Option<UnlockedRarVolumeSet> = None;
    let mut corrupt_after_hp_unlock: Option<(usize, String)> = None;

    for cand in passwords {
        check_cancelled(cancel)?;
        let first_info = match parse_rar_volume_headers_from_file_cached(
            &volumes[0],
            Some(&cand.value),
            cancel,
            Some(&mut *key_cache),
        ) {
            Ok(info) if is_volume_header_usable(&info) => info,
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            _ => continue,
        };
        let mode_hint = first_info.confirmed_rar350_mode;
        let mut attempt_vols = Vec::with_capacity(volumes.len());
        attempt_vols.push(first_info);
        let mut ok = true;
        let mut cand_error: Option<(usize, String)> = None;

        for (idx, v) in volumes[1..].iter().enumerate() {
            let vol_index = idx + 1;
            check_cancelled(cancel)?;
            match parse_rar_volume_headers_from_file_cached(
                v,
                Some(&cand.value),
                cancel,
                Some(&mut *key_cache),
            ) {
                Ok(info) if is_volume_header_usable(&info) => {
                    attempt_vols.push(info);
                }
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(e) if allow_partial_continuation => {
                    cand_error = Some((vol_index, e.to_string()));
                    break;
                }
                Err(e) => {
                    corrupt_after_hp_unlock
                        .get_or_insert_with(|| (vol_index, e.to_string()));
                    ok = false;
                    break;
                }
                Ok(_) => {
                    if !require_nonempty_chunks && allow_partial_continuation {
                        cand_error = Some((vol_index, "Locked continuation header".into()));
                    } else {
                        ok = false;
                    }
                    break;
                }
            }
        }

        let has_chunks = !require_nonempty_chunks || attempt_vols.iter().any(|v| !v.chunks.is_empty());
        if ok && has_chunks {
            if cand_error.is_none() {
                return Ok(UnlockRarVolumeSetOutcome::Unlocked(UnlockedRarVolumeSet {
                    parsed_vols: attempt_vols,
                    any_encrypted: true,
                    header_pw_used: Some(cand.clone()),
                    confirmed_rar350_mode: mode_hint,
                    continuation_error: None,
                }));
            }
            if partial_fallback.is_none() {
                partial_fallback = Some(UnlockedRarVolumeSet {
                    parsed_vols: attempt_vols,
                    any_encrypted: true,
                    header_pw_used: Some(cand.clone()),
                    confirmed_rar350_mode: mode_hint,
                    continuation_error: cand_error,
                });
            }
        }
    }

    if let Some(fb) = partial_fallback {
        return Ok(UnlockRarVolumeSetOutcome::Unlocked(fb));
    }
    if let Some((vol_index, reason)) = corrupt_after_hp_unlock {
        return Ok(UnlockRarVolumeSetOutcome::ContinuationHeaderParseFailed {
            vol_index,
            reason,
            after_hp_unlock: true,
        });
    }
    Ok(UnlockRarVolumeSetOutcome::WrongPassword {
        no_candidates: false,
    })
}

pub(super) fn parse_rar_volume_name_stripping_dedup(
    leaf: &str,
) -> Option<(RarVolumeScheme, String, usize)> {
    if let Some((base_name, _)) = strip_dedup_numeric_suffix(leaf) {
        if let Some(p) = parse_rar_volume_name(&base_name) {
            return Some((p.scheme, p.stem.to_ascii_lowercase(), p.order));
        }
    }
    parse_rar_volume_name(leaf).map(|p| (p.scheme, p.stem.to_ascii_lowercase(), p.order))
}

fn is_first_rar_header(info: &RarVolumeHeaderInfo) -> bool {
    if info.is_rar5 && info.header_encrypted && !info.header_decrypted_ok {
        return false;
    }
    if info.is_multivolume {
        return info.is_first_volume && !info.volume_number.is_some_and(|n| n > 0);
    }
    info.is_first_volume || !info.chunks.is_empty()
}

/// Returns true if `path` is the first volume of a RAR4 or RAR5 archive set.
pub fn is_first_rar_volume(path: &Path) -> bool {
    if super::super::rar_recovery::is_rar_rev_file(path) {
        return false;
    }
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if let Some(parsed) = parse_rar_volume_name(&fname) {
        return match parsed.scheme {
            RarVolumeScheme::NewPart => parsed.order == 1,
            RarVolumeScheme::Legacy if parsed.order == 0 => {
                // Guard against dedup-suffixed non-first `.partN.M.rar` volumes (e.g.
                // `nr.part2.1.rar`), which parse as legacy `.rar` with stem `nr.part2.1`.
                if let Some((base_name, _)) = strip_dedup_numeric_suffix(&fname) {
                    if let Some(base_parsed) = parse_rar_volume_name(&base_name) {
                        if base_parsed.scheme == RarVolumeScheme::NewPart && base_parsed.order != 1
                        {
                            return parse_rar_volume_headers_from_file(path, None)
                                .is_ok_and(|info| is_first_rar_header(&info));
                        }
                    }
                }
                true
            }
            // A set posted without `.rar` starts at `.r00`; only trust the archive's own
            // first-volume marker so a regular `.r00` continuation is never an entrypoint.
            RarVolumeScheme::Legacy if parsed.order == 1 => {
                parse_rar_volume_headers_from_file(path, None)
                    .is_ok_and(|info| is_first_rar_header(&info))
            }
            RarVolumeScheme::Legacy => false,
        };
    }
    if let Ok(info) = parse_rar_volume_headers_from_file(path, None) {
        return is_first_rar_header(&info);
    }
    false
}

/// Reorders recognised RAR volumes so each set appears in volume order.
///
/// Members of a set (same naming scheme and case-insensitive stem) are permuted only among
/// the positions the set already occupies; every other item, including items for which
/// `name_of` returns `None`, keeps its position. Used to feed DirectUnpack in volume order
/// when the NZB lists `.r00`..`.r99` before `.rar`, or `.s00` before `.r99`.
pub fn sort_rar_volumes_within_sets<T>(items: &mut Vec<T>, name_of: impl Fn(&T) -> Option<&str>) {
    let mut sets: HashMap<(RarVolumeScheme, String), Vec<(usize, usize)>> = HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(v) = name_of(item).and_then(parse_rar_volume_name) {
            sets.entry((v.scheme, v.stem.to_ascii_lowercase()))
                .or_default()
                .push((idx, v.order));
        }
    }
    let mut perm: Vec<usize> = (0..items.len()).collect();
    let mut changed = false;
    for members in sets.into_values() {
        if members.len() < 2 {
            continue;
        }
        let mut by_order = members.clone();
        by_order.sort_by_key(|&(idx, order)| (order, idx));
        for (&(slot, _), &(src, _)) in members.iter().zip(by_order.iter()) {
            if slot != src {
                perm[slot] = src;
                changed = true;
            }
        }
    }
    if !changed {
        return;
    }
    let mut old: Vec<Option<T>> = std::mem::take(items).into_iter().map(Some).collect();
    items.extend(
        perm.into_iter()
            .map(|src| old[src].take().expect("permutation")),
    );
}
