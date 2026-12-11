//! RAR volume filename parsing, ordering, header-unlock helpers, and split-continuation checks.

use super::super::io_helpers::{check_cancelled, ArchiveFormat, PasswordCandidate};
use super::super::rar::{
    parse_rar_volume_headers_from_file, parse_rar_volume_headers_from_file_cached,
    Rar5EncryptionInfo, RarChunkHeaderRef, RarKeyCache, RarVolumeHeaderInfo,
};
use crate::error::{NzbError, Result};
use std::path::Path;
use std::sync::atomic::AtomicBool;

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

/// Returns true when a `split_before` continuation chunk whose header filename differs from the
/// active in-flight split entry (for example, when a release tool renames the entry only in
/// `part01.rar` while `part02..partN` retain the pre-rename name) is structurally compatible with
/// the active entry and can safely continue streaming under `part01.rar`'s filename (matching
/// official UnRAR behavior).
#[allow(clippy::too_many_arguments)]
pub(super) fn is_compatible_renamed_split_continuation(
    entry_is_rar5: bool,
    entry_method: u8,
    entry_encrypted: bool,
    entry_is_solid: bool,
    entry_unpacked_size: u64,
    entry_unp_unknown: bool,
    entry_rar4_salt: Option<[u8; 8]>,
    entry_rar5_crypt: Option<&Rar5EncryptionInfo>,
    ch: &RarChunkHeaderRef,
) -> bool {
    if entry_is_rar5 != ch.is_rar5
        || entry_method != ch.method
        || entry_encrypted != ch.encrypted
        || entry_is_solid != ch.is_solid
    {
        return false;
    }
    if !entry_unp_unknown
        && !ch.unp_unknown
        && entry_unpacked_size > 0
        && ch.unpacked_size > 0
        && entry_unpacked_size != ch.unpacked_size
    {
        return false;
    }
    if entry_rar4_salt != ch.rar4_salt {
        return false;
    }
    if let (Some(a), Some(b)) = (entry_rar5_crypt, ch.rar5_crypt.as_ref()) {
        if a.salt != b.salt || a.iv != b.iv || a.lg2_count != b.lg2_count {
            return false;
        }
    }
    true
}

pub(super) fn is_header_unlocked(info: &RarVolumeHeaderInfo) -> bool {
    !info.header_encrypted || info.header_decrypted_ok || !info.chunks.is_empty()
}

pub(super) fn parse_rar_volume_with_candidates(
    path: &Path,
    passwords: &[PasswordCandidate],
    preferred_pw: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<(RarVolumeHeaderInfo, Option<String>)> {
    check_cancelled(cancel)?;
    let info =
        parse_rar_volume_headers_from_file_cached(path, None, cancel, Some(&mut *key_cache))?;
    if !info.header_encrypted {
        return Ok((info, None));
    }

    let mut tried: std::collections::HashSet<&str> = std::collections::HashSet::new();
    if let Some(pw) = preferred_pw {
        tried.insert(pw);
        check_cancelled(cancel)?;
        match parse_rar_volume_headers_from_file_cached(
            path,
            Some(pw),
            cancel,
            Some(&mut *key_cache),
        ) {
            Ok(dec) if is_header_unlocked(&dec) => {
                return Ok((dec, Some(pw.to_string())));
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
            Ok(dec) if is_header_unlocked(&dec) => {
                return Ok((dec, Some(cand.value.clone())));
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            _ => {}
        }
    }

    Ok((info, None))
}

/// Strip a numeric deduplication suffix `.N` (`N >= 1`, ASCII digits with no leading zero)
/// produced by `deduplicate_job_filename` — either before the final extension
/// (e.g. `nr.part1.1.rar` -> `("nr.part1.rar", 1)`, `foo.1.r00` -> `("foo.r00", 1)`,
/// `foo.1.rar` -> `("foo.rar", 1)`, `obf.1.bin` -> `("obf.bin", 1)`) or at the end of an
/// extensionless filename (e.g. `obf.1` -> `("obf", 1)`, `.hidden.1` -> `(".hidden", 1)`).
///
/// Rejects leading-zero tokens (`.0`, `.01`, `.001`) and RAR legacy extensions (`.r00`) so
/// numbered split sets (`.7z.001`, `.part01.rar`) are never misclassified.
pub fn strip_dedup_numeric_suffix(leaf: &str) -> Option<(String, usize)> {
    fn parse_positive_no_leading_zero(s: &str) -> Option<usize> {
        let bytes = s.as_bytes();
        if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<usize>().ok().filter(|&n| n >= 1)
    }

    let dot_pos = leaf.rfind('.')?;
    if dot_pos == 0 || dot_pos + 1 >= leaf.len() {
        return None;
    }

    let before_ext = &leaf[..dot_pos];
    let ext = &leaf[dot_pos..];

    // Primary pattern: `<stem>.<N>.<ext>` (e.g. `nr.part1.1.rar`, `foo.1.r00`, `obf.1.bin`).
    if let Some(d2) = before_ext.rfind('.') {
        if d2 > 0 {
            if let Some(num) = parse_positive_no_leading_zero(&before_ext[d2 + 1..]) {
                return Some((format!("{}{}", &before_ext[..d2], ext), num));
            }
        }
    }

    // Secondary pattern: extensionless `<stem>.<N>` or `.hidden.<N>`.
    if let Some(num) = parse_positive_no_leading_zero(&ext[1..]) {
        return Some((before_ext.to_string(), num));
    }

    None
}

/// RAR multi-volume naming scheme recognised from a file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RarVolumeScheme {
    /// `name.partNNN.rar`
    NewPart,
    /// `name.rar`, `name.r00`..`name.r99`, `name.s00`, ... `name.z99`
    Legacy,
}

/// Set stem, naming scheme and volume order parsed from a RAR volume file name.
///
/// `order` is the `.partNNN` number for [`RarVolumeScheme::NewPart`]; for
/// [`RarVolumeScheme::Legacy`] it is `0` for `.rar` and `1 + 100 * (letter - 'r') + NN`
/// for `.rNN`..`.zNN`. `stem` keeps the original case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRarVolume<'a> {
    pub stem: &'a str,
    pub scheme: RarVolumeScheme,
    pub order: usize,
}

/// Parses a RAR volume file name into its set stem, naming scheme and volume order.
pub fn parse_rar_volume_name(name: &str) -> Option<ParsedRarVolume<'_>> {
    let bytes = name.as_bytes();
    if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".rar") {
        let before_rar = &name[..bytes.len() - 4];
        if let Some(dot) = before_rar.rfind('.') {
            let tag = &before_rar[dot + 1..];
            if dot > 0
                && tag.len() > 4
                && tag.as_bytes()[..4].eq_ignore_ascii_case(b"part")
                && tag.as_bytes()[4..].iter().all(|b| b.is_ascii_digit())
            {
                if let Ok(order) = tag[4..].parse::<usize>() {
                    return Some(ParsedRarVolume {
                        stem: &before_rar[..dot],
                        scheme: RarVolumeScheme::NewPart,
                        order,
                    });
                }
            }
        }
        if !before_rar.is_empty() {
            return Some(ParsedRarVolume {
                stem: before_rar,
                scheme: RarVolumeScheme::Legacy,
                order: 0,
            });
        }
        return None;
    }

    if bytes.len() > 4 {
        let dot = bytes.len() - 4;
        if bytes[dot] == b'.' && bytes[dot + 2].is_ascii_digit() && bytes[dot + 3].is_ascii_digit()
        {
            let letter = bytes[dot + 1].to_ascii_lowercase();
            if (b'r'..=b'z').contains(&letter) {
                let num =
                    ((bytes[dot + 2] - b'0') as usize) * 10 + (bytes[dot + 3] - b'0') as usize;
                let order = 1 + ((letter - b'r') as usize) * 100 + num;
                return Some(ParsedRarVolume {
                    stem: &name[..dot],
                    scheme: RarVolumeScheme::Legacy,
                    order,
                });
            }
        }
    }

    None
}

pub fn rar_volume_order(name: &str) -> usize {
    parse_rar_volume_name(name)
        .map(|v| v.order)
        .unwrap_or(usize::MAX)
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
                            return parse_rar_volume_headers_from_file(path, None).is_ok_and(
                                |info| {
                                    !(info.is_rar5
                                        && info.header_encrypted
                                        && !info.header_decrypted_ok)
                                        && (info.is_first_volume
                                            || (!info.is_multivolume && !info.chunks.is_empty()))
                                },
                            );
                        }
                    }
                }
                true
            }
            // A set posted without `.rar` starts at `.r00`; only trust the archive's own
            // first-volume marker so a regular `.r00` continuation is never an entrypoint.
            RarVolumeScheme::Legacy if parsed.order == 1 => {
                parse_rar_volume_headers_from_file(path, None).is_ok_and(|info| {
                    !(info.is_rar5 && info.header_encrypted && !info.header_decrypted_ok)
                        && (info.is_first_volume
                            || (!info.is_multivolume && !info.chunks.is_empty()))
                })
            }
            RarVolumeScheme::Legacy => false,
        };
    }
    if let Ok(info) = parse_rar_volume_headers_from_file(path, None) {
        if info.is_rar5 && info.header_encrypted && !info.header_decrypted_ok {
            return false;
        }
        return info.is_first_volume
            || (!info.is_multivolume && !info.chunks.is_empty())
            || info
                .chunks
                .first()
                .map(|c| !c.split_before)
                .unwrap_or(false);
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
    let mut sets: std::collections::HashMap<(RarVolumeScheme, String), Vec<(usize, usize)>> =
        std::collections::HashMap::new();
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
