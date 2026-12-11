//! RAR multi-volume set discovery, duplicate-sibling detection, and entrypoint selection.

use super::super::io_helpers::{
    check_cancelled, detect_archive_format, ArchiveFormat, PasswordCandidate,
};
use super::super::rar::{RarKeyCache, RarVolumeHeaderInfo};
use super::naming::{
    is_header_unlocked, parse_rar_volume_name, parse_rar_volume_with_candidates,
    strip_dedup_numeric_suffix, RarVolumeScheme,
};
use super::obfuscated::{
    is_obfuscated_multivolume, order_obfuscated_set_for_first, select_obfuscated_group_entrypoints,
    ObfuscatedRarVolume,
};
use crate::error::{NzbError, Result};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileOverlapStats {
    len_a: u64,
    len_b: u64,
    exact_equal: bool,
    matching_nonzero_bytes: u64,
    a_zero_where_b_nonzero: u64,
    b_zero_where_a_nonzero: u64,
    nonzero_conflicts: u64,
    a_all_zero: bool,
    b_all_zero: bool,
}

impl FileOverlapStats {
    fn is_clean_zero_hole_or_truncated_pair(&self) -> bool {
        self.nonzero_conflicts == 0
            && self.matching_nonzero_bytes >= 7
            && (self.exact_equal
                || self.a_zero_where_b_nonzero > 0
                || self.b_zero_where_a_nonzero > 0
                || self.len_a != self.len_b)
    }

    /// True if `b` is strictly more complete than `a` (zero-hole or truncation dominance).
    pub(super) fn b_strictly_dominates_a(&self) -> bool {
        self.nonzero_conflicts == 0
            && self.b_zero_where_a_nonzero == 0
            && self.len_b >= self.len_a
            && (self.a_zero_where_b_nonzero > 0 || self.len_b > self.len_a)
    }

    /// True if `a` is strictly more complete than `b` (zero-hole or truncation dominance).
    pub(super) fn a_strictly_dominates_b(&self) -> bool {
        self.nonzero_conflicts == 0
            && self.a_zero_where_b_nonzero == 0
            && self.len_a >= self.len_b
            && (self.b_zero_where_a_nonzero > 0 || self.len_a > self.len_b)
    }
}

/// Stream-compare two files in 64 KiB chunks to classify exact equality, missing-segment zero
/// holes, truncation, or distinct non-zero content in O(1) memory.
///
/// Early-aborts once `nonzero_conflicts >= 64` so genuinely distinct archives exit on the first
/// chunk without scanning large payloads.
pub(super) fn compare_file_overlap(
    a: &Path,
    b: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<FileOverlapStats> {
    const CONFLICT_EARLY_ABORT: u64 = 64;
    check_cancelled(cancel)?;
    let mut fa = File::open(a)?;
    let mut fb = File::open(b)?;
    let len_a = fa.metadata()?.len();
    let len_b = fb.metadata()?.len();
    let common_len = len_a.min(len_b);

    let mut buf_a = vec![0u8; 64 * 1024];
    let mut buf_b = vec![0u8; 64 * 1024];
    let mut remaining = common_len;

    let mut matching_nonzero_bytes = 0u64;
    let mut a_zero_where_b_nonzero = 0u64;
    let mut b_zero_where_a_nonzero = 0u64;
    let mut nonzero_conflicts = 0u64;
    let mut a_all_zero = true;
    let mut b_all_zero = true;

    while remaining > 0 {
        check_cancelled(cancel)?;
        let want = (remaining as usize).min(buf_a.len());
        fa.read_exact(&mut buf_a[..want])?;
        fb.read_exact(&mut buf_b[..want])?;
        remaining -= want as u64;

        let sa = &buf_a[..want];
        let sb = &buf_b[..want];
        if sa == sb {
            let nz = sa.iter().filter(|&&x| x != 0).count() as u64;
            if nz > 0 {
                matching_nonzero_bytes += nz;
                a_all_zero = false;
                b_all_zero = false;
            }
            continue;
        }

        for (&ba, &bb) in sa.iter().zip(sb.iter()) {
            if ba == bb {
                if ba != 0 {
                    matching_nonzero_bytes += 1;
                    a_all_zero = false;
                    b_all_zero = false;
                }
            } else if ba == 0 {
                b_all_zero = false;
                a_zero_where_b_nonzero += 1;
            } else if bb == 0 {
                a_all_zero = false;
                b_zero_where_a_nonzero += 1;
            } else {
                a_all_zero = false;
                b_all_zero = false;
                nonzero_conflicts += 1;
                if nonzero_conflicts >= CONFLICT_EARLY_ABORT {
                    return Ok(FileOverlapStats {
                        len_a,
                        len_b,
                        exact_equal: false,
                        matching_nonzero_bytes,
                        a_zero_where_b_nonzero,
                        b_zero_where_a_nonzero,
                        nonzero_conflicts,
                        a_all_zero,
                        b_all_zero,
                    });
                }
            }
        }
    }

    if len_a > common_len && a_all_zero {
        let mut tail_rem = (len_a - common_len).min(256 * 1024);
        while tail_rem > 0 {
            check_cancelled(cancel)?;
            let want = (tail_rem as usize).min(buf_a.len());
            fa.read_exact(&mut buf_a[..want])?;
            tail_rem -= want as u64;
            if buf_a[..want].iter().any(|&x| x != 0) {
                a_all_zero = false;
                break;
            }
        }
    }
    if len_b > common_len && b_all_zero {
        let mut tail_rem = (len_b - common_len).min(256 * 1024);
        while tail_rem > 0 {
            check_cancelled(cancel)?;
            let want = (tail_rem as usize).min(buf_b.len());
            fb.read_exact(&mut buf_b[..want])?;
            tail_rem -= want as u64;
            if buf_b[..want].iter().any(|&x| x != 0) {
                b_all_zero = false;
                break;
            }
        }
    }

    let exact_equal = len_a == len_b
        && a_zero_where_b_nonzero == 0
        && b_zero_where_a_nonzero == 0
        && nonzero_conflicts == 0;

    Ok(FileOverlapStats {
        len_a,
        len_b,
        exact_equal,
        matching_nonzero_bytes,
        a_zero_where_b_nonzero,
        b_zero_where_a_nonzero,
        nonzero_conflicts,
        a_all_zero,
        b_all_zero,
    })
}

fn rar_volume_headers_match_same_volume(a: &RarVolumeHeaderInfo, b: &RarVolumeHeaderInfo) -> bool {
    if a.is_rar5 != b.is_rar5
        || a.is_multivolume != b.is_multivolume
        || a.is_first_volume != b.is_first_volume
        || a.header_encrypted != b.header_encrypted
    {
        return false;
    }
    if let (Some(va), Some(vb)) = (a.volume_number, b.volume_number) {
        if va != vb {
            return false;
        }
    } else if a.volume_number.is_some() != b.volume_number.is_some() {
        return false;
    }
    if a.chunks.len() != b.chunks.len() {
        return false;
    }
    if a.chunks.is_empty() && a.volume_number.is_none() {
        return false;
    }
    a.chunks.iter().zip(b.chunks.iter()).all(|(ca, cb)| {
        ca.filename == cb.filename
            && ca.unpacked_size == cb.unpacked_size
            && ca.unp_unknown == cb.unp_unknown
            && ca.pack_size == cb.pack_size
            && ca.method == cb.method
            && ca.split_before == cb.split_before
            && ca.split_after == cb.split_after
            && ca.encrypted == cb.encrypted
            && (!(ca.has_crc32 && cb.has_crc32) || ca.file_crc32 == cb.file_crc32)
            && (ca.blake2sp.is_none() || cb.blake2sp.is_none() || ca.blake2sp == cb.blake2sp)
    })
}

/// Returns true when `damaged` (which may lack RAR magic due to a leading-zero seg0 hole or
/// header damage) is a damaged/zeroed duplicate copy of the valid RAR volume `intact`.
fn is_damaged_duplicate_of_intact(
    intact: &Path,
    damaged: &Path,
    base_is_multivol: bool,
    dup_has_own_companions: bool,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    let stats = match compare_file_overlap(intact, damaged, cancel) {
        Ok(s) => s,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(_) => return Ok(false),
    };
    if stats.len_a == 0 {
        return Ok(false);
    }
    if stats.exact_equal {
        return Ok(true);
    }
    // Damaged missing-segment copy is typically <= intact length (same yEnc total or truncated).
    if stats.len_b > stats.len_a {
        return Ok(false);
    }
    // Pure zero-hole / truncated copy sharing identical non-zero bytes with `intact`.
    if stats.nonzero_conflicts == 0 && stats.matching_nonzero_bytes >= 16 {
        return Ok(true);
    }
    // Leading-zero/all-zero (or empty) orphan duplicate of a known multi-volume RAR member.
    if stats.b_all_zero && base_is_multivol && !dup_has_own_companions {
        return Ok(true);
    }
    // Small header bit-corruption tolerance when almost all remaining non-zero bytes match.
    if stats.matching_nonzero_bytes >= 64
        && stats.nonzero_conflicts <= 32
        && stats.nonzero_conflicts.saturating_mul(100) < stats.matching_nonzero_bytes
    {
        return Ok(true);
    }
    Ok(false)
}

/// Structural proof that two valid-magic RAR files in the same directory — where `dup_path`
/// carries a `deduplicate_job_filename` `.N` suffix of `base_path` — are duplicate copies of the
/// same RAR volume rather than two genuinely distinct archives.
pub(super) fn is_confirmed_rar_volume_duplicate(
    base_path: &Path,
    dup_path: &Path,
    base_is_named_multivol: bool,
    dup_has_own_companions: bool,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<bool> {
    check_cancelled(cancel)?;
    let (Some(fmt_base), Some(fmt_dup)) = (
        detect_archive_format(base_path),
        detect_archive_format(dup_path),
    ) else {
        return Ok(false);
    };
    if !matches!(fmt_base, ArchiveFormat::Rar4 | ArchiveFormat::Rar5) || fmt_base != fmt_dup {
        return Ok(false);
    }

    let base_hdr = parse_rar_volume_with_candidates(base_path, passwords, None, cancel, key_cache);
    if matches!(base_hdr, Err(NzbError::Cancelled)) {
        return Err(NzbError::Cancelled);
    }
    let preferred_pw = base_hdr.as_ref().ok().and_then(|(_, pw)| pw.as_deref());
    let dup_hdr =
        parse_rar_volume_with_candidates(dup_path, passwords, preferred_pw, cancel, key_cache);
    if matches!(dup_hdr, Err(NzbError::Cancelled)) {
        return Err(NzbError::Cancelled);
    }

    match (base_hdr, dup_hdr) {
        (Ok((info_b, _)), Ok((info_d, _))) => {
            if is_header_unlocked(&info_b) && is_header_unlocked(&info_d) {
                let both_multivol = (info_b.is_multivolume || is_obfuscated_multivolume(&info_b))
                    && (info_d.is_multivolume || is_obfuscated_multivolume(&info_d));
                let headers_match = rar_volume_headers_match_same_volume(&info_b, &info_d);

                if headers_match {
                    // Orphan multi-volume duplicate (e.g. `nr.part1.1.rar` or `nr.part2.1.rar`):
                    // matching volume headers are conclusive in O(1) without reading payloads.
                    if both_multivol && !dup_has_own_companions {
                        return Ok(true);
                    }
                    // Single-volume duplicate (e.g. `pack.rar` + `pack.1.rar`) or complete
                    // legacy sibling set (`foo.1.rar` + `foo.1.r00`): confirm byte identity or
                    // clean zero-hole copy so genuinely distinct archives are never merged.
                    let stats = compare_file_overlap(base_path, dup_path, cancel)?;
                    return Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair());
                }

                // Both parsed cleanly with disagreeing unlocked headers:
                // - Distinct single-volume archives (`pack.rar` with `a.txt` vs `pack.1.rar` with
                //   `b.txt`, or same filename with different CRC32): NEVER merge.
                if !info_b.is_multivolume && !info_d.is_multivolume {
                    return Ok(false);
                }
                // - Distinct multi-volume sets whose first member filename already differs: never merge.
                if let (Some(cb), Some(cd)) = (info_b.chunks.first(), info_d.chunks.first()) {
                    if cb.filename != cd.filename {
                        return Ok(false);
                    }
                }
                // - Multi-volume where a trailing zero-hole truncated ENDARC or later chunks:
                //   accept only if byte overlap confirms exact equality or a clean zero-hole copy.
                let stats = compare_file_overlap(base_path, dup_path, cancel)?;
                Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair())
            } else {
                // Header-locked `-hp` archive (wrong or missing password): accept exact byte
                // identity or a clean zero-hole copy (distinct `-hp` archives use distinct salts/IVs).
                let stats = compare_file_overlap(base_path, dup_path, cancel)?;
                Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair())
            }
        }
        (Ok((info_b, _)), Err(_)) => {
            let is_mv = base_is_named_multivol
                || info_b.is_multivolume
                || is_obfuscated_multivolume(&info_b);
            is_damaged_duplicate_of_intact(
                base_path,
                dup_path,
                is_mv,
                dup_has_own_companions,
                cancel,
            )
        }
        (Err(_), Ok((info_d, _))) => {
            let is_mv = base_is_named_multivol
                || info_d.is_multivolume
                || is_obfuscated_multivolume(&info_d);
            is_damaged_duplicate_of_intact(
                dup_path,
                base_path,
                is_mv,
                dup_has_own_companions,
                cancel,
            )
        }
        (Err(_), Err(_)) => {
            let stats = match compare_file_overlap(base_path, dup_path, cancel) {
                Ok(s) => s,
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(_) => return Ok(false),
            };
            Ok(stats.exact_equal || stats.is_clean_zero_hole_or_truncated_pair())
        }
    }
}

/// One logical volume slot in a discovered RAR set, together with any dedup-suffixed alternate
/// copies and damaged/zero-seg0 sibling files belonging to that slot.
#[derive(Debug, Clone)]
struct RarVolumeSlot {
    /// Ordered candidate volume paths with valid RAR magic (`candidates[0]` is primary).
    candidates: Vec<PathBuf>,
    /// Duplicate or damaged sibling files for this slot lacking valid RAR magic (e.g. zeroed
    /// seg0), kept so successful extraction records them in `ExtractReport::source_volumes`.
    damaged_siblings: Vec<PathBuf>,
}

/// Ordered RAR volume slots plus attached duplicate/damaged sibling files for one archive set.
#[derive(Debug, Clone)]
pub(in super::super) struct DiscoveredRarSet {
    slots: Vec<RarVolumeSlot>,
}

impl DiscoveredRarSet {
    fn single(path: PathBuf) -> Self {
        Self {
            slots: vec![RarVolumeSlot {
                candidates: vec![path],
                damaged_siblings: Vec::new(),
            }],
        }
    }

    pub(super) fn primary_volumes(&self) -> Vec<PathBuf> {
        self.slots
            .iter()
            .filter_map(|s| s.candidates.first().cloned())
            .collect()
    }

    /// All primary, alternate, and damaged-sibling paths belonging to this RAR set
    /// (primary volumes first, then alternates and damaged siblings, deduplicated).
    pub(super) fn all_source_volumes(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for slot in &self.slots {
            if let Some(first) = slot.candidates.first() {
                if seen.insert(first.clone()) {
                    out.push(first.clone());
                }
            }
        }
        for slot in &self.slots {
            for alt in slot.candidates.iter().skip(1) {
                if seen.insert(alt.clone()) {
                    out.push(alt.clone());
                }
            }
            for dmg in &slot.damaged_siblings {
                if seen.insert(dmg.clone()) {
                    out.push(dmg.clone());
                }
            }
        }
        out
    }

    pub(super) fn has_alternates(&self) -> bool {
        self.slots.iter().any(|s| s.candidates.len() > 1)
    }

    pub(super) fn first_slot_has_alternates(&self) -> bool {
        self.slots.first().is_some_and(|s| s.candidates.len() > 1)
    }

    /// Filter each slot to byte-distinct candidates so identical duplicates do not waste retries.
    pub(super) fn distinct_slot_candidates(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Vec<PathBuf>>> {
        let mut distinct_slots: Vec<Vec<PathBuf>> = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let mut kept: Vec<PathBuf> = Vec::with_capacity(slot.candidates.len());
            for cand in &slot.candidates {
                check_cancelled(cancel)?;
                let mut is_identical = false;
                for existing in &kept {
                    match compare_file_overlap(existing, cand, cancel) {
                        Ok(stats) if stats.exact_equal => {
                            is_identical = true;
                            break;
                        }
                        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                        _ => {}
                    }
                }
                if !is_identical {
                    kept.push(cand.clone());
                }
            }
            distinct_slots.push(kept);
        }
        Ok(distinct_slots)
    }
}

fn dir_has_own_legacy_companions(
    dir_files: &[PathBuf],
    fname_lower: &str,
    self_path: &Path,
) -> bool {
    let Some(parsed) = parse_rar_volume_name(fname_lower) else {
        return false;
    };
    if parsed.scheme != RarVolumeScheme::Legacy {
        return false;
    }
    let stem_lower = parsed.stem.to_ascii_lowercase();
    dir_files.iter().any(|other| {
        if other == self_path {
            return false;
        }
        let Some(ofname) = other
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
        else {
            return false;
        };
        let Some(op) = parse_rar_volume_name(&ofname) else {
            return false;
        };
        op.scheme == RarVolumeScheme::Legacy
            && op.order != parsed.order
            && op.stem.eq_ignore_ascii_case(&stem_lower)
            && matches!(
                detect_archive_format(other),
                Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
            )
    })
}

/// Attach dedup-suffixed duplicate/damaged siblings (and any damaged unsuffixed base if `slot_vol`
/// itself is a dedup-suffixed rescue) in `dir_files` to `slot`.
fn attach_duplicate_siblings_for_volume(
    slot: &mut RarVolumeSlot,
    slot_vol: &Path,
    dir_files: &[PathBuf],
    is_multivol: bool,
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
    key_cache: &mut RarKeyCache,
) -> Result<()> {
    let vol_lower = slot_vol
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let self_stripped = strip_dedup_numeric_suffix(&vol_lower);

    let mut alts: Vec<(usize, String, PathBuf)> = Vec::new();
    let mut damaged: Vec<(String, PathBuf)> = Vec::new();

    for p in dir_files {
        check_cancelled(cancel)?;
        if p == slot_vol || super::super::rar_recovery::is_rar_rev_file(p) {
            continue;
        }
        let Some(fname) = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
        else {
            continue;
        };

        // Case A: `p` is a dedup-suffixed copy of `slot_vol` (`nr.part1.1.rar` -> `nr.part1.rar`).
        if let Some((base_name, dedup_num)) = strip_dedup_numeric_suffix(&fname) {
            if base_name == vol_lower {
                let dup_has_own = dir_has_own_legacy_companions(dir_files, &fname, p);
                let is_rar = matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                );
                if is_rar {
                    if is_confirmed_rar_volume_duplicate(
                        slot_vol,
                        p,
                        is_multivol,
                        dup_has_own,
                        passwords,
                        cancel,
                        key_cache,
                    )? {
                        alts.push((dedup_num, fname, p.clone()));
                    }
                } else if is_damaged_duplicate_of_intact(
                    slot_vol,
                    p,
                    is_multivol,
                    dup_has_own,
                    cancel,
                )? {
                    damaged.push((fname, p.clone()));
                }
                continue;
            }
        }

        // Case B: `slot_vol` itself is a dedup-suffixed rescue (e.g. `bbb.1.bin` or `pack.1.rar`)
        // and `p` is its damaged unsuffixed base (`bbb.bin` or `pack.rar`) lacking RAR magic.
        if let Some((ref self_base, _)) = self_stripped {
            if fname == *self_base {
                let is_rar = matches!(
                    detect_archive_format(p),
                    Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                );
                if !is_rar
                    && is_damaged_duplicate_of_intact(slot_vol, p, is_multivol, false, cancel)?
                {
                    damaged.push((fname, p.clone()));
                }
            }
        }
    }

    alts.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, _, p) in alts {
        if !slot.candidates.contains(&p) {
            slot.candidates.push(p);
        }
    }
    damaged.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (_, p) in damaged {
        if !slot.candidates.contains(&p) && !slot.damaged_siblings.contains(&p) {
            slot.damaged_siblings.push(p);
        }
    }
    Ok(())
}

/// Discover and order RAR4/RAR5 volumes belonging to the same set, including obfuscated names.
pub fn discover_rar_volumes(first_volume: &Path, all_files: &[PathBuf]) -> Result<Vec<PathBuf>> {
    discover_rar_volumes_cancellable(first_volume, all_files, None)
}

fn discover_rar_volumes_cancellable(
    first_volume: &Path,
    all_files: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    discover_rar_volumes_with_passwords(first_volume, all_files, &[], cancel)
}

/// Discover and order RAR4/RAR5 volumes belonging to the same set, including obfuscated names
/// and `-hp` (encrypted-header) archives using `passwords` and a shared `RarKeyCache`.
pub fn discover_rar_volumes_with_passwords(
    first_volume: &Path,
    all_files: &[PathBuf],
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    let discovered = discover_rar_set_with_passwords(first_volume, all_files, passwords, cancel)?;
    Ok(discovered.primary_volumes())
}

/// Discover ordered RAR4/RAR5 volume slots together with dedup-suffixed alternate copies and
/// damaged/zero-seg0 sibling copies in the same directory.
pub(in super::super) fn discover_rar_set_with_passwords(
    first_volume: &Path,
    all_files: &[PathBuf],
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<DiscoveredRarSet> {
    check_cancelled(cancel)?;
    let first_name = first_volume
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // Volumes of one set live side by side. Callers pass a recursive job listing, so a
    // same-named set in a sibling directory (`CD1/x.r00`, `CD2/x.r00`) must not be mixed in.
    let first_dir = first_volume.parent();
    let mut dir_files: Vec<PathBuf> = Vec::new();
    let mut seen_dir_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    if first_volume.exists() && seen_dir_paths.insert(first_volume.to_path_buf()) {
        dir_files.push(first_volume.to_path_buf());
    }
    for p in all_files {
        check_cancelled(cancel)?;
        if p.parent() == first_dir && p.exists() && seen_dir_paths.insert(p.clone()) {
            dir_files.push(p.clone());
        }
    }

    let first_fmt = detect_archive_format(first_volume)
        .filter(|f| matches!(f, ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
    let mut key_cache = RarKeyCache::default();

    // Determine effective named-set identity for `first_volume`: if `first_volume` is a rescued
    // dedup-suffixed first volume (e.g. `nr.part1.1.rar` when `nr.part1.rar` has zeroed seg0 and
    // `nr.part2..4.rar` exist), adopt the unsuffixed base's `(scheme, stem, order)`.
    let first_parsed_raw = parse_rar_volume_name(&first_name);
    let mut effective_first: Option<(RarVolumeScheme, String, usize)> =
        first_parsed_raw.map(|p| (p.scheme, p.stem.to_ascii_lowercase(), p.order));

    if let Some((base_name, _)) = strip_dedup_numeric_suffix(&first_name) {
        if !dir_has_own_legacy_companions(&dir_files, &first_name, first_volume) {
            if let Some(bp) = parse_rar_volume_name(&base_name) {
                let base_stem_lower = bp.stem.to_ascii_lowercase();
                let base_valid_exists = dir_files.iter().any(|p| {
                    p != first_volume
                        && p.file_name()
                            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case(&base_name))
                        && matches!(
                            detect_archive_format(p),
                            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                        )
                });
                let has_other_set_volume = dir_files.iter().any(|p| {
                    if p == first_volume {
                        return false;
                    }
                    let Some(fn_low) = p
                        .file_name()
                        .map(|s| s.to_string_lossy().to_ascii_lowercase())
                    else {
                        return false;
                    };
                    let Some(op) = parse_rar_volume_name(&fn_low) else {
                        return false;
                    };
                    op.scheme == bp.scheme
                        && op.order != bp.order
                        && op.stem.eq_ignore_ascii_case(&base_stem_lower)
                        && matches!(
                            detect_archive_format(p),
                            Some(ArchiveFormat::Rar4 | ArchiveFormat::Rar5)
                        )
                });
                if !base_valid_exists && has_other_set_volume {
                    effective_first = Some((bp.scheme, base_stem_lower, bp.order));
                }
            }
        }
    }

    if let Some((first_scheme, first_stem_lower, first_order)) = effective_first {
        let mut primary_valid_by_order: std::collections::BTreeMap<usize, Vec<(String, PathBuf)>> =
            std::collections::BTreeMap::new();
        let mut primary_damaged_by_order: std::collections::BTreeMap<
            usize,
            Vec<(String, PathBuf)>,
        > = std::collections::BTreeMap::new();
        let mut dedup_candidates_by_order: std::collections::BTreeMap<
            usize,
            Vec<(usize, String, PathBuf, bool)>,
        > = std::collections::BTreeMap::new();

        for p in &dir_files {
            check_cancelled(cancel)?;
            if super::super::rar_recovery::is_rar_rev_file(p) {
                continue;
            }
            let fname = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let p_fmt = detect_archive_format(p)
                .filter(|f| matches!(f, ArchiveFormat::Rar4 | ArchiveFormat::Rar5));
            let is_rar_magic = p_fmt.is_some();

            if let Some(cand) = parse_rar_volume_name(&fname) {
                if cand.scheme == first_scheme && cand.stem.eq_ignore_ascii_case(&first_stem_lower)
                {
                    if is_rar_magic {
                        primary_valid_by_order
                            .entry(cand.order)
                            .or_default()
                            .push((fname, p.clone()));
                    } else {
                        primary_damaged_by_order
                            .entry(cand.order)
                            .or_default()
                            .push((fname, p.clone()));
                    }
                    continue;
                }
            }

            // Dedup-suffixed volume mapping onto this set (e.g. `nr.part1.1.rar`,
            // `nr.part2.1.rar`, `foo.1.rar`, `foo.1.r00`).
            if let Some((base_name, dedup_num)) = strip_dedup_numeric_suffix(&fname) {
                if let Some(base_cand) = parse_rar_volume_name(&base_name) {
                    if base_cand.scheme == first_scheme
                        && base_cand.stem.eq_ignore_ascii_case(&first_stem_lower)
                    {
                        dedup_candidates_by_order
                            .entry(base_cand.order)
                            .or_default()
                            .push((dedup_num, fname, p.clone(), is_rar_magic));
                        continue;
                    }
                }
            }

            if p == first_volume && is_rar_magic {
                primary_valid_by_order
                    .entry(first_order)
                    .or_default()
                    .push((fname, p.clone()));
            }
        }

        // Determine if this named set has any continuation volumes (either primary or rescued
        // dedup-suffixed); a lone legacy `.rar` with no continuations falls through to single-
        // volume / obfuscated header-based discovery.
        let has_legacy_continuation = first_scheme == RarVolumeScheme::Legacy
            && (primary_valid_by_order.keys().any(|&ord| ord >= 1)
                || dedup_candidates_by_order
                    .iter()
                    .any(|(&ord, list)| ord >= 1 && list.iter().any(|(_, _, _, is_rar)| *is_rar)));

        let is_lone_legacy_zero =
            first_scheme == RarVolumeScheme::Legacy && first_order == 0 && !has_legacy_continuation;

        if !is_lone_legacy_zero {
            let mut all_orders: std::collections::BTreeSet<usize> =
                std::collections::BTreeSet::new();
            all_orders.extend(primary_valid_by_order.keys().copied());
            all_orders.extend(dedup_candidates_by_order.keys().copied());

            let mut slots: Vec<RarVolumeSlot> = Vec::new();
            for ord in all_orders {
                let mut primaries = primary_valid_by_order.remove(&ord).unwrap_or_default();
                // Keep one primary per (order, lowercased name), preferring `first_volume` and
                // then the byte-wise smallest path for determinism.
                primaries.sort_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| (a.1 != first_volume).cmp(&(b.1 != first_volume)))
                        .then_with(|| a.1.cmp(&b.1))
                });
                primaries.dedup_by(|later, kept| later.0 == kept.0);

                let damaged_primaries = primary_damaged_by_order.remove(&ord).unwrap_or_default();
                let mut dedups = dedup_candidates_by_order.remove(&ord).unwrap_or_default();
                dedups.sort_by(|a, b| {
                    (a.2 != first_volume)
                        .cmp(&(b.2 != first_volume))
                        .then_with(|| a.0.cmp(&b.0))
                        .then_with(|| a.1.cmp(&b.1))
                        .then_with(|| a.2.cmp(&b.2))
                });

                if !primaries.is_empty() {
                    let anchor_path = primaries[0].1.clone();
                    let mut candidates: Vec<PathBuf> =
                        primaries.into_iter().map(|(_, p)| p).collect();
                    let mut damaged_siblings: Vec<PathBuf> = Vec::new();

                    for (_, dfname, dp, dup_is_rar) in dedups {
                        let dup_has_own = dir_has_own_legacy_companions(&dir_files, &dfname, &dp);
                        if dup_is_rar {
                            if is_confirmed_rar_volume_duplicate(
                                &anchor_path,
                                &dp,
                                true,
                                dup_has_own,
                                passwords,
                                cancel,
                                &mut key_cache,
                            )? && !candidates.contains(&dp)
                            {
                                candidates.push(dp);
                            }
                        } else if is_damaged_duplicate_of_intact(
                            &anchor_path,
                            &dp,
                            true,
                            dup_has_own,
                            cancel,
                        )? && !damaged_siblings.contains(&dp)
                        {
                            damaged_siblings.push(dp);
                        }
                    }

                    slots.push(RarVolumeSlot {
                        candidates,
                        damaged_siblings,
                    });
                } else {
                    // No valid-magic primary for this order (e.g. `nr.part2.rar` or `nr.part1.rar`
                    // has a leading-zero seg0 hole): check whether a valid-magic dedup-suffixed
                    // copy rescues this volume slot!
                    let mut rescued_candidates: Vec<PathBuf> = Vec::new();
                    let mut damaged_siblings: Vec<PathBuf> = Vec::new();

                    for (_, dfname, dp, dup_is_rar) in dedups {
                        if !dup_is_rar {
                            continue;
                        }
                        if let Some(exp_fmt) = first_fmt {
                            if detect_archive_format(&dp) != Some(exp_fmt) {
                                continue;
                            }
                        }
                        let dup_has_own = dir_has_own_legacy_companions(&dir_files, &dfname, &dp);
                        if dup_has_own && dp != first_volume {
                            continue;
                        }

                        // Accept if it matches a damaged primary on disk, is `first_volume`, or
                        // its RAR headers confirm it is a multi-volume (or locked `-hp`) volume.
                        let mut matches_damaged_primary = false;
                        for (_, dmg_p) in &damaged_primaries {
                            if is_damaged_duplicate_of_intact(
                                &dp,
                                dmg_p,
                                true,
                                dup_has_own,
                                cancel,
                            )? {
                                matches_damaged_primary = true;
                                if !damaged_siblings.contains(dmg_p) {
                                    damaged_siblings.push(dmg_p.clone());
                                }
                            }
                        }
                        let header_compatible = if dp == first_volume || matches_damaged_primary {
                            true
                        } else {
                            match parse_rar_volume_with_candidates(
                                &dp,
                                passwords,
                                None,
                                cancel,
                                &mut key_cache,
                            ) {
                                Ok((info, _)) => {
                                    !is_header_unlocked(&info) || is_obfuscated_multivolume(&info)
                                }
                                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                                Err(_) => false,
                            }
                        };
                        if header_compatible && !rescued_candidates.contains(&dp) {
                            rescued_candidates.push(dp);
                        }
                    }

                    if !rescued_candidates.is_empty() {
                        // Also attach any remaining damaged primaries that matched any rescued copy.
                        let anchor = rescued_candidates[0].clone();
                        for (_, dmg_p) in damaged_primaries {
                            if !damaged_siblings.contains(&dmg_p)
                                && is_damaged_duplicate_of_intact(
                                    &anchor, &dmg_p, true, false, cancel,
                                )?
                            {
                                damaged_siblings.push(dmg_p);
                            }
                        }
                        slots.push(RarVolumeSlot {
                            candidates: rescued_candidates,
                            damaged_siblings,
                        });
                    }
                }
            }

            if slots.is_empty() {
                return Ok(DiscoveredRarSet::single(first_volume.to_path_buf()));
            }
            return Ok(DiscoveredRarSet { slots });
        }
    }

    if !first_volume.exists() {
        return Ok(DiscoveredRarSet::single(first_volume.to_path_buf()));
    }

    let (first_info, unlocked_pw) = match parse_rar_volume_with_candidates(
        first_volume,
        passwords,
        None,
        cancel,
        &mut key_cache,
    ) {
        Ok(res) => res,
        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
        Err(_) => {
            let mut slot = RarVolumeSlot {
                candidates: vec![first_volume.to_path_buf()],
                damaged_siblings: Vec::new(),
            };
            attach_duplicate_siblings_for_volume(
                &mut slot,
                first_volume,
                &dir_files,
                false,
                passwords,
                cancel,
                &mut key_cache,
            )?;
            return Ok(DiscoveredRarSet { slots: vec![slot] });
        }
    };

    // If headers remain locked or this is a standalone single-volume archive, return it alone
    // (with any confirmed byte-identical or zero-hole duplicate siblings attached to its slot).
    if !is_header_unlocked(&first_info) || !is_obfuscated_multivolume(&first_info) {
        let mut slot = RarVolumeSlot {
            candidates: vec![first_volume.to_path_buf()],
            damaged_siblings: Vec::new(),
        };
        attach_duplicate_siblings_for_volume(
            &mut slot,
            first_volume,
            &dir_files,
            first_info.is_multivolume,
            passwords,
            cancel,
            &mut key_cache,
        )?;
        return Ok(DiscoveredRarSet { slots: vec![slot] });
    }

    let expected_fmt = if first_info.is_rar5 {
        ArchiveFormat::Rar5
    } else {
        ArchiveFormat::Rar4
    };
    let first_is_rar5 = first_info.is_rar5;
    let first_header_encrypted = first_info.header_encrypted;
    let mut entries: Vec<ObfuscatedRarVolume> = Vec::new();
    let mut seen_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    seen_paths.insert(first_volume.to_path_buf());
    entries.push(ObfuscatedRarVolume::new(
        first_volume.to_path_buf(),
        first_name,
        first_info,
        unlocked_pw.clone(),
    ));

    let legacy_cont_stems: std::collections::HashSet<String> = dir_files
        .iter()
        .filter_map(|p| {
            let fname = p.file_name()?.to_string_lossy().to_ascii_lowercase();
            let parsed = parse_rar_volume_name(&fname)?;
            (parsed.scheme == RarVolumeScheme::Legacy && parsed.order >= 1)
                .then(|| parsed.stem.to_ascii_lowercase())
        })
        .collect();

    let mut dir_valid_by_lower: std::collections::HashMap<String, PathBuf> =
        std::collections::HashMap::new();
    for p in &dir_files {
        if !super::super::rar_recovery::is_rar_rev_file(p)
            && detect_archive_format(p) == Some(expected_fmt)
        {
            if let Some(fn_low) = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
            {
                dir_valid_by_lower
                    .entry(fn_low)
                    .or_insert_with(|| p.clone());
            }
        }
    }

    for p in &dir_files {
        check_cancelled(cancel)?;
        if !seen_paths.insert(p.clone()) {
            continue;
        }
        if super::super::rar_recovery::is_rar_rev_file(p) {
            continue;
        }
        if detect_archive_format(p) != Some(expected_fmt) {
            continue;
        }
        let fname = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        // Do not feed a confirmed dedup-suffixed duplicate of another valid RAR volume in this
        // directory into obfuscated multi-volume grouping (it will be attached to its base slot).
        if let Some((base_name, _)) = strip_dedup_numeric_suffix(&fname) {
            if let Some(base_path) = dir_valid_by_lower.get(&base_name) {
                if base_path != p {
                    let dup_has_own = dir_has_own_legacy_companions(&dir_files, &fname, p);
                    if is_confirmed_rar_volume_duplicate(
                        base_path,
                        p,
                        true,
                        dup_has_own,
                        passwords,
                        cancel,
                        &mut key_cache,
                    )? {
                        continue;
                    }
                }
            }
        }

        if let Some(parsed) = parse_rar_volume_name(&fname) {
            let is_lone_legacy_rar = parsed.scheme == RarVolumeScheme::Legacy
                && parsed.order == 0
                && !legacy_cont_stems.contains(&parsed.stem.to_ascii_lowercase());
            if !is_lone_legacy_rar {
                continue;
            }
        }
        match parse_rar_volume_with_candidates(
            p,
            passwords,
            unlocked_pw.as_deref(),
            cancel,
            &mut key_cache,
        ) {
            Ok((info2, pw2)) => {
                if is_header_unlocked(&info2)
                    && info2.is_rar5 == first_is_rar5
                    && info2.header_encrypted == first_header_encrypted
                    && pw2 == unlocked_pw
                    && is_obfuscated_multivolume(&info2)
                {
                    entries.push(ObfuscatedRarVolume::new(p.clone(), fname, info2, pw2));
                }
            }
            Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
            Err(_) => {}
        }
    }

    let ordered_paths = order_obfuscated_set_for_first(
        &entries,
        first_volume,
        passwords,
        unlocked_pw.as_deref(),
        cancel,
        &mut key_cache,
    )?;

    let mut slots: Vec<RarVolumeSlot> = Vec::with_capacity(ordered_paths.len());
    for v_path in ordered_paths {
        let mut slot = RarVolumeSlot {
            candidates: vec![v_path.clone()],
            damaged_siblings: Vec::new(),
        };
        attach_duplicate_siblings_for_volume(
            &mut slot,
            &v_path,
            &dir_files,
            true,
            passwords,
            cancel,
            &mut key_cache,
        )?;
        slots.push(slot);
    }
    Ok(DiscoveredRarSet { slots })
}

/// Select one entrypoint per RAR4/RAR5 archive set, decrypting `-hp` encrypted headers of
/// obfuscated volumes using `passwords` and a shared `RarKeyCache` so multi-volume sets yield
/// only their true first volume (or one deterministic representative when headers remain locked).
///
/// Confirmed `deduplicate_job_filename` duplicate volume copies (e.g. `nr.part1.1.rar`,
/// `nr.part2.1.rar`, `foo.1.rar`, byte-identical `pack.1.rar`) are suppressed so they never spawn
/// bogus standalone/broken RAR sets, while genuinely distinct archives sharing a `.1` suffix
/// (e.g. `pack.rar` with `a.txt` and `pack.1.rar` with `b.txt`) are both preserved.
pub fn select_rar_entrypoints_with_passwords(
    rar_files: &[PathBuf],
    passwords: &[PasswordCandidate],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>> {
    check_cancelled(cancel)?;
    let mut key_cache = RarKeyCache::default();

    // Pass 1: filter valid non-.rev RAR4/RAR5 files and build directory-scoped lookup indices.
    let mut valid_rars: Vec<(&PathBuf, PathBuf, String, bool)> = Vec::new();
    let mut by_dir_lower: std::collections::HashMap<(PathBuf, String), (&PathBuf, bool)> =
        std::collections::HashMap::new();
    let mut raw_legacy_cont_stems: std::collections::HashSet<(PathBuf, String)> =
        std::collections::HashSet::new();
    let mut raw_legacy_counts: std::collections::HashMap<(PathBuf, String), usize> =
        std::collections::HashMap::new();
    let mut raw_newpart_orders: std::collections::HashMap<
        (PathBuf, String),
        std::collections::HashSet<usize>,
    > = std::collections::HashMap::new();

    for p in rar_files {
        check_cancelled(cancel)?;
        if super::super::rar_recovery::is_rar_rev_file(p) {
            continue;
        }
        let Some(fmt) = detect_archive_format(p) else {
            continue;
        };
        let is_rar5 = match fmt {
            ArchiveFormat::Rar5 => true,
            ArchiveFormat::Rar4 => false,
            _ => continue,
        };
        let fname_lower = p
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let parent = p.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
        by_dir_lower
            .entry((parent.clone(), fname_lower.clone()))
            .or_insert((p, is_rar5));
        if let Some(parsed) = parse_rar_volume_name(&fname_lower) {
            let stem_lower = parsed.stem.to_ascii_lowercase();
            match parsed.scheme {
                RarVolumeScheme::NewPart => {
                    raw_newpart_orders
                        .entry((parent.clone(), stem_lower))
                        .or_default()
                        .insert(parsed.order);
                }
                RarVolumeScheme::Legacy => {
                    if parsed.order >= 1 {
                        raw_legacy_cont_stems.insert((parent.clone(), stem_lower.clone()));
                    }
                    *raw_legacy_counts
                        .entry((parent.clone(), stem_lower))
                        .or_insert(0) += 1;
                }
            }
        }
        valid_rars.push((p, parent, fname_lower, is_rar5));
    }

    // Pass 2: suppress confirmed dedup-suffixed duplicates and alias rescued dedup-suffixed
    // volumes whose unsuffixed primary lacks valid RAR magic (e.g. zeroed seg0).
    type RescuedNamedSlotKey = (PathBuf, RarVolumeScheme, String, usize);
    type RescuedNamedCand<'a> = (usize, String, &'a PathBuf);
    let mut suppressed_dups: std::collections::HashSet<&PathBuf> = std::collections::HashSet::new();
    let mut rescued_named_best: std::collections::HashMap<
        RescuedNamedSlotKey,
        RescuedNamedCand<'_>,
    > = std::collections::HashMap::new();
    let mut rescued_named_alias: std::collections::HashMap<
        &PathBuf,
        (RarVolumeScheme, String, usize),
    > = std::collections::HashMap::new();

    for &(p, ref parent, ref fname_lower, is_rar5) in &valid_rars {
        check_cancelled(cancel)?;
        let Some((base_name, dedup_num)) = strip_dedup_numeric_suffix(fname_lower) else {
            continue;
        };

        let dup_has_own_companions = parse_rar_volume_name(fname_lower).is_some_and(|parsed| {
            if parsed.scheme != RarVolumeScheme::Legacy {
                return false;
            }
            let stem_lower = parsed.stem.to_ascii_lowercase();
            if parsed.order == 0 {
                raw_legacy_cont_stems.contains(&(parent.clone(), stem_lower))
            } else {
                raw_legacy_counts
                    .get(&(parent.clone(), stem_lower))
                    .copied()
                    .unwrap_or(0)
                    >= 2
            }
        });

        if let Some(&(base_path, base_is_rar5)) =
            by_dir_lower.get(&(parent.clone(), base_name.clone()))
        {
            if base_path == p || base_is_rar5 != is_rar5 {
                continue;
            }
            let base_is_named_multivol = parse_rar_volume_name(&base_name).is_some_and(|bp| {
                bp.scheme == RarVolumeScheme::NewPart
                    || bp.order >= 1
                    || raw_legacy_cont_stems
                        .contains(&(parent.clone(), bp.stem.to_ascii_lowercase()))
            });
            if is_confirmed_rar_volume_duplicate(
                base_path,
                p,
                base_is_named_multivol,
                dup_has_own_companions,
                passwords,
                cancel,
                &mut key_cache,
            )? {
                suppressed_dups.insert(p);
            }
            continue;
        }

        // Unsuffixed base is absent or lacks valid RAR magic (e.g. zeroed seg0 on `nr.part2.rar`
        // or `nr.part1.rar`). If `p` has no companion volumes of its own and its unsuffixed base
        // belongs to another named volume set already present in this directory, alias `p` into
        // that set so continuation copies never spawn bogus sets and rescued vol-1 becomes the
        // single entrypoint.
        if dup_has_own_companions {
            continue;
        }
        if let Some(bp) = parse_rar_volume_name(&base_name) {
            let base_stem_lower = bp.stem.to_ascii_lowercase();
            let belongs_to_existing_set = match bp.scheme {
                RarVolumeScheme::NewPart => raw_newpart_orders
                    .get(&(parent.clone(), base_stem_lower.clone()))
                    .is_some_and(|orders| orders.iter().any(|&o| o != bp.order)),
                RarVolumeScheme::Legacy => {
                    if bp.order == 0 {
                        raw_legacy_cont_stems.contains(&(parent.clone(), base_stem_lower.clone()))
                    } else {
                        by_dir_lower
                            .contains_key(&(parent.clone(), format!("{base_stem_lower}.rar")))
                            || raw_legacy_cont_stems
                                .contains(&(parent.clone(), base_stem_lower.clone()))
                    }
                }
            };
            if !belongs_to_existing_set {
                continue;
            }
            let header_consistent = match parse_rar_volume_with_candidates(
                p,
                passwords,
                None,
                cancel,
                &mut key_cache,
            ) {
                Ok((info, _)) => !is_header_unlocked(&info) || is_obfuscated_multivolume(&info),
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(_) => false,
            };
            if header_consistent {
                let slot_key = (parent.clone(), bp.scheme, base_stem_lower, bp.order);
                let cand_rank = (dedup_num, fname_lower.clone(), p);
                match rescued_named_best.get(&slot_key) {
                    Some((prev_num, prev_name, prev_p))
                        if (prev_num, prev_name, prev_p)
                            <= (&cand_rank.0, &cand_rank.1, &cand_rank.2) =>
                    {
                        suppressed_dups.insert(p);
                    }
                    Some((_, _, prev_p)) => {
                        suppressed_dups.insert(*prev_p);
                        rescued_named_best.insert(slot_key, cand_rank);
                    }
                    None => {
                        rescued_named_best.insert(slot_key, cand_rank);
                    }
                }
            }
        }
    }

    for ((_, scheme, stem_lower, order), (_, _, p)) in rescued_named_best {
        rescued_named_alias.insert(p, (scheme, stem_lower, order));
    }

    let mut legacy_zero_stems: std::collections::HashSet<(PathBuf, String)> =
        std::collections::HashSet::new();
    let mut legacy_cont_stems: std::collections::HashSet<(PathBuf, String)> =
        std::collections::HashSet::new();
    let mut named_entries: Vec<(&PathBuf, PathBuf, bool, RarVolumeScheme, String, usize)> =
        Vec::new();
    let mut obf_group_order: Vec<(PathBuf, bool)> = Vec::new();
    let mut obf_groups: std::collections::HashMap<(PathBuf, bool), Vec<(&PathBuf, String)>> =
        std::collections::HashMap::new();
    let mut seen_obf_paths: std::collections::HashSet<&PathBuf> = std::collections::HashSet::new();

    for (p, parent, fname_lower, is_rar5) in valid_rars {
        if suppressed_dups.contains(p) {
            continue;
        }
        let effective = rescued_named_alias.get(p).cloned().or_else(|| {
            parse_rar_volume_name(&fname_lower).map(|parsed| {
                (
                    parsed.scheme,
                    parsed.stem.to_ascii_lowercase(),
                    parsed.order,
                )
            })
        });
        if let Some((scheme, stem_lower, order)) = effective {
            if scheme == RarVolumeScheme::Legacy {
                if order == 0 {
                    legacy_zero_stems.insert((parent.clone(), stem_lower.clone()));
                } else {
                    legacy_cont_stems.insert((parent.clone(), stem_lower.clone()));
                }
            }
            named_entries.push((p, parent, is_rar5, scheme, stem_lower, order));
        } else if seen_obf_paths.insert(p) {
            let key = (parent, is_rar5);
            if !obf_groups.contains_key(&key) {
                obf_group_order.push(key.clone());
            }
            obf_groups.entry(key).or_default().push((p, fname_lower));
        }
    }

    let mut selected: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    // Keep a representative even if an NZB omits the first volume entirely.
    // The extractor must inspect the first available header rather than silently
    // publishing continuation volumes as ordinary files.
    let mut named_first = std::collections::HashSet::new();
    let mut lowest = std::collections::HashMap::new();
    for (p, parent, is_rar5, scheme, stem_lower, order) in named_entries {
        let key = (parent.clone(), scheme, stem_lower.clone());
        check_cancelled(cancel)?;
        let is_first = match scheme {
            RarVolumeScheme::NewPart => order == 1,
            RarVolumeScheme::Legacy if order == 0 => {
                // Obfuscated multi-volume sets are frequently posted as `<rand1>.rar`,
                // `<rand2>.rar`, `<rand3>.rar` (distinct stems, no `.rNN` siblings). When
                // multiple RAR files exist and headers confirm multi-volume, route them through
                // obfuscated header-based grouping so only the true first volume is an entrypoint.
                let is_lone_legacy = rar_files.len() > 1
                    && !legacy_cont_stems.contains(&(parent.clone(), stem_lower));
                if is_lone_legacy {
                    match parse_rar_volume_with_candidates(
                        p,
                        passwords,
                        None,
                        cancel,
                        &mut key_cache,
                    ) {
                        Ok((info, _))
                            if is_header_unlocked(&info) && is_obfuscated_multivolume(&info) =>
                        {
                            if seen_obf_paths.insert(p) {
                                let key = (parent, is_rar5);
                                if !obf_groups.contains_key(&key) {
                                    obf_group_order.push(key.clone());
                                }
                                let fname_lower = p
                                    .file_name()
                                    .map(|s| s.to_string_lossy().to_ascii_lowercase())
                                    .unwrap_or_default();
                                obf_groups.entry(key).or_default().push((p, fname_lower));
                            }
                            false
                        }
                        Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                        _ => true,
                    }
                } else {
                    true
                }
            }
            RarVolumeScheme::Legacy if order == 1 => {
                match parse_rar_volume_with_candidates(p, passwords, None, cancel, &mut key_cache) {
                    Ok((info, _)) => {
                        if is_header_unlocked(&info) {
                            info.is_first_volume
                                || (!info.is_multivolume && !info.chunks.is_empty())
                        } else if !info.is_rar5 {
                            info.is_first_volume
                        } else {
                            !legacy_zero_stems.contains(&(parent, stem_lower))
                        }
                    }
                    Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                    Err(_) => false,
                }
            }
            RarVolumeScheme::Legacy => false,
        };
        if is_first {
            named_first.insert(key);
            selected.insert(p.clone());
        } else if order > 0 {
            let candidate = lowest.entry(key).or_insert((order, p));
            *candidate = (*candidate).min((order, p));
        }
    }
    for (key, (_, path)) in lowest {
        if !named_first.contains(&key) {
            selected.insert(path.clone());
        }
    }

    for key in obf_group_order {
        let Some(files) = obf_groups.remove(&key) else {
            continue;
        };
        for p in select_obfuscated_group_entrypoints(files, passwords, cancel, &mut key_cache)? {
            selected.insert(p);
        }
    }

    let mut out = Vec::with_capacity(selected.len());
    for p in rar_files {
        if selected.remove(p) {
            out.push(p.clone());
        }
    }
    Ok(out)
}
