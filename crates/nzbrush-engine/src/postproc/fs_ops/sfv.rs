use nzbrush_core::error::{NzbError, Result};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub(in crate::postproc) fn find_sfv_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_file() {
            let lower = p
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if lower.ends_with(".sfv") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

const CP1252_80_9F: [char; 32] = [
    '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}', '\u{017D}', '\u{FFFD}',
    '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
];

pub(in crate::postproc) fn split_sfv_lines(raw: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'\n' => {
                lines.push(&raw[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                lines.push(&raw[start..i]);
                if i + 1 < raw.len() && raw[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            }
            _ => {
                i += 1;
            }
        }
    }
    if start < raw.len() {
        lines.push(&raw[start..]);
    }
    lines
}

pub(in crate::postproc) fn decode_cp1252(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let ch = match b {
            0x80..=0x9F => CP1252_80_9F[(b - 0x80) as usize],
            _ => char::from(b),
        };
        out.push(ch);
    }
    out
}

pub(in crate::postproc) fn has_unsafe_sfv_path(fname_norm: &str) -> bool {
    use std::path::Component;

    let bytes = fname_norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    Path::new(fname_norm).components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn is_sfv_auxiliary_file(
    name: &str,
    path: &Path,
    has_non_aux_data_file: bool,
    quick_check_ext_ignore: &[String],
) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".sfv")
        || nzbrush_core::par2::is_par2_filename(&lower)
        || nzbrush_core::rar_recovery::is_rar_rev_file(path)
        || (has_non_aux_data_file
            && nzbrush_core::par2::is_quick_check_ignored_file(name, quick_check_ext_ignore))
}

fn is_dedup_sibling_name(cand_name: &str, target_leaf: &str) -> bool {
    let cand_key = super::dedup_base_key(cand_name);
    let target_key = super::dedup_base_key(target_leaf);
    let target_lower = target_leaf.to_lowercase();
    let cand_lower = cand_name.to_lowercase();
    cand_key == target_key || cand_key == target_lower || cand_lower == target_key
}

fn crc32_file_cached(
    path: &Path,
    crc_cache: &mut HashMap<PathBuf, u32>,
    buf: &mut [u8],
) -> Result<u32> {
    use std::io::Read;

    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(&cached) = crc_cache.get(&key) {
        return Ok(cached);
    }
    let mut f = std::fs::File::open(path)?;
    let _progress =
        nzbrush_core::logging::work_progress::track("verify", f.metadata().ok().map(|m| m.len()));
    let mut hasher = crc32fast::Hasher::new();
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        nzbrush_core::logging::work_progress::advance(n as u64);
    }
    let crc = hasher.finalize();
    crc_cache.insert(key, crc);
    Ok(crc)
}

#[derive(Debug, Default)]
pub(in crate::postproc) struct SfvVerifyReport {
    pub(in crate::postproc) verified_count: usize,
    /// Maps lowercase canonical target leaf filename (e.g. `"x.bin"`, `"nr.part2.rar"`)
    /// to the intact on-disk dedup sibling path (e.g. `work_dir/x.1.bin`, `work_dir/nr.part2.1.rar`)
    /// that satisfied that SFV entry's exact CRC32.
    pub(in crate::postproc) verified_sibling_matches: HashMap<String, PathBuf>,
}

struct ParsedSfvEntry {
    sfv_idx: usize,
    fname: String,
    fname_norm: String,
    expected: u32,
}

pub(in crate::postproc) fn sfv_entry_subdir_lower(fname_norm: &str) -> Option<String> {
    let mut s = fname_norm;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let (parent, _leaf) = s.rsplit_once('/')?;
    let parent = parent.trim_end_matches('/');
    if parent.is_empty() {
        None
    } else {
        Some(parent.to_lowercase())
    }
}

fn entry_subdir_exists_on_disk(dir: &Path, fname_norm: &str) -> bool {
    fname_norm.contains('/')
        && dir
            .join(fname_norm)
            .parent()
            .is_some_and(|p| p.is_dir() && !super::paths_refer_to_same_dir(p, dir))
}

type SfvLeafCrcKey = (String, u32);
type VerifiedSubpathEntry = (usize, String, PathBuf);

#[derive(Default)]
struct FlatSubpathSfvIndex {
    /// Maps `(entry_leaf_lower, expected_crc)` to `(sfv_idx, verified_path)` whenever a flat
    /// SFV entry (`subdir_lower.is_none()`) succeeds.
    flat_verified_targets: HashMap<SfvLeafCrcKey, (usize, PathBuf)>,
    /// Maps `(entry_leaf_lower, expected_crc)` to `(sfv_idx, subdir_lower, verified_path)` entries
    /// whenever a flattened subpath SFV entry (`subdir_lower == Some(sub)` and subdir absent
    /// on disk) succeeds.
    subpath_verified_targets: HashMap<SfvLeafCrcKey, Vec<VerifiedSubpathEntry>>,
}

impl FlatSubpathSfvIndex {
    fn record(
        &mut self,
        dir: &Path,
        entry: &ParsedSfvEntry,
        entry_leaf_lower: &str,
        matched_path: &Path,
    ) {
        let key = (entry_leaf_lower.to_string(), entry.expected);
        match sfv_entry_subdir_lower(&entry.fname_norm) {
            None => {
                self.flat_verified_targets
                    .entry(key)
                    .or_insert_with(|| (entry.sfv_idx, matched_path.to_path_buf()));
            }
            Some(sub) if !entry_subdir_exists_on_disk(dir, &entry.fname_norm) => {
                let entries = self.subpath_verified_targets.entry(key).or_default();
                if !entries.iter().any(|(_, existing_sub, existing_path)| {
                    existing_sub == &sub
                        && (existing_path == matched_path
                            || super::paths_refer_to_same_file(existing_path, matched_path))
                }) {
                    entries.push((entry.sfv_idx, sub, matched_path.to_path_buf()));
                }
            }
            Some(_) => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_reuse(
        &mut self,
        dir: &Path,
        entry: &ParsedSfvEntry,
        entry_leaf: &str,
        entry_leaf_lower: &str,
        dir_files: &[(String, PathBuf)],
        claimed_paths: &HashSet<PathBuf>,
        incomplete_job_paths: &HashSet<PathBuf>,
        has_non_aux_data_file: bool,
        quick_check_ext_ignore: &[String],
        verified_sibling_matches: &mut HashMap<String, PathBuf>,
    ) -> bool {
        if entry.fname_norm.is_empty() || entry.fname_norm.ends_with('/') {
            return false;
        }
        // Never short-circuit when an unclaimed, non-incomplete physical candidate for this leaf
        // (or its dedup sibling) still sits on disk waiting to be verified.
        let has_unclaimed_disk_candidate = dir_files.iter().any(|(cand_name, cand_path)| {
            !super::path_matches_path_set(claimed_paths, cand_path)
                && !super::path_matches_path_set(incomplete_job_paths, cand_path)
                && !is_sfv_auxiliary_file(
                    cand_name,
                    cand_path,
                    has_non_aux_data_file,
                    quick_check_ext_ignore,
                )
                && (cand_name.to_lowercase() == entry_leaf_lower
                    || is_dedup_sibling_name(cand_name, entry_leaf))
        });
        if has_unclaimed_disk_candidate {
            return false;
        }

        let key = (entry_leaf_lower.to_string(), entry.expected);
        match sfv_entry_subdir_lower(&entry.fname_norm) {
            None => {
                // Case A: flat entry in a separate per-folder SFV (e.g. `cd1.sfv` listing `x.bin`)
                // reusing a flattened subpath target verified earlier in a parent SFV (`release.sfv`
                // listing `CD1\x.bin`). Never allow one physical file to satisfy two entries from
                // the same SFV or two distinct flat entries.
                let already_has_flat = self.flat_verified_targets.contains_key(&key);
                if already_has_flat {
                    return false;
                }
                let Some(sub_entries) = self.subpath_verified_targets.get(&key) else {
                    return false;
                };
                let is_used_by_any_flat = |cand: &Path| {
                    self.flat_verified_targets
                        .values()
                        .any(|(_, fp)| fp == cand || super::paths_refer_to_same_file(fp, cand))
                };
                let eligible: Vec<&PathBuf> = sub_entries
                    .iter()
                    .filter(|(rec_sfv_idx, _, p)| {
                        *rec_sfv_idx != entry.sfv_idx && !is_used_by_any_flat(p)
                    })
                    .map(|(_, _, p)| p)
                    .collect();
                let Some(&existing_path) = eligible
                    .iter()
                    .find(|p| {
                        p.file_name()
                            .is_some_and(|n| n.to_string_lossy().to_lowercase() == entry_leaf_lower)
                    })
                    .or_else(|| eligible.first())
                else {
                    return false;
                };
                let existing_path = existing_path.clone();
                self.flat_verified_targets
                    .insert(key, (entry.sfv_idx, existing_path.clone()));
                let existing_leaf = existing_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let existing_leaf_lower = existing_leaf.to_lowercase();
                if existing_leaf_lower != entry_leaf_lower
                    && is_dedup_sibling_name(&existing_leaf, entry_leaf)
                    && !super::path_matches_path_set(incomplete_job_paths, &existing_path)
                {
                    verified_sibling_matches
                        .entry(entry_leaf_lower.to_string())
                        .or_insert(existing_path);
                }
                true
            }
            Some(sub) if !entry_subdir_exists_on_disk(dir, &entry.fname_norm) => {
                // Case B: flattened subpath entry in a separate parent SFV (e.g. `CD1\x.bin`)
                // reusing a flat target verified earlier in a per-folder SFV (`x.bin`), as long as
                // it came from a different SFV and is not attached to any other subdir.
                let Some((rec_sfv_idx, flat_path)) = self.flat_verified_targets.get(&key).cloned()
                else {
                    return false;
                };
                if rec_sfv_idx == entry.sfv_idx {
                    return false;
                }
                let attached_to_other_or_same_sfv =
                    self.subpath_verified_targets.get(&key).is_some_and(|list| {
                        list.iter().any(|(other_sfv_idx, other_sub, other_path)| {
                            (other_sub != &sub || *other_sfv_idx == entry.sfv_idx)
                                && (other_path == &flat_path
                                    || super::paths_refer_to_same_file(other_path, &flat_path))
                        })
                    });
                if attached_to_other_or_same_sfv {
                    return false;
                }
                let list = self.subpath_verified_targets.entry(key).or_default();
                if !list.iter().any(|(_, other_sub, other_path)| {
                    other_sub == &sub
                        && (other_path == &flat_path
                            || super::paths_refer_to_same_file(other_path, &flat_path))
                }) {
                    list.push((entry.sfv_idx, sub, flat_path));
                }
                true
            }
            Some(_) => false,
        }
    }
}

pub(in crate::postproc) fn select_best_case_insensitive_match(
    candidates: &[PathBuf],
    expected_crc: u32,
    incomplete_job_paths: &HashSet<PathBuf>,
    crc_cache: &mut HashMap<PathBuf, u32>,
    buf: &mut [u8],
) -> Result<Option<PathBuf>> {
    if candidates.is_empty() {
        return Ok(None);
    }
    if candidates.len() == 1 {
        return Ok(Some(candidates[0].clone()));
    }
    for cand in candidates {
        if super::path_matches_path_set(incomplete_job_paths, cand) {
            continue;
        }
        if crc32_file_cached(cand, crc_cache, buf)? == expected_crc {
            return Ok(Some(cand.clone()));
        }
    }
    for cand in candidates {
        if crc32_file_cached(cand, crc_cache, buf)? == expected_crc {
            return Ok(Some(cand.clone()));
        }
    }
    Ok(Some(candidates[0].clone()))
}

#[allow(clippy::too_many_arguments)]
fn resolve_sfv_entry_by_name(
    dir: &Path,
    entry: &ParsedSfvEntry,
    dir_files: &[(String, PathBuf)],
    lower_index: &HashMap<String, Vec<PathBuf>>,
    claimed_paths: &HashSet<PathBuf>,
    incomplete_job_paths: &HashSet<PathBuf>,
    has_non_aux_data_file: bool,
    quick_check_ext_ignore: &[String],
    crc_cache: &mut HashMap<PathBuf, u32>,
    buf: &mut [u8],
) -> Result<Option<PathBuf>> {
    if entry.fname_norm.is_empty() || entry.fname_norm.ends_with('/') {
        return Err(NzbError::Integrity(format!(
            "SFV target missing: {}",
            entry.fname
        )));
    }

    // 1. Exact relative path inside `dir` (only if not already claimed).
    let exact = dir.join(&entry.fname_norm);
    if exact.is_dir() {
        return Err(NzbError::Integrity(format!(
            "SFV target missing: {}",
            entry.fname
        )));
    }
    if exact.is_file() && !super::path_matches_path_set(claimed_paths, &exact) {
        return Ok(Some(exact));
    }

    let Some(leaf_os) = Path::new(&entry.fname_norm).file_name() else {
        return Err(NzbError::Integrity(format!(
            "SFV target missing: {}",
            entry.fname
        )));
    };
    let leaf = leaf_os.to_string_lossy();
    let leaf_lower = leaf.to_lowercase();

    // 2. When the SFV entry includes a subdirectory, check case-insensitively inside that
    //    subdirectory (if present) and then fall back to flattened basename/dedup-sibling
    //    candidates in `dir` using CRC-guided selection over unclaimed files.
    if entry.fname_norm.contains('/') {
        if let Some(parent) = exact.parent() {
            if parent.is_dir() && !super::paths_refer_to_same_dir(parent, dir) {
                let mut sub_matches: Vec<PathBuf> = Vec::new();
                for dent in std::fs::read_dir(parent)? {
                    let dent = dent?;
                    let p = dent.path();
                    if p.is_file()
                        && !super::path_matches_path_set(claimed_paths, &p)
                        && dent.file_name().to_string_lossy().to_lowercase() == leaf_lower
                    {
                        sub_matches.push(p);
                    }
                }
                sub_matches.sort();
                if let Some(found) = select_best_case_insensitive_match(
                    &sub_matches,
                    entry.expected,
                    incomplete_job_paths,
                    crc_cache,
                    buf,
                )? {
                    return Ok(Some(found));
                }
            }
        }

        let mut flat_candidates: Vec<(&str, &PathBuf)> = dir_files
            .iter()
            .filter(|(cand_name, cand_path)| {
                (cand_name.to_lowercase() == leaf_lower || is_dedup_sibling_name(cand_name, &leaf))
                    && !is_sfv_auxiliary_file(
                        cand_name,
                        cand_path,
                        has_non_aux_data_file,
                        quick_check_ext_ignore,
                    )
            })
            .map(|(name, path)| (name.as_str(), path))
            .collect();
        // Prefer exact-leaf matches before dedup siblings when breaking ties with identical CRCs.
        flat_candidates.sort_by_key(|(cand_name, _)| cand_name.to_lowercase() != leaf_lower);

        // 2a. Prefer an unclaimed, non-incomplete candidate matching the expected CRC32.
        for (_, cand_path) in &flat_candidates {
            if super::path_matches_path_set(claimed_paths, cand_path)
                || super::path_matches_path_set(incomplete_job_paths, cand_path)
            {
                continue;
            }
            if crc32_file_cached(cand_path, crc_cache, buf)? == entry.expected {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2b. Else if any unclaimed incomplete candidate matches the expected CRC32, return it
        //     for Pass 1 handling.
        for (_, cand_path) in &flat_candidates {
            if super::path_matches_path_set(claimed_paths, cand_path)
                || !super::path_matches_path_set(incomplete_job_paths, cand_path)
            {
                continue;
            }
            if crc32_file_cached(cand_path, crc_cache, buf)? == entry.expected {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2c. Else prefer an unclaimed exact-leaf match (case-insensitive) so Pass 1 reports
        //     CRC mismatch or runs incomplete-sibling recovery.
        for (cand_name, cand_path) in &flat_candidates {
            if super::path_matches_path_set(claimed_paths, cand_path) {
                continue;
            }
            if cand_name.to_lowercase() == leaf_lower {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2d. Else return the first unclaimed candidate so Pass 1 fails with `SFV CRC mismatch`
        //     when a flattened sibling (e.g. `x.1.bin`) has wrong bytes.
        for (_, cand_path) in &flat_candidates {
            if !super::path_matches_path_set(claimed_paths, cand_path) {
                return Ok(Some((*cand_path).clone()));
            }
        }
        // 2e. All flattened candidates were already claimed (or none exist); let Pass 2 handle
        //     obfuscated CRC fallback or fail cleanly with `SFV target missing`.
        return Ok(None);
    }

    // 3. Case-insensitive lookup in `dir` over unclaimed candidates.
    if let Some(matches) = lower_index.get(&leaf_lower) {
        let unclaimed: Vec<PathBuf> = matches
            .iter()
            .filter(|p| !super::path_matches_path_set(claimed_paths, p))
            .cloned()
            .collect();
        if !unclaimed.is_empty() {
            return select_best_case_insensitive_match(
                &unclaimed,
                entry.expected,
                incomplete_job_paths,
                crc_cache,
                buf,
            );
        }
    }

    Ok(None)
}

/// Verify files listed in `.sfv` files.
pub(in crate::postproc) fn verify_sfv_files(
    dir: &Path,
    sfv_paths: &[PathBuf],
    quick_check_ext_ignore: &[String],
    has_non_aux_data_file: bool,
    incomplete_job_paths: &HashSet<PathBuf>,
) -> Result<SfvVerifyReport> {
    let mut dir_files: Vec<(String, PathBuf)> = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("__nzbrush_")
                || name.starts_with("._nzbrush_")
                || name.starts_with("_UNPACK_")
                || name.starts_with("_PUBLISH_")
            {
                continue;
            }
            dir_files.push((name, path));
        }
    }
    dir_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut lower_index: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (name, path) in &dir_files {
        lower_index
            .entry(name.to_lowercase())
            .or_default()
            .push(path.clone());
    }

    // Parse all SFV entries up front so Pass 1 claims all name-matched targets before Pass 2
    // performs unclaimed CRC fallback. Validate EVERY line's path safety and hex CRC across all
    // SFV files while deduplicating identical `(normalized_path_lower, expected_crc)` entries.
    let mut entries: Vec<ParsedSfvEntry> = Vec::new();
    let mut seen_entries: HashSet<(String, u32)> = HashSet::new();
    for (sfv_idx, sfv) in sfv_paths.iter().enumerate() {
        let raw = std::fs::read(sfv)?;
        for raw_line in split_sfv_lines(&raw) {
            if raw_line.contains(&0) {
                continue;
            }
            let raw_line = raw_line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw_line);
            let decoded = match std::str::from_utf8(raw_line) {
                Ok(s) => Cow::Borrowed(s),
                Err(_) => Cow::Owned(decode_cp1252(raw_line)),
            };
            let trimmed = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded).trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            let Some((fname_raw, hex_crc)) = trimmed.rsplit_once(|c: char| c.is_whitespace())
            else {
                continue;
            };
            let fname = fname_raw.trim();
            let fname_norm = fname.replace('\\', "/");
            if nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&fname_norm))
                || (has_non_aux_data_file
                    && (nzbrush_core::par2::is_par2_filename(&fname_norm)
                        || nzbrush_core::par2::is_quick_check_ignored_file(
                            &fname_norm,
                            quick_check_ext_ignore,
                        )))
            {
                continue;
            }
            if has_unsafe_sfv_path(&fname_norm) {
                return Err(NzbError::Integrity(format!(
                    "Invalid SFV target path: {fname}"
                )));
            }
            let expected = u32::from_str_radix(hex_crc.trim(), 16)
                .map_err(|_| NzbError::Integrity(format!("Invalid SFV CRC line: {trimmed}")))?;
            let mut dedup_name = fname_norm.as_str();
            while let Some(rest) = dedup_name.strip_prefix("./") {
                dedup_name = rest;
            }
            if seen_entries.insert((dedup_name.to_lowercase(), expected)) {
                entries.push(ParsedSfvEntry {
                    sfv_idx,
                    fname: fname.to_string(),
                    fname_norm,
                    expected,
                });
            }
        }
    }

    let all_expected_crcs: HashSet<u32> = entries.iter().map(|e| e.expected).collect();
    let mut crc_cache: HashMap<PathBuf, u32> = HashMap::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut claimed_paths: HashSet<PathBuf> = HashSet::new();
    let mut verified_sibling_matches: HashMap<String, PathBuf> = HashMap::new();
    let mut flat_subpath_index = FlatSubpathSfvIndex::default();
    let mut verified = 0usize;
    let mut unmatched: Vec<ParsedSfvEntry> = Vec::new();

    // Pass 1: Name-matched entries (exact path, flattened basename, or case-insensitive match).
    for entry in entries {
        let entry_leaf = Path::new(&entry.fname_norm)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| entry.fname_norm.clone());
        let entry_leaf_lower = entry_leaf.to_lowercase();

        if flat_subpath_index.try_reuse(
            dir,
            &entry,
            &entry_leaf,
            &entry_leaf_lower,
            &dir_files,
            &claimed_paths,
            incomplete_job_paths,
            has_non_aux_data_file,
            quick_check_ext_ignore,
            &mut verified_sibling_matches,
        ) {
            verified += 1;
            continue;
        }

        if let Some(resolved) = resolve_sfv_entry_by_name(
            dir,
            &entry,
            &dir_files,
            &lower_index,
            &claimed_paths,
            incomplete_job_paths,
            has_non_aux_data_file,
            quick_check_ext_ignore,
            &mut crc_cache,
            &mut buf,
        )? {
            let actual = crc32_file_cached(&resolved, &mut crc_cache, &mut buf)?;
            let resolved_incomplete = super::path_matches_path_set(incomplete_job_paths, &resolved);
            let resolved_leaf = resolved
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let resolved_leaf_lower = resolved_leaf.to_lowercase();

            if actual == entry.expected && !resolved_incomplete {
                // Case 1: Pass 1 match directly resolved an intact target or dedup sibling
                // (e.g. `sub\nr.part2.rar` matched intact `nr.part2.1.rar`).
                flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &resolved);
                if resolved_leaf_lower != entry_leaf_lower
                    && is_dedup_sibling_name(&resolved_leaf, &entry_leaf)
                {
                    verified_sibling_matches.insert(entry_leaf_lower, resolved.clone());
                }
                super::insert_normalized_path(&mut claimed_paths, resolved);
                verified += 1;
            } else if resolved_incomplete || all_expected_crcs.contains(&actual) {
                // Case 2: Incomplete primary on disk OR multi-disc flattened sibling where the
                // complete primary belongs to another SFV entry (`all_expected_crcs.contains(&actual)`)
                // while an unclaimed dedup sibling (`track01.1.mp3`) satisfies this entry's CRC32.
                let mut sibling_found: Option<PathBuf> = None;
                if resolved
                    .parent()
                    .is_some_and(|p| super::paths_refer_to_same_dir(p, dir))
                {
                    for (cand_name, cand_path) in &dir_files {
                        if cand_path == &resolved
                            || super::paths_refer_to_same_file(&resolved, cand_path)
                            || super::path_matches_path_set(&claimed_paths, cand_path)
                            || super::path_matches_path_set(incomplete_job_paths, cand_path)
                            || is_sfv_auxiliary_file(
                                cand_name,
                                cand_path,
                                has_non_aux_data_file,
                                quick_check_ext_ignore,
                            )
                            || (!is_dedup_sibling_name(cand_name, &resolved_leaf)
                                && !is_dedup_sibling_name(cand_name, &entry_leaf))
                        {
                            continue;
                        }
                        if crc32_file_cached(cand_path, &mut crc_cache, &mut buf)? == entry.expected
                        {
                            sibling_found = Some(cand_path.clone());
                            break;
                        }
                    }
                }
                if let Some(sibling) = sibling_found {
                    flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &sibling);
                    verified_sibling_matches.insert(resolved_leaf_lower.clone(), sibling.clone());
                    if entry_leaf_lower != resolved_leaf_lower {
                        verified_sibling_matches.insert(entry_leaf_lower, sibling.clone());
                    }
                    super::insert_normalized_path(&mut claimed_paths, sibling);
                    verified += 1;
                } else if resolved_incomplete && actual == entry.expected {
                    // The on-disk bytes already match the SFV CRC32 (e.g. a RAR5 volume whose
                    // missing/omitted segment landed in an all-zero region so RR saw 0 corruption).
                    // Claim it for SFV and leave incompleteness gating to the Completeness Gate
                    // (which still rejects non-archive incomplete files without an intact sibling).
                    flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &resolved);
                    super::insert_normalized_path(&mut claimed_paths, resolved);
                    verified += 1;
                } else {
                    return Err(NzbError::Integrity(format!(
                        "SFV CRC mismatch for '{}': expected {:08x}, got {:08x}",
                        entry.fname, entry.expected, actual
                    )));
                }
            } else {
                return Err(NzbError::Integrity(format!(
                    "SFV CRC mismatch for '{}': expected {:08x}, got {:08x}",
                    entry.fname, entry.expected, actual
                )));
            }
        } else {
            unmatched.push(entry);
        }
    }

    // Pass 2: Name-unmatched entries — CRC fallback over unclaimed intact regular files.
    for entry in unmatched {
        let entry_leaf = Path::new(&entry.fname_norm)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| entry.fname_norm.clone());
        let entry_leaf_lower = entry_leaf.to_lowercase();

        if flat_subpath_index.try_reuse(
            dir,
            &entry,
            &entry_leaf,
            &entry_leaf_lower,
            &dir_files,
            &claimed_paths,
            incomplete_job_paths,
            has_non_aux_data_file,
            quick_check_ext_ignore,
            &mut verified_sibling_matches,
        ) {
            verified += 1;
            continue;
        }

        let mut matched_path: Option<PathBuf> = None;
        let mut matched_via_dedup_sibling = false;
        // Prefer an intact unclaimed dedup sibling (e.g. absent `nr.part2.rar` + intact `nr.part2.1.rar`).
        for (cand_name, cand_path) in &dir_files {
            if super::path_matches_path_set(&claimed_paths, cand_path)
                || super::path_matches_path_set(incomplete_job_paths, cand_path)
                || is_sfv_auxiliary_file(
                    cand_name,
                    cand_path,
                    has_non_aux_data_file,
                    quick_check_ext_ignore,
                )
                || !is_dedup_sibling_name(cand_name, &entry_leaf)
            {
                continue;
            }
            if crc32_file_cached(cand_path, &mut crc_cache, &mut buf)? == entry.expected {
                matched_path = Some(cand_path.clone());
                matched_via_dedup_sibling = true;
                break;
            }
        }

        // Otherwise match any unclaimed intact non-auxiliary file by CRC (obfuscated filenames).
        if matched_path.is_none() {
            for (cand_name, cand_path) in &dir_files {
                if super::path_matches_path_set(&claimed_paths, cand_path)
                    || super::path_matches_path_set(incomplete_job_paths, cand_path)
                    || is_sfv_auxiliary_file(
                        cand_name,
                        cand_path,
                        has_non_aux_data_file,
                        quick_check_ext_ignore,
                    )
                {
                    continue;
                }
                if crc32_file_cached(cand_path, &mut crc_cache, &mut buf)? == entry.expected {
                    matched_path = Some(cand_path.clone());
                    break;
                }
            }
        }

        if let Some(found) = matched_path {
            flat_subpath_index.record(dir, &entry, &entry_leaf_lower, &found);
            // Case 3: Pass 2 absent-primary dedup-sibling match.
            if matched_via_dedup_sibling {
                let found_leaf_lower = found
                    .file_name()
                    .map(|s| s.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if found_leaf_lower != entry_leaf_lower {
                    verified_sibling_matches.insert(entry_leaf_lower, found.clone());
                }
            }
            super::insert_normalized_path(&mut claimed_paths, found);
            verified += 1;
        } else {
            let exact = dir.join(&entry.fname_norm);
            if exact.is_file() {
                let actual = crc32_file_cached(&exact, &mut crc_cache, &mut buf)?;
                if actual != entry.expected {
                    return Err(NzbError::Integrity(format!(
                        "SFV CRC mismatch for '{}': expected {:08x}, got {:08x}",
                        entry.fname, entry.expected, actual
                    )));
                }
            } else if !entry.fname_norm.contains('/') {
                if let Some(matches) = lower_index.get(&entry_leaf_lower) {
                    if let Some(first) = matches.first() {
                        let actual = crc32_file_cached(first, &mut crc_cache, &mut buf)?;
                        if actual != entry.expected {
                            return Err(NzbError::Integrity(format!(
                                "SFV CRC mismatch for '{}': expected {:08x}, got {:08x}",
                                entry.fname, entry.expected, actual
                            )));
                        }
                    }
                }
            }
            return Err(NzbError::Integrity(format!(
                "SFV target missing: {}",
                entry.fname
            )));
        }
    }

    Ok(SfvVerifyReport {
        verified_count: verified,
        verified_sibling_matches,
    })
}
