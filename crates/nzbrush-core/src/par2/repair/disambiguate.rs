use super::super::packets::{Par2Set, Par2SliceChecksum};
use super::super::streaming::{compute_slice_checksum, safe_par2_target_path};
use super::super::verify::{
    verify_file_md5_streaming, Par2FileVerifyStatus, Par2SliceLocation, Par2VerifyReport,
};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Returns `true` when `a` and `b` are identical paths or resolve to the exact same on-disk
/// file (protecting case-insensitive filesystems such as APFS/NTFS from unlinking a target via a
/// differently-cased alias).
pub(super) fn paths_refer_to_same_file_or_eq(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(a), std::fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => false,
        }
    }
}

fn norm_rel_path_key(work_dir: &Path, path: &Path) -> String {
    match path.strip_prefix(work_dir) {
        Ok(rel) => rel.to_string_lossy().replace('\\', "/").to_lowercase(),
        Err(_) => path.to_string_lossy().replace('\\', "/").to_lowercase(),
    }
}

fn path_is_claimed(
    path: &Path,
    work_dir: &Path,
    claimed_paths: &HashSet<PathBuf>,
    claimed_norm_keys: &HashSet<String>,
) -> bool {
    if claimed_paths.contains(path) {
        return true;
    }
    let rel_key = norm_rel_path_key(work_dir, path);
    if claimed_norm_keys.contains(&rel_key) {
        return true;
    }
    let full_key = path.to_string_lossy().replace('\\', "/").to_lowercase();
    claimed_norm_keys.contains(&full_key)
}

fn dir_has_entry_case_insensitive(
    dir: &Path,
    leaf_lower: &str,
    cache: &mut HashMap<PathBuf, HashSet<String>>,
) -> bool {
    let entries = cache.entry(dir.to_path_buf()).or_insert_with(|| {
        let mut set = HashSet::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for ent in rd.flatten() {
                set.insert(ent.file_name().to_string_lossy().to_lowercase());
            }
        }
        set
    });
    entries.contains(leaf_lower)
}

/// Returns `true` when `cand_leaf` looks like a deduplicated suffixed variant of `orig_leaf`
/// (e.g., `same.1.bin` / `SAME.2.BIN` for `same.bin`, `payload.1` for `payload`, `.hidden.1` for
/// `.hidden`, or `set.1.vol0+8.par2` for `set.vol0+8.par2`).
fn is_suffixed_variant_of_leaf(orig_leaf: &str, cand_leaf: &str) -> bool {
    let (orig_stem, orig_suffix) = super::super::split_dedup_stem_and_suffix(orig_leaf);
    if orig_stem.is_empty() {
        return false;
    }
    let cand_lower = cand_leaf.to_lowercase();
    let stem_dot = format!("{}.", orig_stem.to_lowercase());
    let suffix_lower = orig_suffix.to_lowercase();
    let Some(rest) = cand_lower.strip_prefix(&stem_dot) else {
        return false;
    };
    let Some(mid) = rest.strip_suffix(&suffix_lower) else {
        return false;
    };
    !mid.is_empty()
        && !mid.starts_with('0')
        && mid.bytes().all(|b| b.is_ascii_digit())
        && mid.parse::<usize>().is_ok_and(|n| n >= 1)
}

fn verify_slice_in_file(
    path: &Path,
    offset: u64,
    want_len: usize,
    slice_size: usize,
    expected: Par2SliceChecksum,
) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() || offset.saturating_add(want_len as u64) > meta.len() {
        return false;
    }
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }
    let mut buf = vec![0u8; want_len];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    compute_slice_checksum(&buf, slice_size) == expected
}

/// Disambiguate colliding PAR2 target filenames in `set` and `report` before repair so multiple
/// PAR2 sets declaring the same target filename (e.g., two sets both protecting `same.bin`)
/// never overwrite each other's files or delete their own source file.
///
/// Returns `(old_filename, new_filename)` pairs for every target that was disambiguated.
pub fn disambiguate_par2_target_filenames(
    set: &mut Par2Set,
    report: &mut Par2VerifyReport,
    work_dir: &Path,
    colliding_targets_lower: &HashSet<String>,
    claimed_paths: &HashSet<PathBuf>,
) -> Vec<(String, String)> {
    let valid_fids: Vec<[u8; 16]> = set
        .recovery_file_ids
        .iter()
        .copied()
        .filter(|fid| set.files.contains_key(fid))
        .collect();

    let mut used_fids: HashSet<[u8; 16]> = HashSet::with_capacity(report.files.len());
    let mut report_fids: Vec<Option<[u8; 16]>> = Vec::with_capacity(report.files.len());
    for (idx, st) in report.files.iter().enumerate() {
        let fid = valid_fids
            .get(idx)
            .copied()
            .filter(|f| {
                !used_fids.contains(f)
                    && set.files.get(f).is_some_and(|d| d.filename == st.filename)
            })
            .or_else(|| {
                valid_fids.iter().copied().find(|f| {
                    !used_fids.contains(f)
                        && set.files.get(f).is_some_and(|d| d.filename == st.filename)
                })
            });
        if let Some(f) = fid {
            used_fids.insert(f);
        }
        report_fids.push(fid);
    }

    let mut claimed_norm_keys: HashSet<String> = HashSet::with_capacity(claimed_paths.len() * 2);
    for p in claimed_paths {
        claimed_norm_keys.insert(norm_rel_path_key(work_dir, p));
        claimed_norm_keys.insert(p.to_string_lossy().replace('\\', "/").to_lowercase());
    }

    let all_set_canonical_paths: Vec<PathBuf> = valid_fids
        .iter()
        .filter_map(|fid| set.files.get(fid))
        .filter_map(|d| safe_par2_target_path(work_dir, &d.filename).ok())
        .collect();

    let mut picked_targets_lower: HashSet<String> = HashSet::with_capacity(report.files.len());
    let mut dir_entries_cache: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    let zero_slice_csum: Option<Par2SliceChecksum> =
        (set.slice_size > 0).then(|| compute_slice_checksum(&[], set.slice_size as usize));
    let mut renames: Vec<(String, String)> = Vec::new();

    for f_idx in 0..report.files.len() {
        if report.files[f_idx].unsafe_path || report.files[f_idx].ignored {
            continue;
        }
        let Some(fid) = report_fids[f_idx] else {
            continue;
        };
        let Some((orig_filename, desc_len, desc_hash_full)) = set
            .files
            .get(&fid)
            .map(|d| (d.filename.clone(), d.length, d.hash_full))
        else {
            continue;
        };
        let Ok(orig_target) = safe_par2_target_path(work_dir, &orig_filename) else {
            continue;
        };
        let orig_rel_str = orig_target
            .strip_prefix(work_dir)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| orig_filename.replace('\\', "/"));
        let raw_norm_lower = orig_filename.replace('\\', "/").to_lowercase();
        let rel_norm_lower = orig_rel_str.to_lowercase();
        let orig_parent = orig_target.parent().unwrap_or(work_dir);
        let orig_leaf = orig_target
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| orig_rel_str.clone());
        let orig_leaf_lower = orig_leaf.to_lowercase();

        let target_claimed =
            path_is_claimed(&orig_target, work_dir, claimed_paths, &claimed_norm_keys)
                || picked_targets_lower.contains(&rel_norm_lower);
        let target_collides = colliding_targets_lower.contains(&raw_norm_lower)
            || colliding_targets_lower.contains(&rel_norm_lower);
        let orig_exists = orig_target.exists()
            || dir_has_entry_case_insensitive(
                orig_parent,
                &orig_leaf_lower,
                &mut dir_entries_cache,
            );

        if !target_claimed && !(target_collides && orig_exists) {
            picked_targets_lower.insert(rel_norm_lower);
            continue;
        }

        // Compute slice ownership stats for `orig_target` vs external relocated sources.
        let csums = set.checksums.get(&fid);
        let total_slices = report.files[f_idx].total_slices;
        let damaged_set: HashSet<usize> =
            report.files[f_idx].damaged_slices.iter().copied().collect();
        let target_is_all_zero = total_slices > 0
            && zero_slice_csum.is_some_and(|z_csum| {
                csums.is_some_and(|cs| {
                    cs.len() >= total_slices && cs.iter().take(total_slices).all(|c| *c == z_csum)
                })
            });

        let mut orig_total_slices = 0usize;
        let mut orig_non_zero_slices = 0usize;
        let mut implicit_orig_slices: Vec<usize> = Vec::new();
        let mut ext_source_stats: HashMap<PathBuf, (usize, usize)> = HashMap::new();

        for sidx in 0..total_slices {
            if damaged_set.contains(&sidx) {
                continue;
            }
            let is_zero = zero_slice_csum.is_some_and(|z_csum| {
                csums
                    .and_then(|cs| cs.get(sidx))
                    .is_some_and(|c| *c == z_csum)
            });
            if let Some(loc) = report.files[f_idx].relocated_slices.get(&sidx) {
                if paths_refer_to_same_file_or_eq(&loc.source_path, &orig_target) {
                    orig_total_slices += 1;
                    if !is_zero {
                        orig_non_zero_slices += 1;
                    }
                } else {
                    let entry = ext_source_stats
                        .entry(loc.source_path.clone())
                        .or_insert((0, 0));
                    if !is_zero {
                        entry.0 += 1;
                    }
                    entry.1 += 1;
                }
            } else if report.files[f_idx].present {
                orig_total_slices += 1;
                if !is_zero {
                    orig_non_zero_slices += 1;
                }
                implicit_orig_slices.push(sidx);
            }
        }

        let max_ext_non_zero = ext_source_stats
            .values()
            .map(|&(nz, _)| nz)
            .max()
            .unwrap_or(0);
        let orig_matches_empty = total_slices == 0
            && desc_len == 0
            && orig_target.is_file()
            && std::fs::metadata(&orig_target).ok().map(|m| m.len()) == Some(0);
        let orig_matches_all_zero = target_is_all_zero
            && orig_total_slices == total_slices
            && orig_target.is_file()
            && std::fs::metadata(&orig_target).ok().map(|m| m.len()) == Some(desc_len);
        let orig_has_genuine_slices =
            if csums.is_none() && total_slices > 0 && report.files[f_idx].present {
                orig_target.is_file()
                    && verify_file_md5_streaming(&orig_target, desc_len, &desc_hash_full)
                        .map(|(ok, _)| ok)
                        .unwrap_or(false)
            } else {
                (orig_non_zero_slices > 0 && orig_non_zero_slices >= max_ext_non_zero)
                    || orig_matches_empty
                    || orig_matches_all_zero
            };

        let orig_owned_by_this_file = !target_claimed
            && (report.files[f_idx]
                .matched_source_path
                .as_deref()
                .is_some_and(|p| paths_refer_to_same_file_or_eq(p, &orig_target))
                || (report.files[f_idx].present
                    && report.files[f_idx].matched_source_path.is_none()
                    && orig_has_genuine_slices));

        if !target_claimed && orig_owned_by_this_file {
            picked_targets_lower.insert(rel_norm_lower);
            continue;
        }

        // Keys reserved for later files in the same set that have a distinct target name.
        let mut reserved_later_keys: HashSet<String> = HashSet::new();
        for other_fid in report_fids.iter().skip(f_idx + 1).flatten() {
            if let Some(other_desc) = set.files.get(other_fid) {
                if let Ok(other_path) = safe_par2_target_path(work_dir, &other_desc.filename) {
                    let k = norm_rel_path_key(work_dir, &other_path);
                    if k != rel_norm_lower {
                        reserved_later_keys.insert(k);
                    }
                }
            }
        }

        // Identify the best genuine external relocated source (ignoring read-only zero-slice donors).
        let best_genuine_ext_source: Option<PathBuf> = ext_source_stats
            .iter()
            .filter(|(path, &(nz, tot))| {
                if nz > 0 {
                    return true;
                }
                target_is_all_zero
                    && tot == total_slices
                    && std::fs::metadata(path).ok().map(|m| m.len()) == Some(desc_len)
            })
            .max_by(|(p1, &(nz1, tot1)), (p2, &(nz2, tot2))| {
                let len1 = std::fs::metadata(p1).ok().map(|m| m.len()) == Some(desc_len);
                let len2 = std::fs::metadata(p2).ok().map(|m| m.len()) == Some(desc_len);
                (nz1, tot1, len1)
                    .cmp(&(nz2, tot2, len2))
                    .then_with(|| p2.cmp(p1))
            })
            .map(|(path, _)| path.clone());

        // Option A: Reuse an existing suffixed source file in the same parent directory when it
        // already belongs to this file and is unclaimed.
        let reuse_candidate = report.files[f_idx]
            .matched_source_path
            .as_ref()
            .or(best_genuine_ext_source.as_ref())
            .and_then(|src| {
                if !src.is_file() || src.parent() != Some(orig_parent) {
                    return None;
                }
                if paths_refer_to_same_file_or_eq(src, &orig_target)
                    || path_is_claimed(src, work_dir, claimed_paths, &claimed_norm_keys)
                {
                    return None;
                }
                let src_rel = src.strip_prefix(work_dir).ok()?;
                let src_rel_str = src_rel.to_string_lossy().replace('\\', "/");
                if src_rel_str.is_empty() {
                    return None;
                }
                let src_rel_lower = src_rel_str.to_lowercase();
                if picked_targets_lower.contains(&src_rel_lower)
                    || reserved_later_keys.contains(&src_rel_lower)
                {
                    return None;
                }
                let src_leaf = src.file_name()?.to_string_lossy();
                if !is_suffixed_variant_of_leaf(&orig_leaf, &src_leaf) {
                    return None;
                }
                let target_path = safe_par2_target_path(work_dir, &src_rel_str).ok()?;
                Some((src_rel_str, target_path))
            });

        // Option B: Allocate the first free suffixed target name (`.1`, `.2`, ...) that does not
        // exist on disk (case-insensitively), is not claimed, and is not reserved by this set.
        let (new_filename, new_target_path) = if let Some(reused) = reuse_candidate {
            reused
        } else {
            let (dir_prefix, leaf) = match orig_rel_str.rfind('/') {
                Some(pos) => (&orig_rel_str[..=pos], &orig_rel_str[pos + 1..]),
                None => ("", orig_rel_str.as_str()),
            };
            let (stem, suffix) = super::super::split_dedup_stem_and_suffix(leaf);
            let mut counter = 1usize;
            loop {
                let cand_name = format!("{dir_prefix}{stem}.{counter}{suffix}");
                if let Ok(cand_path) = safe_par2_target_path(work_dir, &cand_name) {
                    let cand_rel_lower = norm_rel_path_key(work_dir, &cand_path);
                    let cand_parent = cand_path.parent().unwrap_or(work_dir);
                    let cand_leaf_lower = cand_path
                        .file_name()
                        .map(|s| s.to_string_lossy().to_lowercase())
                        .unwrap_or_default();
                    let free = !picked_targets_lower.contains(&cand_rel_lower)
                        && !reserved_later_keys.contains(&cand_rel_lower)
                        && !path_is_claimed(
                            &cand_path,
                            work_dir,
                            claimed_paths,
                            &claimed_norm_keys,
                        )
                        && !cand_path.exists()
                        && !dir_has_entry_case_insensitive(
                            cand_parent,
                            &cand_leaf_lower,
                            &mut dir_entries_cache,
                        );
                    if free {
                        break (cand_name, cand_path);
                    }
                }
                counter += 1;
            }
        };

        // Apply the new filename to both `set` and `report`.
        if let Some(desc_mut) = set.files.get_mut(&fid) {
            desc_mut.filename = new_filename.clone();
        }
        let new_rel_lower = norm_rel_path_key(work_dir, &new_target_path);
        picked_targets_lower.insert(new_rel_lower);
        if let Some(new_parent) = new_target_path.parent() {
            if let Some(entries) = dir_entries_cache.get_mut(new_parent) {
                if let Some(leaf) = new_target_path.file_name() {
                    entries.insert(leaf.to_string_lossy().to_lowercase());
                }
            }
        }

        let matched_or_best_src = report.files[f_idx]
            .matched_source_path
            .clone()
            .or_else(|| best_genuine_ext_source.clone());

        // Re-anchor any slices that were previously assumed to reside implicitly in `orig_target`
        // so `repair_par2_set` never reads unverified bytes from `new_target_path` or hits ENOENT.
        if !implicit_orig_slices.is_empty() && set.slice_size > 0 {
            let slice_size_usize = set.slice_size as usize;
            let csums_cloned = set.checksums.get(&fid).cloned();
            if let Some(csums_vec) = csums_cloned {
                let st = &mut report.files[f_idx];
                for sidx in implicit_orig_slices {
                    let off = (sidx as u64) * set.slice_size;
                    let want_len = desc_len.saturating_sub(off).min(set.slice_size) as usize;
                    let Some(&expected_csum) = csums_vec.get(sidx) else {
                        continue;
                    };
                    if new_target_path.is_file()
                        && verify_slice_in_file(
                            &new_target_path,
                            off,
                            want_len,
                            slice_size_usize,
                            expected_csum,
                        )
                    {
                        continue;
                    }
                    if let Some(ref src) = matched_or_best_src {
                        if !paths_refer_to_same_file_or_eq(src, &new_target_path)
                            && src.is_file()
                            && verify_slice_in_file(
                                src,
                                off,
                                want_len,
                                slice_size_usize,
                                expected_csum,
                            )
                        {
                            st.relocated_slices.insert(
                                sidx,
                                Par2SliceLocation {
                                    source_path: src.clone(),
                                    byte_offset: off,
                                    byte_len: want_len,
                                },
                            );
                            continue;
                        }
                    }
                    if orig_target.is_file()
                        && verify_slice_in_file(
                            &orig_target,
                            off,
                            want_len,
                            slice_size_usize,
                            expected_csum,
                        )
                    {
                        st.relocated_slices.insert(
                            sidx,
                            Par2SliceLocation {
                                source_path: orig_target.clone(),
                                byte_offset: off,
                                byte_len: want_len,
                            },
                        );
                    } else {
                        st.damaged_slices.push(sidx);
                        st.valid_slices = st.valid_slices.saturating_sub(1);
                        report.valid_slices = report.valid_slices.saturating_sub(1);
                        report.missing_or_damaged_slices += 1;
                    }
                }
                st.damaged_slices.sort_unstable();
                st.damaged_slices.dedup();
            } else {
                let new_ok = new_target_path.is_file()
                    && verify_file_md5_streaming(&new_target_path, desc_len, &desc_hash_full)
                        .map(|(ok, _)| ok)
                        .unwrap_or(false);
                if !new_ok {
                    let src_ok_path = matched_or_best_src
                        .as_ref()
                        .filter(|src| {
                            src.is_file()
                                && verify_file_md5_streaming(src, desc_len, &desc_hash_full)
                                    .map(|(ok, _)| ok)
                                    .unwrap_or(false)
                        })
                        .cloned()
                        .or_else(|| {
                            (orig_target.is_file()
                                && verify_file_md5_streaming(
                                    &orig_target,
                                    desc_len,
                                    &desc_hash_full,
                                )
                                .map(|(ok, _)| ok)
                                .unwrap_or(false))
                            .then(|| orig_target.clone())
                        });
                    let st = &mut report.files[f_idx];
                    if let Some(src_path) = src_ok_path {
                        for sidx in implicit_orig_slices {
                            let off = (sidx as u64) * set.slice_size;
                            let want_len =
                                desc_len.saturating_sub(off).min(set.slice_size) as usize;
                            st.relocated_slices.insert(
                                sidx,
                                Par2SliceLocation {
                                    source_path: src_path.clone(),
                                    byte_offset: off,
                                    byte_len: want_len,
                                },
                            );
                        }
                    } else {
                        for sidx in implicit_orig_slices {
                            st.damaged_slices.push(sidx);
                            st.valid_slices = st.valid_slices.saturating_sub(1);
                            report.valid_slices = report.valid_slices.saturating_sub(1);
                            report.missing_or_damaged_slices += 1;
                        }
                        st.damaged_slices.sort_unstable();
                        st.damaged_slices.dedup();
                    }
                }
            }
        }

        let already_matched_by_other = |cand: &Path, report_files: &[Par2FileVerifyStatus]| {
            report_files.iter().enumerate().any(|(i, other)| {
                i != f_idx
                    && other
                        .matched_source_path
                        .as_deref()
                        .is_some_and(|p| paths_refer_to_same_file_or_eq(p, cand))
            })
        };

        let can_promote_ext_source = if report.files[f_idx].matched_source_path.is_none()
            && !new_target_path.is_file()
            && orig_non_zero_slices == 0
        {
            best_genuine_ext_source.filter(|src| {
                src.is_file()
                    && !paths_refer_to_same_file_or_eq(src, &orig_target)
                    && !paths_refer_to_same_file_or_eq(src, &new_target_path)
                    && !path_is_claimed(src, work_dir, claimed_paths, &claimed_norm_keys)
                    && !all_set_canonical_paths
                        .iter()
                        .any(|cp| paths_refer_to_same_file_or_eq(src, cp))
                    && !already_matched_by_other(src, &report.files)
            })
        } else {
            None
        };

        let st = &mut report.files[f_idx];
        st.filename = new_filename.clone();
        if new_target_path.is_file() {
            if set.slice_size > 0 {
                st.relocated_slices.retain(|&sidx, loc| {
                    !(paths_refer_to_same_file_or_eq(&loc.source_path, &new_target_path)
                        && loc.byte_offset == (sidx as u64) * set.slice_size)
                });
            }
            st.present = true;
            if st
                .matched_source_path
                .as_deref()
                .is_some_and(|p| paths_refer_to_same_file_or_eq(p, &new_target_path))
            {
                st.matched_source_path = None;
            }
            let exact_len =
                std::fs::metadata(&new_target_path).ok().map(|m| m.len()) == Some(desc_len);
            st.needs_reconstruction =
                !st.relocated_slices.is_empty() || !exact_len || st.matched_source_path.is_some();
        } else {
            st.present = false;
            st.needs_reconstruction = true;
            if let Some(src) = can_promote_ext_source {
                st.matched_source_path = Some(src);
            }
        }

        renames.push((orig_filename, new_filename));
    }

    if !renames.is_empty() {
        let has_unsafe = report.files.iter().any(|f| !f.ignored && f.unsafe_path);
        report.needs_repair = report.missing_or_damaged_slices > 0
            || has_unsafe
            || report.files.iter().any(|f| {
                !f.ignored
                    && (!f.present
                        || !f.damaged_slices.is_empty()
                        || f.needs_reconstruction
                        || f.matched_source_path.is_some()
                        || !f.relocated_slices.is_empty())
            });
        report.repairable = !has_unsafe
            && (!report.needs_repair
                || report.available_recovery_slices >= report.missing_or_damaged_slices);
    }

    renames
}
