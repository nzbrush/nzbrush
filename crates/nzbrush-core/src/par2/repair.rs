use super::gf16::{
    build_nibble_table, deinterleave_slice, gf_div, gf_mul, gf_mul_add_bytes_1out,
    gf_mul_add_bytes_2out, gf_mul_add_bytes_4out, gf_mul_add_planar_1out, gf_mul_add_planar_2out,
    gf_mul_add_slice, gf_pow, input_slice_constants, interleave_slice,
    split_interleaved_to_nibbles, split_planar_to_nibbles, Gf16NibbleTable,
};
use super::md5_lanes;
use super::packets::{
    Par2RecoverySliceData, Par2Set, Par2SliceChecksum, PAR2_MAGIC, TYPE_CREATOR, TYPE_FILEDESC,
    TYPE_IFSC, TYPE_MAIN, TYPE_RECV_SLIC,
};
use super::streaming::{
    atomic_rename_file, compute_slice_checksum, par2_temp_path_for_target, safe_par2_target_path,
    RepairMd5, TempFileGuard,
};
use super::verify::{
    verify_file_md5_streaming, Par2FileVerifyStatus, Par2RepairReport, Par2SliceLocation,
    Par2VerifyReport,
};
use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Optional sequential read-ahead hint for open source files.
/// `nzbrush-core` intentionally carries no `libc` dependency, so this hook currently relies on
/// contiguous read patterns (eliminating redundant `lseek` calls) to trigger kernel readahead.
#[inline]
fn advise_sequential_read(_file: &File) {}

/// Returns `true` when `a` and `b` are identical paths or resolve to the exact same on-disk
/// file (protecting case-insensitive filesystems such as APFS/NTFS from unlinking a target via a
/// differently-cased alias).
fn paths_refer_to_same_file_or_eq(a: &Path, b: &Path) -> bool {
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
    let (orig_stem, orig_suffix) = crate::state::split_dedup_stem_and_suffix(orig_leaf);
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
            let (stem, suffix) = crate::state::split_dedup_stem_and_suffix(leaf);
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

/// Repair damaged or missing slices in a PAR2 set using GF(2^16) Reed-Solomon,
/// writing repaired slices **in-place** to existing target files.
pub fn repair_par2_set(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
) -> Result<Par2RepairReport> {
    repair_par2_set_cancellable(set, work_dir, verify, in_place, 0, 256, None)
}

/// Repair damaged or missing slices in a PAR2 set honoring configured `max_threads`
/// (`0` = auto-detect available CPU cores) and `max_memory_mb` stripe bounds.
pub fn repair_par2_set_with_limits(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
    max_threads: usize,
    max_memory_mb: usize,
) -> Result<Par2RepairReport> {
    repair_par2_set_cancellable(
        set,
        work_dir,
        verify,
        in_place,
        max_threads,
        max_memory_mb,
        None,
    )
}

/// Compute `(stripe_size, batch_cap)` for Reed-Solomon repair so live stripe buffers
/// (`<= 2 * m` during the final multiply transition), double-buffered input batch slots
/// (`2 * batch_cap`), and ~25% allocator/scratch headroom stay within `max_memory_mb`.
pub(super) fn compute_repair_stripe_and_batch(
    slice_size: usize,
    m: usize,
    max_memory_mb: usize,
) -> (usize, usize) {
    let mem_budget = max_memory_mb.max(1) * 1024 * 1024;
    let effective_budget = mem_budget * 3 / 4;
    let total_batch_mem_budget = (mem_budget / 6).clamp(128 * 1024, 16 * 1024 * 1024);
    let slot_batch_mem_budget = total_batch_mem_budget / 2;
    let stripe_budget = effective_budget.saturating_sub(total_batch_mem_budget);
    let m_eff = m.max(1);
    let by_stripe_budget = stripe_budget / (m_eff * 2);
    let by_min_slots = effective_budget / (m_eff * 2 + 2);
    let max_stripe = by_stripe_budget
        .min(by_min_slots)
        .clamp(4096, 16 * 1024 * 1024)
        & !1usize;
    let stripe_size = slice_size.min(max_stripe).max(2);
    let remaining_for_batches = effective_budget.saturating_sub(2 * m_eff * stripe_size);
    let max_batch_by_budget = (remaining_for_batches / (2 * stripe_size.max(1))).max(1);
    let max_batch_by_slot = (slot_batch_mem_budget / stripe_size.max(1)).max(1);
    let batch_cap = max_batch_by_budget.min(max_batch_by_slot).clamp(1, 8);
    (stripe_size, batch_cap)
}

/// Repair damaged or missing slices in a PAR2 set with L1-tiled split-planar SIMD GF(2^16)
/// multiply-accumulate, double-buffered disk I/O overlapped with persistent scoped workers,
/// and cooperative cancellation support.
pub fn repair_par2_set_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
    max_threads: usize,
    max_memory_mb: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Par2RepairReport> {
    let mut canonical_paths: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            canonical_paths.insert(safe_par2_target_path(work_dir, &desc.filename)?);
        }
    }

    if !verify.needs_repair {
        return Ok(Par2RepairReport {
            set_id: set.set_id_hex(),
            repaired_slices: 0,
            repaired_files: Vec::new(),
            in_place,
            verified_after_repair: true,
            disk_read_bytes: 0,
            zero_copy_renames: Vec::new(),
            removed_extra_sources: Vec::new(),
            all_zero_copy_renames: true,
            stripes: 0,
            stripe_size: 0,
            read_ms: 0,
            gf_ms: 0,
            write_ms: 0,
            sync_ms: 0,
        });
    }
    if !verify.repairable {
        return Err(NzbError::Par2(format!(
            "Not enough recovery slices: need {}, have {}",
            verify.missing_or_damaged_slices, verify.available_recovery_slices
        )));
    }
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(NzbError::Cancelled);
    }

    let slice_size = set.slice_size as usize;
    let threads = if max_threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16)
    } else {
        max_threads
    };
    let mem_budget = (max_memory_mb.max(1)) * 1024 * 1024;

    struct GlobalSlice {
        file_id: [u8; 16],
        filename: String,
        file_len: u64,
        local_idx: usize,
        valid: bool,
        source_path: PathBuf,
        source_offset: u64,
    }
    let mut global_slices = Vec::new();
    let status_map: HashMap<&str, &Par2FileVerifyStatus> = verify
        .files
        .iter()
        .map(|f| (f.filename.as_str(), f))
        .collect();

    let mut reconstruct_files: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut consumed_extra_sources: std::collections::BTreeSet<PathBuf> =
        std::collections::BTreeSet::new();

    for st in &verify.files {
        if st.ignored {
            continue;
        }
        // Only remove extra files explicitly matched as the renamed/obfuscated source for a
        // target file; read-only `relocated_slices` donors (e.g., an unrelated file or another
        // set's zero-prefixed heuristic PAR2 recovery volume) must never be deleted.
        if let Some(ref p) = st.matched_source_path {
            if !canonical_paths
                .iter()
                .any(|cp| paths_refer_to_same_file_or_eq(p, cp))
            {
                consumed_extra_sources.insert(p.clone());
            }
        }
    }

    for fid in &set.recovery_file_ids {
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        let st_opt = status_map.get(desc.filename.as_str()).copied();
        if st_opt.is_some_and(|st| st.ignored) {
            continue;
        }
        let canonical_path = safe_par2_target_path(work_dir, &desc.filename)?;
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        if st_opt.is_some_and(|st| st.needs_reconstruction || !st.present) {
            reconstruct_files.insert(desc.filename.clone());
        }
        let damaged_set: std::collections::HashSet<usize> = st_opt
            .map(|st| st.damaged_slices.iter().copied().collect())
            .unwrap_or_default();
        for lidx in 0..num_slices {
            let (source_path, source_offset) =
                if let Some(loc) = st_opt.and_then(|st| st.relocated_slices.get(&lidx)) {
                    (loc.source_path.clone(), loc.byte_offset)
                } else {
                    (canonical_path.clone(), (lidx as u64) * set.slice_size)
                };
            global_slices.push(GlobalSlice {
                file_id: *fid,
                filename: desc.filename.clone(),
                file_len: desc.length,
                local_idx: lidx,
                valid: !damaged_set.contains(&lidx),
                source_path,
                source_offset,
            });
        }
    }

    let missing_indices: Vec<usize> = global_slices
        .iter()
        .enumerate()
        .filter(|(_, gs)| !gs.valid)
        .map(|(i, _)| i)
        .collect();
    let m = missing_indices.len();
    if m > 0 && verify.files.iter().any(|f| f.ignored) {
        return Err(NzbError::Par2(
            "Cannot run Reed-Solomon repair while ignored files are omitted from the PAR2 set"
                .into(),
        ));
    }

    // Count distinct target files referencing each slice source path.
    let mut source_path_owners: HashMap<&Path, HashSet<[u8; 16]>> = HashMap::new();
    for gs in &global_slices {
        source_path_owners
            .entry(gs.source_path.as_path())
            .or_default()
            .insert(gs.file_id);
    }

    // Identify target files that qualify for zero-copy atomic `fs::rename` instead of
    // byte-for-byte temp-file copy reconstruction (1x disk peak, 0 bytes read/written):
    // 1. Target has 0 missing/damaged slices (`valid_slices == total_slices`).
    // 2. `matched_source_path` is `Some(src)` != `target_path`, exists as a file, and
    //    `metadata(src).len() == desc.length`.
    // 3. Every slice of target is sequentially located in `src` at `local_idx * slice_size`.
    // 4. `src` is not referenced as a slice source by any other target file in the set
    //    (and is not a canonical path of any file in the set).
    let mut zero_copy_renames: HashMap<String, (PathBuf, PathBuf)> = HashMap::new();
    let mut claimed_zero_copy_srcs: HashSet<PathBuf> = HashSet::new();
    for fid in &set.recovery_file_ids {
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        if !reconstruct_files.contains(&desc.filename) {
            continue;
        }
        let Some(st) = status_map.get(desc.filename.as_str()).copied() else {
            continue;
        };
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        if st.unsafe_path
            || st.valid_slices != st.total_slices
            || !st.damaged_slices.is_empty()
            || st.total_slices != num_slices
        {
            continue;
        }
        let Some(ref src_path) = st.matched_source_path else {
            continue;
        };
        let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
        if *src_path == target_path
            || canonical_paths.contains(src_path)
            || claimed_zero_copy_srcs.contains(src_path)
        {
            continue;
        }
        let Ok(src_meta) = std::fs::metadata(src_path) else {
            continue;
        };
        if !src_meta.is_file() || src_meta.len() != desc.length {
            continue;
        }
        let other_uses_src = source_path_owners
            .get(src_path.as_path())
            .is_some_and(|owners| owners.iter().any(|other_fid| other_fid != fid))
            || verify.files.iter().any(|other| {
                other.filename != desc.filename
                    && other.matched_source_path.as_ref() == Some(src_path)
            });
        if other_uses_src {
            continue;
        }
        let mut slice_count = 0usize;
        let all_sequential_in_src =
            global_slices
                .iter()
                .filter(|gs| gs.file_id == *fid)
                .all(|gs| {
                    slice_count += 1;
                    gs.valid
                        && gs.source_path == *src_path
                        && gs.source_offset == (gs.local_idx as u64) * set.slice_size
                });
        if all_sequential_in_src && slice_count == num_slices {
            claimed_zero_copy_srcs.insert(src_path.clone());
            zero_copy_renames.insert(desc.filename.clone(), (src_path.clone(), target_path));
        }
    }
    for fname in zero_copy_renames.keys() {
        reconstruct_files.remove(fname);
    }

    // Pure rename / byte-shift reconstruction path (0 recovery slices needed).
    if m == 0 {
        let mut temp_guard = TempFileGuard::new();
        let mut open_ro_files: HashMap<PathBuf, (File, u64)> = HashMap::new();
        let mut pending_renames: Vec<(PathBuf, PathBuf, String)> = Vec::new();
        let mut copy_buf = vec![0u8; 256 * 1024];
        let mut disk_read_bytes = 0u64;
        let mut read_dur = Duration::ZERO;
        let mut write_dur = Duration::ZERO;
        let mut sync_dur = Duration::ZERO;

        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            if !reconstruct_files.contains(&desc.filename) {
                continue;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
            let tmp_path = par2_temp_path_for_target(&target_path, work_dir);
            if let Some(parent) = tmp_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            temp_guard.track(tmp_path.clone());

            let t_w_open = Instant::now();
            let mut tmp_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&tmp_path)?;
            let mut tmp_pos = 0u64;
            write_dur += t_w_open.elapsed();
            let mut full_md5 = Md5::new();

            for gs in global_slices.iter().filter(|g| g.file_id == *fid) {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(NzbError::Cancelled);
                }
                let canonical_off = (gs.local_idx as u64) * set.slice_size;
                let want_len = gs
                    .file_len
                    .saturating_sub(canonical_off)
                    .min(set.slice_size) as usize;
                let t_r_open = Instant::now();
                let (src_file, src_pos) = match open_ro_files.get_mut(&gs.source_path) {
                    Some(entry) => entry,
                    None => {
                        let f = File::open(&gs.source_path)?;
                        advise_sequential_read(&f);
                        open_ro_files.insert(gs.source_path.clone(), (f, 0));
                        open_ro_files.get_mut(&gs.source_path).unwrap()
                    }
                };
                if *src_pos != gs.source_offset {
                    if let Err(e) = src_file.seek(SeekFrom::Start(gs.source_offset)) {
                        *src_pos = u64::MAX;
                        return Err(e.into());
                    }
                    *src_pos = gs.source_offset;
                }
                read_dur += t_r_open.elapsed();
                if tmp_pos != canonical_off {
                    let t_w_seek = Instant::now();
                    tmp_file.seek(SeekFrom::Start(canonical_off))?;
                    tmp_pos = canonical_off;
                    write_dur += t_w_seek.elapsed();
                }
                let mut rem = want_len;
                while rem > 0 {
                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return Err(NzbError::Cancelled);
                    }
                    let chunk = rem.min(copy_buf.len());
                    let t_r = Instant::now();
                    if let Err(e) = src_file.read_exact(&mut copy_buf[..chunk]) {
                        *src_pos = u64::MAX;
                        return Err(e.into());
                    }
                    *src_pos = src_pos.saturating_add(chunk as u64);
                    read_dur += t_r.elapsed();
                    let t_w = Instant::now();
                    tmp_file.write_all(&copy_buf[..chunk])?;
                    tmp_pos = tmp_pos.saturating_add(chunk as u64);
                    write_dur += t_w.elapsed();
                    full_md5.update(&copy_buf[..chunk]);
                    disk_read_bytes += chunk as u64;
                    rem -= chunk;
                }
            }

            let t_sync = Instant::now();
            tmp_file.set_len(desc.length)?;
            tmp_file.sync_data()?;
            sync_dur += t_sync.elapsed();
            drop(tmp_file);

            let actual_full: [u8; 16] = full_md5.finalize().into();
            if actual_full != desc.hash_full {
                return Err(NzbError::Par2("Post-repair MD5 verification failed".into()));
            }
            pending_renames.push((tmp_path, target_path, desc.filename.clone()));
        }

        drop(open_ro_files);
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        temp_guard.defuse();
        let had_byte_copy = !pending_renames.is_empty();
        let mut protected_targets: Vec<PathBuf> = canonical_paths.iter().cloned().collect();
        let mut repaired_files =
            Vec::with_capacity(pending_renames.len() + zero_copy_renames.len());
        let mut applied_zero_copy_renames: Vec<(PathBuf, PathBuf)> =
            Vec::with_capacity(zero_copy_renames.len());
        let mut overwrote_distinct_target = false;
        for (tmp_path, target_path, filename) in pending_renames {
            atomic_rename_file(&tmp_path, &target_path, work_dir)?;
            protected_targets.push(target_path);
            repaired_files.push(filename);
        }
        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            if let Some((src_path, target_path)) = zero_copy_renames.get(&desc.filename) {
                if std::fs::symlink_metadata(target_path).is_ok()
                    && !paths_refer_to_same_file_or_eq(src_path, target_path)
                {
                    overwrote_distinct_target = true;
                }
                atomic_rename_file(src_path, target_path, work_dir)?;
                consumed_extra_sources.remove(src_path);
                protected_targets.push(target_path.clone());
                applied_zero_copy_renames.push((src_path.clone(), target_path.clone()));
                repaired_files.push(desc.filename.clone());
            }
        }
        repaired_files.sort();
        let mut removed_extra_sources = Vec::new();
        for extra in &consumed_extra_sources {
            if !protected_targets
                .iter()
                .any(|target| paths_refer_to_same_file_or_eq(extra, target))
                && std::fs::remove_file(extra).is_ok()
            {
                removed_extra_sources.push(extra.clone());
            }
        }
        let deleted_extra_sources = !removed_extra_sources.is_empty();
        let all_zero_copy_renames = !had_byte_copy
            && !deleted_extra_sources
            && !overwrote_distinct_target
            && disk_read_bytes == 0
            && applied_zero_copy_renames.len() == repaired_files.len();

        return Ok(Par2RepairReport {
            set_id: set.set_id_hex(),
            repaired_slices: 0,
            repaired_files,
            in_place,
            verified_after_repair: true,
            disk_read_bytes,
            zero_copy_renames: applied_zero_copy_renames,
            removed_extra_sources,
            all_zero_copy_renames,
            stripes: 0,
            stripe_size: 0,
            read_ms: read_dur.as_millis() as u64,
            gf_ms: 0,
            write_ms: write_dur.as_millis() as u64,
            sync_ms: sync_dur.as_millis() as u64,
        });
    }

    let mut stripes = 0usize;
    let mut read_dur = Duration::ZERO;
    let mut gf_dur = Duration::ZERO;
    let mut write_dur = Duration::ZERO;
    let mut sync_dur = Duration::ZERO;

    let total_input = global_slices.len();
    let constants = input_slice_constants(total_input);

    let chosen_recovery: Vec<(u32, &Par2RecoverySliceData)> = set
        .recovery_slices
        .iter()
        .take(m)
        .map(|(&exp, data)| (exp, data))
        .collect();

    if chosen_recovery.len() < m {
        return Err(NzbError::Par2(format!(
            "Insufficient recovery blocks ({} < {})",
            chosen_recovery.len(),
            m
        )));
    }

    // Build & invert m x m Vandermonde matrix over GF(2^16)
    let t_mat = Instant::now();
    let mut mat = vec![vec![0u16; 2 * m]; m];
    for r in 0..m {
        let exp = chosen_recovery[r].0;
        for c in 0..m {
            mat[r][c] = gf_pow(constants[missing_indices[c]], exp);
        }
        mat[r][m + r] = 1;
    }

    for col in 0..m {
        let pivot_row = (col..m)
            .find(|&r| mat[r][col] != 0)
            .ok_or_else(|| NzbError::Par2("Singular Reed-Solomon recovery matrix".into()))?;
        if pivot_row != col {
            mat.swap(col, pivot_row);
        }
        let inv_pivot = gf_div(1, mat[col][col]);
        for cell in mat[col].iter_mut().take(2 * m) {
            *cell = gf_mul(*cell, inv_pivot);
        }
        for r in 0..m {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for j in 0..2 * m {
                    let sub = gf_mul(factor, mat[col][j]);
                    mat[r][j] ^= sub;
                }
            }
        }
    }

    // Bound stripe size so live stripe buffers (`<= 2 * m` during final multiply transition),
    // double-buffered input batch slots (`2 * batch_cap`), and ~25% scratch/allocator headroom
    // stay within `max_memory_mb`, while keeping each buffer <= 16 MiB and even for GF(2^16) words.
    let (stripe_size, batch_cap) = compute_repair_stripe_and_batch(slice_size, m, max_memory_mb);

    let valid_slice_indices: Vec<usize> = global_slices
        .iter()
        .enumerate()
        .filter(|(_, gs)| gs.valid)
        .map(|(i, _)| i)
        .collect();

    // Precompute inverse matrix nibble tables once for all stripes (m x m).
    let inv_tables: Vec<Vec<Gf16NibbleTable>> = (0..m)
        .map(|c| (0..m).map(|r| build_nibble_table(mat[c][m + r])).collect())
        .collect();
    let inv_coeffs: Vec<Vec<u16>> = (0..m)
        .map(|c| (0..m).map(|r| mat[c][m + r]).collect())
        .collect();
    drop(mat);
    gf_dur += t_mat.elapsed();

    #[cfg(unix)]
    let rec_files: HashMap<&Path, File> = {
        let mut files = HashMap::new();
        for &(_, src) in &chosen_recovery {
            if let Par2RecoverySliceData::File { path, .. } = src {
                if !files.contains_key(path.as_path()) {
                    let f = File::open(path)?;
                    if stripe_size == slice_size {
                        advise_sequential_read(&f);
                    }
                    files.insert(path.as_path(), f);
                }
            }
        }
        files
    };

    let mut repaired_files_set = std::collections::BTreeSet::new();
    let mut rw_files: HashMap<String, File> = HashMap::new();
    let mut open_ro_files: HashMap<PathBuf, (File, u64)> = HashMap::new();
    let mut temp_guard = TempFileGuard::new();
    let mut disk_read_bytes = 0u64;

    // Accumulate exact PAR2 slice checksums (MD5 + CRC32) for every reconstructed slice in memory
    // across stripes so post-repair verification requires ZERO extra disk reads when IFSC is present.
    // Multi-buffer MD5 group size: as wide as the kernel's pass, but narrow enough that every
    // worker thread still gets a group when only a few slices are missing.
    let md5_group = md5_lanes::group_width().min(m.div_ceil(threads.max(1)).max(4));
    let mut md5_groups: Vec<_> = (0..m)
        .step_by(md5_group)
        .map(|i| RepairMd5::new((m - i).min(md5_group)))
        .collect();
    let mut crc_hashers: Vec<_> = (0..m).map(|_| crc32fast::Hasher::new()).collect();

    struct BatchSlot {
        bufs: Vec<Vec<u8>>,
        n_in_batch: usize,
        /// Flat `(slot * m + r)` precomputed nibble tables and raw coeffs for this batch.
        tables: Vec<Gf16NibbleTable>,
        coeffs: Vec<u16>,
    }
    impl BatchSlot {
        fn new(batch_cap: usize, stripe_size: usize, m: usize) -> Self {
            Self {
                bufs: (0..batch_cap).map(|_| vec![0u8; stripe_size]).collect(),
                n_in_batch: 0,
                tables: Vec::with_capacity(batch_cap * m),
                coeffs: Vec::with_capacity(batch_cap * m),
            }
        }
    }

    let slot_pair = [
        std::sync::RwLock::new(BatchSlot::new(batch_cap, stripe_size, m)),
        std::sync::RwLock::new(BatchSlot::new(batch_cap, stripe_size, m)),
    ];

    const TILE_WORDS: usize = 1024;

    let mut stripe_off = 0usize;
    while stripe_off < slice_size {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        stripes += 1;
        let stripe_len = (slice_size - stripe_off).min(stripe_size);
        let half_len = stripe_len / 2;
        let tile_words = half_len.clamp(1, TILE_WORDS);

        let stripe_gf_work_bytes = valid_slice_indices
            .len()
            .saturating_add(m)
            .max(1)
            .saturating_mul(m.max(1))
            .saturating_mul(stripe_len);
        let work_capped_threads = stripe_gf_work_bytes.div_ceil(8 * 1024 * 1024).max(1);
        let active_workers = if half_len < 64 {
            1
        } else {
            threads
                .min(work_capped_threads)
                .min(half_len.div_ceil(64))
                .max(1)
        };

        // Partition `[0, half_len)` into fine-grained 16-word-aligned work-stealing chunks so
        // fast P-cores and slower E-cores dynamically balance every batch without barrier stalls.
        let target_chunks = if half_len < TILE_WORDS {
            active_workers
        } else {
            (active_workers * 6)
                .min(half_len / TILE_WORDS)
                .max(active_workers)
        };
        let chunk_step = ((half_len.div_ceil(target_chunks) + 15) & !15usize).max(16);
        let mut chunk_ranges: Vec<(usize, usize)> = Vec::with_capacity(target_chunks);
        let mut w_cur = 0usize;
        while w_cur < half_len {
            let w_end = (w_cur + chunk_step).min(half_len);
            chunk_ranges.push((w_cur, w_end));
            w_cur = w_end;
        }
        let num_chunks = chunk_ranges.len();

        struct RepairChunk {
            w_start: usize,
            w_end: usize,
            rhs_lo: Vec<Vec<u8>>,
            rhs_hi: Vec<Vec<u8>>,
            out_interleaved: Vec<Vec<u8>>,
        }
        let alloc_inline = active_workers <= 1 || m.saturating_mul(stripe_len) <= 4 * 1024 * 1024;
        let chunks: Vec<Mutex<RepairChunk>> = chunk_ranges
            .iter()
            .map(|&(w_start, w_end)| {
                let my_words = w_end - w_start;
                let (rhs_lo, rhs_hi) = if alloc_inline {
                    (
                        (0..m).map(|_| vec![0u8; my_words]).collect(),
                        (0..m).map(|_| vec![0u8; my_words]).collect(),
                    )
                } else {
                    (Vec::new(), Vec::new())
                };
                Mutex::new(RepairChunk {
                    w_start,
                    w_end,
                    rhs_lo,
                    rhs_hi,
                    out_interleaved: Vec::new(),
                })
            })
            .collect();

        // Phase 0a: Allocate chunk `(rhs_lo, rhs_hi)` planes in parallel when total plane size > 4 MiB.
        if !alloc_inline {
            let next_alloc_chunk = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|s| {
                let chunks_ref = chunks.as_slice();
                let next_ref = &next_alloc_chunk;
                for _ in 0..active_workers {
                    s.spawn(move || loop {
                        let cid = next_ref.fetch_add(1, Ordering::AcqRel);
                        if cid >= num_chunks {
                            break;
                        }
                        let mut ch = chunks_ref[cid].lock().unwrap();
                        let my_words = ch.w_end - ch.w_start;
                        ch.rhs_lo = (0..m).map(|_| vec![0u8; my_words]).collect();
                        ch.rhs_hi = (0..m).map(|_| vec![0u8; my_words]).collect();
                    });
                }
            });
        }

        // Phase 0b: Read ONLY `[stripe_off..stripe_off + stripe_len]` of each chosen recovery
        // slice into bounded per-worker stripe buffers and deinterleave directly into chunks,
        // dropping all temporary recovery read buffers immediately before Phase 1.
        let t_p0 = Instant::now();
        let p0_workers = (mem_budget / 16 / stripe_len.max(1))
            .clamp(1, active_workers)
            .min(m.max(1));
        let next_rec = std::sync::atomic::AtomicUsize::new(0);
        let p0_err: Mutex<Option<NzbError>> = Mutex::new(None);
        let run_p0_worker = |worker_id: usize| {
            let chunks_ref = chunks.as_slice();
            let rec_ref = &chosen_recovery;
            #[cfg(unix)]
            let rec_files_ref = &rec_files;
            let next_rec_ref = &next_rec;
            let p0_err_ref = &p0_err;
            let mut stripe_buf: Vec<u8> = Vec::new();
            #[cfg(not(unix))]
            let mut local_files: HashMap<&Path, File> = HashMap::new();

            loop {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    let mut e = p0_err_ref.lock().unwrap();
                    if e.is_none() {
                        *e = Some(NzbError::Cancelled);
                    }
                    break;
                }
                if p0_err_ref.lock().unwrap().is_some() {
                    break;
                }
                let r = next_rec_ref.fetch_add(1, Ordering::AcqRel);
                if r >= m {
                    break;
                }
                let slice_src: Option<&[u8]> = match rec_ref[r].1 {
                    Par2RecoverySliceData::Inline(data) => {
                        if stripe_off >= data.len() {
                            None
                        } else {
                            let avail = (data.len() - stripe_off).min(stripe_len);
                            if avail == stripe_len {
                                Some(&data[stripe_off..stripe_off + stripe_len])
                            } else {
                                stripe_buf.resize(stripe_len, 0);
                                stripe_buf[..avail]
                                    .copy_from_slice(&data[stripe_off..stripe_off + avail]);
                                stripe_buf[avail..].fill(0);
                                Some(stripe_buf.as_slice())
                            }
                        }
                    }
                    Par2RecoverySliceData::File { path, offset, len } => {
                        if stripe_off >= *len {
                            None
                        } else {
                            let avail = (*len - stripe_off).min(stripe_len);
                            stripe_buf.resize(stripe_len, 0);
                            let file_off = *offset + stripe_off as u64;
                            let read_res = {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::FileExt;
                                    let f = rec_files_ref.get(path.as_path()).unwrap();
                                    f.read_exact_at(&mut stripe_buf[..avail], file_off)
                                }
                                #[cfg(not(unix))]
                                {
                                    match local_files.entry(path.as_path()) {
                                        std::collections::hash_map::Entry::Occupied(mut o) => o
                                            .get_mut()
                                            .seek(SeekFrom::Start(file_off))
                                            .and_then(|_| {
                                                o.get_mut().read_exact(&mut stripe_buf[..avail])
                                            }),
                                        std::collections::hash_map::Entry::Vacant(v) => {
                                            File::open(path).and_then(|mut f| {
                                                f.seek(SeekFrom::Start(file_off))?;
                                                f.read_exact(&mut stripe_buf[..avail])?;
                                                v.insert(f);
                                                Ok(())
                                            })
                                        }
                                    }
                                }
                            };
                            match read_res {
                                Ok(()) => {
                                    if avail < stripe_len {
                                        stripe_buf[avail..].fill(0);
                                    }
                                    Some(stripe_buf.as_slice())
                                }
                                Err(err) => {
                                    let mut e = p0_err_ref.lock().unwrap();
                                    if e.is_none() {
                                        *e = Some(err.into());
                                    }
                                    break;
                                }
                            }
                        }
                    }
                };

                if let Some(src) = slice_src {
                    for step in 0..num_chunks {
                        let cid = (step + worker_id) % num_chunks;
                        let mut ch = chunks_ref[cid].lock().unwrap();
                        let b0 = ch.w_start * 2;
                        let b1 = ch.w_end * 2;
                        let RepairChunk {
                            ref mut rhs_lo,
                            ref mut rhs_hi,
                            ..
                        } = *ch;
                        deinterleave_slice(&src[b0..b1], &mut rhs_lo[r], &mut rhs_hi[r]);
                    }
                }
            }
        };
        if p0_workers <= 1 {
            run_p0_worker(0);
        } else {
            std::thread::scope(|s| {
                for worker_id in 0..p0_workers {
                    s.spawn(move || run_p0_worker(worker_id));
                }
            });
        }
        read_dur += t_p0.elapsed();
        if let Some(err) = p0_err.into_inner().unwrap() {
            return Err(err);
        }

        #[derive(Default)]
        struct BatchSync {
            gen: usize,
            active_slot: usize,
            done_workers: usize,
            finished: bool,
            cancelled: bool,
        }
        let sync_mu = Mutex::new(BatchSync {
            gen: 0,
            active_slot: 0,
            done_workers: active_workers,
            finished: false,
            cancelled: false,
        });
        let sync_cv = Condvar::new();
        let next_batch_chunk = std::sync::atomic::AtomicUsize::new(0);
        let next_final_chunk = std::sync::atomic::AtomicUsize::new(0);

        let rec_ref = &chosen_recovery;
        let inv_tables_ref = &inv_tables;
        let inv_coeffs_ref = &inv_coeffs;
        let slot_pair_ref = &slot_pair;
        let sync_mu_ref = &sync_mu;
        let sync_cv_ref = &sync_cv;
        let chunks_ref = chunks.as_slice();
        let next_batch_ref = &next_batch_chunk;
        let next_final_ref = &next_final_chunk;

        let mut io_error: Option<NzbError> = None;

        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(active_workers);
            for _ in 0..active_workers {
                handles.push(s.spawn(move || {
                    let simd_caps = crate::simd::caps();
                    let use_gfni_bytes = simd_caps.gfni();
                    let use_4out = use_gfni_bytes && simd_caps.avx512();
                    // Reusable L1-resident scratch: 2 byte planes on GFNI, 4 nibble planes otherwise.
                    let mut nib_n0: Vec<Vec<u8>> =
                        (0..batch_cap).map(|_| vec![0u8; tile_words]).collect();
                    let mut nib_n1: Vec<Vec<u8>> =
                        (0..batch_cap).map(|_| vec![0u8; tile_words]).collect();
                    let mut nib_n2: Vec<Vec<u8>> = if use_gfni_bytes {
                        Vec::new()
                    } else {
                        (0..batch_cap).map(|_| vec![0u8; tile_words]).collect()
                    };
                    let mut nib_n3: Vec<Vec<u8>> = if use_gfni_bytes {
                        Vec::new()
                    } else {
                        (0..batch_cap).map(|_| vec![0u8; tile_words]).collect()
                    };

                    let mut seen_gen = 0usize;
                    let mut aborted = false;

                    loop {
                        let slot_idx = {
                            let mut st = sync_mu_ref.lock().unwrap();
                            while st.gen == seen_gen && !st.finished {
                                st = sync_cv_ref.wait(st).unwrap();
                            }
                            if st.cancelled {
                                aborted = true;
                                break;
                            }
                            if st.gen == seen_gen && st.finished {
                                break;
                            }
                            seen_gen = st.gen;
                            st.active_slot
                        };

                        {
                            let guard = slot_pair_ref[slot_idx].read().unwrap();
                            let n_in = guard.n_in_batch;
                            let tables = &guard.tables;
                            let coeffs = &guard.coeffs;

                            loop {
                                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                    aborted = true;
                                    break;
                                }
                                let cid = next_batch_ref.fetch_add(1, Ordering::AcqRel);
                                if cid >= num_chunks {
                                    break;
                                }
                                let mut ch = chunks_ref[cid].lock().unwrap();
                                let w_start = ch.w_start;
                                let my_words = ch.w_end - w_start;
                                let RepairChunk {
                                    ref mut rhs_lo,
                                    ref mut rhs_hi,
                                    ..
                                } = *ch;

                                let mut tw0 = 0usize;
                                while tw0 < my_words {
                                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                        aborted = true;
                                        break;
                                    }
                                    let tw_len = (my_words - tw0).min(tile_words);
                                    let abs_b0 = (w_start + tw0) * 2;
                                    let abs_b1 = abs_b0 + tw_len * 2;

                                    if use_gfni_bytes {
                                        for sl in 0..n_in {
                                            deinterleave_slice(
                                                &guard.bufs[sl][abs_b0..abs_b1],
                                                &mut nib_n0[sl][..tw_len],
                                                &mut nib_n1[sl][..tw_len],
                                            );
                                        }
                                        let mut r = 0usize;
                                        if use_4out {
                                            while r + 3 < m {
                                                let (l0, l123) = rhs_lo.split_at_mut(r + 1);
                                                let (l1, l23) = l123.split_at_mut(1);
                                                let (l2, l3) = l23.split_at_mut(1);
                                                let (h0, h123) = rhs_hi.split_at_mut(r + 1);
                                                let (h1, h23) = h123.split_at_mut(1);
                                                let (h2, h3) = h23.split_at_mut(1);
                                                let d0_lo = &mut l0[r][tw0..tw0 + tw_len];
                                                let d0_hi = &mut h0[r][tw0..tw0 + tw_len];
                                                let d1_lo = &mut l1[0][tw0..tw0 + tw_len];
                                                let d1_hi = &mut h1[0][tw0..tw0 + tw_len];
                                                let d2_lo = &mut l2[0][tw0..tw0 + tw_len];
                                                let d2_hi = &mut h2[0][tw0..tw0 + tw_len];
                                                let d3_lo = &mut l3[0][tw0..tw0 + tw_len];
                                                let d3_hi = &mut h3[0][tw0..tw0 + tw_len];
                                                for sl in 0..n_in {
                                                    let b = sl * m + r;
                                                    let s_lo = &nib_n0[sl][..tw_len];
                                                    let s_hi = &nib_n1[sl][..tw_len];
                                                    if coeffs[b] != 0
                                                        && coeffs[b + 1] != 0
                                                        && coeffs[b + 2] != 0
                                                        && coeffs[b + 3] != 0
                                                    {
                                                        gf_mul_add_bytes_4out(
                                                            [
                                                                d0_lo, d0_hi, d1_lo, d1_hi, d2_lo,
                                                                d2_hi, d3_lo, d3_hi,
                                                            ],
                                                            s_lo,
                                                            s_hi,
                                                            [
                                                                &tables[b],
                                                                &tables[b + 1],
                                                                &tables[b + 2],
                                                                &tables[b + 3],
                                                            ],
                                                        );
                                                    } else {
                                                        if coeffs[b] != 0 && coeffs[b + 1] != 0 {
                                                            gf_mul_add_bytes_2out(
                                                                [d0_lo, d0_hi, d1_lo, d1_hi],
                                                                s_lo,
                                                                s_hi,
                                                                [&tables[b], &tables[b + 1]],
                                                            );
                                                        } else if coeffs[b] != 0 {
                                                            gf_mul_add_bytes_1out(
                                                                d0_lo, d0_hi, s_lo, s_hi,
                                                                &tables[b],
                                                            );
                                                        } else if coeffs[b + 1] != 0 {
                                                            gf_mul_add_bytes_1out(
                                                                d1_lo,
                                                                d1_hi,
                                                                s_lo,
                                                                s_hi,
                                                                &tables[b + 1],
                                                            );
                                                        }
                                                        if coeffs[b + 2] != 0 && coeffs[b + 3] != 0
                                                        {
                                                            gf_mul_add_bytes_2out(
                                                                [d2_lo, d2_hi, d3_lo, d3_hi],
                                                                s_lo,
                                                                s_hi,
                                                                [&tables[b + 2], &tables[b + 3]],
                                                            );
                                                        } else if coeffs[b + 2] != 0 {
                                                            gf_mul_add_bytes_1out(
                                                                d2_lo,
                                                                d2_hi,
                                                                s_lo,
                                                                s_hi,
                                                                &tables[b + 2],
                                                            );
                                                        } else if coeffs[b + 3] != 0 {
                                                            gf_mul_add_bytes_1out(
                                                                d3_lo,
                                                                d3_hi,
                                                                s_lo,
                                                                s_hi,
                                                                &tables[b + 3],
                                                            );
                                                        }
                                                    }
                                                }
                                                r += 4;
                                            }
                                        }
                                        while r + 1 < m {
                                            let (lo_left, lo_right) = rhs_lo.split_at_mut(r + 1);
                                            let (hi_left, hi_right) = rhs_hi.split_at_mut(r + 1);
                                            let d0_lo = &mut lo_left[r][tw0..tw0 + tw_len];
                                            let d0_hi = &mut hi_left[r][tw0..tw0 + tw_len];
                                            let d1_lo = &mut lo_right[0][tw0..tw0 + tw_len];
                                            let d1_hi = &mut hi_right[0][tw0..tw0 + tw_len];
                                            for sl in 0..n_in {
                                                let base_idx = sl * m + r;
                                                let c0 = coeffs[base_idx];
                                                let c1 = coeffs[base_idx + 1];
                                                let s_lo = &nib_n0[sl][..tw_len];
                                                let s_hi = &nib_n1[sl][..tw_len];
                                                if c0 != 0 && c1 != 0 {
                                                    gf_mul_add_bytes_2out(
                                                        [d0_lo, d0_hi, d1_lo, d1_hi],
                                                        s_lo,
                                                        s_hi,
                                                        [&tables[base_idx], &tables[base_idx + 1]],
                                                    );
                                                } else if c0 != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d0_lo,
                                                        d0_hi,
                                                        s_lo,
                                                        s_hi,
                                                        &tables[base_idx],
                                                    );
                                                } else if c1 != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d1_lo,
                                                        d1_hi,
                                                        s_lo,
                                                        s_hi,
                                                        &tables[base_idx + 1],
                                                    );
                                                }
                                            }
                                            r += 2;
                                        }
                                        if r < m {
                                            let d0_lo = &mut rhs_lo[r][tw0..tw0 + tw_len];
                                            let d0_hi = &mut rhs_hi[r][tw0..tw0 + tw_len];
                                            for sl in 0..n_in {
                                                let base_idx = sl * m + r;
                                                if coeffs[base_idx] != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d0_lo,
                                                        d0_hi,
                                                        &nib_n0[sl][..tw_len],
                                                        &nib_n1[sl][..tw_len],
                                                        &tables[base_idx],
                                                    );
                                                }
                                            }
                                        }
                                    } else {
                                        for sl in 0..n_in {
                                            split_interleaved_to_nibbles(
                                                &guard.bufs[sl][abs_b0..abs_b1],
                                                &mut nib_n0[sl][..tw_len],
                                                &mut nib_n1[sl][..tw_len],
                                                &mut nib_n2[sl][..tw_len],
                                                &mut nib_n3[sl][..tw_len],
                                            );
                                        }

                                        let mut r = 0usize;
                                        while r + 1 < m {
                                            let (lo_left, lo_right) = rhs_lo.split_at_mut(r + 1);
                                            let (hi_left, hi_right) = rhs_hi.split_at_mut(r + 1);
                                            let d0_lo = &mut lo_left[r][tw0..tw0 + tw_len];
                                            let d0_hi = &mut hi_left[r][tw0..tw0 + tw_len];
                                            let d1_lo = &mut lo_right[0][tw0..tw0 + tw_len];
                                            let d1_hi = &mut hi_right[0][tw0..tw0 + tw_len];

                                            for sl in 0..n_in {
                                                let base_idx = sl * m + r;
                                                let c0 = coeffs[base_idx];
                                                let c1 = coeffs[base_idx + 1];
                                                let n0 = &nib_n0[sl][..tw_len];
                                                let n1 = &nib_n1[sl][..tw_len];
                                                let n2 = &nib_n2[sl][..tw_len];
                                                let n3 = &nib_n3[sl][..tw_len];
                                                if c0 != 0 && c1 != 0 {
                                                    gf_mul_add_planar_2out(
                                                        d0_lo,
                                                        d0_hi,
                                                        d1_lo,
                                                        d1_hi,
                                                        n0,
                                                        n1,
                                                        n2,
                                                        n3,
                                                        &tables[base_idx],
                                                        &tables[base_idx + 1],
                                                    );
                                                } else if c0 != 0 {
                                                    gf_mul_add_planar_1out(
                                                        d0_lo,
                                                        d0_hi,
                                                        n0,
                                                        n1,
                                                        n2,
                                                        n3,
                                                        &tables[base_idx],
                                                    );
                                                } else if c1 != 0 {
                                                    gf_mul_add_planar_1out(
                                                        d1_lo,
                                                        d1_hi,
                                                        n0,
                                                        n1,
                                                        n2,
                                                        n3,
                                                        &tables[base_idx + 1],
                                                    );
                                                }
                                            }
                                            r += 2;
                                        }
                                        if r < m {
                                            let d0_lo = &mut rhs_lo[r][tw0..tw0 + tw_len];
                                            let d0_hi = &mut rhs_hi[r][tw0..tw0 + tw_len];
                                            for sl in 0..n_in {
                                                let base_idx = sl * m + r;
                                                if coeffs[base_idx] != 0 {
                                                    gf_mul_add_planar_1out(
                                                        d0_lo,
                                                        d0_hi,
                                                        &nib_n0[sl][..tw_len],
                                                        &nib_n1[sl][..tw_len],
                                                        &nib_n2[sl][..tw_len],
                                                        &nib_n3[sl][..tw_len],
                                                        &tables[base_idx],
                                                    );
                                                }
                                            }
                                        }
                                    }

                                    tw0 += tw_len;
                                }
                                if aborted {
                                    break;
                                }
                            }
                        }

                        {
                            let mut st = sync_mu_ref.lock().unwrap();
                            st.done_workers += 1;
                            if aborted {
                                st.cancelled = true;
                            }
                            if st.done_workers == active_workers {
                                sync_cv_ref.notify_all();
                            }
                        }
                        if aborted {
                            break;
                        }
                    }

                    if aborted || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return;
                    }

                    // Final m x m multiply `recovered = mat_inv * rhs` dynamically stolen per chunk.
                    let mut rec_lo = vec![vec![0u8; tile_words]; m];
                    let mut rec_hi = vec![vec![0u8; tile_words]; m];
                    let mut r_n0 = if use_gfni_bytes {
                        Vec::new()
                    } else {
                        vec![0u8; tile_words]
                    };
                    let mut r_n1 = if use_gfni_bytes {
                        Vec::new()
                    } else {
                        vec![0u8; tile_words]
                    };
                    let mut r_n2 = if use_gfni_bytes {
                        Vec::new()
                    } else {
                        vec![0u8; tile_words]
                    };
                    let mut r_n3 = if use_gfni_bytes {
                        Vec::new()
                    } else {
                        vec![0u8; tile_words]
                    };

                    loop {
                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            return;
                        }
                        let cid = next_final_ref.fetch_add(1, Ordering::AcqRel);
                        if cid >= num_chunks {
                            break;
                        }
                        let mut ch = chunks_ref[cid].lock().unwrap();
                        let my_words = ch.w_end - ch.w_start;
                        let mut out_interleaved: Vec<Vec<u8>> =
                            (0..m).map(|_| vec![0u8; my_words * 2]).collect();

                        let mut tw0 = 0usize;
                        while tw0 < my_words {
                            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                return;
                            }
                            let tw_len = (my_words - tw0).min(tile_words);
                            for c in 0..m {
                                rec_lo[c][..tw_len].fill(0);
                                rec_hi[c][..tw_len].fill(0);
                            }
                            if use_gfni_bytes {
                                for r in 0..m {
                                    let s_lo = &ch.rhs_lo[r][tw0..tw0 + tw_len];
                                    let s_hi = &ch.rhs_hi[r][tw0..tw0 + tw_len];
                                    let mut c = 0usize;
                                    if use_4out {
                                        while c + 3 < m {
                                            let (l0, l123) = rec_lo.split_at_mut(c + 1);
                                            let (l1, l23) = l123.split_at_mut(1);
                                            let (l2, l3) = l23.split_at_mut(1);
                                            let (h0, h123) = rec_hi.split_at_mut(c + 1);
                                            let (h1, h23) = h123.split_at_mut(1);
                                            let (h2, h3) = h23.split_at_mut(1);
                                            let d0_lo = &mut l0[c][..tw_len];
                                            let d0_hi = &mut h0[c][..tw_len];
                                            let d1_lo = &mut l1[0][..tw_len];
                                            let d1_hi = &mut h1[0][..tw_len];
                                            let d2_lo = &mut l2[0][..tw_len];
                                            let d2_hi = &mut h2[0][..tw_len];
                                            let d3_lo = &mut l3[0][..tw_len];
                                            let d3_hi = &mut h3[0][..tw_len];
                                            if inv_coeffs_ref[c][r] != 0
                                                && inv_coeffs_ref[c + 1][r] != 0
                                                && inv_coeffs_ref[c + 2][r] != 0
                                                && inv_coeffs_ref[c + 3][r] != 0
                                            {
                                                gf_mul_add_bytes_4out(
                                                    [
                                                        d0_lo, d0_hi, d1_lo, d1_hi, d2_lo, d2_hi,
                                                        d3_lo, d3_hi,
                                                    ],
                                                    s_lo,
                                                    s_hi,
                                                    [
                                                        &inv_tables_ref[c][r],
                                                        &inv_tables_ref[c + 1][r],
                                                        &inv_tables_ref[c + 2][r],
                                                        &inv_tables_ref[c + 3][r],
                                                    ],
                                                );
                                            } else {
                                                if inv_coeffs_ref[c][r] != 0
                                                    && inv_coeffs_ref[c + 1][r] != 0
                                                {
                                                    gf_mul_add_bytes_2out(
                                                        [d0_lo, d0_hi, d1_lo, d1_hi],
                                                        s_lo,
                                                        s_hi,
                                                        [
                                                            &inv_tables_ref[c][r],
                                                            &inv_tables_ref[c + 1][r],
                                                        ],
                                                    );
                                                } else if inv_coeffs_ref[c][r] != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d0_lo,
                                                        d0_hi,
                                                        s_lo,
                                                        s_hi,
                                                        &inv_tables_ref[c][r],
                                                    );
                                                } else if inv_coeffs_ref[c + 1][r] != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d1_lo,
                                                        d1_hi,
                                                        s_lo,
                                                        s_hi,
                                                        &inv_tables_ref[c + 1][r],
                                                    );
                                                }
                                                if inv_coeffs_ref[c + 2][r] != 0
                                                    && inv_coeffs_ref[c + 3][r] != 0
                                                {
                                                    gf_mul_add_bytes_2out(
                                                        [d2_lo, d2_hi, d3_lo, d3_hi],
                                                        s_lo,
                                                        s_hi,
                                                        [
                                                            &inv_tables_ref[c + 2][r],
                                                            &inv_tables_ref[c + 3][r],
                                                        ],
                                                    );
                                                } else if inv_coeffs_ref[c + 2][r] != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d2_lo,
                                                        d2_hi,
                                                        s_lo,
                                                        s_hi,
                                                        &inv_tables_ref[c + 2][r],
                                                    );
                                                } else if inv_coeffs_ref[c + 3][r] != 0 {
                                                    gf_mul_add_bytes_1out(
                                                        d3_lo,
                                                        d3_hi,
                                                        s_lo,
                                                        s_hi,
                                                        &inv_tables_ref[c + 3][r],
                                                    );
                                                }
                                            }
                                            c += 4;
                                        }
                                    }
                                    while c + 1 < m {
                                        let (lo_left, lo_right) = rec_lo.split_at_mut(c + 1);
                                        let (hi_left, hi_right) = rec_hi.split_at_mut(c + 1);
                                        let d0_lo = &mut lo_left[c][..tw_len];
                                        let d0_hi = &mut hi_left[c][..tw_len];
                                        let d1_lo = &mut lo_right[0][..tw_len];
                                        let d1_hi = &mut hi_right[0][..tw_len];
                                        let k0 = inv_coeffs_ref[c][r];
                                        let k1 = inv_coeffs_ref[c + 1][r];
                                        if k0 != 0 && k1 != 0 {
                                            gf_mul_add_bytes_2out(
                                                [d0_lo, d0_hi, d1_lo, d1_hi],
                                                s_lo,
                                                s_hi,
                                                [&inv_tables_ref[c][r], &inv_tables_ref[c + 1][r]],
                                            );
                                        } else if k0 != 0 {
                                            gf_mul_add_bytes_1out(
                                                d0_lo,
                                                d0_hi,
                                                s_lo,
                                                s_hi,
                                                &inv_tables_ref[c][r],
                                            );
                                        } else if k1 != 0 {
                                            gf_mul_add_bytes_1out(
                                                d1_lo,
                                                d1_hi,
                                                s_lo,
                                                s_hi,
                                                &inv_tables_ref[c + 1][r],
                                            );
                                        }
                                        c += 2;
                                    }
                                    if c < m && inv_coeffs_ref[c][r] != 0 {
                                        gf_mul_add_bytes_1out(
                                            &mut rec_lo[c][..tw_len],
                                            &mut rec_hi[c][..tw_len],
                                            s_lo,
                                            s_hi,
                                            &inv_tables_ref[c][r],
                                        );
                                    }
                                }
                            } else {
                                for r in 0..m {
                                    split_planar_to_nibbles(
                                        &ch.rhs_lo[r][tw0..tw0 + tw_len],
                                        &ch.rhs_hi[r][tw0..tw0 + tw_len],
                                        &mut r_n0[..tw_len],
                                        &mut r_n1[..tw_len],
                                        &mut r_n2[..tw_len],
                                        &mut r_n3[..tw_len],
                                    );
                                    let mut c = 0usize;
                                    while c + 1 < m {
                                        let (lo_left, lo_right) = rec_lo.split_at_mut(c + 1);
                                        let (hi_left, hi_right) = rec_hi.split_at_mut(c + 1);
                                        let d0_lo = &mut lo_left[c][..tw_len];
                                        let d0_hi = &mut hi_left[c][..tw_len];
                                        let d1_lo = &mut lo_right[0][..tw_len];
                                        let d1_hi = &mut hi_right[0][..tw_len];
                                        let k0 = inv_coeffs_ref[c][r];
                                        let k1 = inv_coeffs_ref[c + 1][r];
                                        if k0 != 0 && k1 != 0 {
                                            gf_mul_add_planar_2out(
                                                d0_lo,
                                                d0_hi,
                                                d1_lo,
                                                d1_hi,
                                                &r_n0[..tw_len],
                                                &r_n1[..tw_len],
                                                &r_n2[..tw_len],
                                                &r_n3[..tw_len],
                                                &inv_tables_ref[c][r],
                                                &inv_tables_ref[c + 1][r],
                                            );
                                        } else if k0 != 0 {
                                            gf_mul_add_planar_1out(
                                                d0_lo,
                                                d0_hi,
                                                &r_n0[..tw_len],
                                                &r_n1[..tw_len],
                                                &r_n2[..tw_len],
                                                &r_n3[..tw_len],
                                                &inv_tables_ref[c][r],
                                            );
                                        } else if k1 != 0 {
                                            gf_mul_add_planar_1out(
                                                d1_lo,
                                                d1_hi,
                                                &r_n0[..tw_len],
                                                &r_n1[..tw_len],
                                                &r_n2[..tw_len],
                                                &r_n3[..tw_len],
                                                &inv_tables_ref[c + 1][r],
                                            );
                                        }
                                        c += 2;
                                    }
                                    if c < m && inv_coeffs_ref[c][r] != 0 {
                                        gf_mul_add_planar_1out(
                                            &mut rec_lo[c][..tw_len],
                                            &mut rec_hi[c][..tw_len],
                                            &r_n0[..tw_len],
                                            &r_n1[..tw_len],
                                            &r_n2[..tw_len],
                                            &r_n3[..tw_len],
                                            &inv_tables_ref[c][r],
                                        );
                                    }
                                }
                            }
                            let b0 = tw0 * 2;
                            let b1 = b0 + tw_len * 2;
                            for c in 0..m {
                                interleave_slice(
                                    &rec_lo[c][..tw_len],
                                    &rec_hi[c][..tw_len],
                                    &mut out_interleaved[c][b0..b1],
                                );
                            }
                            tw0 += tw_len;
                        }

                        ch.out_interleaved = out_interleaved;
                        ch.rhs_lo = Vec::new();
                        ch.rhs_hi = Vec::new();
                    }
                }));
            }

            // Producer loop on current thread: read next batch into inactive slot concurrently
            // while workers crunch the active slot.
            let mut next_write_slot = 0usize;
            for batch_indices in valid_slice_indices.chunks(batch_cap) {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    let mut st = sync_mu_ref.lock().unwrap();
                    st.cancelled = true;
                    st.finished = true;
                    sync_cv_ref.notify_all();
                    break;
                }

                // Fill `next_write_slot` while workers are busy on `1 - next_write_slot`.
                let mut fill_err: Option<NzbError> = None;
                {
                    let mut guard = slot_pair_ref[next_write_slot].write().unwrap();
                    guard.n_in_batch = 0;
                    guard.tables.clear();
                    guard.coeffs.clear();
                    for (slot, &gidx) in batch_indices.iter().enumerate() {
                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            fill_err = Some(NzbError::Cancelled);
                            break;
                        }
                        let gs = &global_slices[gidx];
                        let t_r = Instant::now();
                        let (file, cur_pos) = match open_ro_files.get_mut(&gs.source_path) {
                            Some(entry) => entry,
                            None => match File::open(&gs.source_path) {
                                Ok(f) => {
                                    if stripe_size == slice_size {
                                        advise_sequential_read(&f);
                                    }
                                    open_ro_files.insert(gs.source_path.clone(), (f, 0));
                                    open_ro_files.get_mut(&gs.source_path).unwrap()
                                }
                                Err(e) => {
                                    fill_err = Some(e.into());
                                    break;
                                }
                            },
                        };
                        let canonical_slice_start = (gs.local_idx as u64) * set.slice_size;
                        let slice_data_len =
                            gs.file_len
                                .saturating_sub(canonical_slice_start)
                                .min(set.slice_size) as usize;
                        let buf = &mut guard.bufs[slot][..stripe_len];
                        if stripe_off < slice_data_len {
                            let read_len = (slice_data_len - stripe_off).min(stripe_len);
                            let read_off = gs.source_offset + (stripe_off as u64);
                            let read_res = if *cur_pos != read_off {
                                file.seek(SeekFrom::Start(read_off))
                                    .and_then(|_| file.read_exact(&mut buf[..read_len]))
                            } else {
                                file.read_exact(&mut buf[..read_len])
                            };
                            if let Err(e) = read_res {
                                *cur_pos = u64::MAX;
                                fill_err = Some(e.into());
                                break;
                            }
                            *cur_pos = read_off + read_len as u64;
                            disk_read_bytes += read_len as u64;
                            if read_len < stripe_len {
                                buf[read_len..].fill(0);
                            }
                        } else {
                            buf.fill(0);
                        }
                        read_dur += t_r.elapsed();
                        let t_coeff = Instant::now();
                        let base = constants[gidx];
                        for &(exp, _) in rec_ref {
                            let coeff = gf_pow(base, exp);
                            guard.coeffs.push(coeff);
                            guard.tables.push(build_nibble_table(coeff));
                        }
                        gf_dur += t_coeff.elapsed();
                        guard.n_in_batch += 1;
                    }
                }

                if let Some(err) = fill_err {
                    io_error = Some(err);
                    let mut st = sync_mu_ref.lock().unwrap();
                    st.cancelled = true;
                    st.finished = true;
                    sync_cv_ref.notify_all();
                    break;
                }

                // Wait for workers to finish the previous batch before publishing.
                {
                    let t_wait = Instant::now();
                    let mut st = sync_mu_ref.lock().unwrap();
                    while st.done_workers < active_workers && !st.cancelled {
                        st = sync_cv_ref.wait(st).unwrap();
                    }
                    if st.cancelled {
                        st.finished = true;
                        sync_cv_ref.notify_all();
                        gf_dur += t_wait.elapsed();
                        break;
                    }
                    next_batch_ref.store(0, Ordering::Release);
                    st.active_slot = next_write_slot;
                    st.done_workers = 0;
                    st.gen += 1;
                    sync_cv_ref.notify_all();
                    gf_dur += t_wait.elapsed();
                }
                next_write_slot ^= 1;
            }

            // Signal completion once final batch finishes, and wait for workers' final m x m multiply.
            let t_final = Instant::now();
            {
                let mut st = sync_mu_ref.lock().unwrap();
                while st.done_workers < active_workers && !st.cancelled {
                    st = sync_cv_ref.wait(st).unwrap();
                }
                st.finished = true;
                sync_cv_ref.notify_all();
            }

            for h in handles {
                h.join().expect("PAR2 repair worker panicked");
            }
            gf_dur += t_final.elapsed();
        });

        if let Some(err) = io_error {
            return Err(err);
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) || sync_mu.lock().unwrap().cancelled {
            return Err(NzbError::Cancelled);
        }

        // Hash chunk outputs directly in ascending order without allocating a duplicate
        // `m * stripe_len` gather matrix, keeping live memory bounded to `<= 2 * m * stripe_len`.
        let t_hash = Instant::now();
        let chunks_done: Vec<RepairChunk> = chunks
            .into_iter()
            .map(|ch| ch.into_inner().unwrap())
            .collect();
        let hash_workers = active_workers.min(md5_groups.len()).max(1);
        let groups_per_worker = md5_groups.len().div_ceil(hash_workers);
        let per_worker = groups_per_worker * md5_group;
        if hash_workers <= 1 {
            for (column, crc) in crc_hashers.iter_mut().enumerate() {
                for ch in &chunks_done {
                    crc.update(&ch.out_interleaved[column]);
                }
            }
            for (g_idx, group) in md5_groups.iter_mut().enumerate() {
                let col0 = g_idx * md5_group;
                let count = (m - col0).min(md5_group);
                let mut lane_slices: [&[u8]; md5_lanes::MAX_LANES] = [&[]; md5_lanes::MAX_LANES];
                for ch in &chunks_done {
                    for (j, slot) in lane_slices.iter_mut().take(count).enumerate() {
                        *slot = ch.out_interleaved[col0 + j].as_slice();
                    }
                    group.update(&lane_slices[..count]);
                }
            }
        } else {
            std::thread::scope(|s| {
                let chunks_ro = &chunks_done;
                for (worker, (crcs, hashers)) in crc_hashers
                    .chunks_mut(per_worker)
                    .zip(md5_groups.chunks_mut(groups_per_worker))
                    .enumerate()
                {
                    s.spawn(move || {
                        let base_col = worker * per_worker;
                        for (i, crc) in crcs.iter_mut().enumerate() {
                            let column = base_col + i;
                            for ch in chunks_ro {
                                crc.update(&ch.out_interleaved[column]);
                            }
                        }
                        for (g_idx, group) in hashers.iter_mut().enumerate() {
                            let col0 = base_col + g_idx * md5_group;
                            let count = (m - col0).min(md5_group);
                            let mut lane_slices: [&[u8]; md5_lanes::MAX_LANES] =
                                [&[]; md5_lanes::MAX_LANES];
                            for ch in chunks_ro {
                                for (j, slot) in lane_slices.iter_mut().take(count).enumerate() {
                                    *slot = ch.out_interleaved[col0 + j].as_slice();
                                }
                                group.update(&lane_slices[..count]);
                            }
                        }
                    });
                }
            });
        }
        gf_dur += t_hash.elapsed();

        // Assemble each recovered slice into a single reusable `1 * stripe_len` buffer and write it.
        let t_write = Instant::now();
        let mut write_buf = vec![0u8; stripe_len];
        for (c, &gidx) in missing_indices.iter().enumerate() {
            let gs = &global_slices[gidx];

            let file = match rw_files.get_mut(&gs.filename) {
                Some(f) => f,
                None => {
                    let fpath = safe_par2_target_path(work_dir, &gs.filename)?;
                    let f = if reconstruct_files.contains(&gs.filename) {
                        let tmp_path = par2_temp_path_for_target(&fpath, work_dir);
                        if let Some(parent) = tmp_path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        temp_guard.track(tmp_path.clone());
                        OpenOptions::new()
                            .create(true)
                            .truncate(true)
                            .read(true)
                            .write(true)
                            .open(&tmp_path)?
                    } else {
                        if let Some(parent) = fpath.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        if in_place && fpath.exists() {
                            OpenOptions::new().read(true).write(true).open(&fpath)?
                        } else {
                            OpenOptions::new()
                                .create(true)
                                .truncate(false)
                                .read(true)
                                .write(true)
                                .open(&fpath)?
                        }
                    };
                    rw_files.insert(gs.filename.clone(), f);
                    rw_files.get_mut(&gs.filename).unwrap()
                }
            };
            let abs_off = (gs.local_idx as u64) * set.slice_size + (stripe_off as u64);
            if abs_off < gs.file_len {
                let write_len = ((gs.file_len - abs_off).min(stripe_len as u64)) as usize;
                for ch in &chunks_done {
                    let dst_start = ch.w_start * 2;
                    if dst_start >= write_len {
                        break;
                    }
                    let dst_end = (ch.w_end * 2).min(write_len);
                    write_buf[dst_start..dst_end]
                        .copy_from_slice(&ch.out_interleaved[c][..dst_end - dst_start]);
                }
                file.seek(SeekFrom::Start(abs_off))?;
                file.write_all(&write_buf[..write_len])?;
                repaired_files_set.insert(gs.filename.clone());
            }
        }
        write_dur += t_write.elapsed();
        drop(chunks_done);

        stripe_off += stripe_len;
    }

    #[cfg(unix)]
    drop(rec_files);
    drop(slot_pair);

    // For files requiring atomic reconstruction (renamed, missing, or byte-shifted), copy all
    // their valid slices from `(source_path, source_offset)` into the sibling staging temp file.
    if !reconstruct_files.is_empty() {
        let mut copy_buf = vec![0u8; 256 * 1024];
        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            if !reconstruct_files.contains(&desc.filename) {
                continue;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            let dst_file = match rw_files.get_mut(&desc.filename) {
                Some(f) => f,
                None => {
                    let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
                    let tmp_path = par2_temp_path_for_target(&target_path, work_dir);
                    if let Some(parent) = tmp_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    temp_guard.track(tmp_path.clone());
                    let t_w_open = Instant::now();
                    let f = OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .read(true)
                        .write(true)
                        .open(&tmp_path)?;
                    write_dur += t_w_open.elapsed();
                    rw_files.insert(desc.filename.clone(), f);
                    rw_files.get_mut(&desc.filename).unwrap()
                }
            };
            for gs in global_slices
                .iter()
                .filter(|g| g.file_id == *fid && g.valid)
            {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(NzbError::Cancelled);
                }
                let canonical_off = (gs.local_idx as u64) * set.slice_size;
                let want_len = gs
                    .file_len
                    .saturating_sub(canonical_off)
                    .min(set.slice_size) as usize;
                let t_r_open = Instant::now();
                let (src_file, src_pos) = match open_ro_files.get_mut(&gs.source_path) {
                    Some(entry) => entry,
                    None => {
                        let f = File::open(&gs.source_path)?;
                        advise_sequential_read(&f);
                        open_ro_files.insert(gs.source_path.clone(), (f, 0));
                        open_ro_files.get_mut(&gs.source_path).unwrap()
                    }
                };
                if *src_pos != gs.source_offset {
                    if let Err(e) = src_file.seek(SeekFrom::Start(gs.source_offset)) {
                        *src_pos = u64::MAX;
                        return Err(e.into());
                    }
                    *src_pos = gs.source_offset;
                }
                read_dur += t_r_open.elapsed();
                let t_w_seek = Instant::now();
                dst_file.seek(SeekFrom::Start(canonical_off))?;
                write_dur += t_w_seek.elapsed();
                let mut rem = want_len;
                while rem > 0 {
                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return Err(NzbError::Cancelled);
                    }
                    let chunk = rem.min(copy_buf.len());
                    let t_r = Instant::now();
                    if let Err(e) = src_file.read_exact(&mut copy_buf[..chunk]) {
                        *src_pos = u64::MAX;
                        return Err(e.into());
                    }
                    *src_pos = src_pos.saturating_add(chunk as u64);
                    read_dur += t_r.elapsed();
                    let t_w = Instant::now();
                    dst_file.write_all(&copy_buf[..chunk])?;
                    write_dur += t_w.elapsed();
                    disk_read_bytes += chunk as u64;
                    rem -= chunk;
                }
            }
            repaired_files_set.insert(desc.filename.clone());
        }
    }
    drop(open_ro_files);

    // Ensure exact target lengths & flush
    let t_sync = Instant::now();
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            if let Some(f) = rw_files.get_mut(&desc.filename) {
                f.set_len(desc.length)?;
                f.sync_data()?;
            }
        }
    }
    sync_dur += t_sync.elapsed();
    drop(rw_files);

    // Post-repair verification:
    // 1. Verify every reconstructed slice's in-memory MD5 + CRC32 against IFSC checksums (0 extra reads!).
    // 2. For reconstructed staging temp files or files lacking complete IFSC checksums, verify
    //    length + bounded 256 KiB streaming MD5 BEFORE atomically renaming onto canonical paths.
    let t_fin = Instant::now();
    let mut verified_after = true;
    let md5s = md5_groups.into_iter().flat_map(RepairMd5::finish);
    for (c, (md5, crc_h)) in md5s.zip(crc_hashers).enumerate() {
        let gs = &global_slices[missing_indices[c]];
        if let Some(csums) = set.checksums.get(&gs.file_id) {
            if let Some(expected) = csums.get(gs.local_idx) {
                let actual = Par2SliceChecksum {
                    md5,
                    crc32: crc_h.finalize(),
                };
                if actual != *expected {
                    verified_after = false;
                    break;
                }
            }
        }
    }
    gf_dur += t_fin.elapsed();

    if verified_after {
        let t_post_verify = Instant::now();
        for fid in &set.recovery_file_ids {
            if let Some(desc) = set.files.get(fid) {
                let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
                let is_reconstructed = reconstruct_files.contains(&desc.filename);
                let is_zero_copy = zero_copy_renames.contains_key(&desc.filename);
                let check_path = if is_reconstructed {
                    par2_temp_path_for_target(&target_path, work_dir)
                } else if let Some((src_path, _)) = zero_copy_renames.get(&desc.filename) {
                    src_path.clone()
                } else {
                    target_path
                };
                if !check_path.exists() {
                    verified_after = false;
                    break;
                }
                let num_slices = desc.length.div_ceil(set.slice_size) as usize;
                let has_full_ifsc = set
                    .checksums
                    .get(fid)
                    .map(|v| v.len() == num_slices)
                    .unwrap_or(false);
                if (has_full_ifsc || is_zero_copy) && !is_reconstructed {
                    if std::fs::metadata(&check_path)?.len() != desc.length {
                        verified_after = false;
                        break;
                    }
                } else {
                    let (ok, read_bytes) =
                        verify_file_md5_streaming(&check_path, desc.length, &desc.hash_full)?;
                    disk_read_bytes += read_bytes;
                    if !ok {
                        verified_after = false;
                        break;
                    }
                }
            }
        }
        sync_dur += t_post_verify.elapsed();
    }

    if !verified_after {
        return Err(NzbError::Par2("Post-repair MD5 verification failed".into()));
    }

    // Atomically move verified staging temp files and zero-copy renamed files onto their
    // canonical target paths.
    temp_guard.defuse();
    let mut protected_targets: Vec<PathBuf> = canonical_paths.iter().cloned().collect();
    let mut applied_zero_copy_renames: Vec<(PathBuf, PathBuf)> =
        Vec::with_capacity(zero_copy_renames.len());
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            if reconstruct_files.contains(&desc.filename) {
                let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
                let tmp_path = par2_temp_path_for_target(&target_path, work_dir);
                atomic_rename_file(&tmp_path, &target_path, work_dir)?;
                protected_targets.push(target_path);
            } else if let Some((src_path, target_path)) = zero_copy_renames.get(&desc.filename) {
                atomic_rename_file(src_path, target_path, work_dir)?;
                consumed_extra_sources.remove(src_path);
                protected_targets.push(target_path.clone());
                applied_zero_copy_renames.push((src_path.clone(), target_path.clone()));
                repaired_files_set.insert(desc.filename.clone());
            }
        }
    }

    // Only after all target files are successfully written & verified, remove consumed extra files
    // (never deleting any path that equals or aliases a protected target file).
    let mut removed_extra_sources = Vec::new();
    for extra in &consumed_extra_sources {
        if !protected_targets
            .iter()
            .any(|target| paths_refer_to_same_file_or_eq(extra, target))
            && std::fs::remove_file(extra).is_ok()
        {
            removed_extra_sources.push(extra.clone());
        }
    }

    Ok(Par2RepairReport {
        set_id: set.set_id_hex(),
        repaired_slices: m,
        repaired_files: repaired_files_set.into_iter().collect(),
        in_place,
        verified_after_repair: verified_after,
        disk_read_bytes,
        zero_copy_renames: applied_zero_copy_renames,
        removed_extra_sources,
        all_zero_copy_renames: false,
        stripes,
        stripe_size,
        read_ms: read_dur.as_millis() as u64,
        gf_ms: gf_dur.as_millis() as u64,
        write_ms: write_dur.as_millis() as u64,
        sync_ms: sync_dur.as_millis() as u64,
    })
}

/// Pure-Rust PAR2 creator (generates spec-compliant index `.par2` + recovery volumes `.volXX+YY.par2`).
/// Allows 100% self-contained generation of genuine PAR2 sets without external `par2create`!
pub fn create_par2_set(
    files: &[PathBuf],
    output_dir: &Path,
    base_name: &str,
    slice_size: u64,
    recovery_volumes: &[(u32, u32)], // Vec of (start_exponent, slice_count)
) -> Result<Vec<PathBuf>> {
    // PAR2 requires slice_size to be a multiple of 4
    let slice_size = slice_size.max(4).div_ceil(4) * 4;
    std::fs::create_dir_all(output_dir)?;

    struct FileMeta {
        path: PathBuf,
        filename: String,
        length: u64,
        hash_full: [u8; 16],
        hash_16k: [u8; 16],
        file_id: [u8; 16],
        checksums: Vec<Par2SliceChecksum>,
    }

    let mut metas = Vec::new();
    for p in files {
        let filename = p
            .file_name()
            .ok_or_else(|| NzbError::Par2("Invalid file path".into()))?
            .to_string_lossy()
            .into_owned();
        let data = std::fs::read(p)?;
        let length = data.len() as u64;
        let hash_full: [u8; 16] = Md5::digest(&data).into();
        let hash_16k: [u8; 16] = Md5::digest(&data[..data.len().min(16384)]).into();
        let mut id_hasher = Md5::new();
        id_hasher.update(hash_16k);
        id_hasher.update(length.to_le_bytes());
        id_hasher.update(filename.as_bytes());
        let file_id: [u8; 16] = id_hasher.finalize().into();

        let num_slices = length.div_ceil(slice_size) as usize;
        let mut checksums = Vec::with_capacity(num_slices);
        for sidx in 0..num_slices {
            let start = (sidx as u64 * slice_size) as usize;
            let end = ((sidx as u64 + 1) * slice_size).min(length) as usize;
            checksums.push(compute_slice_checksum(
                &data[start..end],
                slice_size as usize,
            ));
        }

        metas.push(FileMeta {
            path: p.clone(),
            filename,
            length,
            hash_full,
            hash_16k,
            file_id,
            checksums,
        });
    }

    // Sort by file_id per PAR2 spec
    metas.sort_by_key(|m| m.file_id);

    // Build Main packet body & derive set_id = MD5(main_body)
    let mut main_body = Vec::new();
    main_body.extend_from_slice(&slice_size.to_le_bytes());
    main_body.extend_from_slice(&(metas.len() as u32).to_le_bytes());
    for m in &metas {
        main_body.extend_from_slice(&m.file_id);
    }
    let set_id: [u8; 16] = Md5::digest(&main_body).into();

    let make_packet = |pkt_type: &[u8; 16], body: &[u8]| -> Vec<u8> {
        // Pad body to multiple of 4
        let pad_len = (4 - (body.len() % 4)) % 4;
        let total_len = (64 + body.len() + pad_len) as u64;
        let mut content = Vec::with_capacity(32 + body.len() + pad_len);
        content.extend_from_slice(&set_id);
        content.extend_from_slice(pkt_type);
        content.extend_from_slice(body);
        content.resize(content.len() + pad_len, 0);
        let hash: [u8; 16] = Md5::digest(&content).into();

        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.extend_from_slice(PAR2_MAGIC);
        pkt.extend_from_slice(&total_len.to_le_bytes());
        pkt.extend_from_slice(&hash);
        pkt.extend_from_slice(&content);
        pkt
    };

    let main_pkt = make_packet(TYPE_MAIN, &main_body);
    let creator_pkt = make_packet(TYPE_CREATOR, b"NZBrush Pure-Rust PAR2");
    let mut meta_packets = Vec::new();
    meta_packets.extend_from_slice(&main_pkt);
    for m in &metas {
        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&m.file_id);
        fd_body.extend_from_slice(&m.hash_full);
        fd_body.extend_from_slice(&m.hash_16k);
        fd_body.extend_from_slice(&m.length.to_le_bytes());
        fd_body.extend_from_slice(m.filename.as_bytes());
        meta_packets.extend_from_slice(&make_packet(TYPE_FILEDESC, &fd_body));

        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(&m.file_id);
        for cs in &m.checksums {
            ifsc_body.extend_from_slice(&cs.md5);
            ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
        }
        meta_packets.extend_from_slice(&make_packet(TYPE_IFSC, &ifsc_body));
    }
    meta_packets.extend_from_slice(&creator_pkt);

    let mut created_paths = Vec::new();
    let index_path = output_dir.join(format!("{base_name}.par2"));
    std::fs::write(&index_path, &meta_packets)?;
    created_paths.push(index_path);

    // Load all input slices in order
    let mut all_slices: Vec<Vec<u8>> = Vec::new();
    for m in &metas {
        let data = std::fs::read(&m.path)?;
        let num_slices = m.length.div_ceil(slice_size) as usize;
        for sidx in 0..num_slices {
            let start = (sidx as u64 * slice_size) as usize;
            let end = ((sidx as u64 + 1) * slice_size).min(m.length) as usize;
            let mut s = vec![0u8; slice_size as usize];
            s[..end - start].copy_from_slice(&data[start..end]);
            all_slices.push(s);
        }
    }
    let constants = input_slice_constants(all_slices.len());

    for &(start_exp, count) in recovery_volumes {
        let mut vol_bytes = Vec::new();
        for offset in 0..count {
            let exp = start_exp + offset;
            let mut rec_data = vec![0u8; slice_size as usize];
            for (k, slice) in all_slices.iter().enumerate() {
                let coeff = gf_pow(constants[k], exp);
                gf_mul_add_slice(&mut rec_data, slice, coeff);
            }
            let mut body = Vec::with_capacity(4 + slice_size as usize);
            body.extend_from_slice(&exp.to_le_bytes());
            body.extend_from_slice(&rec_data);
            vol_bytes.extend_from_slice(&make_packet(TYPE_RECV_SLIC, &body));
        }
        // Include metadata copies in recovery volume just like par2cmdline
        vol_bytes.extend_from_slice(&meta_packets);
        let vol_path = output_dir.join(format!("{base_name}.vol{start_exp:02}+{count:02}.par2"));
        std::fs::write(&vol_path, &vol_bytes)?;
        created_paths.push(vol_path);
    }

    Ok(created_paths)
}
