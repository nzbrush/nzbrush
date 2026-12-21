mod disambiguate;
mod matrix;
mod xor_fast;

pub use disambiguate::disambiguate_par2_target_filenames;
use disambiguate::paths_refer_to_same_file_or_eq;
use matrix::{hash_stripe_chunks, BatchScratch, InverseMatrix, InverseScratch};

use super::gf16::{
    build_nibble_table, deinterleave_slice, gf_mul_add_slice, gf_pow, input_slice_constants,
    Gf16NibbleTable,
};
use super::md5_lanes;
use super::packets::{
    Par2FileDesc, Par2RecoverySliceData, Par2Set, Par2SliceChecksum, PAR2_MAGIC, TYPE_CREATOR,
    TYPE_FILEDESC, TYPE_IFSC, TYPE_MAIN, TYPE_RECV_SLIC,
};
#[cfg(unix)]
use super::streaming::advise_dontneed_file;
use super::streaming::{
    advise_sequential_file, atomic_rename_file, compute_slice_checksum, par2_temp_path_for_target,
    preallocate_file, safe_par2_target_path, verify_path_md5_streaming_inner, RepairMd5,
    TempFileGuard,
};
use super::verify::{
    verify_file_md5_streaming, Par2FileVerifyStatus, Par2RepairReport, Par2VerifyReport,
};
use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// 1 MiB copy buffer for valid-slice reconstruction / oversized-file truncation.
const REPAIR_COPY_BUF_SIZE: usize = 1024 * 1024;

/// Optional sequential read-ahead hint for open source files (`POSIX_FADV_SEQUENTIAL` on Linux).
#[inline]
pub(super) fn advise_sequential_read(file: &File) {
    advise_sequential_file(file);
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

fn verify_prefix_md5_streaming(
    path: &Path,
    prefix_len: u64,
    expected_md5: &[u8; 16],
) -> Result<(bool, u64)> {
    verify_path_md5_streaming_inner(path, prefix_len, expected_md5, false)
}

pub(super) struct GlobalSlice {
    pub(super) file_id: [u8; 16],
    pub(super) filename: String,
    pub(super) file_len: u64,
    pub(super) local_idx: usize,
    pub(super) valid: bool,
    pub(super) source_path: PathBuf,
    pub(super) source_offset: u64,
}

pub(super) fn create_staging_temp_file(
    target_path: &Path,
    work_dir: &Path,
    prealloc_len: Option<u64>,
    temp_guard: &mut TempFileGuard,
    write_dur: Option<&mut Duration>,
) -> Result<(PathBuf, File)> {
    let tmp_path = par2_temp_path_for_target(target_path, work_dir);
    if let Some(parent) = tmp_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    temp_guard.track(tmp_path.clone());
    let t_open = Instant::now();
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&tmp_path)?;
    if let Some(len) = prealloc_len {
        preallocate_file(&file, len);
    }
    if let Some(dur) = write_dur {
        *dur += t_open.elapsed();
    }
    Ok((tmp_path, file))
}

impl GlobalSlice {
    fn data_len(&self, slice_size: u64) -> u64 {
        self.file_len
            .saturating_sub((self.local_idx as u64).saturating_mul(slice_size))
            .min(slice_size)
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_valid_file_slices(
    fid: &[u8; 16],
    slice_size: u64,
    global_slices: &[GlobalSlice],
    open_ro_files: &mut HashMap<PathBuf, (File, u64)>,
    dst_file: &mut File,
    mut dst_pos: Option<u64>,
    copy_buf: &mut [u8],
    mut full_md5: Option<&mut Md5>,
    read_dur: &mut Duration,
    write_dur: &mut Duration,
    disk_read_bytes: &mut u64,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let slices = global_slices
        .iter()
        .filter(|g| g.file_id == *fid && g.valid);
    let total = slices
        .clone()
        .try_fold(0u64, |n, gs| n.checked_add(gs.data_len(slice_size)));
    let _progress = crate::logging::work_progress::track("rebuild", total);
    for gs in slices {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let canonical_off = (gs.local_idx as u64) * slice_size;
        let want_len = gs.data_len(slice_size) as usize;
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
        *read_dur += t_r_open.elapsed();
        if dst_pos != Some(canonical_off) {
            let t_w_seek = Instant::now();
            dst_file.seek(SeekFrom::Start(canonical_off))?;
            *write_dur += t_w_seek.elapsed();
            dst_pos = Some(canonical_off);
        }
        let mut rem = want_len;
        while rem > 0 {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            let chunk = rem.min(copy_buf.len());
            let t_read = Instant::now();
            if let Err(e) = src_file.read_exact(&mut copy_buf[..chunk]) {
                *src_pos = u64::MAX;
                return Err(e.into());
            }
            *read_dur += t_read.elapsed();
            *src_pos = src_pos.saturating_add(chunk as u64);
            let t_write = Instant::now();
            dst_file.write_all(&copy_buf[..chunk])?;
            crate::logging::work_progress::advance(chunk as u64);
            *write_dur += t_write.elapsed();
            if let Some(pos) = dst_pos.as_mut() {
                *pos = pos.saturating_add(chunk as u64);
            }
            if let Some(hasher) = full_md5.as_deref_mut() {
                hasher.update(&copy_buf[..chunk]);
            }
            *disk_read_bytes += chunk as u64;
            rem -= chunk;
        }
    }
    Ok(())
}

/// Truncate an oversized intact canonical file on disk (either `in_place` via `set_len` or by
/// staging a truncated copy into its sibling temp file and marking it in `reconstruct_files`).
#[allow(clippy::too_many_arguments)]
fn maybe_truncate_oversized_canonical_file(
    work_dir: &Path,
    desc: &Par2FileDesc,
    in_place: bool,
    temp_guard: &mut TempFileGuard,
    reconstruct_files: &mut HashSet<String>,
    repaired_files_set: &mut BTreeSet<String>,
    copy_buf: &mut [u8],
    disk_read_bytes: &mut u64,
    sync_dur: &mut Duration,
) -> Result<()> {
    let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
    if !std::fs::metadata(&target_path).is_ok_and(|meta| meta.is_file() && meta.len() > desc.length)
    {
        return Ok(());
    }
    let (ok, read_b) = verify_prefix_md5_streaming(&target_path, desc.length, &desc.hash_full)?;
    *disk_read_bytes += read_b;
    if !ok {
        return Err(NzbError::Par2("Post-repair MD5 verification failed".into()));
    }
    let t_sync = Instant::now();
    if in_place {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target_path)?;
        f.set_len(desc.length)?;
        f.sync_data()?;
    } else {
        let (_, mut dst) =
            create_staging_temp_file(&target_path, work_dir, Some(desc.length), temp_guard, None)?;
        let mut src = File::open(&target_path)?;
        advise_sequential_read(&src);
        let mut left = desc.length;
        while left > 0 {
            let chunk = (left as usize).min(copy_buf.len());
            src.read_exact(&mut copy_buf[..chunk])?;
            dst.write_all(&copy_buf[..chunk])?;
            *disk_read_bytes += chunk as u64;
            left -= chunk as u64;
        }
        dst.set_len(desc.length)?;
        dst.sync_data()?;
        reconstruct_files.insert(desc.filename.clone());
    }
    *sync_dur += t_sync.elapsed();
    repaired_files_set.insert(desc.filename.clone());
    Ok(())
}

type FinalizedRepairOutcome = (Vec<(PathBuf, PathBuf)>, Vec<PathBuf>, bool);

/// Atomically move verified staging temp files and zero-copy renamed files onto their canonical
/// target paths, then remove consumed extra/obfuscated source files.
#[allow(clippy::too_many_arguments)]
fn finalize_repaired_targets_and_cleanup(
    set: &Par2Set,
    work_dir: &Path,
    canonical_paths: &HashSet<PathBuf>,
    reconstruct_files: &HashSet<String>,
    zero_copy_renames: &HashMap<String, (PathBuf, PathBuf)>,
    consumed_extra_sources: &mut BTreeSet<PathBuf>,
    repaired_files_set: &mut BTreeSet<String>,
    temp_guard: &mut TempFileGuard,
) -> Result<FinalizedRepairOutcome> {
    temp_guard.defuse();
    let mut protected_targets: Vec<PathBuf> = canonical_paths.iter().cloned().collect();
    let mut applied_zero_copy_renames: Vec<(PathBuf, PathBuf)> =
        Vec::with_capacity(zero_copy_renames.len());
    let mut overwrote_distinct_target = false;

    for fid in &set.recovery_file_ids {
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        if reconstruct_files.contains(&desc.filename) {
            let target_path = safe_par2_target_path(work_dir, &desc.filename)?;
            let tmp_path = par2_temp_path_for_target(&target_path, work_dir);
            atomic_rename_file(&tmp_path, &target_path, work_dir)?;
            protected_targets.push(target_path);
            repaired_files_set.insert(desc.filename.clone());
        } else if let Some((src_path, target_path)) = zero_copy_renames.get(&desc.filename) {
            if std::fs::symlink_metadata(target_path).is_ok()
                && !paths_refer_to_same_file_or_eq(src_path, target_path)
            {
                overwrote_distinct_target = true;
            }
            atomic_rename_file(src_path, target_path, work_dir)?;
            consumed_extra_sources.remove(src_path);
            protected_targets.push(target_path.clone());
            applied_zero_copy_renames.push((src_path.clone(), target_path.clone()));
            repaired_files_set.insert(desc.filename.clone());
        }
    }

    let mut removed_extra_sources = Vec::new();
    for extra in consumed_extra_sources.iter() {
        if !protected_targets
            .iter()
            .any(|target| paths_refer_to_same_file_or_eq(extra, target))
            && std::fs::remove_file(extra).is_ok()
        {
            removed_extra_sources.push(extra.clone());
        }
    }

    Ok((
        applied_zero_copy_renames,
        removed_extra_sources,
        overwrote_distinct_target,
    ))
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

    let mut global_slices = Vec::new();
    let status_map: HashMap<&str, &Par2FileVerifyStatus> = verify
        .files
        .iter()
        .map(|f| (f.filename.as_str(), f))
        .collect();

    let mut reconstruct_files: HashSet<String> = HashSet::new();
    let mut consumed_extra_sources: BTreeSet<PathBuf> = BTreeSet::new();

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
        let mut repaired_files_set = BTreeSet::new();
        let mut copy_buf = vec![0u8; REPAIR_COPY_BUF_SIZE];
        let mut disk_read_bytes = 0u64;
        let mut read_dur = Duration::ZERO;
        let mut write_dur = Duration::ZERO;
        let mut sync_dur = Duration::ZERO;
        let had_byte_copy = !reconstruct_files.is_empty();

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
            let (_, mut tmp_file) = create_staging_temp_file(
                &target_path,
                work_dir,
                Some(desc.length),
                &mut temp_guard,
                Some(&mut write_dur),
            )?;
            let mut full_md5 = Md5::new();
            copy_valid_file_slices(
                fid,
                set.slice_size,
                &global_slices,
                &mut open_ro_files,
                &mut tmp_file,
                Some(0),
                &mut copy_buf,
                Some(&mut full_md5),
                &mut read_dur,
                &mut write_dur,
                &mut disk_read_bytes,
                cancel,
            )?;

            let t_sync = Instant::now();
            tmp_file.set_len(desc.length)?;
            tmp_file.sync_data()?;
            sync_dur += t_sync.elapsed();
            drop(tmp_file);

            let actual_full: [u8; 16] = full_md5.finalize().into();
            if actual_full != desc.hash_full {
                return Err(NzbError::Par2("Post-repair MD5 verification failed".into()));
            }
            repaired_files_set.insert(desc.filename.clone());
        }

        drop(open_ro_files);
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }

        for fid in &set.recovery_file_ids {
            let Some(desc) = set.files.get(fid) else {
                continue;
            };
            if !reconstruct_files.contains(&desc.filename)
                && !zero_copy_renames.contains_key(&desc.filename)
                && !status_map
                    .get(desc.filename.as_str())
                    .is_some_and(|st| st.ignored || st.unsafe_path)
            {
                maybe_truncate_oversized_canonical_file(
                    work_dir,
                    desc,
                    in_place,
                    &mut temp_guard,
                    &mut reconstruct_files,
                    &mut repaired_files_set,
                    &mut copy_buf,
                    &mut disk_read_bytes,
                    &mut sync_dur,
                )?;
            }
        }

        let (applied_zero_copy_renames, removed_extra_sources, overwrote_distinct_target) =
            finalize_repaired_targets_and_cleanup(
                set,
                work_dir,
                &canonical_paths,
                &reconstruct_files,
                &zero_copy_renames,
                &mut consumed_extra_sources,
                &mut repaired_files_set,
                &mut temp_guard,
            )?;
        let repaired_files: Vec<String> = repaired_files_set.into_iter().collect();
        let all_zero_copy_renames = !had_byte_copy
            && removed_extra_sources.is_empty()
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

    // Build & invert m x m Vandermonde matrix over GF(2^16) and precompute nibble tables
    // (skipped on the pure XOR fast path `m == 1 && rec_exponents[0] == 0`).
    let rec_exponents: Vec<u32> = chosen_recovery.iter().map(|&(exp, _)| exp).collect();
    let use_single_slice_xor = m == 1 && rec_exponents[0] == 0;
    let inv_matrix = if use_single_slice_xor {
        None
    } else {
        let t_mat = Instant::now();
        let inv = InverseMatrix::invert(&constants, &missing_indices, &rec_exponents)?;
        gf_dur += t_mat.elapsed();
        Some(inv)
    };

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

    // Count each source slice once, on read for intact slices and on
    // successful reconstruction for missing ones. Exclude stripe padding.
    let total = global_slices
        .iter()
        .try_fold(0u64, |n, gs| n.checked_add(gs.data_len(set.slice_size)));
    let progress = crate::logging::work_progress::track("repair", total);
    if use_single_slice_xor {
        xor_fast::repair_single_slice_xor(
            set,
            work_dir,
            &global_slices,
            &valid_slice_indices,
            missing_indices[0],
            chosen_recovery[0].1,
            #[cfg(unix)]
            &rec_files,
            &reconstruct_files,
            in_place,
            threads,
            stripe_size,
            batch_cap,
            &mut open_ro_files,
            &mut rw_files,
            &mut repaired_files_set,
            &mut temp_guard,
            &mut crc_hashers[0],
            &mut md5_groups[0],
            &mut disk_read_bytes,
            &mut stripes,
            &mut read_dur,
            &mut gf_dur,
            &mut write_dur,
            cancel,
        )?;
    } else {
        let inv_matrix = inv_matrix.as_ref().unwrap();
        let unit_table = build_nibble_table(1);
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
            let alloc_inline =
                active_workers <= 1 || m.saturating_mul(stripe_len) <= 4 * 1024 * 1024;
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
            let inv_ref = inv_matrix;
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
                        let mut batch_scratch =
                            BatchScratch::new(batch_cap, tile_words, use_gfni_bytes);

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

                                    aborted = batch_scratch.accumulate_chunk(
                                        rhs_lo,
                                        rhs_hi,
                                        w_start,
                                        my_words,
                                        tile_words,
                                        &guard.bufs,
                                        n_in,
                                        tables,
                                        coeffs,
                                        use_gfni_bytes,
                                        use_4out,
                                        cancel,
                                    );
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
                        let mut inv_scratch = InverseScratch::new(m, tile_words, use_gfni_bytes);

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
                            let Some(out_interleaved) = inv_ref.multiply_chunk(
                                &ch.rhs_lo,
                                &ch.rhs_hi,
                                my_words,
                                tile_words,
                                &mut inv_scratch,
                                use_gfni_bytes,
                                use_4out,
                                cancel,
                            ) else {
                                return;
                            };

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
                        let t_batch_read = Instant::now();
                        for (slot, &gidx) in batch_indices.iter().enumerate() {
                            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                fill_err = Some(NzbError::Cancelled);
                                break;
                            }
                            let gs = &global_slices[gidx];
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
                                crate::logging::work_progress::advance(read_len as u64);
                                if read_len < stripe_len {
                                    buf[read_len..].fill(0);
                                }
                            } else {
                                buf.fill(0);
                            }
                            guard.n_in_batch += 1;
                        }
                        read_dur += t_batch_read.elapsed();
                        if fill_err.is_none() {
                            let t_coeff = Instant::now();
                            for &gidx in batch_indices.iter().take(guard.n_in_batch) {
                                let base = constants[gidx];
                                for &(exp, _) in rec_ref {
                                    if exp == 0 {
                                        guard.coeffs.push(1);
                                        guard.tables.push(unit_table);
                                    } else {
                                        let coeff = gf_pow(base, exp);
                                        guard.coeffs.push(coeff);
                                        guard.tables.push(build_nibble_table(coeff));
                                    }
                                }
                            }
                            gf_dur += t_coeff.elapsed();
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
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                || sync_mu.lock().unwrap().cancelled
            {
                return Err(NzbError::Cancelled);
            }

            // Hash chunk outputs directly in ascending order without allocating a duplicate
            // `m * stripe_len` gather matrix, keeping live memory bounded to `<= 2 * m * stripe_len`.
            let t_hash = Instant::now();
            let chunks_done: Vec<RepairChunk> = chunks
                .into_iter()
                .map(|ch| ch.into_inner().unwrap())
                .collect();
            let chunk_outs: Vec<&[Vec<u8>]> = chunks_done
                .iter()
                .map(|ch| ch.out_interleaved.as_slice())
                .collect();
            hash_stripe_chunks(
                &chunk_outs,
                m,
                active_workers,
                md5_group,
                &mut crc_hashers,
                &mut md5_groups,
            );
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
                            create_staging_temp_file(
                                &fpath,
                                work_dir,
                                Some(gs.file_len),
                                &mut temp_guard,
                                None,
                            )?
                            .1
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
                    crate::logging::work_progress::advance(write_len as u64);
                    repaired_files_set.insert(gs.filename.clone());
                }
            }
            write_dur += t_write.elapsed();
            drop(chunks_done);

            stripe_off += stripe_len;
        }
        drop(slot_pair);
    }

    #[cfg(unix)]
    {
        for f in rec_files.values() {
            if let Ok(meta) = f.metadata() {
                advise_dontneed_file(f, 0, meta.len());
            }
        }
        drop(rec_files);
    }

    drop(progress);

    // For files requiring atomic reconstruction (renamed, missing, or byte-shifted), copy all
    // their valid slices from `(source_path, source_offset)` into the sibling staging temp file.
    let mut copy_buf = vec![0u8; REPAIR_COPY_BUF_SIZE];
    if !reconstruct_files.is_empty() {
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
                    let (_, f) = create_staging_temp_file(
                        &target_path,
                        work_dir,
                        Some(desc.length),
                        &mut temp_guard,
                        Some(&mut write_dur),
                    )?;
                    rw_files.insert(desc.filename.clone(), f);
                    rw_files.get_mut(&desc.filename).unwrap()
                }
            };
            copy_valid_file_slices(
                fid,
                set.slice_size,
                &global_slices,
                &mut open_ro_files,
                dst_file,
                None,
                &mut copy_buf,
                None,
                &mut read_dur,
                &mut write_dur,
                &mut disk_read_bytes,
                cancel,
            )?;
            repaired_files_set.insert(desc.filename.clone());
        }
    }
    drop(open_ro_files);

    // Ensure exact target lengths & flush (including truncating any oversized intact canonical
    // files that were not already part of `rw_files`, `reconstruct_files`, or `zero_copy_renames`).
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            if let Some(f) = rw_files.get_mut(&desc.filename) {
                let t_sync = Instant::now();
                f.set_len(desc.length)?;
                f.sync_data()?;
                sync_dur += t_sync.elapsed();
            } else if !reconstruct_files.contains(&desc.filename)
                && !zero_copy_renames.contains_key(&desc.filename)
                && !status_map
                    .get(desc.filename.as_str())
                    .is_some_and(|st| st.ignored || st.unsafe_path)
            {
                maybe_truncate_oversized_canonical_file(
                    work_dir,
                    desc,
                    in_place,
                    &mut temp_guard,
                    &mut reconstruct_files,
                    &mut repaired_files_set,
                    &mut copy_buf,
                    &mut disk_read_bytes,
                    &mut sync_dur,
                )?;
            }
        }
    }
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

    let (applied_zero_copy_renames, removed_extra_sources, _) =
        finalize_repaired_targets_and_cleanup(
            set,
            work_dir,
            &canonical_paths,
            &reconstruct_files,
            &zero_copy_renames,
            &mut consumed_extra_sources,
            &mut repaired_files_set,
            &mut temp_guard,
        )?;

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
