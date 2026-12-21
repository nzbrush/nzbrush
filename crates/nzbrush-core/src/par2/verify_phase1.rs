use super::packets::{Par2FileDesc, Par2Set, Par2SliceChecksum};
use super::streaming::{
    advise_sequential_file, compute_slice_checksum, compute_slice_crc32, hash_open_file_prefix_md5,
    max_md5_group_width, safe_par2_target_path, verify_slice_group_at, PositionedReader,
    StreamingPar2Verifier,
};
use crate::error::{NzbError, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

/// Source location of a verified PAR2 slice found outside its canonical path or offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Par2SliceLocation {
    pub source_path: PathBuf,
    pub byte_offset: u64,
    pub byte_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2FileVerifyStatus {
    pub filename: String,
    pub present: bool,
    pub total_slices: usize,
    pub valid_slices: usize,
    pub damaged_slices: Vec<usize>,
    pub verified_without_reread: bool,
    #[serde(default)]
    pub matched_source_path: Option<PathBuf>,
    #[serde(default)]
    pub relocated_slices: BTreeMap<usize, Par2SliceLocation>,
    #[serde(default)]
    pub needs_reconstruction: bool,
    #[serde(default)]
    pub unsafe_path: bool,
    /// True when this missing or damaged companion file was skipped via `quick_check_ext_ignore`
    /// because all non-ignored files in the PAR2 set verified intact.
    #[serde(default)]
    pub ignored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2VerifyReport {
    pub set_id: String,
    pub total_slices: usize,
    pub valid_slices: usize,
    pub missing_or_damaged_slices: usize,
    pub available_recovery_slices: usize,
    pub repairable: bool,
    pub needs_repair: bool,
    pub disk_reread_bytes: u64,
    pub files: Vec<Par2FileVerifyStatus>,
    #[serde(default)]
    pub full_md5_verified: bool,
}

impl Par2FileVerifyStatus {
    fn missing(filename: String, total_slices: usize, unsafe_path: bool) -> Self {
        Self {
            filename,
            present: false,
            total_slices,
            valid_slices: 0,
            damaged_slices: (0..total_slices).collect(),
            verified_without_reread: false,
            matched_source_path: None,
            relocated_slices: BTreeMap::new(),
            needs_reconstruction: false,
            unsafe_path,
            ignored: false,
        }
    }
}

impl Par2VerifyReport {
    pub(super) fn non_ignored_needs_reconstruction(&self) -> bool {
        self.files
            .iter()
            .any(|f| !f.ignored && (f.needs_reconstruction || (!f.present && !f.unsafe_path)))
    }

    pub(super) fn update_repairable(&mut self) {
        let has_unsafe = self.files.iter().any(|f| f.unsafe_path);
        self.repairable = !has_unsafe
            && (!self.needs_repair
                || self.available_recovery_slices >= self.missing_or_damaged_slices);
    }

    pub(super) fn recompute_repair_flags(&mut self) {
        let has_unsafe = self.files.iter().any(|f| f.unsafe_path);
        self.needs_repair = self.missing_or_damaged_slices > 0
            || has_unsafe
            || self.non_ignored_needs_reconstruction();
        self.update_repairable();
    }

    pub(super) fn recompute_repair_flags_for_set(&mut self, set: &Par2Set) {
        self.available_recovery_slices = set.recovery_slices.len();
        self.recompute_repair_flags();
    }
}

pub(super) type Phase1DamagedCache = HashMap<(usize, usize), Vec<u8>>;

const MAX_PHASE1_DAMAGED_CACHE_BYTES: usize = 4 * 1024 * 1024;

#[inline]
fn resolve_verify_threads(max_threads: usize) -> usize {
    if max_threads > 0 {
        max_threads
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16)
    }
}

#[inline]
fn try_reserve_phase1_cache(used: &AtomicUsize, want: usize) -> bool {
    if want == 0 || want > MAX_PHASE1_DAMAGED_CACHE_BYTES {
        return false;
    }
    let mut cur = used.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(want) else {
            return false;
        };
        if next > MAX_PHASE1_DAMAGED_CACHE_BYTES {
            return false;
        }
        match used.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

struct Phase1DiskFile<'a> {
    f_idx: usize,
    desc: &'a Par2FileDesc,
    #[cfg(not(unix))]
    fpath: PathBuf,
    file_len: u64,
    num_slices: usize,
    expected: Option<&'a [Par2SliceChecksum]>,
    cached_map: Option<&'a BTreeMap<usize, bool>>,
    damaged_flag: AtomicBool,
    open_file: File,
}

#[derive(Default)]
struct Phase1TaskOutcome {
    ok_cnt: usize,
    reread_bytes: u64,
    damaged: Vec<usize>,
    crc_only_ok: Vec<usize>,
    damaged_cache: Vec<((usize, usize), Vec<u8>)>,
}

#[allow(clippy::too_many_arguments)]
fn verify_phase1_slice_range(
    plan: &Phase1DiskFile<'_>,
    reader: &mut PositionedReader<'_>,
    slice_start: usize,
    slice_end: usize,
    slice_size: usize,
    full_md5_verify: bool,
    buf: &mut Vec<u8>,
    cache_used: &AtomicUsize,
    progress: &crate::logging::work_progress::Counter,
    cancel: Option<&AtomicBool>,
) -> Result<Phase1TaskOutcome> {
    let mut out = Phase1TaskOutcome::default();
    let slice_size_u64 = slice_size as u64;
    let gw = max_md5_group_width();
    let mut next_slice = slice_start;

    while next_slice < slice_end {
        let sidx = next_slice;
        next_slice += 1;
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let offset = (sidx as u64) * slice_size_u64;
        let want_len = ((plan.desc.length - offset).min(slice_size_u64)) as usize;
        if offset >= plan.file_len || (plan.file_len - offset) < (want_len as u64) {
            plan.damaged_flag.store(true, Ordering::Relaxed);
            out.damaged.push(sidx);
            continue;
        }
        if plan.cached_map.and_then(|m| m.get(&sidx)) == Some(&true) {
            out.ok_cnt += 1;
            continue;
        }

        let require_md5 = full_md5_verify
            || plan.file_len != plan.desc.length
            || plan.damaged_flag.load(Ordering::Relaxed);

        let g = if require_md5 {
            let rem_in_task = slice_end - sidx;
            let full_in_desc = ((plan.desc.length - offset) / slice_size_u64) as usize;
            let full_in_file = ((plan.file_len - offset) / slice_size_u64) as usize;
            let max_g = rem_in_task.min(full_in_desc).min(full_in_file).min(gw);
            (0..max_g)
                .take_while(|i| plan.cached_map.and_then(|m| m.get(&(sidx + i))) != Some(&true))
                .count()
        } else {
            0
        };

        if g >= 4 {
            if let Some(group) = plan.expected.and_then(|e| e.get(sidx..sidx + g)) {
                let (results, read_b, contiguous) =
                    verify_slice_group_at(reader, offset, slice_size, group, buf, cancel)?;
                out.reread_bytes += read_b;
                progress.add(read_b);
                for (i, ok) in results.into_iter().enumerate() {
                    if ok {
                        out.ok_cnt += 1;
                    } else {
                        plan.damaged_flag.store(true, Ordering::Relaxed);
                        out.damaged.push(sidx + i);
                        if try_reserve_phase1_cache(cache_used, slice_size) {
                            let dmg_bytes = if contiguous {
                                buf[i * slice_size..(i + 1) * slice_size].to_vec()
                            } else {
                                let mut tmp = vec![0u8; slice_size];
                                reader.read_exact_at(offset + (i * slice_size) as u64, &mut tmp)?;
                                tmp
                            };
                            out.damaged_cache.push(((plan.f_idx, sidx + i), dmg_bytes));
                        }
                    }
                }
                next_slice += g - 1;
                continue;
            }
        }

        if buf.len() < want_len {
            buf.resize(want_len, 0);
        }
        reader.read_exact_at(offset, &mut buf[..want_len])?;
        out.reread_bytes += want_len as u64;
        progress.add(want_len as u64);

        if let Some(csums) = plan.expected {
            if sidx < csums.len() {
                let ok = if !require_md5 {
                    compute_slice_crc32(&buf[..want_len], slice_size) == csums[sidx].crc32
                } else {
                    compute_slice_checksum(&buf[..want_len], slice_size) == csums[sidx]
                };
                if ok {
                    out.ok_cnt += 1;
                    if !require_md5 {
                        out.crc_only_ok.push(sidx);
                    }
                } else {
                    plan.damaged_flag.store(true, Ordering::Relaxed);
                    out.damaged.push(sidx);
                    if try_reserve_phase1_cache(cache_used, want_len) {
                        out.damaged_cache
                            .push(((plan.f_idx, sidx), buf[..want_len].to_vec()));
                    }
                }
            } else {
                plan.damaged_flag.store(true, Ordering::Relaxed);
                out.damaged.push(sidx);
            }
        } else {
            plan.damaged_flag.store(true, Ordering::Relaxed);
            out.damaged.push(sidx);
        }
    }

    Ok(out)
}

/// Phase 1 verification only: canonical paths + `StreamingPar2Verifier`, zero extra-file scanning.
pub(super) fn verify_par2_set_phase1_inner(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5_verify: bool,
    max_threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(Par2VerifyReport, Phase1DamagedCache)> {
    if set.slice_size == 0 {
        return Err(NzbError::Par2(
            "PAR2 set missing Main packet / slice_size".into(),
        ));
    }

    let slice_size = set.slice_size as usize;
    let mut total_slices = 0usize;
    let mut valid_slices = 0usize;
    let mut missing_or_damaged = 0usize;
    let mut disk_reread_bytes = 0u64;
    let mut file_statuses: Vec<Option<Par2FileVerifyStatus>> = Vec::new();
    let mut disk_files: Vec<Phase1DiskFile<'_>> = Vec::new();
    let mut uncached_disk_bytes = 0u64;

    for fid in &set.recovery_file_ids {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        let f_idx = file_statuses.len();
        let expected = set.checksums.get(fid).map(Vec::as_slice);
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        total_slices += num_slices;

        let Ok(fpath) = safe_par2_target_path(work_dir, &desc.filename) else {
            missing_or_damaged += num_slices;
            file_statuses.push(Some(Par2FileVerifyStatus::missing(
                desc.filename.clone(),
                num_slices,
                true,
            )));
            continue;
        };

        if !fpath.is_file() {
            missing_or_damaged += num_slices;
            file_statuses.push(Some(Par2FileVerifyStatus::missing(
                desc.filename.clone(),
                num_slices,
                false,
            )));
            continue;
        }

        let cached_map = streaming.and_then(|sv| {
            if (expected.is_none() && num_slices > 0)
                || (full_md5_verify && !sv.verified_with_full_md5())
                || !sv.disk_signature_matches(&desc.filename, &fpath)
            {
                return None;
            }
            sv.get_cached_slice_status_for_file(&desc.filename, fid)
        });

        if let Some(cached) = cached_map {
            if cached.len() == num_slices {
                let meta_len = std::fs::metadata(&fpath)?.len();
                if meta_len == desc.length {
                    let mut damaged = Vec::new();
                    let mut ok_cnt = 0usize;
                    for sidx in 0..num_slices {
                        if cached.get(&sidx).copied().unwrap_or(false) {
                            ok_cnt += 1;
                        } else {
                            damaged.push(sidx);
                        }
                    }
                    valid_slices += ok_cnt;
                    missing_or_damaged += damaged.len();
                    file_statuses.push(Some(Par2FileVerifyStatus {
                        filename: desc.filename.clone(),
                        present: true,
                        total_slices: num_slices,
                        valid_slices: ok_cnt,
                        damaged_slices: damaged,
                        verified_without_reread: true,
                        matched_source_path: None,
                        relocated_slices: BTreeMap::new(),
                        needs_reconstruction: false,
                        unsafe_path: false,
                        ignored: false,
                    }));
                    continue;
                }
            }
        }

        let open_file = File::open(&fpath)?;
        advise_sequential_file(&open_file);
        let file_len = open_file.metadata()?.len();
        let cached_bytes = cached_map
            .map(|m| {
                m.iter()
                    .filter(|&(&sidx, &ok)| {
                        if !ok || sidx >= num_slices {
                            return false;
                        }
                        let off = (sidx as u64) * set.slice_size;
                        let want = (desc.length - off).min(set.slice_size);
                        off < file_len && (file_len - off) >= want
                    })
                    .map(|(&idx, _)| {
                        (desc.length - idx as u64 * set.slice_size).min(set.slice_size)
                    })
                    .sum::<u64>()
            })
            .unwrap_or(0);
        // A truncated slice cannot be checked. Files without IFSC use a
        // separate full-file hash pass below.
        if expected.is_some() {
            let readable_bytes = if file_len >= desc.length {
                desc.length
            } else {
                file_len - file_len % set.slice_size
            };
            uncached_disk_bytes =
                uncached_disk_bytes.saturating_add(readable_bytes.saturating_sub(cached_bytes));
        }
        let initial_damaged =
            file_len < desc.length || cached_map.is_some_and(|m| m.values().any(|&ok| !ok));

        file_statuses.push(None);
        disk_files.push(Phase1DiskFile {
            f_idx,
            desc,
            #[cfg(not(unix))]
            fpath,
            file_len,
            num_slices,
            expected,
            cached_map,
            damaged_flag: AtomicBool::new(initial_damaged),
            open_file,
        });
    }

    let mut phase1_damaged_cache: Phase1DamagedCache = HashMap::new();
    let cache_used = AtomicUsize::new(0);

    if !disk_files.is_empty() {
        let gw = max_md5_group_width();
        let slices_per_task = ((4 * 1024 * 1024) / slice_size.max(1)).div_ceil(gw).max(1) * gw;
        let mut tasks: Vec<(usize, usize, usize)> = Vec::new();
        for (df_idx, df) in disk_files.iter().enumerate() {
            if df.num_slices == 0 || df.expected.is_none() {
                tasks.push((df_idx, 0, 0));
            } else {
                let mut s0 = 0usize;
                while s0 < df.num_slices {
                    let s1 = (s0 + slices_per_task).min(df.num_slices);
                    tasks.push((df_idx, s0, s1));
                    s0 = s1;
                }
            }
        }

        let resolved_threads = resolve_verify_threads(max_threads);
        let active_threads = if uncached_disk_bytes < 4 * 1024 * 1024 {
            1
        } else {
            resolved_threads
                .min(tasks.len())
                .min((uncached_disk_bytes / (4 * 1024 * 1024)) as usize)
                .max(1)
        };

        let mut task_outcomes: Vec<Option<Phase1TaskOutcome>> =
            (0..tasks.len()).map(|_| None).collect();

        let work = crate::logging::work_progress::track("verify", Some(uncached_disk_bytes));
        let counter = crate::logging::work_progress::counter();
        let progress = &counter;
        if active_threads <= 1 {
            let mut scratch = Vec::new();
            for (t_idx, &(df_idx, s0, s1)) in tasks.iter().enumerate() {
                let df = &mut disk_files[df_idx];
                #[cfg(unix)]
                let mut reader = PositionedReader::new(&df.open_file);
                #[cfg(not(unix))]
                let mut local_f = df.open_file.try_clone()?;
                #[cfg(not(unix))]
                let mut reader = PositionedReader::new(&mut local_f);
                let out = verify_phase1_slice_range(
                    df,
                    &mut reader,
                    s0,
                    s1,
                    slice_size,
                    full_md5_verify,
                    &mut scratch,
                    &cache_used,
                    progress,
                    cancel,
                )?;
                task_outcomes[t_idx] = Some(out);
            }
        } else {
            let next_task = AtomicUsize::new(0);
            let results_mu: Mutex<Vec<(usize, Result<Phase1TaskOutcome>)>> =
                Mutex::new(Vec::with_capacity(tasks.len()));
            let aborted = AtomicBool::new(false);

            std::thread::scope(|s| {
                let disk_files_ref = disk_files.as_slice();
                let tasks_ref = tasks.as_slice();
                let next_ref = &next_task;
                let results_ref = &results_mu;
                let aborted_ref = &aborted;
                let cache_ref = &cache_used;

                for _ in 0..active_threads {
                    s.spawn(move || {
                        let mut scratch = Vec::new();
                        #[cfg(not(unix))]
                        let mut local_files: HashMap<usize, File> = HashMap::new();

                        loop {
                            if aborted_ref.load(Ordering::Relaxed) {
                                break;
                            }
                            let t_idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if t_idx >= tasks_ref.len() {
                                break;
                            }
                            let (df_idx, s0, s1) = tasks_ref[t_idx];
                            let df = &disk_files_ref[df_idx];
                            let res = {
                                #[cfg(unix)]
                                {
                                    let mut reader = PositionedReader::new(&df.open_file);
                                    verify_phase1_slice_range(
                                        df,
                                        &mut reader,
                                        s0,
                                        s1,
                                        slice_size,
                                        full_md5_verify,
                                        &mut scratch,
                                        cache_ref,
                                        progress,
                                        cancel,
                                    )
                                }
                                #[cfg(not(unix))]
                                {
                                    let open_res = match local_files.entry(df_idx) {
                                        std::collections::hash_map::Entry::Occupied(o) => {
                                            Ok(o.into_mut())
                                        }
                                        std::collections::hash_map::Entry::Vacant(v) => {
                                            File::open(&df.fpath).map(|f| v.insert(f))
                                        }
                                    };
                                    match open_res {
                                        Ok(f) => {
                                            let mut reader = PositionedReader::new(f);
                                            verify_phase1_slice_range(
                                                df,
                                                &mut reader,
                                                s0,
                                                s1,
                                                slice_size,
                                                full_md5_verify,
                                                &mut scratch,
                                                cache_ref,
                                                progress,
                                                cancel,
                                            )
                                        }
                                        Err(e) => Err(e.into()),
                                    }
                                }
                            };
                            if res.is_err() {
                                aborted_ref.store(true, Ordering::Relaxed);
                            }
                            results_ref.lock().unwrap().push((t_idx, res));
                        }
                    });
                }
            });

            let mut collected = results_mu.into_inner().unwrap();
            collected.sort_unstable_by_key(|(t_idx, _)| *t_idx);
            for (t_idx, res) in collected {
                task_outcomes[t_idx] = Some(res?);
            }
        }

        drop(counter);
        drop(work);
        let mut per_file_outcomes: Vec<Vec<Phase1TaskOutcome>> =
            (0..disk_files.len()).map(|_| Vec::new()).collect();
        for (t_idx, &(df_idx, _, _)) in tasks.iter().enumerate() {
            if let Some(out) = task_outcomes[t_idx].take() {
                per_file_outcomes[df_idx].push(out);
            }
        }

        for (df_idx, mut df) in disk_files.into_iter().enumerate() {
            let mut ok_cnt = 0usize;
            let mut file_reread_bytes = 0u64;
            let mut damaged = Vec::new();
            let mut crc_only_ok = Vec::new();

            for out in per_file_outcomes[df_idx].drain(..) {
                ok_cnt += out.ok_cnt;
                file_reread_bytes += out.reread_bytes;
                damaged.extend(out.damaged);
                if active_threads > 1 {
                    crc_only_ok.extend(out.crc_only_ok);
                }
                for (k, bytes) in out.damaged_cache {
                    phase1_damaged_cache.insert(k, bytes);
                }
            }

            if active_threads > 1
                && !damaged.is_empty()
                && !crc_only_ok.is_empty()
                && !full_md5_verify
                && df.file_len == df.desc.length
            {
                if let Some(csums) = df.expected {
                    let first_dmg = damaged[0];
                    let mut check_buf = Vec::new();
                    #[cfg(unix)]
                    let mut reader = PositionedReader::new(&df.open_file);
                    #[cfg(not(unix))]
                    let mut reader = PositionedReader::new(&mut df.open_file);
                    for sidx in crc_only_ok {
                        if sidx > first_dmg && sidx < csums.len() {
                            let off = (sidx as u64) * set.slice_size;
                            let want = ((df.desc.length - off).min(set.slice_size)) as usize;
                            if check_buf.len() < want {
                                check_buf.resize(want, 0);
                            }
                            reader.read_exact_at(off, &mut check_buf[..want])?;
                            if compute_slice_checksum(&check_buf[..want], slice_size) != csums[sidx]
                            {
                                ok_cnt = ok_cnt.saturating_sub(1);
                                damaged.push(sidx);
                                if try_reserve_phase1_cache(&cache_used, want) {
                                    phase1_damaged_cache
                                        .insert((df.f_idx, sidx), check_buf[..want].to_vec());
                                }
                            }
                        }
                    }
                    damaged.sort_unstable();
                }
            }

            let mut needs_reconstruction = false;
            if df.expected.is_none() && df.num_slices > 0 {
                if df.file_len >= df.desc.length {
                    let actual_full =
                        hash_open_file_prefix_md5(&mut df.open_file, df.desc.length, cancel)?;
                    file_reread_bytes += df.desc.length;
                    if actual_full == df.desc.hash_full {
                        ok_cnt = df.num_slices;
                        damaged.clear();
                        if df.file_len > df.desc.length {
                            needs_reconstruction = true;
                        }
                    } else {
                        ok_cnt = 0;
                        damaged = (0..df.num_slices).collect();
                    }
                } else {
                    ok_cnt = 0;
                    damaged = (0..df.num_slices).collect();
                }
            } else if df.file_len > df.desc.length && damaged.is_empty() {
                let actual_full =
                    hash_open_file_prefix_md5(&mut df.open_file, df.desc.length, cancel)?;
                file_reread_bytes += df.desc.length;
                if actual_full != df.desc.hash_full && df.num_slices > 0 {
                    damaged.push(df.num_slices - 1);
                    ok_cnt = ok_cnt.saturating_sub(1);
                } else if actual_full == df.desc.hash_full {
                    needs_reconstruction = true;
                }
            }

            disk_reread_bytes += file_reread_bytes;
            valid_slices += ok_cnt;
            missing_or_damaged += damaged.len();
            file_statuses[df.f_idx] = Some(Par2FileVerifyStatus {
                filename: df.desc.filename.clone(),
                present: true,
                total_slices: df.num_slices,
                valid_slices: ok_cnt,
                damaged_slices: damaged,
                verified_without_reread: file_reread_bytes == 0,
                matched_source_path: None,
                relocated_slices: BTreeMap::new(),
                needs_reconstruction,
                unsafe_path: false,
                ignored: false,
            });
        }
    }

    let file_statuses: Vec<Par2FileVerifyStatus> = file_statuses.into_iter().flatten().collect();
    let mut report = Par2VerifyReport {
        set_id: set.set_id_hex(),
        total_slices,
        valid_slices,
        missing_or_damaged_slices: missing_or_damaged,
        available_recovery_slices: 0,
        repairable: false,
        needs_repair: false,
        disk_reread_bytes,
        files: file_statuses,
        full_md5_verified: full_md5_verify,
    };
    report.recompute_repair_flags_for_set(set);

    Ok((report, phase1_damaged_cache))
}
