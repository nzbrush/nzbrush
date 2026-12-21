//! Zero-deinterleave XOR fast path for single-slice (`m == 1`, `exp == 0`) PAR2 recovery.
//!
//! In PAR2 Reed-Solomon over `GF(2^16)`, recovery block `exp = 0` has coefficient `base^0 == 1`
//! for every input slice, so `missing = R_0 XOR (XOR_{k != missing} D_k)`. Bypassing planar
//! deinterleaving, nibble splitting, GF16 table lookup, inverse-matrix multiply, and per-chunk
//! mutexes cuts CPU work dramatically while overlapping double-buffered sequential disk reads
//! with L1-tiled lock-free parallel XOR across disjoint output chunks.

use super::{advise_sequential_read, create_staging_temp_file, GlobalSlice};
use crate::error::{NzbError, Result};
use crate::par2::packets::{Par2RecoverySliceData, Par2Set};
use crate::par2::streaming::{safe_par2_target_path, RepairMd5, TempFileGuard};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

const XOR_TILE_BYTES: usize = 32 * 1024;

#[inline]
pub(super) fn xor_bytes_in_place(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<8>();
    let (src_chunks, src_rem) = src.as_chunks::<8>();
    for (d, s) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        *d = (u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s)).to_ne_bytes();
    }
    for (d, &s) in dst_rem.iter_mut().zip(src_rem.iter()) {
        *d ^= s;
    }
}

struct XorBatchSlot {
    bufs: Vec<Vec<u8>>,
    n_in_batch: usize,
}

impl XorBatchSlot {
    fn new(batch_cap: usize, stripe_size: usize) -> Self {
        Self {
            bufs: (0..batch_cap).map(|_| vec![0u8; stripe_size]).collect(),
            n_in_batch: 0,
        }
    }
}

#[derive(Default)]
struct XorBatchSync {
    gen: usize,
    active_slot: usize,
    expected_workers: usize,
    done_workers: usize,
    finished: bool,
    cancelled: bool,
}

/// RAII shutdown guard created before spawning scoped XOR workers so any early return,
/// error, or panic/unwind wakes waiting workers before `std::thread::scope` joins them.
struct XorWorkerShutdownGuard<'a> {
    sync_mu: &'a Mutex<XorBatchSync>,
    sync_cv: &'a Condvar,
}

impl<'a> XorWorkerShutdownGuard<'a> {
    fn new(sync_mu: &'a Mutex<XorBatchSync>, sync_cv: &'a Condvar) -> Self {
        Self { sync_mu, sync_cv }
    }

    fn disarm(self) {
        std::mem::forget(self);
    }
}

impl Drop for XorWorkerShutdownGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.sync_mu.lock().unwrap_or_else(|e| e.into_inner());
        st.cancelled = true;
        st.finished = true;
        self.sync_cv.notify_all();
    }
}

/// Worker-side unwind guard so a panicking worker wakes the coordinator and sibling workers
/// instead of leaving the coordinator waiting forever for `done_workers == expected_workers`.
struct XorWorkerUnwindGuard<'a> {
    sync_mu: &'a Mutex<XorBatchSync>,
    sync_cv: &'a Condvar,
    clean_exit: bool,
}

impl Drop for XorWorkerUnwindGuard<'_> {
    fn drop(&mut self) {
        if !self.clean_exit {
            let mut st = self.sync_mu.lock().unwrap_or_else(|e| e.into_inner());
            st.cancelled = true;
            st.finished = true;
            self.sync_cv.notify_all();
        }
    }
}

fn xor_chunk_from_batch(
    b0: usize,
    out_chunk: &mut [u8],
    bufs: &[Vec<u8>],
    n_in: usize,
    cancel: Option<&AtomicBool>,
) -> bool {
    let mut off = 0usize;
    while off < out_chunk.len() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return true;
        }
        let tile_len = (out_chunk.len() - off).min(XOR_TILE_BYTES);
        let dst = &mut out_chunk[off..off + tile_len];
        let abs0 = b0 + off;
        let abs1 = abs0 + tile_len;
        for buf in bufs.iter().take(n_in) {
            xor_bytes_in_place(dst, &buf[abs0..abs1]);
        }
        off += tile_len;
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn repair_single_slice_xor(
    set: &Par2Set,
    work_dir: &Path,
    global_slices: &[GlobalSlice],
    valid_slice_indices: &[usize],
    missing_gidx: usize,
    recovery_src: &Par2RecoverySliceData,
    #[cfg(unix)] rec_files: &HashMap<&Path, File>,
    reconstruct_files: &HashSet<String>,
    in_place: bool,
    threads: usize,
    stripe_size: usize,
    batch_cap: usize,
    open_ro_files: &mut HashMap<PathBuf, (File, u64)>,
    rw_files: &mut HashMap<String, File>,
    repaired_files_set: &mut BTreeSet<String>,
    temp_guard: &mut TempFileGuard,
    crc_hasher: &mut crc32fast::Hasher,
    md5_group: &mut RepairMd5,
    disk_read_bytes: &mut u64,
    stripes: &mut usize,
    read_dur: &mut Duration,
    gf_dur: &mut Duration,
    write_dur: &mut Duration,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let slice_size = set.slice_size as usize;
    let slot_pair = [
        RwLock::new(XorBatchSlot::new(batch_cap, stripe_size)),
        RwLock::new(XorBatchSlot::new(batch_cap, stripe_size)),
    ];
    let mut out = vec![0u8; stripe_size];
    #[cfg(not(unix))]
    let mut local_rec_file: Option<File> = None;

    let mut stripe_off = 0usize;
    while stripe_off < slice_size {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        *stripes += 1;
        let stripe_len = (slice_size - stripe_off).min(stripe_size);
        let out_slice = &mut out[..stripe_len];

        // Phase 0: Initialize output directly from `R_0[stripe_off..stripe_off + stripe_len]`.
        let t_p0 = Instant::now();
        match recovery_src {
            Par2RecoverySliceData::Inline(data) => {
                if stripe_off >= data.len() {
                    out_slice.fill(0);
                } else {
                    let avail = (data.len() - stripe_off).min(stripe_len);
                    out_slice[..avail].copy_from_slice(&data[stripe_off..stripe_off + avail]);
                    if avail < stripe_len {
                        out_slice[avail..].fill(0);
                    }
                }
            }
            Par2RecoverySliceData::File { path, offset, len } => {
                if stripe_off >= *len {
                    out_slice.fill(0);
                } else {
                    let avail = (*len - stripe_off).min(stripe_len);
                    let file_off = *offset + stripe_off as u64;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::FileExt;
                        let f = rec_files.get(path.as_path()).unwrap();
                        f.read_exact_at(&mut out_slice[..avail], file_off)?;
                    }
                    #[cfg(not(unix))]
                    {
                        let f = match local_rec_file.as_mut() {
                            Some(f) => f,
                            None => {
                                let opened = File::open(path)?;
                                local_rec_file = Some(opened);
                                local_rec_file.as_mut().unwrap()
                            }
                        };
                        f.seek(SeekFrom::Start(file_off))?;
                        f.read_exact(&mut out_slice[..avail])?;
                    }
                    if avail < stripe_len {
                        out_slice[avail..].fill(0);
                    }
                }
            }
        }
        *read_dur += t_p0.elapsed();

        let work_bytes = valid_slice_indices.len().max(1).saturating_mul(stripe_len);
        let active_workers = if stripe_len < 4096 {
            1
        } else {
            threads
                .min(work_bytes.div_ceil(8 * 1024 * 1024).max(1))
                .min(stripe_len.div_ceil(4096))
                .max(1)
        };

        let chunk_len = ((stripe_len.div_ceil(active_workers) + 63) & !63usize).max(64);
        let out_chunks: Vec<(usize, &mut [u8])> = out_slice
            .chunks_mut(chunk_len)
            .enumerate()
            .map(|(idx, ch)| (idx * chunk_len, ch))
            .collect();
        let actual_workers = out_chunks.len();
        let chunk_slots: Vec<_> = out_chunks
            .into_iter()
            .map(|ch| Mutex::new(Some(ch)))
            .collect();
        let sync_mu = Mutex::new(XorBatchSync::default());
        let sync_cv = Condvar::new();
        let slot_pair_ref = &slot_pair;
        let chunk_slots_ref = &chunk_slots;
        let sync_mu_ref = &sync_mu;
        let sync_cv_ref = &sync_cv;
        let mut io_error: Option<NzbError> = None;

        std::thread::scope(|s| {
            let shutdown_guard = XorWorkerShutdownGuard::new(sync_mu_ref, sync_cv_ref);
            let mut handles = Vec::with_capacity(actual_workers);
            for (worker_idx, chunk_slot) in chunk_slots_ref.iter().enumerate() {
                let spawn_res = std::thread::Builder::new()
                    .name(format!("par2-xor-{worker_idx}"))
                    .spawn_scoped(s, move || {
                        let mut unwind_guard = XorWorkerUnwindGuard {
                            sync_mu: sync_mu_ref,
                            sync_cv: sync_cv_ref,
                            clean_exit: false,
                        };
                        let Some((b0, out_chunk)) = chunk_slot.lock().unwrap().take() else {
                            unwind_guard.clean_exit = true;
                            return;
                        };
                        let mut seen_gen = 0usize;
                        loop {
                            let slot_idx = {
                                let mut st = sync_mu_ref.lock().unwrap();
                                while st.gen == seen_gen && !st.finished {
                                    st = sync_cv_ref.wait(st).unwrap();
                                }
                                if st.cancelled {
                                    break;
                                }
                                if st.gen == seen_gen && st.finished {
                                    break;
                                }
                                seen_gen = st.gen;
                                st.active_slot
                            };

                            let aborted = {
                                let guard = slot_pair_ref[slot_idx].read().unwrap();
                                xor_chunk_from_batch(
                                    b0,
                                    out_chunk,
                                    &guard.bufs,
                                    guard.n_in_batch,
                                    cancel,
                                )
                            };

                            {
                                let mut st = sync_mu_ref.lock().unwrap();
                                st.done_workers += 1;
                                if aborted {
                                    st.cancelled = true;
                                }
                                if aborted || st.done_workers == st.expected_workers {
                                    sync_cv_ref.notify_all();
                                }
                            }
                            if aborted {
                                break;
                            }
                        }
                        unwind_guard.clean_exit = true;
                    });
                match spawn_res {
                    Ok(handle) => handles.push(handle),
                    Err(err) => {
                        tracing::warn!(
                            worker_idx,
                            requested_workers = actual_workers,
                            spawned_workers = handles.len(),
                            error = %err,
                            "PAR2 XOR worker thread spawn failed; falling back to spawned workers and inline XOR"
                        );
                        break;
                    }
                }
            }

            let spawned_workers = handles.len();
            {
                let mut st = sync_mu_ref.lock().unwrap();
                st.expected_workers = spawned_workers;
                st.done_workers = spawned_workers;
            }
            let mut inline_chunks: Vec<(usize, &mut [u8])> = chunk_slots_ref[spawned_workers..]
                .iter()
                .filter_map(|slot| slot.lock().unwrap().take())
                .collect();

            let mut next_write_slot = 0usize;
            for batch_indices in valid_slice_indices.chunks(batch_cap) {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    let mut st = sync_mu_ref.lock().unwrap();
                    st.cancelled = true;
                    st.finished = true;
                    sync_cv_ref.notify_all();
                    break;
                }

                let mut fill_err: Option<NzbError> = None;
                let t_batch_read = Instant::now();
                {
                    let mut guard = slot_pair_ref[next_write_slot].write().unwrap();
                    guard.n_in_batch = 0;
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
                            *disk_read_bytes += read_len as u64;
                            crate::logging::work_progress::advance(read_len as u64);
                            if read_len < stripe_len {
                                buf[read_len..].fill(0);
                            }
                        } else {
                            buf.fill(0);
                        }
                        guard.n_in_batch += 1;
                    }
                }
                *read_dur += t_batch_read.elapsed();

                if let Some(err) = fill_err {
                    io_error = Some(err);
                    let mut st = sync_mu_ref.lock().unwrap();
                    st.cancelled = true;
                    st.finished = true;
                    sync_cv_ref.notify_all();
                    break;
                }

                if spawned_workers > 0 {
                    let t_wait = Instant::now();
                    let mut st = sync_mu_ref.lock().unwrap();
                    while st.done_workers < spawned_workers && !st.cancelled {
                        st = sync_cv_ref.wait(st).unwrap();
                    }
                    if st.cancelled {
                        st.finished = true;
                        sync_cv_ref.notify_all();
                        *gf_dur += t_wait.elapsed();
                        break;
                    }
                    st.active_slot = next_write_slot;
                    st.done_workers = 0;
                    st.gen += 1;
                    sync_cv_ref.notify_all();
                    *gf_dur += t_wait.elapsed();
                }

                if !inline_chunks.is_empty() {
                    let t_inline = Instant::now();
                    let aborted = {
                        let guard = slot_pair_ref[next_write_slot].read().unwrap();
                        let mut cancelled_inline = false;
                        for (b0, out_chunk) in &mut inline_chunks {
                            if xor_chunk_from_batch(
                                *b0,
                                out_chunk,
                                &guard.bufs,
                                guard.n_in_batch,
                                cancel,
                            ) {
                                cancelled_inline = true;
                                break;
                            }
                        }
                        cancelled_inline
                    };
                    *gf_dur += t_inline.elapsed();
                    if aborted {
                        let mut st = sync_mu_ref.lock().unwrap();
                        st.cancelled = true;
                        st.finished = true;
                        sync_cv_ref.notify_all();
                        break;
                    }
                }

                next_write_slot ^= 1;
            }

            let t_final = Instant::now();
            {
                let mut st = sync_mu_ref.lock().unwrap();
                while st.done_workers < spawned_workers && !st.cancelled {
                    st = sync_cv_ref.wait(st).unwrap();
                }
                st.finished = true;
                sync_cv_ref.notify_all();
            }
            for h in handles {
                h.join().expect("PAR2 XOR repair worker panicked");
            }
            shutdown_guard.disarm();
            *gf_dur += t_final.elapsed();
        });

        if let Some(err) = io_error {
            return Err(err);
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) || sync_mu.lock().unwrap().cancelled {
            return Err(NzbError::Cancelled);
        }

        let t_hash = Instant::now();
        crc_hasher.update(out_slice);
        md5_group.update(&[out_slice]);
        *gf_dur += t_hash.elapsed();

        let t_write = Instant::now();
        let gs = &global_slices[missing_gidx];
        let file = match rw_files.get_mut(&gs.filename) {
            Some(f) => f,
            None => {
                let fpath = safe_par2_target_path(work_dir, &gs.filename)?;
                let f = if reconstruct_files.contains(&gs.filename) {
                    create_staging_temp_file(&fpath, work_dir, Some(gs.file_len), temp_guard, None)?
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
            file.seek(SeekFrom::Start(abs_off))?;
            file.write_all(&out_slice[..write_len])?;
            crate::logging::work_progress::advance(write_len as u64);
            repaired_files_set.insert(gs.filename.clone());
        }
        *write_dur += t_write.elapsed();

        stripe_off += stripe_len;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{create_par2_set, repair_par2_set_cancellable};
    use super::{XorBatchSync, XorWorkerShutdownGuard};
    use crate::error::NzbError;
    use crate::par2::{load_par2_files, verify_par2_set};
    use std::fs::{self, OpenOptions};
    use std::io::{Seek, SeekFrom, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use tempfile::tempdir;

    #[test]
    fn single_slice_xor_fast_path_repairs_single_and_multi_stripe_and_handles_exp1() {
        let dir = tempdir().unwrap();
        // 512 KiB slices: at max_memory_mb = 1 (max_stripe = 192 KiB), each slice requires 3 stripes.
        let slice_size = 524_288u64;
        let f1 = dir.path().join("alpha.bin");
        let f2 = dir.path().join("beta.bin");
        let data1: Vec<u8> = (0..(3 * slice_size as usize))
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        // Odd/partial final slice (410,123 bytes = 192 KiB + 192 KiB + 16,907 bytes) spans all 3 stripes.
        let data2: Vec<u8> = (0..(2 * slice_size as usize + 410_123))
            .map(|i| ((i.wrapping_mul(53).wrapping_add(11)) & 0xFF) as u8)
            .collect();
        fs::write(&f1, &data1).unwrap();
        fs::write(&f2, &data2).unwrap();

        let paths = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "xor_test",
            slice_size,
            &[(0, 1), (1, 1)],
        )
        .unwrap();

        // 1. Single-slice exp=0: single-stripe (256 MiB budget) + multi-stripe >= 3 (1 MiB budget),
        //    covering both a full interior slice and the odd/partial final slice.
        let sets_exp0 = load_par2_files(&[paths[0].clone(), paths[1].clone()]).unwrap();
        let set_exp0 = sets_exp0.values().next().unwrap();
        assert!(set_exp0.recovery_slices.contains_key(&0));

        let mut low_budget_stripes = 0usize;
        for (mem_mb, corrupt_offset, expected_min_stripes) in [
            (256usize, slice_size + 77, 1usize),
            (1usize, slice_size + 77, 3usize),
            (1usize, 2 * slice_size + 400_003, 3usize),
        ] {
            let mut f = OpenOptions::new().write(true).open(&f2).unwrap();
            f.seek(SeekFrom::Start(corrupt_offset)).unwrap();
            f.write_all(&[0xFF; 32]).unwrap();
            drop(f);

            let vrep = verify_par2_set(set_exp0, dir.path(), None).unwrap();
            assert_eq!(vrep.missing_or_damaged_slices, 1);
            let meter = crate::logging::work_progress::Meter::default();
            let rrep = meter
                .with_worker(|| {
                    repair_par2_set_cancellable(set_exp0, dir.path(), &vrep, true, 4, mem_mb, None)
                })
                .unwrap();
            meter.assert_finished("repair", (data1.len() + data2.len()) as u64);
            assert!(rrep.verified_after_repair);
            assert_eq!(rrep.repaired_slices, 1);
            assert!(
                rrep.stripes >= expected_min_stripes,
                "mem_mb={mem_mb} expected >= {expected_min_stripes} stripes, got {}",
                rrep.stripes
            );
            if mem_mb == 1 {
                low_budget_stripes = rrep.stripes;
            }
            assert_eq!(fs::read(&f1).unwrap(), data1);
            assert_eq!(fs::read(&f2).unwrap(), data2);
            meter
                .with_worker(|| verify_par2_set(set_exp0, dir.path(), None))
                .unwrap();
            meter.assert_finished("verify", (data1.len() + data2.len()) as u64);
        }
        assert!(low_budget_stripes >= 3);

        // 2. Single-slice exp=1 (non-zero exponent) routes through GF16 and repairs bit-identically
        let sets_exp1 = load_par2_files(&[paths[0].clone(), paths[2].clone()]).unwrap();
        let set_exp1 = sets_exp1.values().next().unwrap();
        assert!(!set_exp1.recovery_slices.contains_key(&0));
        assert!(set_exp1.recovery_slices.contains_key(&1));
        {
            let mut f = OpenOptions::new().write(true).open(&f1).unwrap();
            f.seek(SeekFrom::Start(2 * slice_size + 19)).unwrap();
            f.write_all(&[0xAA; 16]).unwrap();
        }
        let vrep1 = verify_par2_set(set_exp1, dir.path(), None).unwrap();
        assert_eq!(vrep1.missing_or_damaged_slices, 1);
        let rrep1 =
            repair_par2_set_cancellable(set_exp1, dir.path(), &vrep1, true, 4, 256, None).unwrap();
        assert!(rrep1.verified_after_repair);
        assert_eq!(rrep1.repaired_slices, 1);
        assert_eq!(fs::read(&f1).unwrap(), data1);

        // 3. Cancellation on the XOR fast path exits cleanly with NzbError::Cancelled
        {
            let mut f = OpenOptions::new().write(true).open(&f1).unwrap();
            f.seek(SeekFrom::Start(17)).unwrap();
            f.write_all(&[0x55; 8]).unwrap();
        }
        let vrep_c = verify_par2_set(set_exp0, dir.path(), None).unwrap();
        let cancel = AtomicBool::new(true);
        let err =
            repair_par2_set_cancellable(set_exp0, dir.path(), &vrep_c, true, 4, 256, Some(&cancel))
                .unwrap_err();
        assert!(matches!(err, NzbError::Cancelled));
        cancel.store(false, Ordering::Relaxed);
    }

    #[test]
    fn xor_worker_shutdown_guard_wakes_waiting_workers_on_early_exit_and_panic() {
        // 1. Early drop wakes waiting workers cleanly without hanging.
        {
            let sync_mu = Mutex::new(XorBatchSync::default());
            let sync_cv = Condvar::new();
            let ready = Mutex::new(0usize);
            let ready_cv = Condvar::new();
            let exited = AtomicUsize::new(0);

            std::thread::scope(|s| {
                let guard = XorWorkerShutdownGuard::new(&sync_mu, &sync_cv);
                for _ in 0..2 {
                    s.spawn(|| {
                        let mut st = sync_mu.lock().unwrap();
                        {
                            let mut r = ready.lock().unwrap();
                            *r += 1;
                            ready_cv.notify_all();
                        }
                        while st.gen == 0 && !st.finished {
                            st = sync_cv.wait(st).unwrap();
                        }
                        assert!(st.cancelled && st.finished);
                        exited.fetch_add(1, Ordering::SeqCst);
                    });
                }

                let mut r = ready.lock().unwrap();
                while *r < 2 {
                    r = ready_cv.wait(r).unwrap();
                }
                drop(r);
                // Early exit drops guard before scope joins workers.
                drop(guard);
            });

            assert_eq!(exited.load(Ordering::SeqCst), 2);
            let st = sync_mu.lock().unwrap();
            assert!(st.cancelled && st.finished);
        }

        // 2. Panic/unwind inside std::thread::scope drops guard and wakes waiting workers
        //    before std::thread::scope joins them (preventing infinite deadlock).
        {
            let sync_mu = Mutex::new(XorBatchSync::default());
            let sync_cv = Condvar::new();
            let ready = Mutex::new(0usize);
            let ready_cv = Condvar::new();
            let exited = AtomicUsize::new(0);

            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                std::thread::scope(|s| {
                    let _guard = XorWorkerShutdownGuard::new(&sync_mu, &sync_cv);
                    for _ in 0..2 {
                        s.spawn(|| {
                            let mut st = sync_mu.lock().unwrap();
                            {
                                let mut r = ready.lock().unwrap();
                                *r += 1;
                                ready_cv.notify_all();
                            }
                            while st.gen == 0 && !st.finished {
                                st = sync_cv.wait(st).unwrap();
                            }
                            assert!(st.cancelled && st.finished);
                            exited.fetch_add(1, Ordering::SeqCst);
                        });
                    }

                    let mut r = ready.lock().unwrap();
                    while *r < 2 {
                        r = ready_cv.wait(r).unwrap();
                    }
                    drop(r);
                    panic!("simulated partial spawn panic");
                });
            }));

            assert!(res.is_err());
            assert_eq!(exited.load(Ordering::SeqCst), 2);
            let st = sync_mu.lock().unwrap();
            assert!(st.cancelled && st.finished);
        }
    }
}
