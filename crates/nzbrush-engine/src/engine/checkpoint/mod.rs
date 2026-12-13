mod par2_scan;
mod postproc_verify;

use super::*;
use nzbrush_core::storage::FileAssembler;
#[cfg(test)]
pub(super) use par2_scan::file_has_par2_recovery_slices;
pub(super) use par2_scan::{
    file_has_par2_recovery_slices_intact, file_has_par2_recovery_slices_with_scan,
    may_hide_obfuscated_recovery,
};
pub(super) use postproc_verify::reconcile_legacy_par2_renamed_files;
#[cfg(test)]
pub(super) use postproc_verify::verify_postproc_checkpoint;
use postproc_verify::{verify_legacy_par2_postproc_resumable, verify_postproc_checkpoint_detailed};

pub(super) struct ActiveFileState {
    pub(super) order_idx: usize,
    pub(super) file: JobFileRecord,
    pub(super) fpath: PathBuf,
    pub(super) assembler: FileAssembler,
    pub(super) _handle_permit: tokio::sync::OwnedSemaphorePermit,
    pub(super) remaining_segments: usize,
    pub(super) deferred_segments: usize,
    pub(super) verified_segment_count: usize,
    pub(super) total_segments: u64,
    pub(super) pending_db_verified: Vec<(u32, u64, u64, u32)>,
    pub(super) pending_dup_verified: Vec<(u32, u64, u64, u32)>,
    pub(super) pending_db_states: Vec<(u32, SegmentState, u32)>,
    pub(super) pending_delta_bytes: u64,
    /// Bytes accepted into `job.bytes_downloaded` in RAM that have not yet been confirmed
    /// physically written to disk by `DiskWriter`.
    pub(super) accepted_unflushed_bytes: u64,
    /// `DiskWriter` barrier `op_id` once `remaining_segments == 0` and tail flushes are queued.
    pub(super) awaiting_finalize_op: Option<u64>,
    pub(super) last_total_size: Option<u64>,
    pub(super) last_declared_crc32: Option<u32>,
    pub(super) last_has_unverified_part_crc: bool,
    pub(super) last_declared_file_crc_conflicted: bool,
    pub(super) file_meta_dirty: bool,
    /// Cached MD5 of the verified leading 16,384 bytes (computed at most once per file).
    pub(super) cached_prefix_16k_md5: Option<[u8; 16]>,
    /// Last `(StreamingPar2Verifier::registration_generation(), consistent_declared_size)`
    /// tested against this file's prefix.
    pub(super) last_bind_attempt_key: Option<(u64, Option<u64>)>,
    /// Set once leading bytes confirm this file itself begins with `PAR2\0PKT`.
    pub(super) detected_par2_payload: bool,
    /// Number of missing/failed segments of this file added to `missing_data_segments`
    /// (refunded if on-disk inspection later identifies this obfuscated file as PAR2).
    pub(super) counted_missing_data_segs: usize,
    /// Number of segments rejected due to overlapping byte ranges (resolved at file finalization).
    pub(super) overlap_reject_count: usize,
}

/// Completed-segment file held without open file handles while waiting for a late-arriving
/// PAR2 descriptor in the same job to resolve tentative yEnc size conflicts.
pub(super) struct DeferredTentativeFile {
    pub(super) order_idx: usize,
    pub(super) file: JobFileRecord,
    pub(super) fpath: PathBuf,
    pub(super) assembler: FileAssembler,
    pub(super) verified_segment_count: usize,
    pub(super) total_segments: u64,
    pub(super) last_total_size: Option<u64>,
    pub(super) last_declared_crc32: Option<u32>,
    pub(super) cached_prefix_16k_md5: Option<[u8; 16]>,
    pub(super) last_bind_attempt_key: Option<(u64, Option<u64>)>,
    pub(super) overlap_reject_count: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct DirectUnpackStats {
    pub(super) active_unpack_us: u64,
    pub(super) queued_peak_vols: usize,
    pub(super) queued_peak_bytes: u64,
    pub(super) unpacked_bytes: u64,
}

#[cfg(test)]
impl DirectUnpackStats {
    pub(super) fn direct_unpack_ms(self) -> u64 {
        us_to_ms_ceil_nonzero(self.active_unpack_us)
    }

    pub(super) fn bytes_per_sec(self) -> u64 {
        let ms = self.direct_unpack_ms();
        if ms > 0 && self.unpacked_bytes > 0 {
            self.unpacked_bytes.saturating_mul(1000) / ms.max(1)
        } else {
            0
        }
    }
}

/// Millisecond performance snapshot captured during the download phase (including DirectUnpack).
#[derive(Debug, Clone)]
pub(super) struct DownloadPerfSnapshot {
    pub(super) last_article_received_ms: Option<u64>,
    pub(super) last_request_finished_ms: Option<u64>,
    pub(super) network_drain_ms: u64,
    pub(super) network_drain_us: u64,
    pub(super) local_tail_started_at: Instant,
    pub(super) download_drain_ms: u64,
    pub(super) disk_write_wait_ms: u64,
    pub(super) disk_write_p95_ms: u64,
    pub(super) db_flush_us: u64,
    pub(super) direct_unpack_ms: u64,
    pub(super) direct_unpack_drain_ms: u64,
    pub(super) direct_unpack_queued_peak_vols: usize,
    pub(super) direct_unpack_queued_peak_bytes: u64,
    pub(super) direct_unpack_bytes_per_sec: u64,
}

pub(super) enum DownloadPhaseOutcome {
    Cancelled,
    PausedByUser,
    PausedByShutdown,
    PausedByRequiredServer(RequiredServerFailure),
    PausedByTemporaryProviderLimit(TemporaryProviderUnavailable),
    PausedByProviderAuth(ProviderAuthFailure),
    PausedByQuota(String),
    PausedByDiskFull(String),
    InterruptedForRecovery(String),
    Failed(String),
    ReadyForPostProc {
        streaming_par2: Box<StreamingPar2Verifier>,
        direct_unpack_report: Option<Box<nzbrush_core::archive::ExtractReport>>,
        bytes_tried: u64,
        dl_perf: Box<DownloadPerfSnapshot>,
    },
}

/// In-process snapshot of a cleanly flushed partial file for zero-reread pause/resume.
pub(super) struct CleanFileResumeState {
    pub(super) filename: String,
    pub(super) assembler: Option<FileAssembler>,
    pub(super) ranges: Vec<(u64, u64)>,
    pub(super) verified_segment_count: usize,
    pub(super) file_len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ctime: Option<(i64, u32)>,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
    pub(super) total_size: Option<u64>,
    pub(super) declared_crc32: Option<u32>,
    pub(super) has_unverified_part_crc: bool,
    pub(super) declared_file_crc_conflicted: bool,
    pub(super) direct_write: bool,
    pub(super) cache_limit_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct DiskFileSignature {
    file_len: u64,
    mtime_sec: Option<i64>,
    mtime_nsec: Option<u32>,
    ctime_sec: Option<i64>,
    ctime_nsec: Option<u32>,
    dev: Option<i64>,
    ino: Option<i64>,
}

fn system_time_to_unix_parts(st: Option<SystemTime>) -> (Option<i64>, Option<u32>) {
    let Some(t) = st else {
        return (None, None);
    };
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (Some(d.as_secs() as i64), Some(d.subsec_nanos())),
        Err(_) => (None, None),
    }
}

fn capture_disk_file_signature(path: &Path) -> Option<DiskFileSignature> {
    let meta = std::fs::metadata(path).ok()?;
    let (mtime_sec, mtime_nsec) = system_time_to_unix_parts(meta.modified().ok());
    #[cfg(unix)]
    let (ctime_sec, ctime_nsec, dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.ctime()),
            u32::try_from(meta.ctime_nsec()).ok(),
            Some(meta.dev() as i64),
            Some(meta.ino() as i64),
        )
    };
    #[cfg(not(unix))]
    let (ctime_sec, ctime_nsec, dev, ino) = (None, None, None, None);
    Some(DiskFileSignature {
        file_len: meta.len(),
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        dev,
        ino,
    })
}

pub(super) fn disk_signature_matches(path: &Path, rec: &CleanRestartFileRecord) -> bool {
    let Some(sig) = capture_disk_file_signature(path) else {
        tracing::debug!(
            component = "checkpoint",
            file = %rec.filename,
            expected_len = rec.file_len,
            reason = "missing_on_disk",
            "Clean-restart checkpoint file signature mismatch"
        );
        return false;
    };
    let ctime_ok = match (rec.ctime_sec, rec.ctime_nsec) {
        (Some(cs), Some(cn)) => sig.ctime_sec == Some(cs) && sig.ctime_nsec == Some(cn),
        (Some(cs), None) => sig.ctime_sec == Some(cs),
        (None, _) => true,
    };
    let len_ok = sig.file_len == rec.file_len;
    let mtime_ok = sig.mtime_sec == rec.mtime_sec && sig.mtime_nsec == rec.mtime_nsec;
    let dev_ino_ok = sig.dev == rec.dev && sig.ino == rec.ino;
    if len_ok && mtime_ok && ctime_ok && dev_ino_ok {
        return true;
    }
    let reason = if !len_ok {
        "len_mismatch"
    } else if !dev_ino_ok {
        "dev_ino_mismatch"
    } else if !mtime_ok {
        "mtime_mismatch"
    } else {
        "ctime_mismatch"
    };
    tracing::debug!(
        component = "checkpoint",
        file = %rec.filename,
        expected_len = rec.file_len,
        actual_len = sig.file_len,
        reason,
        "Clean-restart checkpoint file signature mismatch"
    );
    false
}

pub(super) fn cached_resume_matches_disk(path: &Path, cached: &CleanFileResumeState) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        tracing::debug!(
            component = "checkpoint",
            file = %cached.filename,
            expected_len = cached.file_len,
            reason = "missing_on_disk",
            "In-memory clean-resume file signature mismatch"
        );
        return false;
    };
    let len_ok = meta.len() == cached.file_len;
    let mtime_ok = meta.modified().ok() == cached.modified;
    #[cfg(unix)]
    let (ino_ok, ctime_ok) = {
        use std::os::unix::fs::MetadataExt;
        let ino_ok = cached.dev_ino == Some((meta.dev(), meta.ino()));
        let ctime_ok = u32::try_from(meta.ctime_nsec())
            .ok()
            .map(|ns| cached.ctime == Some((meta.ctime(), ns)))
            .unwrap_or(false);
        (ino_ok, ctime_ok)
    };
    #[cfg(not(unix))]
    let (ino_ok, ctime_ok) = (true, true);

    if len_ok && mtime_ok && ino_ok && ctime_ok {
        return true;
    }
    let reason = if !len_ok {
        "len_mismatch"
    } else if !ino_ok {
        "dev_ino_mismatch"
    } else if !mtime_ok {
        "mtime_mismatch"
    } else {
        "ctime_mismatch"
    };
    tracing::debug!(
        component = "checkpoint",
        file = %cached.filename,
        expected_len = cached.file_len,
        actual_len = meta.len(),
        reason,
        "In-memory clean-resume file signature mismatch"
    );
    false
}

impl NzbEngine {
    pub(super) fn clear_clean_resume_cache_for_job(&self, nzo_id: &str) {
        self.clean_resume_cache
            .lock()
            .retain(|(id, _), _| id != nzo_id);
        self.clean_par2_cache.lock().remove(nzo_id);
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        let _ = self.store.clear_clean_restart_state(nzo_id);
    }

    /// Check whether a paused/resumed job already has its verified post-processing inputs
    /// intact on disk (either via a persisted `PostProcCheckpoint` or, for legacy jobs paused
    /// prior to checkpoints, via on-disk PAR2 metadata verification) so it can resume directly
    /// at `JobStatus::Verifying` without re-downloading articles.
    pub(super) fn can_resume_in_postproc(&self, job: &JobRecord) -> Result<bool> {
        if self
            .paused_direct_unpack_cache
            .lock()
            .contains_key(&job.nzo_id)
        {
            return Ok(false);
        }
        if job.published || !job.work_dir.is_dir() {
            tracing::debug!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                published = job.published,
                work_dir_exists = job.work_dir.is_dir(),
                "Skipping postproc resume check"
            );
            return Ok(false);
        }
        if let Some(cp) = self.store.get_postproc_checkpoint(&job.nzo_id)? {
            let rep = verify_postproc_checkpoint_detailed(&job.work_dir, &cp);
            if rep.valid {
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "resume_in_postproc",
                    source = "postproc_checkpoint",
                    stage = %rep.stage,
                    intact_files = rep.intact_count,
                    files_total = rep.files_total,
                    "Post-processing checkpoint verified; resuming directly into post-processing"
                );
                return Ok(true);
            }
            tracing::info!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                source = "postproc_checkpoint",
                stage = %rep.stage,
                reason = rep.reason,
                intact_files = rep.intact_count,
                failed_files = rep.failed_count,
                files_total = rep.files_total,
                mismatches = ?rep.mismatches,
                "Post-processing checkpoint invalid; clearing stale checkpoint and falling back to download"
            );
            // Local files drifted or were deleted since checkpointing; drop the stale
            // checkpoint so the normal download/repair flow can recover missing files.
            let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
            return Ok(false);
        }
        let job_files = self.store.get_job_files(&job.nzo_id)?;
        Ok(verify_legacy_par2_postproc_resumable(
            &self.store,
            &job.work_dir,
            job,
            &job_files,
        ))
    }

    /// Async wrapper running on-disk post-processing checkpoint / PAR2 verification off the
    /// Tokio worker thread (used by `download_job_files`, `resume_job_async`, and `retry_job_async`).
    pub(super) async fn can_resume_in_postproc_async(&self, job: &JobRecord) -> Result<bool> {
        if self
            .paused_direct_unpack_cache
            .lock()
            .contains_key(&job.nzo_id)
        {
            return Ok(false);
        }
        if job.published || !job.work_dir.is_dir() {
            tracing::debug!(
                component = "checkpoint",
                nzo_id = %job.nzo_id,
                decision = "redownload",
                published = job.published,
                work_dir_exists = job.work_dir.is_dir(),
                "Skipping postproc resume check"
            );
            return Ok(false);
        }
        if let Some(cp) = self.store.get_postproc_checkpoint(&job.nzo_id)? {
            let work_dir = job.work_dir.clone();
            let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
            let rep = tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                verify_postproc_checkpoint_detailed(&work_dir, &cp)
            })
            .await
            .ok();
            if let Some(rep) = rep {
                if rep.valid {
                    tracing::info!(
                        component = "checkpoint",
                        nzo_id = %job.nzo_id,
                        decision = "resume_in_postproc",
                        source = "postproc_checkpoint",
                        stage = %rep.stage,
                        intact_files = rep.intact_count,
                        files_total = rep.files_total,
                        "Post-processing checkpoint verified; resuming directly into post-processing"
                    );
                    return Ok(true);
                }
                tracing::info!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "postproc_checkpoint",
                    stage = %rep.stage,
                    reason = rep.reason,
                    intact_files = rep.intact_count,
                    failed_files = rep.failed_count,
                    files_total = rep.files_total,
                    mismatches = ?rep.mismatches,
                    "Post-processing checkpoint invalid; clearing stale checkpoint and falling back to download"
                );
            } else {
                tracing::warn!(
                    component = "checkpoint",
                    nzo_id = %job.nzo_id,
                    decision = "redownload",
                    source = "postproc_checkpoint",
                    reason = "verify_task_failed",
                    "Post-processing checkpoint verification task failed; falling back to download"
                );
            }
            let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
            return Ok(false);
        }
        let job_files = self.store.get_job_files(&job.nzo_id)?;
        let store = Arc::clone(&self.store);
        let work_dir = job.work_dir.clone();
        let job_snap = job.clone();
        let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
        let valid = tokio::task::spawn_blocking(move || {
            let _enter = span.enter();
            verify_legacy_par2_postproc_resumable(&store, &work_dir, &job_snap, &job_files)
        })
        .await
        .unwrap_or(false);
        Ok(valid)
    }

    pub(super) fn save_paused_direct_unpack(
        &self,
        nzo_id: &str,
        direct_unpacker: &mut Option<DirectUnpacker>,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        flat_unpack: bool,
        stats: DirectUnpackStats,
    ) {
        if self.is_shutdown_requested() || self.cancelled_jobs.lock().contains(nzo_id) {
            drop(direct_unpacker.take());
            return;
        }
        if let Some(mut du) = direct_unpacker.take() {
            if !du.is_aborted() && du.is_started() {
                du.flush_active_files();
                let unpack_dir = du.unpack_dir().to_path_buf();
                let replaced = {
                    let mut guard = self.paused_direct_unpack_cache.lock();
                    guard
                        .insert(
                            nzo_id.to_string(),
                            PausedDirectUnpackState {
                                unpacker: du,
                                next_du_order,
                                completed_for_du,
                                flat_unpack,
                                unpack_dir,
                                stats,
                            },
                        )
                        .map(|mut st| {
                            st.unpacker.detach_unpack_dir();
                            st
                        })
                };
                drop(replaced);
                // Re-check after insert so a concurrent shutdown or job delete never leaves a
                // paused DirectUnpacker behind (avoiding nested mutex acquisition).
                if self.is_shutdown_requested() || self.cancelled_jobs.lock().contains(nzo_id) {
                    let dropped = {
                        let mut guard = self.paused_direct_unpack_cache.lock();
                        guard.remove(nzo_id).map(|mut st| {
                            st.unpacker.detach_unpack_dir();
                            st
                        })
                    };
                    drop(dropped);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn persist_clean_restart_checkpoint(
        &self,
        job: &JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        mut leftover_clean_files: HashMap<usize, CleanRestartFileRecord>,
        mut leftover_clean_crc_flags: HashMap<usize, (bool, bool)>,
        streaming_par2: &mut StreamingPar2Verifier,
    ) {
        let nzo_id = &job.nzo_id;
        let work_dir = &job.work_dir;
        let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();
        let mut crc_flags_by_idx: HashMap<usize, (bool, bool)> = HashMap::new();

        // 1. Flush and close every active partial file, capturing exact post-flush disk signatures.
        let keys: Vec<usize> = active_files.keys().copied().collect();
        let mut flush_failures = 0usize;
        for file_idx in keys {
            if let Some(mut af) = active_files.remove(&file_idx) {
                leftover_clean_files.remove(&file_idx);
                leftover_clean_crc_flags.remove(&file_idx);
                let has_unverified_part_crc =
                    af.assembler.has_unverified_part_crc() || af.last_has_unverified_part_crc;
                let declared_file_crc_conflicted = af.assembler.declared_file_crc_conflicted()
                    || af.last_declared_file_crc_conflicted;
                if has_unverified_part_crc || declared_file_crc_conflicted {
                    let _ = self.store.update_job_file_crc_flags(
                        nzo_id,
                        file_idx,
                        has_unverified_part_crc,
                        declared_file_crc_conflicted,
                    );
                }
                let flush_ok = af.assembler.flush_all().is_ok() && af.assembler.cached_bytes() == 0;
                af.assembler.close_open_file();
                if !flush_ok {
                    flush_failures += 1;
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %af.file.filename,
                        file_index = file_idx,
                        "Failed flushing active file while saving clean-restart checkpoint"
                    );
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                }
                if af.verified_segment_count == 0 {
                    continue;
                }
                let Some(checkpoint) = af.assembler.resume_checkpoint() else {
                    continue;
                };
                let Some(sig) = capture_disk_file_signature(&af.fpath) else {
                    flush_failures += 1;
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %af.file.filename,
                        file_index = file_idx,
                        "Failed capturing disk signature while saving clean-restart checkpoint"
                    );
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                };
                let total_size = checkpoint.total_size.or(af.last_total_size);
                let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
                let cp_unverified = checkpoint.has_unverified_part_crc || has_unverified_part_crc;
                let cp_conflicted =
                    checkpoint.declared_file_crc_conflicted || declared_file_crc_conflicted;
                if cp_unverified || cp_conflicted {
                    crc_flags_by_idx.insert(file_idx, (cp_unverified, cp_conflicted));
                }
                records_by_idx.insert(
                    file_idx,
                    CleanRestartFileRecord {
                        file_index: file_idx,
                        filename: af.file.filename.clone(),
                        completed: false,
                        file_len: sig.file_len,
                        mtime_sec: sig.mtime_sec,
                        mtime_nsec: sig.mtime_nsec,
                        ctime_sec: sig.ctime_sec,
                        ctime_nsec: sig.ctime_nsec,
                        dev: sig.dev,
                        ino: sig.ino,
                        verified_segment_count: af.verified_segment_count,
                        total_size,
                        declared_crc32,
                        ranges: checkpoint.ranges,
                    },
                );
            }
        }

        for mut df in deferred_tentative.drain(..) {
            let file_idx = df.file.file_index;
            leftover_clean_files.remove(&file_idx);
            leftover_clean_crc_flags.remove(&file_idx);
            let has_unverified_part_crc = df.assembler.has_unverified_part_crc();
            let declared_file_crc_conflicted = df.assembler.declared_file_crc_conflicted();
            if has_unverified_part_crc || declared_file_crc_conflicted {
                let _ = self.store.update_job_file_crc_flags(
                    nzo_id,
                    file_idx,
                    has_unverified_part_crc,
                    declared_file_crc_conflicted,
                );
            }
            let flush_ok = df.assembler.flush_all().is_ok() && df.assembler.cached_bytes() == 0;
            df.assembler.close_open_file();
            if !flush_ok || df.verified_segment_count == 0 {
                if !flush_ok {
                    flush_failures += 1;
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %df.file.filename,
                        file_index = file_idx,
                        "Failed flushing deferred file while saving clean-restart checkpoint"
                    );
                }
                streaming_par2.clear_file_state(&df.file.filename);
                continue;
            }
            let Some(checkpoint) = df.assembler.resume_checkpoint() else {
                continue;
            };
            let Some(sig) = capture_disk_file_signature(&df.fpath) else {
                flush_failures += 1;
                tracing::warn!(
                    component = "checkpoint",
                    nzo_id = %nzo_id,
                    file = %df.file.filename,
                    file_index = file_idx,
                    "Failed capturing disk signature for deferred file in clean-restart checkpoint"
                );
                streaming_par2.clear_file_state(&df.file.filename);
                continue;
            };
            let cp_unverified = checkpoint.has_unverified_part_crc || has_unverified_part_crc;
            let cp_conflicted =
                checkpoint.declared_file_crc_conflicted || declared_file_crc_conflicted;
            if cp_unverified || cp_conflicted {
                crc_flags_by_idx.insert(file_idx, (cp_unverified, cp_conflicted));
            }
            records_by_idx.insert(
                file_idx,
                CleanRestartFileRecord {
                    file_index: file_idx,
                    filename: df.file.filename,
                    completed: false,
                    file_len: sig.file_len,
                    mtime_sec: sig.mtime_sec,
                    mtime_nsec: sig.mtime_nsec,
                    ctime_sec: sig.ctime_sec,
                    ctime_nsec: sig.ctime_nsec,
                    dev: sig.dev,
                    ino: sig.ino,
                    verified_segment_count: df.verified_segment_count,
                    total_size: checkpoint.total_size.or(df.last_total_size),
                    declared_crc32: checkpoint.declared_crc32.or(df.last_declared_crc32),
                    ranges: checkpoint.ranges,
                },
            );
        }

        // 2. Preserve any unadmitted clean partial file checkpoints from an earlier clean shutdown.
        for (file_idx, rec) in leftover_clean_files {
            if !rec.completed {
                if let std::collections::hash_map::Entry::Vacant(entry) =
                    records_by_idx.entry(file_idx)
                {
                    entry.insert(rec);
                    if let Some(flags) = leftover_clean_crc_flags.remove(&file_idx) {
                        if flags.0 || flags.1 {
                            crc_flags_by_idx.insert(file_idx, flags);
                        }
                    }
                }
            }
        }

        // 3. Record disk signatures for already-completed data files so restart trusts their
        //    persisted PAR2 slice conclusions only if untouched on disk.
        if let Ok(job_files) = self.store.get_job_files(nzo_id) {
            for f in job_files {
                if f.deleted || !f.completed || f.is_par2 || f.is_par2_recovery {
                    continue;
                }
                if records_by_idx.contains_key(&f.file_index) {
                    continue;
                }
                let fpath = work_dir.join(&f.filename);
                if let Some(sig) = capture_disk_file_signature(&fpath) {
                    records_by_idx.insert(
                        f.file_index,
                        CleanRestartFileRecord {
                            file_index: f.file_index,
                            filename: f.filename,
                            completed: true,
                            file_len: sig.file_len,
                            mtime_sec: sig.mtime_sec,
                            mtime_nsec: sig.mtime_nsec,
                            ctime_sec: sig.ctime_sec,
                            ctime_nsec: sig.ctime_nsec,
                            dev: sig.dev,
                            ino: sig.ino,
                            verified_segment_count: 0,
                            total_size: f.actual_total_size,
                            declared_crc32: f.declared_crc32,
                            ranges: Vec::new(),
                        },
                    );
                } else {
                    streaming_par2.clear_file_state(&f.filename);
                }
            }
        }

        let records: Vec<CleanRestartFileRecord> = records_by_idx.into_values().collect();
        let snap_json = if cfg.par2_streaming_verify {
            let snap = streaming_par2.export_snapshot(cfg.par2_full_md5_verify);
            if snap.is_empty() {
                None
            } else {
                serde_json::to_string(&snap).ok()
            }
        } else {
            None
        };

        if !records.is_empty() || snap_json.is_some() {
            let partial_files = records.iter().filter(|r| !r.completed).count();
            let completed_files = records.len().saturating_sub(partial_files);
            match self.store.save_clean_restart_state_with_crc_flags(
                nzo_id,
                &records,
                &crc_flags_by_idx,
                snap_json.as_deref(),
            ) {
                Ok(()) => {
                    tracing::debug!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file_records = records.len(),
                        partial_files,
                        completed_files,
                        flush_failures,
                        has_par2_snapshot = snap_json.is_some(),
                        "Saved clean-restart checkpoint"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file_records = records.len(),
                        has_par2_snapshot = snap_json.is_some(),
                        error = %e,
                        "Failed saving clean-restart checkpoint"
                    );
                }
            }
        }
    }

    pub(super) fn save_clean_resume_state_for_file(
        &self,
        nzo_id: &str,
        file_idx: usize,
        mut af: ActiveFileState,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        const MAX_CACHED_ASSEMBLERS: usize = 16;
        if af.assembler.flush_all().is_err() || af.assembler.cached_bytes() != 0 {
            tracing::warn!(
                component = "checkpoint",
                nzo_id = %nzo_id,
                file = %af.file.filename,
                file_index = file_idx,
                "Failed flushing active file for in-memory clean-resume cache"
            );
            return;
        }
        if af.verified_segment_count == 0 {
            return;
        }
        let Some(checkpoint) = af.assembler.resume_checkpoint() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&af.fpath) else {
            return;
        };
        let total_size = checkpoint.total_size.or(af.last_total_size);
        let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
        let has_unverified_part_crc =
            checkpoint.has_unverified_part_crc || af.last_has_unverified_part_crc;
        let declared_file_crc_conflicted =
            checkpoint.declared_file_crc_conflicted || af.last_declared_file_crc_conflicted;
        let mut cache = self.clean_resume_cache.lock();
        let open_assemblers = cache.values().filter(|v| v.assembler.is_some()).count();
        let keep_assembler = if open_assemblers < MAX_CACHED_ASSEMBLERS {
            Some(af.assembler)
        } else {
            None
        };
        cache.insert(
            (nzo_id.to_string(), file_idx),
            CleanFileResumeState {
                filename: af.file.filename.clone(),
                assembler: keep_assembler,
                ranges: checkpoint.ranges,
                verified_segment_count: af.verified_segment_count,
                file_len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ctime: {
                    use std::os::unix::fs::MetadataExt;
                    u32::try_from(meta.ctime_nsec())
                        .ok()
                        .map(|ns| (meta.ctime(), ns))
                },
                #[cfg(unix)]
                dev_ino: {
                    use std::os::unix::fs::MetadataExt;
                    Some((meta.dev(), meta.ino()))
                },
                total_size,
                declared_crc32,
                has_unverified_part_crc,
                declared_file_crc_conflicted,
                direct_write,
                cache_limit_bytes,
            },
        );
    }

    pub(super) fn save_clean_resume_state_for_deferred(
        &self,
        nzo_id: &str,
        mut df: DeferredTentativeFile,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        if df.assembler.flush_all().is_err() || df.assembler.cached_bytes() != 0 {
            tracing::warn!(
                component = "checkpoint",
                nzo_id = %nzo_id,
                file = %df.file.filename,
                file_index = df.file.file_index,
                "Failed flushing deferred file for in-memory clean-resume cache"
            );
            return;
        }
        df.assembler.close_open_file();
        if df.verified_segment_count == 0 {
            return;
        }
        let Some(checkpoint) = df.assembler.resume_checkpoint() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&df.fpath) else {
            return;
        };
        let total_size = checkpoint.total_size.or(df.last_total_size);
        let declared_crc32 = checkpoint.declared_crc32.or(df.last_declared_crc32);
        self.clean_resume_cache.lock().insert(
            (nzo_id.to_string(), df.file.file_index),
            CleanFileResumeState {
                filename: df.file.filename,
                assembler: None,
                ranges: checkpoint.ranges,
                verified_segment_count: df.verified_segment_count,
                file_len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ctime: {
                    use std::os::unix::fs::MetadataExt;
                    u32::try_from(meta.ctime_nsec())
                        .ok()
                        .map(|ns| (meta.ctime(), ns))
                },
                #[cfg(unix)]
                dev_ino: {
                    use std::os::unix::fs::MetadataExt;
                    Some((meta.dev(), meta.ino()))
                },
                total_size,
                declared_crc32,
                has_unverified_part_crc: checkpoint.has_unverified_part_crc,
                declared_file_crc_conflicted: checkpoint.declared_file_crc_conflicted,
                direct_write,
                cache_limit_bytes,
            },
        );
    }

    pub(super) fn save_clean_resume_state(
        &self,
        nzo_id: &str,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: StreamingPar2Verifier,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        let keys: Vec<usize> = active_files.keys().copied().collect();
        let active_count = keys.len();
        let deferred_count = deferred_tentative.len();
        for file_idx in keys {
            if let Some(af) = active_files.remove(&file_idx) {
                self.save_clean_resume_state_for_file(
                    nzo_id,
                    file_idx,
                    af,
                    direct_write,
                    cache_limit_bytes,
                );
            }
        }
        for df in deferred_tentative.drain(..) {
            self.save_clean_resume_state_for_deferred(nzo_id, df, direct_write, cache_limit_bytes);
        }
        self.clean_par2_cache
            .lock()
            .insert(nzo_id.to_string(), streaming_par2);
        tracing::debug!(
            component = "checkpoint",
            nzo_id = %nzo_id,
            active_files = active_count,
            deferred_files = deferred_count,
            "Saved in-memory clean-resume state for paused job"
        );
    }

    /// Persist in-memory clean-resume caches and pending/in-flight pre-publish post-processing
    /// streaming PAR2 state to SQLite during graceful shutdown so restarts avoid full-job disk re-reads.
    pub(super) fn persist_in_memory_clean_caches(&self) {
        // Detach and drop any paused in-process DirectUnpacker instances outside the cache lock
        // during graceful shutdown so their `Drop` impl deletes unfinished `_UNPACK_` staging
        // directories without blocking or racing with other operations.
        let paused_du: HashMap<String, PausedDirectUnpackState> = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            let mut taken = std::mem::take(&mut *guard);
            for st in taken.values_mut() {
                st.unpacker.detach_unpack_dir();
            }
            taken
        };
        drop(paused_du);
        let paused_files = std::mem::take(&mut *self.clean_resume_cache.lock());
        let mut paused_par2: HashMap<String, Arc<StreamingPar2Verifier>> =
            std::mem::take(&mut *self.clean_par2_cache.lock())
                .into_iter()
                .map(|(k, v)| (k, Arc::new(v)))
                .collect();
        for (nzo_id, pending) in std::mem::take(&mut *self.pending_postproc.lock()) {
            paused_par2.entry(nzo_id).or_insert(pending.streaming_par2);
        }
        for (nzo_id, sv) in self.active_postproc_par2.lock().iter() {
            paused_par2
                .entry(nzo_id.clone())
                .or_insert_with(|| Arc::clone(sv));
        }
        if paused_files.is_empty() && paused_par2.is_empty() {
            return;
        }
        let (par2_streaming_verify, full_md5_verify) = {
            let cfg = self.config.lock();
            (cfg.par2_streaming_verify, cfg.par2_full_md5_verify)
        };
        let mut per_job: HashMap<String, Vec<(usize, CleanFileResumeState)>> = HashMap::new();
        for ((nzo_id, file_idx), st) in paused_files {
            per_job.entry(nzo_id).or_default().push((file_idx, st));
        }
        for nzo_id in paused_par2.keys().cloned().collect::<Vec<_>>() {
            per_job.entry(nzo_id).or_default();
        }
        for (nzo_id, entries) in per_job {
            let Ok(Some(job)) = self.store.get_job(&nzo_id) else {
                continue;
            };
            if job.published {
                continue;
            }
            let sv_opt = paused_par2.remove(&nzo_id);
            let mut cleared_files: HashSet<String> = HashSet::new();
            let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();
            let mut crc_flags_by_idx: HashMap<usize, (bool, bool)> = HashMap::new();
            for (file_idx, mut st) in entries {
                let mut has_unverified_part_crc = st.has_unverified_part_crc;
                let mut declared_file_crc_conflicted = st.declared_file_crc_conflicted;
                if let Some(mut asm) = st.assembler.take() {
                    has_unverified_part_crc |= asm.has_unverified_part_crc();
                    declared_file_crc_conflicted |= asm.declared_file_crc_conflicted();
                    let _ = asm.flush_all();
                    asm.close_open_file();
                }
                let fpath = job.work_dir.join(&st.filename);
                // Verify file was not modified on disk while paused before trusting cached state.
                if !cached_resume_matches_disk(&fpath, &st) {
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %st.filename,
                        expected_len = st.file_len,
                        "Discarding in-memory clean-resume entry: file changed on disk while paused"
                    );
                    cleared_files.insert(st.filename);
                    continue;
                }
                let Some(sig) = capture_disk_file_signature(&fpath) else {
                    tracing::warn!(
                        component = "checkpoint",
                        nzo_id = %nzo_id,
                        file = %st.filename,
                        "Discarding in-memory clean-resume entry: failed reading file metadata"
                    );
                    cleared_files.insert(st.filename);
                    continue;
                };
                if has_unverified_part_crc || declared_file_crc_conflicted {
                    crc_flags_by_idx.insert(
                        file_idx,
                        (has_unverified_part_crc, declared_file_crc_conflicted),
                    );
                    let _ = self.store.update_job_file_crc_flags(
                        &nzo_id,
                        file_idx,
                        has_unverified_part_crc,
                        declared_file_crc_conflicted,
                    );
                }
                records_by_idx.insert(
                    file_idx,
                    CleanRestartFileRecord {
                        file_index: file_idx,
                        filename: st.filename,
                        completed: false,
                        file_len: sig.file_len,
                        mtime_sec: sig.mtime_sec,
                        mtime_nsec: sig.mtime_nsec,
                        ctime_sec: sig.ctime_sec,
                        ctime_nsec: sig.ctime_nsec,
                        dev: sig.dev,
                        ino: sig.ino,
                        verified_segment_count: st.verified_segment_count,
                        total_size: st.total_size,
                        declared_crc32: st.declared_crc32,
                        ranges: st.ranges,
                    },
                );
            }
            if let Ok(job_files) = self.store.get_job_files(&nzo_id) {
                for f in job_files {
                    if f.deleted || !f.completed || f.is_par2 || f.is_par2_recovery {
                        continue;
                    }
                    if records_by_idx.contains_key(&f.file_index) {
                        continue;
                    }
                    let fpath = job.work_dir.join(&f.filename);
                    if let Some(sig) = capture_disk_file_signature(&fpath) {
                        records_by_idx.insert(
                            f.file_index,
                            CleanRestartFileRecord {
                                file_index: f.file_index,
                                filename: f.filename,
                                completed: true,
                                file_len: sig.file_len,
                                mtime_sec: sig.mtime_sec,
                                mtime_nsec: sig.mtime_nsec,
                                ctime_sec: sig.ctime_sec,
                                ctime_nsec: sig.ctime_nsec,
                                dev: sig.dev,
                                ino: sig.ino,
                                verified_segment_count: 0,
                                total_size: f.actual_total_size,
                                declared_crc32: f.declared_crc32,
                                ranges: Vec::new(),
                            },
                        );
                    } else {
                        cleared_files.insert(f.filename);
                    }
                }
            }
            let records: Vec<CleanRestartFileRecord> = records_by_idx.into_values().collect();
            let snap_json = if par2_streaming_verify {
                sv_opt.and_then(|sv| {
                    let mut snap = sv.export_snapshot(full_md5_verify);
                    for fname in &cleared_files {
                        snap.verified.remove(fname);
                        snap.partial_runs.remove(fname);
                        snap.uncombinable.remove(fname);
                    }
                    if snap.is_empty() {
                        None
                    } else {
                        serde_json::to_string(&snap).ok()
                    }
                })
            } else {
                None
            };
            if !records.is_empty() || snap_json.is_some() {
                match self.store.save_clean_restart_state_with_crc_flags(
                    &nzo_id,
                    &records,
                    &crc_flags_by_idx,
                    snap_json.as_deref(),
                ) {
                    Ok(()) => {
                        tracing::debug!(
                            component = "checkpoint",
                            nzo_id = %nzo_id,
                            file_records = records.len(),
                            cleared_files = cleared_files.len(),
                            has_par2_snapshot = snap_json.is_some(),
                            "Persisted in-memory clean-resume caches for shutdown"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            component = "checkpoint",
                            nzo_id = %nzo_id,
                            file_records = records.len(),
                            has_par2_snapshot = snap_json.is_some(),
                            error = %e,
                            "Failed persisting in-memory clean-resume caches for shutdown"
                        );
                    }
                }
            }
        }
    }
}
