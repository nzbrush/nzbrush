use super::super::checkpoint::{ActiveFileState, DeferredTentativeFile, DownloadPhaseOutcome};
use super::super::*;
use super::admission::{FileAdmissionPolicy, FileAdmissionSnapshot};
use super::{DownloadPipelineLimits, DownloadPipelineTelemetry, TelemetryEvent};
#[cfg(test)]
use nzbrush_core::storage::ResolvedStorageProfile;
use nzbrush_core::storage::{
    detect_storage_io_profile, AdaptiveWriteLatencyMonitor, DiskFinalizeResult, DiskOpOutcome,
    DiskWriteBatch, DiskWriteCommand, DiskWriteEvent, DiskWriter, StorageFaultProbe,
    StorageMetrics, VerifiedSegmentRecord,
};

#[cfg(test)]
#[derive(Debug, Clone)]
pub(in crate::engine) struct JobDiskIoTestSnapshot {
    pub(in crate::engine) peak_active_files: usize,
    pub(in crate::engine) peak_normal_active_files: usize,
    pub(in crate::engine) peak_draining_files: usize,
    pub(in crate::engine) extra_admissions: u64,
    pub(in crate::engine) file_admission_blocked_us: u64,
    pub(in crate::engine) peak_queued_bytes: usize,
    pub(in crate::engine) peak_decode_budget_bytes: usize,
    pub(in crate::engine) decode_budget: Arc<DecodeMemoryBudget>,
    pub(in crate::engine) batch_count: u64,
    pub(in crate::engine) max_batch_bytes: usize,
    pub(in crate::engine) saw_downstream_backpressure: bool,
    pub(in crate::engine) initial_profile: ResolvedStorageProfile,
    pub(in crate::engine) final_profile: ResolvedStorageProfile,
}

#[cfg(test)]
static JOB_DISK_IO_TEST_SNAPSHOTS: std::sync::LazyLock<
    Mutex<HashMap<String, JobDiskIoTestSnapshot>>,
> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub(in crate::engine) fn take_job_disk_io_test_snapshot(
    nzo_id: &str,
) -> Option<JobDiskIoTestSnapshot> {
    JOB_DISK_IO_TEST_SNAPSHOTS.lock().remove(nzo_id)
}

struct DeferredFileFlush {
    file_index: usize,
    written_runs: Vec<(u64, u64)>,
    verified_segs: Vec<VerifiedSegmentRecord>,
}

pub(super) enum DiskEventStep {
    BatchFlushed,
    ReadyToFinalize {
        file_index: usize,
        flushed_len: Option<u64>,
    },
    OtherOpCompleted,
    FatalError(DownloadPhaseOutcome),
}

type ReadyFinalizeList = Vec<(u64, usize, Option<u64>)>;
type CompletedFinalizeList = Vec<(u64, usize, Result<DiskFinalizeResult>)>;

pub(super) struct DiskPollStep {
    pub(super) ready_to_finalize: ReadyFinalizeList,
    pub(super) completed_finalizations: CompletedFinalizeList,
    pub(super) admission_policy: FileAdmissionPolicy,
}

pub(super) struct DiskQueueBudget {
    pub(super) queued_bytes: usize,
    pub(super) has_pending_work: bool,
    pub(super) can_dispatch_work: bool,
    pub(super) disk_backpressured: bool,
}

pub(super) enum DiskFileOp {
    DrainDeferred,
    FlushActive,
    Truncate {
        file_index: usize,
        path: PathBuf,
        authoritative_len: u64,
        prealloc_target: Option<u64>,
    },
    SetLenAndClose {
        file_index: usize,
        path: PathBuf,
        target_len: u64,
        only_if_shorter: bool,
    },
    Close {
        file_index: usize,
    },
    Finalize {
        file_index: usize,
        filename: String,
        path: PathBuf,
        total_size: u64,
        prealloc_target: Option<u64>,
        need_disk_crc32: bool,
    },
}

pub(super) enum DiskFileOpResult {
    Done,
    Flushed(Option<u64>),
    Finalized(DiskFinalizeResult),
}

/// Async coordinator bridging `stream_loop` / `par2_finalize` / `summary` with the dedicated
/// OS-thread [`DiskWriter`], enforcing byte-bounded queue backpressure, hysteresis-linked
/// NNTP `ProviderPool::set_downstream_backpressure`, and adaptive HDD/SSD I/O parameters.
pub(super) struct DiskWriteCoordinator {
    previews: Option<crate::engine::hard_links::Links>,
    #[cfg(test)]
    nzo_id: String,
    writer: Option<DiskWriter>,
    event_rx: mpsc::UnboundedReceiver<DiskWriteEvent>,
    pool: Arc<ProviderPool>,
    decode_budget: Arc<DecodeMemoryBudget>,
    write_latency_monitor: AdaptiveWriteLatencyMonitor,
    #[cfg(test)]
    initial_profile: ResolvedStorageProfile,
    queued_bytes: usize,
    peak_queued_bytes: usize,
    peak_active_files: usize,
    peak_normal_active_files: usize,
    batch_count: u64,
    max_batch_bytes: usize,
    pending_batches: usize,
    pending_ops: usize,
    next_op_id: u64,
    queue_cap_bytes: usize,
    bp_high_bytes: usize,
    bp_low_bytes: usize,
    downstream_bp_active: bool,
    slow_writer: bool,
    hold_unpack_limit: bool,
    gate: Arc<crate::unpack_io::Gate>,
    saw_downstream_backpressure: bool,
    deferred_flushes: VecDeque<DeferredFileFlush>,
    ready_finalize_files: VecDeque<(u64, usize, Option<u64>)>,
    completed_finalize_files: VecDeque<(u64, usize, Result<DiskFinalizeResult>)>,
    latched_error: Option<DownloadPhaseOutcome>,
}

impl Drop for DiskWriteCoordinator {
    fn drop(&mut self) {
        self.reset_backpressure();
    }
}
impl DiskWriteCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn(
        nzo_id: &str,
        work_dir: &Path,
        cfg: &Config,
        pipeline_limits: DownloadPipelineLimits,
        pool: Arc<ProviderPool>,
        decode_budget: Arc<DecodeMemoryBudget>,
        metrics: Arc<StorageMetrics>,
        fault_probe: StorageFaultProbe,
    ) -> Result<Self> {
        let base_io_profile = detect_storage_io_profile(work_dir, cfg.storage_io_profile);
        let write_latency_monitor =
            AdaptiveWriteLatencyMonitor::new(cfg.storage_io_profile, base_io_profile.profile);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let (previews, sink) = crate::engine::hard_links::pair(cfg, work_dir);
        let writer = DiskWriter::spawn_for_job(nzo_id, metrics, Some(fault_probe), move |ev| {
            if let (Some(sink), DiskWriteEvent::BatchFlushed { file_index, .. }) = (&sink, &ev) {
                sink.flushed(*file_index);
            }
            let _ = ev_tx.send(ev);
        })?;

        let queue_cap_bytes = pipeline_limits.inflight_byte_budget.max(32 * 1024 * 1024);
        let bp_high_bytes = (queue_cap_bytes / 4).saturating_mul(3);
        let bp_low_bytes = queue_cap_bytes / 2;

        Ok(Self {
            #[cfg(test)]
            nzo_id: nzo_id.to_owned(),
            previews,
            writer: Some(writer),
            event_rx: ev_rx,
            pool,
            decode_budget,
            #[cfg(test)]
            initial_profile: base_io_profile.profile,
            write_latency_monitor,
            queued_bytes: 0,
            peak_queued_bytes: 0,
            peak_active_files: 0,
            peak_normal_active_files: 0,
            batch_count: 0,
            max_batch_bytes: 0,
            pending_batches: 0,
            pending_ops: 0,
            next_op_id: 1,
            queue_cap_bytes,
            bp_high_bytes,
            bp_low_bytes,
            downstream_bp_active: false,
            slow_writer: false,
            hold_unpack_limit: false,
            gate: crate::unpack_io::Gate::for_config(cfg),
            saw_downstream_backpressure: false,
            deferred_flushes: VecDeque::new(),
            ready_finalize_files: VecDeque::new(),
            completed_finalize_files: VecDeque::new(),
            latched_error: None,
        })
    }

    #[cfg(test)]
    fn record_test_snapshot(&self, telemetry: &DownloadPipelineTelemetry) {
        JOB_DISK_IO_TEST_SNAPSHOTS.lock().insert(
            self.nzo_id.clone(),
            JobDiskIoTestSnapshot {
                peak_active_files: self.peak_active_files,
                peak_normal_active_files: self.peak_normal_active_files,
                peak_draining_files: telemetry.draining_files_peak,
                extra_admissions: telemetry.extra_admissions,
                file_admission_blocked_us: telemetry.file_admission_blocked_us,
                peak_queued_bytes: self.peak_queued_bytes,
                peak_decode_budget_bytes: self.decode_budget.peak_used_bytes(),
                decode_budget: Arc::clone(&self.decode_budget),
                batch_count: self.batch_count,
                max_batch_bytes: self.max_batch_bytes,
                saw_downstream_backpressure: self.saw_downstream_backpressure,
                initial_profile: self.initial_profile,
                final_profile: self.write_latency_monitor.current_profile(),
            },
        );
    }

    #[inline]
    fn observe_active_file_count(&mut self, total_files: usize) {
        if total_files > self.peak_active_files {
            self.peak_active_files = total_files;
        }
    }

    #[inline]
    pub(super) fn observe_admission_snapshot(&mut self, snap: FileAdmissionSnapshot) {
        self.observe_active_file_count(snap.total_files);
        if snap.normal_active > self.peak_normal_active_files {
            self.peak_normal_active_files = snap.normal_active;
        }
    }

    #[inline]
    pub(super) fn has_queued_completions(&self) -> bool {
        !self.ready_finalize_files.is_empty()
            || !self.completed_finalize_files.is_empty()
            || self.latched_error.is_some()
    }

    pub(super) fn take_completed_finalizations(&mut self) -> CompletedFinalizeList {
        self.completed_finalize_files.drain(..).collect()
    }

    pub(super) fn poll_step(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
        cfg: &Config,
        open_handles_capacity: usize,
        unpack_backlog: (usize, u64),
    ) -> std::result::Result<DiskPollStep, DownloadPhaseOutcome> {
        self.drain_deferred_flushes(active_files);
        self.observe_active_file_count(active_files.len());
        if let Some(err_out) = self.latched_error.take() {
            return Err(err_out);
        }
        let ready_to_finalize = self.ready_finalize_files.drain(..).collect();
        let completed_finalizations = self.completed_finalize_files.drain(..).collect();
        let mut admission_policy = self.admission_policy(cfg, open_handles_capacity);
        // A deep DirectUnpack queue outlives the disk writer's short high/low
        // watermark cycles. Don't immediately refill two more files on each
        // low-water edge. This holds *admission* only, never NNTP pressure,
        // and only while large volumes are actually waiting for a slow HDD.
        let (volumes, bytes) = unpack_backlog;
        if self.slow_writer && volumes >= 4 && bytes >= 768 << 20 {
            self.hold_unpack_limit = true;
        } else if volumes <= 2 || bytes <= 512 << 20 {
            self.hold_unpack_limit = false;
        }
        if self.slow_writer || self.hold_unpack_limit {
            admission_policy.limit_for_unpack(unpack_backlog);
        }
        Ok(DiskPollStep {
            ready_to_finalize,
            completed_finalizations,
            admission_policy,
        })
    }

    pub(super) fn timings(&self) -> nzbrush_core::storage::WriterTimings {
        self.writer
            .as_ref()
            .map(DiskWriter::timings)
            .unwrap_or_default()
    }

    pub(super) fn queue_budget(&self, awaiting_fail_fast_finalize: bool) -> DiskQueueBudget {
        let has_pending_work = self.pending_batches > 0 || self.pending_ops > 0;
        let can_dispatch_work =
            !awaiting_fail_fast_finalize && self.queued_bytes < self.queue_cap_bytes;
        let disk_backpressured = !can_dispatch_work
            || self.downstream_bp_active
            || self.pool.is_downstream_backpressured()
            || self.queued_bytes >= self.bp_low_bytes;
        DiskQueueBudget {
            queued_bytes: self.queued_bytes,
            has_pending_work,
            can_dispatch_work,
            disk_backpressured,
        }
    }

    fn admission_policy(&self, cfg: &Config, open_handles_capacity: usize) -> FileAdmissionPolicy {
        let open_handles_cap = cfg
            .max_open_file_handles
            .clamp(4, 32)
            .min(open_handles_capacity)
            .max(1);
        let params = self.write_latency_monitor.current_params();
        let max_active_files = params.max_active_files.min(open_handles_cap).max(1);
        FileAdmissionPolicy {
            max_active_files,
            max_draining_files: params.max_draining_files,
            open_handles_cap,
        }
    }

    fn flush_and_spill_bytes(
        &self,
        cfg: &Config,
        caching_files: usize,
        inflight_byte_budget: usize,
    ) -> (usize, usize) {
        let params = self.write_latency_monitor.current_params();
        let flush_bytes = cfg
            .article_cache_limit_bytes
            .clamp(64 * 1024, params.direct_write_flush_bytes);
        let spill_bytes = if cfg.direct_write {
            params
                .effective_spill_bytes(caching_files.max(1), inflight_byte_budget)
                .min(cfg.article_cache_limit_bytes.max(64 * 1024))
        } else {
            cfg.article_cache_limit_bytes.max(64 * 1024)
        };
        (flush_bytes, spill_bytes)
    }

    fn alloc_op_id(&mut self) -> u64 {
        let id = self.next_op_id;
        self.next_op_id = self.next_op_id.wrapping_add(1).max(1);
        id
    }

    fn refresh_writer_pressure(&mut self) {
        let slow_hdd = self.write_latency_monitor.current_profile()
            == nzbrush_core::storage::ResolvedStorageProfile::Hdd
            && self
                .write_latency_monitor
                .p95_latency()
                .is_some_and(|p| p >= Duration::from_millis(25));
        self.slow_writer = self.downstream_bp_active && slow_hdd;
        self.hold_unpack_limit &= slow_hdd;
    }

    fn observe_write_completion(&mut self, elapsed: Duration, bytes: usize) {
        self.write_latency_monitor.observe_batch(elapsed, bytes);
        // The first high-water transition can precede the first slow sample
        // or an Auto -> HDD promotion. No waiting for a second transition.
        if self.downstream_bp_active || self.hold_unpack_limit {
            self.refresh_writer_pressure();
        }
    }

    fn update_backpressure_after_enqueue(&mut self) {
        if self.queued_bytes > self.peak_queued_bytes {
            self.peak_queued_bytes = self.queued_bytes;
        }
        if !self.downstream_bp_active && self.queued_bytes >= self.bp_high_bytes {
            self.downstream_bp_active = true;
            self.refresh_writer_pressure();
            self.saw_downstream_backpressure = true;
            self.pool.writer_backpressure(true);
            self.gate.writer_pressure(true);
        }
    }

    fn update_backpressure_after_drain(&mut self) {
        if self.downstream_bp_active && self.queued_bytes < self.bp_low_bytes {
            self.reset_backpressure();
        }
    }

    fn reset_backpressure(&mut self) {
        if self.downstream_bp_active {
            self.downstream_bp_active = false;
            self.slow_writer = false;
            self.pool.writer_backpressure(false);
            self.gate.writer_pressure(false);
        }
    }

    fn enqueue_write_batch(&mut self, mut batch: DiskWriteBatch) -> Result<()> {
        batch.rotational = self.write_latency_monitor.current_profile()
            == nzbrush_core::storage::ResolvedStorageProfile::Hdd;
        let Some(ref writer) = self.writer else {
            return Err(NzbError::Storage("Disk writer already shut down".into()));
        };
        if let Some(links) = &self.previews {
            links.enqueue(batch.file_index, &batch.path);
        }
        let bytes = batch.total_bytes;
        writer.send(DiskWriteCommand::WriteBatch(batch))?;
        self.pending_batches += 1;
        self.batch_count = self.batch_count.saturating_add(1);
        if bytes > self.max_batch_bytes {
            self.max_batch_bytes = bytes;
        }
        self.queued_bytes = self.queued_bytes.saturating_add(bytes);
        self.update_backpressure_after_enqueue();
        Ok(())
    }

    /// Enqueue any remaining buffered segments for `af` followed by a non-blocking `FlushBarrier`
    /// so `stream_loop` continues receiving NNTP traffic while `DiskWriter` drains prior writes.
    fn enqueue_file_end_barrier(&mut self, af: &mut ActiveFileState) -> Result<()> {
        if af.awaiting_finalize_op.is_some() {
            return Ok(());
        }
        if let Some(batch) = af
            .assembler
            .take_all_flush_batch(af.file.file_index, &af.file.filename)
        {
            self.enqueue_write_batch(batch)?;
        }
        let op_id = self.alloc_op_id();
        let Some(ref writer) = self.writer else {
            return Err(NzbError::Storage("Disk writer already shut down".into()));
        };
        writer.send(DiskWriteCommand::FlushFile {
            op_id,
            file_index: af.file.file_index,
            close_handle: af.deferred_segments > 0,
        })?;
        self.pending_ops += 1;
        af.awaiting_finalize_op = Some(op_id);
        Ok(())
    }

    pub(super) fn enqueue_finalize_file(
        &mut self,
        file_index: usize,
        filename: String,
        path: PathBuf,
        total_size: u64,
        prealloc_target: Option<u64>,
        need_disk_crc32: bool,
    ) -> Result<u64> {
        let op_id = self.alloc_op_id();
        let Some(ref writer) = self.writer else {
            return Err(NzbError::Storage("Disk writer already shut down".into()));
        };
        writer.send(DiskWriteCommand::FinalizeFile {
            op_id,
            file_index,
            filename,
            path,
            total_size,
            prealloc_target,
            need_disk_crc32,
        })?;
        self.pending_ops += 1;
        Ok(op_id)
    }

    /// Flush per-file threshold batches, enqueue end-of-file barrier when `remaining_segments == 0`,
    /// and enforce the global indirect-write RAM cap across `active_files`.
    pub(super) fn flush_assembler_batches(
        &mut self,
        file_idx: usize,
        active_files: &mut HashMap<usize, ActiveFileState>,
        cfg: &Config,
        caching_files_if_accepted: Option<usize>,
        inflight_byte_budget: usize,
        finalize_if_complete: bool,
    ) -> Result<()> {
        self.observe_active_file_count(active_files.len());
        if let Some(af) = active_files.get_mut(&file_idx) {
            if cfg.direct_write && cfg.direct_decode && caching_files_if_accepted.is_some() {
                // Submit even a short, out-of-order segment immediately. Keep the normal
                // bounded writer, acknowledgements and durability barriers.
                if let Some(batch) = af
                    .assembler
                    .take_all_flush_batch(af.file.file_index, &af.file.filename)
                {
                    self.enqueue_write_batch(batch)?;
                }
            } else if let Some(caching) = caching_files_if_accepted {
                let (flush_bytes, spill_bytes) =
                    self.flush_and_spill_bytes(cfg, caching, inflight_byte_budget);
                if af.assembler.cached_bytes() >= flush_bytes.min(spill_bytes) {
                    if let Some(batch) = af.assembler.take_flush_batch(
                        af.file.file_index,
                        &af.file.filename,
                        flush_bytes,
                        spill_bytes,
                    ) {
                        self.enqueue_write_batch(batch)?;
                    }
                }
            }
            if finalize_if_complete && af.remaining_segments == 0 {
                self.enqueue_file_end_barrier(af)?;
            }
        }
        if finalize_if_complete && !cfg.direct_write && active_files.len() > 1 {
            let global_cache_limit = cfg.article_cache_limit_bytes.max(64 * 1024);
            let mut total_cached: usize = active_files
                .values()
                .map(|a| a.assembler.cached_bytes())
                .sum();
            if total_cached >= global_cache_limit {
                let mut fidxs: Vec<usize> = active_files.keys().copied().collect();
                fidxs.sort_unstable();
                for fidx in &fidxs {
                    if total_cached < global_cache_limit {
                        break;
                    }
                    if let Some(a) = active_files.get_mut(fidx) {
                        if a.awaiting_finalize_op.is_none() {
                            if let Some(batch) = a.assembler.take_sequential_flush_batch(
                                a.file.file_index,
                                &a.file.filename,
                                1,
                            ) {
                                total_cached = total_cached.saturating_sub(batch.total_bytes);
                                self.enqueue_write_batch(batch)?;
                            }
                        }
                    }
                }
                while total_cached >= global_cache_limit {
                    let Some(victim_idx) = active_files
                        .iter()
                        .filter(|(_, a)| {
                            a.awaiting_finalize_op.is_none() && a.assembler.cached_bytes() > 0
                        })
                        .max_by_key(|(idx, a)| (a.assembler.cached_bytes(), *idx))
                        .map(|(&idx, _)| idx)
                    else {
                        break;
                    };
                    let Some(a) = active_files.get_mut(&victim_idx) else {
                        break;
                    };
                    let Some(batch) = a
                        .assembler
                        .take_all_flush_batch(a.file.file_index, &a.file.filename)
                    else {
                        break;
                    };
                    total_cached = total_cached.saturating_sub(batch.total_bytes);
                    self.enqueue_write_batch(batch)?;
                }
            }
        }
        Ok(())
    }

    /// Deterministically spill `FileAssembler` RAM caches into `DiskWriter` when end-to-end
    /// [`DecodeMemoryBudget`] pressure or a blocked large-segment reservation demand could
    /// otherwise trap permits behind an out-of-order gap.
    pub(super) fn spill_assemblers_under_memory_pressure(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
        inflight_byte_budget: usize,
    ) -> Result<()> {
        const MIN_PROACTIVE_RESERVATION_BYTES: usize = 4 * 1024 * 1024;
        let high_water = (inflight_byte_budget / 4).saturating_mul(3);
        let used = self.decode_budget.used_bytes();
        let avail = self.decode_budget.available_bytes();
        let max_waiter = self.decode_budget.max_waiting_bytes();
        let waiter_blocked = max_waiter > 0 && avail < max_waiter;
        if !waiter_blocked && used < high_water && avail >= MIN_PROACTIVE_RESERVATION_BYTES {
            return Ok(());
        }
        let mut total_cached: usize = active_files
            .values()
            .filter(|a| a.awaiting_finalize_op.is_none())
            .map(|a| a.assembler.cached_bytes())
            .sum();
        if total_cached == 0 {
            return Ok(());
        }
        let half_budget = inflight_byte_budget / 2;
        if self.pending_batches > 0
            && total_cached < half_budget
            && (!waiter_blocked || self.queued_bytes.saturating_add(avail) >= max_waiter)
        {
            return Ok(());
        }

        let base_target = if self.pending_batches == 0 {
            0
        } else {
            inflight_byte_budget / 4
        };
        let target_cached_after = if waiter_blocked {
            let needed_from_cache =
                max_waiter.saturating_sub(avail.saturating_add(self.queued_bytes));
            total_cached
                .saturating_sub(needed_from_cache)
                .min(base_target)
        } else {
            base_target
        };

        let mut fidxs: Vec<usize> = active_files.keys().copied().collect();
        fidxs.sort_unstable();
        for fidx in &fidxs {
            if total_cached <= target_cached_after {
                break;
            }
            if let Some(a) = active_files.get_mut(fidx) {
                if a.awaiting_finalize_op.is_none() {
                    if let Some(batch) = a.assembler.take_sequential_flush_batch(
                        a.file.file_index,
                        &a.file.filename,
                        1,
                    ) {
                        total_cached = total_cached.saturating_sub(batch.total_bytes);
                        self.enqueue_write_batch(batch)?;
                    }
                }
            }
        }

        let cur_avail = self.decode_budget.available_bytes();
        let waiter_satisfied =
            !waiter_blocked || cur_avail.saturating_add(self.queued_bytes) >= max_waiter;
        if waiter_satisfied
            && self.decode_budget.used_bytes() < high_water
            && cur_avail >= MIN_PROACTIVE_RESERVATION_BYTES
        {
            return Ok(());
        }

        while total_cached > target_cached_after {
            let Some(victim_idx) = active_files
                .iter()
                .filter(|(_, a)| a.awaiting_finalize_op.is_none() && a.assembler.cached_bytes() > 0)
                .max_by_key(|(idx, a)| (a.assembler.cached_bytes(), *idx))
                .map(|(&idx, _)| idx)
            else {
                break;
            };
            let Some(a) = active_files.get_mut(&victim_idx) else {
                break;
            };
            let Some(batch) = a
                .assembler
                .take_all_flush_batch(a.file.file_index, &a.file.filename)
            else {
                break;
            };
            total_cached = total_cached.saturating_sub(batch.total_bytes);
            self.enqueue_write_batch(batch)?;
        }
        Ok(())
    }

    pub(super) async fn next_event_step(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Option<DiskEventStep> {
        let ev = self.event_rx.recv().await?;
        self.observe_active_file_count(active_files.len());
        Some(self.handle_stream_event(ev, active_files, telemetry))
    }

    fn apply_flush_to_active_file(
        af: &mut ActiveFileState,
        written_runs: &[(u64, u64)],
        verified_segs: Vec<VerifiedSegmentRecord>,
    ) {
        af.assembler.confirm_batch_written(written_runs);
        let mut flushed_seg_bytes = 0u64;
        for rec in verified_segs {
            flushed_seg_bytes = flushed_seg_bytes.saturating_add(rec.len);
            af.pending_db_verified
                .push((rec.seg_number, rec.offset, rec.len, rec.crc32));
        }
        af.pending_delta_bytes = af.pending_delta_bytes.saturating_add(flushed_seg_bytes);
        af.accepted_unflushed_bytes = af
            .accepted_unflushed_bytes
            .saturating_sub(flushed_seg_bytes);
        if !af.pending_dup_verified.is_empty() {
            let asm = &af.assembler;
            let pending_verified = &mut af.pending_db_verified;
            af.pending_dup_verified.retain(|&(snum, off, len, crc)| {
                if asm.is_range_written(off, len) {
                    pending_verified.push((snum, off, len, crc));
                    false
                } else {
                    true
                }
            });
        }
    }

    fn drain_deferred_flushes(&mut self, active_files: &mut HashMap<usize, ActiveFileState>) {
        while let Some(df) = self.deferred_flushes.pop_front() {
            if let Some(af) = active_files.get_mut(&df.file_index) {
                Self::apply_flush_to_active_file(af, &df.written_runs, df.verified_segs);
            }
        }
    }

    fn handle_stream_event(
        &mut self,
        ev: DiskWriteEvent,
        active_files: &mut HashMap<usize, ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> DiskEventStep {
        match ev {
            DiskWriteEvent::BatchFlushed {
                file_index,
                queued_bytes,
                written_runs,
                verified_segs,
                write_ops,
                elapsed,
            } => {
                self.pending_batches = self.pending_batches.saturating_sub(1);
                self.queued_bytes = self.queued_bytes.saturating_sub(queued_bytes);
                self.update_backpressure_after_drain();
                self.observe_write_completion(elapsed, queued_bytes);
                telemetry.record(TelemetryEvent::WriteSeg(elapsed));
                if write_ops > 0 {
                    telemetry.record(TelemetryEvent::DiskWriteOp(elapsed));
                }
                if let Some(af) = active_files.get_mut(&file_index) {
                    Self::apply_flush_to_active_file(af, &written_runs, verified_segs);
                }
                DiskEventStep::BatchFlushed
            }
            DiskWriteEvent::BatchError {
                file_index: _,
                filename,
                queued_bytes,
                err,
            } => {
                self.pending_batches = self.pending_batches.saturating_sub(1);
                self.queued_bytes = self.queued_bytes.saturating_sub(queued_bytes);
                self.update_backpressure_after_drain();
                DiskEventStep::FatalError(map_batch_err(&filename, err))
            }
            DiskWriteEvent::OpCompleted {
                op_id,
                file_index,
                outcome,
            } => {
                self.pending_ops = self.pending_ops.saturating_sub(1);
                match outcome {
                    DiskOpOutcome::Flushed { file_len, .. } => {
                        if active_files
                            .get(&file_index)
                            .is_some_and(|af| af.awaiting_finalize_op == Some(op_id))
                        {
                            return DiskEventStep::ReadyToFinalize {
                                file_index,
                                flushed_len: file_len,
                            };
                        }
                    }
                    DiskOpOutcome::Finalized(res) => {
                        self.completed_finalize_files
                            .push_back((op_id, file_index, res));
                    }
                    _ => {}
                }
                DiskEventStep::OtherOpCompleted
            }
        }
    }

    pub(super) async fn wait_next_finalization(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<bool> {
        while self.completed_finalize_files.is_empty() {
            let Some(ev) = self.event_rx.recv().await else {
                return Ok(false);
            };
            match self.handle_stream_event(ev, active_files, telemetry) {
                DiskEventStep::ReadyToFinalize {
                    file_index,
                    flushed_len,
                } => {
                    let op_id = active_files
                        .get(&file_index)
                        .and_then(|af| af.awaiting_finalize_op)
                        .unwrap_or(0);
                    self.ready_finalize_files
                        .push_back((op_id, file_index, flushed_len));
                }
                DiskEventStep::FatalError(err_out) => {
                    if self.latched_error.is_none() {
                        self.latched_error = Some(err_out);
                    }
                    return Ok(false);
                }
                DiskEventStep::BatchFlushed | DiskEventStep::OtherOpCompleted => {}
            }
        }
        Ok(true)
    }

    async fn wait_for_op(
        &mut self,
        target_op_id: u64,
        mut focused_af: Option<&mut ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<DiskOpOutcome> {
        while let Some(ev) = self.event_rx.recv().await {
            match ev {
                DiskWriteEvent::BatchFlushed {
                    file_index,
                    queued_bytes,
                    written_runs,
                    verified_segs,
                    write_ops,
                    elapsed,
                } => {
                    self.pending_batches = self.pending_batches.saturating_sub(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(queued_bytes);
                    self.update_backpressure_after_drain();
                    self.observe_write_completion(elapsed, queued_bytes);
                    telemetry.record(TelemetryEvent::WriteSeg(elapsed));
                    if write_ops > 0 {
                        telemetry.record(TelemetryEvent::DiskWriteOp(elapsed));
                    }
                    if let Some(af) = focused_af
                        .as_deref_mut()
                        .filter(|af| af.file.file_index == file_index)
                    {
                        Self::apply_flush_to_active_file(af, &written_runs, verified_segs);
                    } else {
                        self.deferred_flushes.push_back(DeferredFileFlush {
                            file_index,
                            written_runs,
                            verified_segs,
                        });
                    }
                }
                DiskWriteEvent::BatchError {
                    file_index,
                    filename,
                    queued_bytes,
                    err,
                } => {
                    self.pending_batches = self.pending_batches.saturating_sub(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(queued_bytes);
                    self.update_backpressure_after_drain();
                    let is_focused = focused_af
                        .as_ref()
                        .is_some_and(|af| af.file.file_index == file_index);
                    if is_focused {
                        if self.latched_error.is_none() {
                            self.latched_error = Some(map_batch_err(&filename, clone_err(&err)));
                        }
                        return Err(err);
                    }
                    if self.latched_error.is_none() {
                        self.latched_error = Some(map_batch_err(&filename, err));
                    }
                }
                DiskWriteEvent::OpCompleted {
                    op_id,
                    file_index,
                    outcome,
                } => {
                    self.pending_ops = self.pending_ops.saturating_sub(1);
                    if op_id == target_op_id {
                        return Ok(outcome);
                    }
                    match outcome {
                        DiskOpOutcome::Flushed { file_len, .. } => {
                            self.ready_finalize_files
                                .push_back((op_id, file_index, file_len));
                        }
                        DiskOpOutcome::Finalized(res) => {
                            self.completed_finalize_files
                                .push_back((op_id, file_index, res));
                        }
                        _ => {}
                    }
                }
            }
        }
        Err(NzbError::Storage(
            "Disk writer channel closed while waiting for file operation".into(),
        ))
    }

    pub(super) async fn run_file_op(
        &mut self,
        op: DiskFileOp,
        mut focused_af: Option<&mut ActiveFileState>,
        active_files: Option<&mut HashMap<usize, ActiveFileState>>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<DiskFileOpResult> {
        let res = match op {
            DiskFileOp::DrainDeferred => Ok(DiskFileOpResult::Done),
            DiskFileOp::FlushActive => {
                let Some(af) = focused_af.as_deref_mut() else {
                    return Err(NzbError::Storage(
                        "FlushActive requires focused ActiveFileState".into(),
                    ));
                };
                if let Some(batch) = af
                    .assembler
                    .take_all_flush_batch(af.file.file_index, &af.file.filename)
                {
                    self.enqueue_write_batch(batch)?;
                }
                let file_index = af.file.file_index;
                let op_id = self.alloc_op_id();
                let Some(ref writer) = self.writer else {
                    return Err(NzbError::Storage("Disk writer already shut down".into()));
                };
                writer.send(DiskWriteCommand::FlushFile {
                    op_id,
                    file_index,
                    close_handle: false,
                })?;
                self.pending_ops += 1;
                match self.wait_for_op(op_id, focused_af, telemetry).await {
                    Ok(DiskOpOutcome::Flushed { file_len, .. }) => {
                        Ok(DiskFileOpResult::Flushed(file_len))
                    }
                    Ok(_) => Ok(DiskFileOpResult::Flushed(None)),
                    Err(e) => Err(e),
                }
            }
            DiskFileOp::Truncate {
                file_index,
                path,
                authoritative_len,
                prealloc_target,
            } => {
                let op_id = self.alloc_op_id();
                let Some(ref writer) = self.writer else {
                    return Err(NzbError::Storage("Disk writer already shut down".into()));
                };
                writer.send(DiskWriteCommand::TruncateFile {
                    op_id,
                    file_index,
                    path,
                    authoritative_len,
                    prealloc_target,
                })?;
                self.pending_ops += 1;
                match self.wait_for_op(op_id, focused_af, telemetry).await {
                    Ok(DiskOpOutcome::Truncated(inner)) => inner.map(|()| DiskFileOpResult::Done),
                    Ok(_) => Ok(DiskFileOpResult::Done),
                    Err(e) => Err(e),
                }
            }
            DiskFileOp::SetLenAndClose {
                file_index,
                path,
                target_len,
                only_if_shorter,
            } => {
                let op_id = self.alloc_op_id();
                if let Some(ref writer) = self.writer {
                    if writer
                        .send(DiskWriteCommand::SetFileLenAndClose {
                            op_id,
                            file_index,
                            path,
                            target_len,
                            only_if_shorter,
                        })
                        .is_ok()
                    {
                        self.pending_ops += 1;
                        let _ = self.wait_for_op(op_id, focused_af, telemetry).await;
                    }
                }
                Ok(DiskFileOpResult::Done)
            }
            DiskFileOp::Close { file_index } => {
                let op_id = self.alloc_op_id();
                if let Some(ref writer) = self.writer {
                    if writer
                        .send(DiskWriteCommand::CloseFile {
                            op_id: Some(op_id),
                            file_index,
                        })
                        .is_ok()
                    {
                        self.pending_ops += 1;
                        let _ = self.wait_for_op(op_id, focused_af, telemetry).await;
                    }
                }
                Ok(DiskFileOpResult::Done)
            }
            DiskFileOp::Finalize {
                file_index,
                filename,
                path,
                total_size,
                prealloc_target,
                need_disk_crc32,
            } => {
                let op_id = self.alloc_op_id();
                let Some(ref writer) = self.writer else {
                    return Err(NzbError::Storage("Disk writer already shut down".into()));
                };
                writer.send(DiskWriteCommand::FinalizeFile {
                    op_id,
                    file_index,
                    filename,
                    path,
                    total_size,
                    prealloc_target,
                    need_disk_crc32,
                })?;
                self.pending_ops += 1;
                match self.wait_for_op(op_id, focused_af, telemetry).await {
                    Ok(DiskOpOutcome::Finalized(inner)) => inner.map(DiskFileOpResult::Finalized),
                    Ok(_) => Err(NzbError::Storage(
                        "Unexpected disk writer outcome for FinalizeFile".into(),
                    )),
                    Err(e) => Err(e),
                }
            }
        };
        if let Some(active) = active_files {
            self.drain_deferred_flushes(active);
        }
        res
    }

    pub(super) async fn shutdown(
        &mut self,
        abort: bool,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut [DeferredTentativeFile],
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Option<DownloadPhaseOutcome> {
        self.observe_active_file_count(active_files.len());
        if abort {
            self.abort_and_join(active_files, telemetry).await;
            None
        } else {
            self.drain_and_shutdown(active_files, deferred_tentative, telemetry)
                .await
        }
    }

    /// Flush all remaining cached segments across `active_files` and `deferred_tentative` through
    /// `DiskWriter`, drain every completion event, close all open file handles, and join the
    /// worker OS thread cleanly (used on Pause, Shutdown, and normal teardown).
    async fn drain_and_shutdown(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut [DeferredTentativeFile],
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Option<DownloadPhaseOutcome> {
        self.drain_deferred_flushes(active_files);

        if self.writer.is_some() {
            let mut active_keys: Vec<usize> = active_files.keys().copied().collect();
            active_keys.sort_unstable();
            for fidx in active_keys {
                if let Some(af) = active_files.get_mut(&fidx) {
                    if let Some(batch) = af
                        .assembler
                        .take_all_flush_batch(af.file.file_index, &af.file.filename)
                    {
                        if let Err(e) = self.enqueue_write_batch(batch) {
                            if self.latched_error.is_none() {
                                self.latched_error = Some(map_batch_err(&af.file.filename, e));
                            }
                        }
                    }
                }
            }
            for df in deferred_tentative.iter_mut() {
                if let Some(batch) = df
                    .assembler
                    .take_all_flush_batch(df.file.file_index, &df.file.filename)
                {
                    if let Err(e) = self.enqueue_write_batch(batch) {
                        if self.latched_error.is_none() {
                            self.latched_error = Some(map_batch_err(&df.file.filename, e));
                        }
                    }
                }
            }
        }

        let join_handle = self
            .writer
            .as_mut()
            .and_then(DiskWriter::begin_graceful_shutdown);
        self.writer = None;

        while let Some(ev) = self.event_rx.recv().await {
            match ev {
                DiskWriteEvent::BatchFlushed {
                    file_index,
                    queued_bytes,
                    written_runs,
                    verified_segs,
                    write_ops,
                    elapsed,
                } => {
                    self.pending_batches = self.pending_batches.saturating_sub(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(queued_bytes);
                    self.observe_write_completion(elapsed, queued_bytes);
                    telemetry.record(TelemetryEvent::WriteSeg(elapsed));
                    if write_ops > 0 {
                        telemetry.record(TelemetryEvent::DiskWriteOp(elapsed));
                    }
                    if let Some(af) = active_files.get_mut(&file_index) {
                        Self::apply_flush_to_active_file(af, &written_runs, verified_segs);
                    } else if let Some(df) = deferred_tentative
                        .iter_mut()
                        .find(|d| d.file.file_index == file_index)
                    {
                        df.assembler.confirm_batch_written(&written_runs);
                    }
                }
                DiskWriteEvent::BatchError {
                    file_index: _,
                    filename,
                    queued_bytes,
                    err,
                } => {
                    self.pending_batches = self.pending_batches.saturating_sub(1);
                    self.queued_bytes = self.queued_bytes.saturating_sub(queued_bytes);
                    if self.latched_error.is_none() {
                        self.latched_error = Some(map_batch_err(&filename, err));
                    }
                }
                DiskWriteEvent::OpCompleted {
                    op_id,
                    file_index,
                    outcome,
                } => {
                    self.pending_ops = self.pending_ops.saturating_sub(1);
                    if let DiskOpOutcome::Finalized(res) = outcome {
                        self.completed_finalize_files
                            .push_back((op_id, file_index, res));
                    }
                }
            }
        }

        if let Some(jh) = join_handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = jh.join();
            })
            .await;
        }
        self.queued_bytes = 0;
        self.pending_batches = 0;
        self.pending_ops = 0;
        self.reset_backpressure();
        #[cfg(test)]
        self.record_test_snapshot(telemetry);
        self.latched_error.take()
    }

    /// Immediately abort unstarted queued write batches (returning pooled buffers to
    /// `ARTICLE_BUF_POOL`), close all open file descriptors, and await OS thread termination
    /// before returning (used on Cancel and after fatal DiskFull / Storage I/O errors).
    async fn abort_and_join(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) {
        self.drain_deferred_flushes(active_files);
        let join_handle = self
            .writer
            .as_mut()
            .and_then(DiskWriter::begin_abort_shutdown);
        self.writer = None;

        if let Some(jh) = join_handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = jh.join();
            })
            .await;
        }

        // Drain any `BatchFlushed` events that completed right before the abort flag took effect
        // so SQLite accurately records segments that physically landed on disk prior to error.
        while let Ok(ev) = self.event_rx.try_recv() {
            if let DiskWriteEvent::BatchFlushed {
                file_index,
                queued_bytes,
                written_runs,
                verified_segs,
                write_ops,
                elapsed,
            } = ev
            {
                self.observe_write_completion(elapsed, queued_bytes);
                telemetry.record(TelemetryEvent::WriteSeg(elapsed));
                if write_ops > 0 {
                    telemetry.record(TelemetryEvent::DiskWriteOp(elapsed));
                }
                if let Some(af) = active_files.get_mut(&file_index) {
                    Self::apply_flush_to_active_file(af, &written_runs, verified_segs);
                }
            }
        }

        self.queued_bytes = 0;
        self.pending_batches = 0;
        self.pending_ops = 0;
        self.reset_backpressure();
        #[cfg(test)]
        self.record_test_snapshot(telemetry);
    }
}

fn map_batch_err(filename: &str, err: NzbError) -> DownloadPhaseOutcome {
    match err {
        NzbError::DiskFull(msg) => DownloadPhaseOutcome::PausedByDiskFull(msg),
        other => DownloadPhaseOutcome::InterruptedForRecovery(format!(
            "Storage I/O error writing '{filename}': {other}"
        )),
    }
}

fn clone_err(err: &NzbError) -> NzbError {
    match err {
        NzbError::DiskFull(msg) => NzbError::DiskFull(msg.clone()),
        other => NzbError::Storage(other.to_string()),
    }
}

#[tokio::test]
async fn sustained_pressure_updates_admission_after_auto_promotion() {
    use nzbrush_core::config::StorageIoProfile;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Config::with_base_dir(tmp.path());
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    let limits = DownloadPipelineLimits {
        work_cap: 16,
        result_cap: 16,
        inflight_byte_budget: 32 << 20,
        ready_queue_cap: 16,
    };
    let budget = AsyncDecodeBudget::new(limits.inflight_byte_budget);
    let mut writer = DiskWriteCoordinator::spawn(
        "slow",
        tmp.path(),
        &cfg,
        limits,
        engine.pool.clone(),
        budget.budget().clone(),
        engine.limiter.metrics.clone(),
        engine.faults.storage_fault_probe(),
    )
    .unwrap();
    writer.write_latency_monitor =
        AdaptiveWriteLatencyMonitor::new(StorageIoProfile::Auto, ResolvedStorageProfile::Ssd);
    writer.queued_bytes = writer.bp_high_bytes;
    writer.update_backpressure_after_enqueue();
    assert!(!writer.slow_writer);
    for _ in 0..32 {
        writer.observe_write_completion(Duration::from_millis(100), 1 << 20);
    }
    let policy = |w: &mut DiskWriteCoordinator, vols| {
        w.poll_step(
            &mut HashMap::new(),
            &cfg,
            32,
            (vols, vols as u64 * 250_000_000),
        )
        .unwrap_or_else(|_| panic!("unexpected disk error"))
        .admission_policy
        .max_active_files
    };
    assert_eq!(policy(&mut writer, 3), 4);
    writer.queued_bytes = 0;
    writer.update_backpressure_after_drain();
    assert!(!writer.slow_writer);
    assert_eq!(policy(&mut writer, 3), 6);
    // Backlog alone cannot trigger a reduction. Once both signals are
    // present, keep four slots across repeated writer watermark cycles.
    assert_eq!(policy(&mut writer, 8), 6);
    for _ in 0..3 {
        writer.queued_bytes = writer.bp_high_bytes;
        writer.update_backpressure_after_enqueue();
        assert_eq!(policy(&mut writer, 8), 4);
        writer.queued_bytes = 0;
        writer.update_backpressure_after_drain();
        assert!(!writer.queue_budget(false).disk_backpressured);
        assert_eq!(policy(&mut writer, 3), 4);
    }
    assert_eq!(policy(&mut writer, 2), 6);
    assert_eq!(policy(&mut writer, 4), 6);
    writer.queued_bytes = writer.bp_high_bytes;
    writer.update_backpressure_after_enqueue();
    assert_eq!(policy(&mut writer, 4), 4);
    writer.queued_bytes = 0;
    writer.update_backpressure_after_drain();
    for _ in 0..32 {
        writer.observe_write_completion(Duration::from_millis(1), 1 << 20);
    }
    assert_eq!(policy(&mut writer, 8), 32);
}
