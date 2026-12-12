use super::super::checkpoint::{ActiveFileState, DeferredTentativeFile, DownloadPhaseOutcome};
use super::super::*;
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
    pub(in crate::engine) peak_queued_bytes: usize,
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

/// Unconditionally clears `ProviderPool::set_downstream_backpressure(false)` when
/// `download_job_files_inner` exits via any path (completion, pause, cancel, error, or unwind).
pub(super) struct DownstreamBackpressureGuard<'a> {
    pool: &'a ProviderPool,
}

impl<'a> DownstreamBackpressureGuard<'a> {
    pub(super) fn new(pool: &'a ProviderPool) -> Self {
        pool.set_downstream_backpressure(false);
        Self { pool }
    }
}

impl Drop for DownstreamBackpressureGuard<'_> {
    fn drop(&mut self) {
        self.pool.set_downstream_backpressure(false);
    }
}

struct DeferredFileFlush {
    file_index: usize,
    written_runs: Vec<(u64, u64)>,
    verified_segs: Vec<VerifiedSegmentRecord>,
}

pub(super) enum DiskEventStep {
    BatchFlushed {
        file_index: usize,
    },
    ReadyToFinalize {
        file_index: usize,
        flushed_len: Option<u64>,
    },
    OtherOpCompleted,
    FatalError(DownloadPhaseOutcome),
}

/// Async coordinator bridging `stream_loop` / `par2_finalize` / `summary` with the dedicated
/// OS-thread [`DiskWriter`], enforcing byte-bounded queue backpressure, hysteresis-linked
/// NNTP `ProviderPool::set_downstream_backpressure`, and adaptive HDD/SSD I/O parameters.
pub(super) struct DiskWriteCoordinator {
    #[cfg(test)]
    nzo_id: String,
    writer: Option<DiskWriter>,
    event_rx: mpsc::UnboundedReceiver<DiskWriteEvent>,
    pool: Arc<ProviderPool>,
    write_latency_monitor: AdaptiveWriteLatencyMonitor,
    #[cfg(test)]
    initial_profile: ResolvedStorageProfile,
    queued_bytes: usize,
    peak_queued_bytes: usize,
    peak_active_files: usize,
    batch_count: u64,
    max_batch_bytes: usize,
    pending_batches: usize,
    pending_ops: usize,
    next_op_id: u64,
    queue_cap_bytes: usize,
    bp_high_bytes: usize,
    bp_low_bytes: usize,
    downstream_bp_active: bool,
    saw_downstream_backpressure: bool,
    deferred_flushes: VecDeque<DeferredFileFlush>,
    ready_finalize_files: VecDeque<(u64, usize, Option<u64>)>,
    latched_error: Option<DownloadPhaseOutcome>,
}

impl DiskWriteCoordinator {
    pub(super) fn spawn(
        nzo_id: &str,
        work_dir: &Path,
        cfg: &Config,
        pipeline_limits: DownloadPipelineLimits,
        pool: Arc<ProviderPool>,
        metrics: Arc<StorageMetrics>,
        fault_probe: StorageFaultProbe,
    ) -> Result<Self> {
        #[cfg(not(test))]
        let _ = nzo_id;

        let base_io_profile = detect_storage_io_profile(work_dir, cfg.storage_io_profile);
        let write_latency_monitor =
            AdaptiveWriteLatencyMonitor::new(cfg.storage_io_profile, base_io_profile.profile);
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let writer = DiskWriter::spawn_with_sink(metrics, Some(fault_probe), move |ev| {
            let _ = ev_tx.send(ev);
        })?;

        let queue_cap_bytes = pipeline_limits.inflight_byte_budget.max(32 * 1024 * 1024);
        let bp_high_bytes = (queue_cap_bytes / 4).saturating_mul(3);
        let bp_low_bytes = queue_cap_bytes / 2;

        Ok(Self {
            #[cfg(test)]
            nzo_id: nzo_id.to_owned(),
            writer: Some(writer),
            event_rx: ev_rx,
            pool,
            #[cfg(test)]
            initial_profile: base_io_profile.profile,
            write_latency_monitor,
            queued_bytes: 0,
            peak_queued_bytes: 0,
            peak_active_files: 0,
            batch_count: 0,
            max_batch_bytes: 0,
            pending_batches: 0,
            pending_ops: 0,
            next_op_id: 1,
            queue_cap_bytes,
            bp_high_bytes,
            bp_low_bytes,
            downstream_bp_active: false,
            saw_downstream_backpressure: false,
            deferred_flushes: VecDeque::new(),
            ready_finalize_files: VecDeque::new(),
            latched_error: None,
        })
    }

    #[cfg(test)]
    fn record_test_snapshot(&self) {
        JOB_DISK_IO_TEST_SNAPSHOTS.lock().insert(
            self.nzo_id.clone(),
            JobDiskIoTestSnapshot {
                peak_active_files: self.peak_active_files,
                peak_queued_bytes: self.peak_queued_bytes,
                batch_count: self.batch_count,
                max_batch_bytes: self.max_batch_bytes,
                saw_downstream_backpressure: self.saw_downstream_backpressure,
                initial_profile: self.initial_profile,
                final_profile: self.write_latency_monitor.current_profile(),
            },
        );
    }

    #[inline]
    pub(super) fn observe_active_file_count(&mut self, active_count: usize) {
        if active_count > self.peak_active_files {
            self.peak_active_files = active_count;
        }
    }

    #[inline]
    pub(super) fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    #[inline]
    pub(super) fn queue_cap_bytes(&self) -> usize {
        self.queue_cap_bytes
    }

    #[inline]
    pub(super) fn has_pending_work(&self) -> bool {
        self.pending_batches > 0 || self.pending_ops > 0
    }

    pub(super) fn take_latched_error(&mut self) -> Option<DownloadPhaseOutcome> {
        self.latched_error.take()
    }

    pub(super) fn pop_ready_finalize_file(&mut self) -> Option<(u64, usize, Option<u64>)> {
        self.ready_finalize_files.pop_front()
    }

    pub(super) fn max_active_files(&self, cfg: &Config, open_handles_capacity: usize) -> usize {
        self.write_latency_monitor
            .current_params()
            .max_active_files
            .min(cfg.max_open_file_handles.clamp(4, 32))
            .min(open_handles_capacity)
            .max(1)
    }

    pub(super) fn flush_and_spill_bytes(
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

    fn update_backpressure_after_enqueue(&mut self) {
        if self.queued_bytes > self.peak_queued_bytes {
            self.peak_queued_bytes = self.queued_bytes;
        }
        if !self.downstream_bp_active && self.queued_bytes >= self.bp_high_bytes {
            self.downstream_bp_active = true;
            self.saw_downstream_backpressure = true;
            self.pool.set_downstream_backpressure(true);
        }
    }

    fn update_backpressure_after_drain(&mut self) {
        if self.downstream_bp_active && self.queued_bytes < self.bp_low_bytes {
            self.downstream_bp_active = false;
            self.pool.set_downstream_backpressure(false);
        }
    }

    fn reset_backpressure(&mut self) {
        if self.downstream_bp_active {
            self.downstream_bp_active = false;
        }
        self.pool.set_downstream_backpressure(false);
    }

    pub(super) fn enqueue_write_batch(&mut self, batch: DiskWriteBatch) -> Result<()> {
        let Some(ref writer) = self.writer else {
            return Err(NzbError::Storage("Disk writer already shut down".into()));
        };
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
    pub(super) fn enqueue_file_end_barrier(&mut self, af: &mut ActiveFileState) -> Result<()> {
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
        writer.send(DiskWriteCommand::FlushBarrier {
            op_id,
            file_index: af.file.file_index,
            close_handle: af.deferred_segments > 0,
        })?;
        self.pending_ops += 1;
        af.awaiting_finalize_op = Some(op_id);
        Ok(())
    }

    pub(super) async fn recv_event(&mut self) -> Option<DiskWriteEvent> {
        self.event_rx.recv().await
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

    pub(super) fn drain_deferred_flushes(
        &mut self,
        active_files: &mut HashMap<usize, ActiveFileState>,
    ) {
        while let Some(df) = self.deferred_flushes.pop_front() {
            if let Some(af) = active_files.get_mut(&df.file_index) {
                Self::apply_flush_to_active_file(af, &df.written_runs, df.verified_segs);
            }
        }
    }

    pub(super) fn handle_stream_event(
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
                self.write_latency_monitor.observe(elapsed);
                telemetry.record(TelemetryEvent::WriteSeg(elapsed));
                if write_ops > 0 {
                    telemetry.record(TelemetryEvent::DiskWriteOp(elapsed));
                }
                if let Some(af) = active_files.get_mut(&file_index) {
                    Self::apply_flush_to_active_file(af, &written_runs, verified_segs);
                }
                DiskEventStep::BatchFlushed { file_index }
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
                if let DiskOpOutcome::Flushed { file_len, .. } = outcome {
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
                DiskEventStep::OtherOpCompleted
            }
        }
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
                    self.write_latency_monitor.observe(elapsed);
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
                    if let DiskOpOutcome::Flushed { file_len, .. } = outcome {
                        self.ready_finalize_files
                            .push_back((op_id, file_index, file_len));
                    }
                }
            }
        }
        Err(NzbError::Storage(
            "Disk writer channel closed while waiting for file operation".into(),
        ))
    }

    pub(super) async fn flush_active_file_to_disk(
        &mut self,
        af: &mut ActiveFileState,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<Option<u64>> {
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
        writer.send(DiskWriteCommand::FlushBarrier {
            op_id,
            file_index: af.file.file_index,
            close_handle: false,
        })?;
        self.pending_ops += 1;
        match self.wait_for_op(op_id, Some(af), telemetry).await? {
            DiskOpOutcome::Flushed { file_len, .. } => Ok(file_len),
            _ => Ok(None),
        }
    }

    pub(super) async fn truncate_file(
        &mut self,
        file_index: usize,
        path: PathBuf,
        authoritative_len: u64,
        prealloc_target: Option<u64>,
        focused_af: Option<&mut ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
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
        match self.wait_for_op(op_id, focused_af, telemetry).await? {
            DiskOpOutcome::Truncated(res) => res,
            _ => Ok(()),
        }
    }

    pub(super) async fn set_file_len_and_close(
        &mut self,
        file_index: usize,
        path: PathBuf,
        target_len: u64,
        only_if_shorter: bool,
        focused_af: Option<&mut ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) {
        let op_id = self.alloc_op_id();
        let Some(ref writer) = self.writer else {
            return;
        };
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

    pub(super) async fn close_file(
        &mut self,
        file_index: usize,
        focused_af: Option<&mut ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) {
        let op_id = self.alloc_op_id();
        let Some(ref writer) = self.writer else {
            return;
        };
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

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn finalize_file(
        &mut self,
        file_index: usize,
        filename: String,
        path: PathBuf,
        total_size: u64,
        prealloc_target: Option<u64>,
        need_disk_crc32: bool,
        focused_af: Option<&mut ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<DiskFinalizeResult> {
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
        match self.wait_for_op(op_id, focused_af, telemetry).await? {
            DiskOpOutcome::Finalized(res) => res,
            _ => Err(NzbError::Storage(
                "Unexpected disk writer outcome for FinalizeFile".into(),
            )),
        }
    }

    /// Flush all remaining cached segments across `active_files` and `deferred_tentative` through
    /// `DiskWriter`, drain every completion event, close all open file handles, and join the
    /// worker OS thread cleanly (used on Pause, Shutdown, and normal teardown).
    pub(super) async fn drain_and_shutdown(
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
                    self.write_latency_monitor.observe(elapsed);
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
                DiskWriteEvent::OpCompleted { .. } => {
                    self.pending_ops = self.pending_ops.saturating_sub(1);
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
        self.record_test_snapshot();
        self.latched_error.take()
    }

    /// Immediately abort unstarted queued write batches (returning pooled buffers to
    /// `ARTICLE_BUF_POOL`), close all open file descriptors, and await OS thread termination
    /// before returning (used on Cancel and after fatal DiskFull / Storage I/O errors).
    pub(super) async fn abort_and_join(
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
                queued_bytes: _,
                written_runs,
                verified_segs,
                write_ops,
                elapsed,
            } = ev
            {
                self.write_latency_monitor.observe(elapsed);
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
        self.record_test_snapshot();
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

impl NzbEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn complete_barriered_active_file(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        mut af: ActiveFileState,
        flushed_len: Option<u64>,
        has_more_pending_files: bool,
        par2_pending_files: &mut usize,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: &mut StreamingPar2Verifier,
        du_session: &mut super::DirectUnpackSession,
        disk_coord: &mut DiskWriteCoordinator,
        telemetry: &mut DownloadPipelineTelemetry,
        missing_data_segments: &mut usize,
        has_confirmed_recovery: &mut bool,
        uninspected_recovery_candidates: &mut HashSet<usize>,
        dedup_sibling_indices: &HashSet<usize>,
        ignorable_aux_indices: &HashSet<usize>,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let file_idx = af.file.file_index;
        if af.deferred_segments > 0 {
            let db_flush_started = Instant::now();
            let db_flush_res = NzbEngine::flush_segment_db_batches(
                &self.store,
                &job.nzo_id,
                file_idx,
                &mut af.pending_db_verified,
                &mut af.pending_delta_bytes,
                &mut af.pending_db_states,
                &mut af.file_meta_dirty,
                af.last_total_size,
                af.last_declared_crc32,
                af.last_has_unverified_part_crc,
                af.last_declared_file_crc_conflicted,
            );
            telemetry.record(TelemetryEvent::DbFlush(db_flush_started.elapsed()));
            db_flush_res?;
            let is_par2 = af.file.is_par2;
            self.save_clean_resume_state_for_file(
                &job.nzo_id,
                file_idx,
                af,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            if is_par2 {
                *par2_pending_files = par2_pending_files.saturating_sub(1);
            }
            return Ok(None);
        }

        if af.file.is_par2 {
            *par2_pending_files = par2_pending_files.saturating_sub(1);
        }
        let has_more_files = has_more_pending_files || !active_files.is_empty();
        let af_idx = af.file.file_index;
        let af_name = af.file.filename.clone();
        let af_is_par2 = af.file.is_par2;
        let af_verified = af.verified_segment_count;
        let af_size = af.assembler.total_size().or(af.last_total_size);
        let af_crc = af
            .assembler
            .declared_file_crc32()
            .or(af.last_declared_crc32);
        let missing_before = *missing_data_segments;
        let finalize_started = Instant::now();
        let fin_res = NzbEngine::finalize_or_defer_active_file(
            &self.store,
            job,
            cfg,
            af,
            Some(flushed_len),
            active_files,
            deferred_tentative,
            streaming_par2,
            du_session,
            disk_coord,
            telemetry,
            missing_data_segments,
            &self.limiter.metrics,
            has_confirmed_recovery,
            uninspected_recovery_candidates,
            has_more_files,
            dedup_sibling_indices.contains(&af_idx),
            ignorable_aux_indices.contains(&af_idx),
        )
        .await;
        telemetry.record(TelemetryEvent::FileFinalize(finalize_started.elapsed()));
        let fin_res = fin_res?;
        let missing_delta = missing_data_segments.saturating_sub(missing_before) as u64;
        if missing_delta > 0 {
            *segments_missing = segments_missing.saturating_add(missing_delta);
            NzbEngine::record_file_missing(
                file_missing_segs,
                file_total_segs,
                af_idx,
                &af_name,
                missing_delta,
            );
        }
        NzbEngine::log_file_completed(
            &job.nzo_id,
            af_idx,
            &af_name,
            af_is_par2,
            af_size,
            af_crc,
            af_verified,
            file_missing_segs
                .get(&af_idx)
                .map(|(_, m, _)| *m)
                .unwrap_or(0),
        );
        Ok(fin_res)
    }
}
