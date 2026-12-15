use super::super::checkpoint::ActiveFileState;
use super::super::*;
use super::{DownloadPipelineTelemetry, TelemetryEvent};
use nzbrush_core::state::{DownloadDbFlushBatch, FileDbFlushUpdate};

const DB_WRITER_CHANNEL_CAP: usize = 16;

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::engine) struct JobDbWriterTestSnapshot {
    pub(in crate::engine) enqueued_flushes: u64,
    pub(in crate::engine) committed_transactions: u64,
    pub(in crate::engine) coalesced_commands: u64,
    pub(in crate::engine) barrier_count: u64,
}

#[cfg(test)]
static JOB_DB_WRITER_TEST_SNAPSHOTS: std::sync::LazyLock<
    Mutex<HashMap<String, JobDbWriterTestSnapshot>>,
> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub(in crate::engine) fn take_job_db_writer_test_snapshot(
    nzo_id: &str,
) -> Option<JobDbWriterTestSnapshot> {
    JOB_DB_WRITER_TEST_SNAPSHOTS.lock().remove(nzo_id)
}

#[derive(Debug, Clone, Default)]
pub(super) struct OwnedFileDbFlush {
    pub(super) file_index: usize,
    pub(super) update_meta: bool,
    pub(super) actual_total_size: Option<u64>,
    pub(super) declared_crc32: Option<u32>,
    pub(super) completed: bool,
    pub(super) has_unverified_part_crc: bool,
    pub(super) declared_file_crc_conflicted: bool,
    pub(super) verified_segments: Vec<(u32, u64, u64, u32)>,
    pub(super) delta_job_bytes: u64,
    pub(super) segment_states: Vec<(u32, SegmentState, u32)>,
}

impl OwnedFileDbFlush {
    pub(super) fn is_empty(&self) -> bool {
        !self.update_meta
            && !self.has_unverified_part_crc
            && !self.declared_file_crc_conflicted
            && self.verified_segments.is_empty()
            && self.delta_job_bytes == 0
            && self.segment_states.is_empty()
    }

    pub(super) fn merge_from(&mut self, next: Self) {
        if next.update_meta {
            self.update_meta = true;
            if next.actual_total_size.is_some() {
                self.actual_total_size = next.actual_total_size;
            }
            if next.declared_crc32.is_some() {
                self.declared_crc32 = next.declared_crc32;
            }
            self.completed = next.completed;
        }
        self.has_unverified_part_crc |= next.has_unverified_part_crc;
        self.declared_file_crc_conflicted |= next.declared_file_crc_conflicted;
        if !self.segment_states.is_empty() && !next.verified_segments.is_empty() {
            self.segment_states.retain(|&(seg, _, _)| {
                !next
                    .verified_segments
                    .iter()
                    .any(|&(vseg, _, _, _)| vseg == seg)
            });
        }
        self.verified_segments.extend(next.verified_segments);
        self.delta_job_bytes = self.delta_job_bytes.saturating_add(next.delta_job_bytes);
        self.segment_states.extend(next.segment_states);
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct OwnedDownloadDbFlush {
    pub(super) nzo_id: String,
    pub(super) files: Vec<OwnedFileDbFlush>,
    pub(super) job_progress: Option<JobRecord>,
    pub(super) server_stats: Vec<ServerStatsRecord>,
}

impl OwnedDownloadDbFlush {
    pub(super) fn is_empty(&self) -> bool {
        self.job_progress.is_none()
            && self.server_stats.is_empty()
            && self.files.iter().all(OwnedFileDbFlush::is_empty)
    }

    pub(super) fn total_delta_bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.delta_job_bytes))
    }

    pub(super) fn coalesce(&mut self, next: Self) {
        let next_delta = next.total_delta_bytes();
        for nf in next.files {
            if nf.is_empty() {
                continue;
            }
            if let Some(existing) = self
                .files
                .iter_mut()
                .find(|f| f.file_index == nf.file_index)
            {
                existing.merge_from(nf);
            } else {
                self.files.push(nf);
            }
        }
        match (&mut self.job_progress, next.job_progress) {
            (_, Some(next_job)) => {
                self.job_progress = Some(next_job);
            }
            (Some(cur_job), None) if next_delta > 0 => {
                let added = cur_job.bytes_downloaded.saturating_add(next_delta);
                cur_job.bytes_downloaded = if cur_job.bytes_total > 0 {
                    added.min(cur_job.bytes_total)
                } else {
                    added
                };
            }
            _ => {}
        }
        if !next.server_stats.is_empty() {
            self.server_stats = next.server_stats;
        }
    }

    fn execute_on(&self, store: &StateStore) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        let file_refs: Vec<FileDbFlushUpdate<'_>> = self
            .files
            .iter()
            .filter(|f| !f.is_empty())
            .map(|f| FileDbFlushUpdate {
                file_index: f.file_index,
                update_meta: f.update_meta,
                actual_total_size: f.actual_total_size,
                declared_crc32: f.declared_crc32,
                completed: f.completed,
                has_unverified_part_crc: f.has_unverified_part_crc,
                declared_file_crc_conflicted: f.declared_file_crc_conflicted,
                verified_segments: &f.verified_segments,
                delta_job_bytes: f.delta_job_bytes,
                segment_states: &f.segment_states,
            })
            .collect();
        let batch = DownloadDbFlushBatch {
            nzo_id: &self.nzo_id,
            files: &file_refs,
            job_progress: self.job_progress.as_ref(),
            server_stats: &self.server_stats,
        };
        store.flush_download_progress_batch(&batch)
    }
}

enum DbWriterCommand {
    Flush(Box<OwnedDownloadDbFlush>),
    FileCompleted {
        nzo_id: String,
        file_index: usize,
        total_size: Option<u64>,
        declared_crc32: Option<u32>,
        has_unverified_part_crc: bool,
        declared_file_crc_conflicted: bool,
    },
    Barrier(tokio::sync::oneshot::Sender<Result<()>>),
}

fn cmd_into_flush(cmd: DbWriterCommand) -> OwnedDownloadDbFlush {
    match cmd {
        DbWriterCommand::Flush(flush) => *flush,
        DbWriterCommand::FileCompleted {
            nzo_id,
            file_index,
            total_size,
            declared_crc32,
            has_unverified_part_crc,
            declared_file_crc_conflicted,
        } => OwnedDownloadDbFlush {
            nzo_id,
            files: vec![OwnedFileDbFlush {
                file_index,
                update_meta: true,
                actual_total_size: total_size,
                declared_crc32,
                completed: true,
                has_unverified_part_crc,
                declared_file_crc_conflicted,
                ..Default::default()
            }],
            job_progress: None,
            server_stats: Vec::new(),
        },
        DbWriterCommand::Barrier(_) => unreachable!("Barrier handled separately"),
    }
}

struct DbWriterShared {
    exec_us: AtomicU64,
    tx_count: AtomicU64,
    coalesced_count: AtomicU64,
    latched_error: Mutex<Option<String>>,
}

impl Default for DbWriterShared {
    fn default() -> Self {
        Self {
            exec_us: AtomicU64::new(0),
            tx_count: AtomicU64::new(0),
            coalesced_count: AtomicU64::new(0),
            latched_error: Mutex::new(None),
        }
    }
}

fn run_db_writer_thread(
    store: Arc<StateStore>,
    control: StreamControl,
    mut rx: mpsc::Receiver<DbWriterCommand>,
    shared: Arc<DbWriterShared>,
) {
    let mut pending_cmd: Option<DbWriterCommand> = None;
    loop {
        let first = match pending_cmd.take() {
            Some(cmd) => cmd,
            None => match rx.blocking_recv() {
                Some(cmd) => cmd,
                None => break,
            },
        };

        match first {
            DbWriterCommand::Barrier(reply) => {
                let res = match shared.latched_error.lock().as_ref() {
                    Some(msg) => Err(NzbError::Database(msg.clone())),
                    None => Ok(()),
                };
                let _ = reply.send(res);
            }
            other => {
                let mut batch = cmd_into_flush(other);
                let mut trailing_barrier: Option<tokio::sync::oneshot::Sender<Result<()>>> = None;

                while let Ok(next) = rx.try_recv() {
                    match next {
                        DbWriterCommand::Barrier(reply) => {
                            trailing_barrier = Some(reply);
                            break;
                        }
                        next_other => {
                            let next_flush = cmd_into_flush(next_other);
                            if next_flush.nzo_id == batch.nzo_id {
                                batch.coalesce(next_flush);
                                shared.coalesced_count.fetch_add(1, Ordering::Relaxed);
                            } else {
                                pending_cmd = Some(DbWriterCommand::Flush(Box::new(next_flush)));
                                break;
                            }
                        }
                    }
                }

                // Never overwrite a concurrent `pause_job` status/paused update once stream
                // stop-sending has been signaled; `delta_job_bytes` still updates `bytes_downloaded`
                // and teardown writes the authoritative terminal `JobRecord`.
                if control.is_stop_sending() {
                    batch.job_progress = None;
                }

                if shared.latched_error.lock().is_none() && !batch.is_empty() {
                    let started = Instant::now();
                    let res = batch.execute_on(&store);
                    let us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    shared.exec_us.fetch_add(us, Ordering::Relaxed);
                    match res {
                        Ok(()) => {
                            shared.tx_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => {
                            let mut guard = shared.latched_error.lock();
                            if guard.is_none() {
                                *guard = Some(e.to_string());
                            }
                        }
                    }
                }

                if let Some(reply) = trailing_barrier {
                    let res = match shared.latched_error.lock().as_ref() {
                        Some(msg) => Err(NzbError::Database(msg.clone())),
                        None => Ok(()),
                    };
                    let _ = reply.send(res);
                }
            }
        }
    }
}

/// Dedicated OS-thread SQLite persistence actor (`nzbrush-dl-db`) coalescing download-loop
/// segment updates, file metadata, job progress, and server statistics off the Tokio worker.
pub(super) struct DownloadDbWriter {
    nzo_id: String,
    cmd_tx: Option<mpsc::Sender<DbWriterCommand>>,
    join_handle: Option<std::thread::JoinHandle<()>>,
    shared: Arc<DbWriterShared>,
    #[cfg(test)]
    enqueued_flushes: u64,
    #[cfg(test)]
    barrier_count: u64,
}

impl DownloadDbWriter {
    pub(super) fn spawn(
        store: Arc<StateStore>,
        nzo_id: &str,
        control: StreamControl,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::channel(DB_WRITER_CHANNEL_CAP);
        let shared = Arc::new(DbWriterShared::default());
        let shared_bg = Arc::clone(&shared);
        let jh = std::thread::Builder::new()
            .name("nzbrush-dl-db".into())
            .spawn(move || run_db_writer_thread(store, control, rx, shared_bg))
            .map_err(|e| NzbError::Storage(format!("Failed to spawn nzbrush-dl-db thread: {e}")))?;
        Ok(Self {
            nzo_id: nzo_id.to_owned(),
            cmd_tx: Some(tx),
            join_handle: Some(jh),
            shared,
            #[cfg(test)]
            enqueued_flushes: 0,
            #[cfg(test)]
            barrier_count: 0,
        })
    }

    #[cfg(test)]
    fn record_test_snapshot(&self) {
        let _ = &self.shared.coalesced_count;
        JOB_DB_WRITER_TEST_SNAPSHOTS.lock().insert(
            self.nzo_id.clone(),
            JobDbWriterTestSnapshot {
                enqueued_flushes: self.enqueued_flushes,
                committed_transactions: self.shared.tx_count.load(Ordering::Relaxed),
                coalesced_commands: self.shared.coalesced_count.load(Ordering::Relaxed),
                barrier_count: self.barrier_count,
            },
        );
    }

    #[inline]
    pub(super) fn drain_telemetry(&self, telemetry: &mut DownloadPipelineTelemetry) {
        #[cfg(not(test))]
        let _ = (
            self.shared.tx_count.load(Ordering::Relaxed),
            self.shared.coalesced_count.load(Ordering::Relaxed),
        );
        let us = self.shared.exec_us.swap(0, Ordering::Relaxed);
        if us > 0 {
            telemetry.record(TelemetryEvent::DbFlush(Duration::from_micros(us)));
        }
    }

    fn check_latched_error(&self) -> Result<()> {
        if let Some(ref msg) = *self.shared.latched_error.lock() {
            return Err(NzbError::Database(msg.clone()));
        }
        Ok(())
    }

    pub(super) fn harvest_single_file(
        af: &mut ActiveFileState,
        completed: bool,
    ) -> OwnedFileDbFlush {
        let update_meta = completed || af.file_meta_dirty;
        af.file_meta_dirty = false;
        let (actual_total_size, declared_crc32, has_unverified, crc_conflicted) = if completed {
            (
                af.assembler.total_size().or(af.last_total_size),
                af.assembler
                    .declared_file_crc32()
                    .or(af.last_declared_crc32),
                af.assembler.has_unverified_part_crc() || af.last_has_unverified_part_crc,
                af.assembler.declared_file_crc_conflicted() || af.last_declared_file_crc_conflicted,
            )
        } else {
            (
                af.last_total_size,
                af.last_declared_crc32,
                if update_meta {
                    af.last_has_unverified_part_crc
                } else {
                    false
                },
                if update_meta {
                    af.last_declared_file_crc_conflicted
                } else {
                    false
                },
            )
        };
        let verified_segments = std::mem::take(&mut af.pending_db_verified);
        let delta_job_bytes = std::mem::replace(&mut af.pending_delta_bytes, 0);
        let segment_states = std::mem::take(&mut af.pending_db_states);
        OwnedFileDbFlush {
            file_index: af.file.file_index,
            update_meta,
            actual_total_size,
            declared_crc32,
            completed,
            has_unverified_part_crc: has_unverified,
            declared_file_crc_conflicted: crc_conflicted,
            verified_segments,
            delta_job_bytes,
            segment_states,
        }
    }

    pub(super) fn durable_job_progress_snapshot(
        job: &JobRecord,
        active_files: &HashMap<usize, ActiveFileState>,
        extra_unflushed_ram_bytes: u64,
    ) -> JobRecord {
        let unflushed_ram_bytes: u64 = active_files
            .values()
            .map(|af| af.accepted_unflushed_bytes)
            .sum::<u64>()
            .saturating_add(extra_unflushed_ram_bytes);
        let durable = job.bytes_downloaded.saturating_sub(unflushed_ram_bytes);
        let mut snap = job.clone();
        snap.bytes_downloaded = if job.bytes_total > 0 {
            durable.min(job.bytes_total)
        } else {
            durable
        };
        snap
    }

    async fn send_cmd(
        &mut self,
        cmd: DbWriterCommand,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
        self.drain_telemetry(telemetry);
        self.check_latched_error()?;
        let Some(tx) = self.cmd_tx.as_ref().cloned() else {
            return Err(NzbError::Database(
                "Download DB writer already shut down".into(),
            ));
        };
        match tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                let wait_started = Instant::now();
                let res = tx.send(cmd).await;
                telemetry.record(TelemetryEvent::DbFlush(wait_started.elapsed()));
                self.drain_telemetry(telemetry);
                if res.is_err() {
                    self.check_latched_error()?;
                    return Err(NzbError::Database(
                        "Download DB writer channel closed".into(),
                    ));
                }
                self.check_latched_error()
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.check_latched_error()?;
                Err(NzbError::Database(
                    "Download DB writer channel closed".into(),
                ))
            }
        }
    }

    pub(super) async fn enqueue_flush(
        &mut self,
        flush: OwnedDownloadDbFlush,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
        if flush.is_empty() {
            self.drain_telemetry(telemetry);
            return self.check_latched_error();
        }
        #[cfg(test)]
        {
            self.enqueued_flushes = self.enqueued_flushes.saturating_add(1);
        }
        self.send_cmd(DbWriterCommand::Flush(Box::new(flush)), telemetry)
            .await
    }

    pub(super) async fn enqueue_single_file(
        &mut self,
        af: &mut ActiveFileState,
        completed: bool,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
        let file_flush = Self::harvest_single_file(af, completed);
        if file_flush.is_empty() {
            self.drain_telemetry(telemetry);
            return self.check_latched_error();
        }
        let batch = OwnedDownloadDbFlush {
            nzo_id: self.nzo_id.clone(),
            files: vec![file_flush],
            job_progress: None,
            server_stats: Vec::new(),
        };
        self.enqueue_flush(batch, telemetry).await
    }

    pub(super) async fn enqueue_file_completed(
        &mut self,
        file_index: usize,
        total_size: Option<u64>,
        declared_crc32: Option<u32>,
        has_unverified_part_crc: bool,
        declared_file_crc_conflicted: bool,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
        #[cfg(test)]
        {
            self.enqueued_flushes = self.enqueued_flushes.saturating_add(1);
        }
        self.send_cmd(
            DbWriterCommand::FileCompleted {
                nzo_id: self.nzo_id.clone(),
                file_index,
                total_size,
                declared_crc32,
                has_unverified_part_crc,
                declared_file_crc_conflicted,
            },
            telemetry,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn flush_dirty_active_files(
        &mut self,
        job: &JobRecord,
        active_files: &mut HashMap<usize, ActiveFileState>,
        extra_unflushed_ram_bytes: u64,
        pool: &ProviderPool,
        stats_dirty_segs: &mut usize,
        stats_threshold: usize,
        include_job_progress: bool,
        last_flushed_warnings_len: &mut usize,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<bool> {
        let mut files = Vec::new();
        for af in active_files.values_mut() {
            if af.file_meta_dirty
                || !af.pending_db_verified.is_empty()
                || af.pending_delta_bytes > 0
                || !af.pending_db_states.is_empty()
            {
                let f = Self::harvest_single_file(af, false);
                if !f.is_empty() {
                    files.push(f);
                }
            }
        }
        let server_stats = if stats_threshold > 0 && *stats_dirty_segs >= stats_threshold {
            *stats_dirty_segs = 0;
            pool.all_stats()
        } else {
            Vec::new()
        };
        let warnings_dirty = job.warnings.len() != *last_flushed_warnings_len;
        if files.is_empty() && server_stats.is_empty() && !warnings_dirty {
            self.drain_telemetry(telemetry);
            self.check_latched_error()?;
            return Ok(false);
        }
        let job_progress = if include_job_progress {
            *last_flushed_warnings_len = job.warnings.len();
            Some(Self::durable_job_progress_snapshot(
                job,
                active_files,
                extra_unflushed_ram_bytes,
            ))
        } else {
            None
        };
        let flush = OwnedDownloadDbFlush {
            nzo_id: self.nzo_id.clone(),
            files,
            job_progress,
            server_stats,
        };
        self.enqueue_flush(flush, telemetry).await?;
        Ok(true)
    }

    pub(super) async fn barrier(
        &mut self,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
        self.drain_telemetry(telemetry);
        let Some(tx) = self.cmd_tx.as_ref().cloned() else {
            return self.check_latched_error();
        };
        #[cfg(test)]
        {
            self.barrier_count = self.barrier_count.saturating_add(1);
        }
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if tx.send(DbWriterCommand::Barrier(reply_tx)).await.is_err() {
            self.drain_telemetry(telemetry);
            self.check_latched_error()?;
            return Err(NzbError::Database(
                "Download DB writer channel closed before barrier".into(),
            ));
        }
        let res = match reply_rx.await {
            Ok(inner) => inner,
            Err(_) => {
                self.check_latched_error()?;
                Err(NzbError::Database(
                    "Download DB writer exited before completing barrier".into(),
                ))
            }
        };
        self.drain_telemetry(telemetry);
        res
    }

    pub(super) async fn barrier_and_shutdown(
        &mut self,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Result<()> {
        let res = self.barrier(telemetry).await;
        self.cmd_tx = None;
        if let Some(jh) = self.join_handle.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = jh.join();
            })
            .await;
        }
        self.drain_telemetry(telemetry);
        #[cfg(test)]
        self.record_test_snapshot();
        res
    }

    pub(super) async fn abort_and_shutdown(&mut self, telemetry: &mut DownloadPipelineTelemetry) {
        self.cmd_tx = None;
        if let Some(jh) = self.join_handle.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = jh.join();
            })
            .await;
        }
        self.drain_telemetry(telemetry);
        #[cfg(test)]
        self.record_test_snapshot();
    }
}

impl Drop for DownloadDbWriter {
    fn drop(&mut self) {
        self.cmd_tx = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_job_record(nzo_id: &str) -> JobRecord {
        JobRecord {
            nzo_id: nzo_id.into(),
            name: format!("Job_{nzo_id}"),
            source: JobSource {
                kind: "file".into(),
                origin: "test.nzb".into(),
                original_filename: None,
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::default(),
            script: String::new(),
            password: None,
            status: JobStatus::Downloading,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{nzo_id}"),
            failure_url: None,
            work_dir: PathBuf::from("/tmp/w"),
            final_dir: None,
            queue_order: 1,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 10_000,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        }
    }

    #[test]
    fn owned_download_db_flush_coalesces_files_progress_and_server_stats_consistently() {
        let mut job1 = make_test_job_record("nzo_c");
        job1.bytes_downloaded = 2_000;
        job1.warnings = vec!["w1".into()];

        let mut f1 = OwnedDownloadDbFlush {
            nzo_id: "nzo_c".into(),
            files: vec![OwnedFileDbFlush {
                file_index: 0,
                update_meta: true,
                actual_total_size: Some(4_000),
                declared_crc32: None,
                completed: false,
                has_unverified_part_crc: true,
                declared_file_crc_conflicted: false,
                verified_segments: vec![(1, 0, 2_000, 0x1111)],
                delta_job_bytes: 2_000,
                segment_states: vec![(2, SegmentState::Pending, 1)],
            }],
            job_progress: Some(job1),
            server_stats: vec![ServerStatsRecord {
                server_name: "s1".into(),
                articles_success: 1,
                ..Default::default()
            }],
        };

        // Case (Some, None): delta_job_bytes advances `job_progress.bytes_downloaded`,
        // `verified_segments` supersedes earlier `segment_states` for seg 2, and `completed`
        // + monotonic CRC flags merge cleanly.
        let f2 = OwnedDownloadDbFlush {
            nzo_id: "nzo_c".into(),
            files: vec![
                OwnedFileDbFlush {
                    file_index: 0,
                    update_meta: true,
                    actual_total_size: None,
                    declared_crc32: Some(0xABCD_1234),
                    completed: true,
                    has_unverified_part_crc: false,
                    declared_file_crc_conflicted: true,
                    verified_segments: vec![(2, 2_000, 2_000, 0x2222)],
                    delta_job_bytes: 2_000,
                    segment_states: Vec::new(),
                },
                OwnedFileDbFlush {
                    file_index: 1,
                    verified_segments: vec![(1, 0, 1_500, 0x3333)],
                    delta_job_bytes: 1_500,
                    ..Default::default()
                },
            ],
            job_progress: None,
            server_stats: vec![ServerStatsRecord {
                server_name: "s1".into(),
                articles_success: 3,
                ..Default::default()
            }],
        };
        f1.coalesce(f2);

        assert_eq!(f1.files.len(), 2);
        let mf0 = &f1.files[0];
        assert!(mf0.update_meta && mf0.completed);
        assert_eq!(mf0.actual_total_size, Some(4_000));
        assert_eq!(mf0.declared_crc32, Some(0xABCD_1234));
        assert!(mf0.has_unverified_part_crc && mf0.declared_file_crc_conflicted);
        assert_eq!(mf0.verified_segments.len(), 2);
        assert!(
            mf0.segment_states.is_empty(),
            "seg 2 verified must supersede earlier seg 2 state"
        );
        assert_eq!(
            f1.job_progress.as_ref().unwrap().bytes_downloaded,
            5_500,
            "(Some, None) must add next_delta (3500) onto snapshot (2000)"
        );
        assert_eq!(f1.server_stats[0].articles_success, 3);

        // Case (Some, Some): newer snapshot replaces older snapshot directly.
        let mut job3 = make_test_job_record("nzo_c");
        job3.bytes_downloaded = 7_000;
        job3.warnings = vec!["w1".into(), "w2".into()];
        f1.coalesce(OwnedDownloadDbFlush {
            nzo_id: "nzo_c".into(),
            files: vec![OwnedFileDbFlush {
                file_index: 1,
                verified_segments: vec![(2, 1_500, 1_500, 0x4444)],
                delta_job_bytes: 1_500,
                ..Default::default()
            }],
            job_progress: Some(job3),
            server_stats: Vec::new(),
        });
        assert_eq!(f1.job_progress.as_ref().unwrap().bytes_downloaded, 7_000);
        assert_eq!(f1.job_progress.as_ref().unwrap().warnings.len(), 2);
        assert_eq!(f1.server_stats[0].articles_success, 3);
    }
}
