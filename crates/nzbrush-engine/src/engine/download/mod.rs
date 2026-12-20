mod admission;
mod async_finalize;
mod db_writer;
mod direct_unpack_worker;
mod disk_write_coord;
mod lookahead;
mod par2_finalize;
mod prepare;
mod stream_loop;
mod summary;
mod tail_hedges;
mod tail_metrics;
mod timeline;

use async_finalize::PendingFinalizingFile;
#[cfg(test)]
#[allow(unused_imports)]
pub(in crate::engine) use db_writer::{take_job_db_writer_test_snapshot, JobDbWriterTestSnapshot};
use db_writer::{DownloadDbWriter, OwnedDownloadDbFlush, OwnedFileDbFlush};
use direct_unpack_worker::{
    check_rar_volume, DirectUnpackDrainOutcome, DirectUnpackDrainPoll, DirectUnpackVolume,
};
#[cfg(test)]
pub(in crate::engine) use direct_unpack_worker::{DirectUnpackFinalState, DirectUnpackSession};
#[cfg(not(test))]
use direct_unpack_worker::{DirectUnpackFinalState, DirectUnpackSession};
#[cfg(test)]
#[allow(unused_imports)]
pub(in crate::engine) use disk_write_coord::{
    take_job_disk_io_test_snapshot, JobDiskIoTestSnapshot,
};
use disk_write_coord::{
    DiskEventStep, DiskFileOp, DiskFileOpResult, DiskPollStep, DiskQueueBudget,
    DiskWriteCoordinator,
};
#[cfg(test)]
pub(super) use prepare::{
    compute_download_pipeline_limits, compute_download_pipeline_limits_adaptive,
};

use super::checkpoint::{
    ActiveFileState, DeferredTentativeFile, DirectUnpackStats, DownloadPerfSnapshot,
    DownloadPhaseOutcome,
};
use super::ingest::sanitize_log_filename;
use super::*;

#[cfg(test)]
pub(super) const INFLIGHT_BYTE_BUDGET: usize = 32 * 1024 * 1024; // 32 MiB minimum / single-inflight byte budget
#[cfg(not(test))]
const INFLIGHT_BYTE_BUDGET: usize = 32 * 1024 * 1024; // 32 MiB minimum / single-inflight byte budget
pub(super) const ARTICLES_MISSING: &str = "Download failed - Not on your server(s)";
#[cfg(test)]
pub(super) const MAX_INFLIGHT_BYTE_BUDGET: usize = 384 * 1024 * 1024; // 384 MiB ceiling
#[cfg(not(test))]
const MAX_INFLIGHT_BYTE_BUDGET: usize = 384 * 1024 * 1024; // 384 MiB ceiling

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DownloadPipelineLimits {
    pub(super) work_cap: usize,
    pub(super) result_cap: usize,
    pub(super) inflight_byte_budget: usize,
    pub(super) ready_queue_cap: usize,
}

#[cfg(not(test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DownloadPipelineLimits {
    work_cap: usize,
    result_cap: usize,
    inflight_byte_budget: usize,
    ready_queue_cap: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BudgetBlockReasons(u8);

impl BudgetBlockReasons {
    const NONE: Self = Self(0);
    const INFLIGHT_LIMIT: Self = Self(1 << 0);
    const WIRE_BYTES: Self = Self(1 << 1);
    const DECODE_MEMORY: Self = Self(1 << 2);
    const DISK_QUEUE: Self = Self(1 << 3);

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn from_conditions(
        disk_budget_ok: bool,
        in_flight_segments: usize,
        wire_max_inflight: usize,
        in_flight_budget_bytes: usize,
        next_budget: usize,
        wire_byte_ceiling: usize,
        resident_payload_bytes: usize,
        inflight_byte_budget: usize,
    ) -> Self {
        let mut bits = 0u8;
        if !disk_budget_ok {
            bits |= Self::DISK_QUEUE.0;
        }
        if in_flight_segments > 0 {
            if in_flight_segments >= wire_max_inflight {
                bits |= Self::INFLIGHT_LIMIT.0;
            }
            if in_flight_budget_bytes.saturating_add(next_budget) > wire_byte_ceiling {
                bits |= Self::WIRE_BYTES.0;
            }
            if resident_payload_bytes >= inflight_byte_budget {
                bits |= Self::DECODE_MEMORY.0;
            }
        }
        Self(bits)
    }

    #[inline]
    fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    fn has(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }
}

enum TelemetryEvent {
    Inflight(usize, usize),
    AcceptedBytes(u64),
    PrimaryArticleReceived(Instant),
    PrimaryRequestFinished(Instant),
    SelectWait(Duration),
    WriteSeg(Duration),
    DiskWriteOp(Duration),
    DbFlush(Duration),
    FileFinalize(Duration),
    BudgetThrottleHit,
    BudgetBlocked(Duration, BudgetBlockReasons),
    FileAdmissionBlocked(Duration),
    DrainingFiles(usize),
    ExtraAdmission { unpack: bool },
    WorkChanFullHit,
    DecodedInline,
    DecodedBlocking,
}

#[derive(Debug, Clone, Copy)]
struct DiskWriteHistogram {
    buckets: [u32; 192],
    total_ops: u64,
    max_ms: u64,
}

impl Default for DiskWriteHistogram {
    fn default() -> Self {
        Self {
            buckets: [0; 192],
            total_ops: 0,
            max_ms: 0,
        }
    }
}

impl DiskWriteHistogram {
    #[inline]
    fn bucket_for_ms(ms: u64) -> usize {
        if ms < 64 {
            ms as usize
        } else if ms < 192 {
            64 + ((ms - 64) / 4) as usize
        } else if ms < 704 {
            96 + ((ms - 192) / 16) as usize
        } else if ms < 2752 {
            128 + ((ms - 704) / 64) as usize
        } else {
            (160 + ((ms - 2752) / 256) as usize).min(191)
        }
    }

    #[inline]
    fn bucket_value_ms(&self, idx: usize) -> u64 {
        if idx < 64 {
            idx as u64
        } else if idx < 96 {
            64 + ((idx - 64) as u64) * 4 + 3
        } else if idx < 128 {
            192 + ((idx - 96) as u64) * 16 + 15
        } else if idx < 160 {
            704 + ((idx - 128) as u64) * 64 + 63
        } else if idx < 191 {
            2752 + ((idx - 160) as u64) * 256 + 255
        } else {
            self.max_ms.max(10_688)
        }
    }

    #[inline]
    fn record(&mut self, elapsed: Duration) {
        let ms = elapsed.as_millis() as u64;
        if ms > self.max_ms {
            self.max_ms = ms;
        }
        let idx = Self::bucket_for_ms(ms);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.total_ops = self.total_ops.saturating_add(1);
    }

    fn p95_ms(&self) -> u64 {
        if self.total_ops == 0 {
            return 0;
        }
        let target_rank = self.total_ops.saturating_mul(95).div_ceil(100).max(1);
        let mut cumulative: u64 = 0;
        for (idx, &count) in self.buckets.iter().enumerate() {
            if count == 0 {
                continue;
            }
            cumulative = cumulative.saturating_add(u64::from(count));
            if cumulative >= target_rank {
                return self.bucket_value_ms(idx);
            }
        }
        self.max_ms
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct DownloadPipelineTelemetry {
    // Progress can move backwards when resume invalidates a missing file.
    accepted_bytes: u64,
    effective_max_conns: usize,
    effective_depth: usize,
    wire_max_inflight: usize,
    work_cap: usize,
    result_cap: usize,
    inflight_byte_budget: usize,
    peak_inflight_segs: usize,
    peak_inflight_bytes: usize,
    current_inflight_segs: usize,
    inflight_last_changed_at: Option<Instant>,
    inflight_seg_us_sum: u128,
    inflight_saturated_us: u64,
    inflight_tracked_us: u64,
    last_primary_article_at: Option<Instant>,
    last_primary_request_at: Option<Instant>,
    select_wait_us: u64,
    write_seg_us: u64,
    db_flush_us: u64,
    file_finalize_us: u64,
    disk_write_hist: DiskWriteHistogram,
    budget_throttle_hits: u64,
    budget_blocked_us: u64,
    inflight_limit_blocked_us: u64,
    wire_bytes_blocked_us: u64,
    decode_memory_blocked_us: u64,
    disk_queue_blocked_us: u64,
    file_admission_blocked_us: u64,
    draining_files_peak: usize,
    current_draining_files: usize,
    draining_last_changed_at: Option<Instant>,
    draining_files_us_sum: u128,
    draining_tracked_us: u64,
    extra_admissions: u64,
    du_lookahead_admissions: usize,
    du_promoted_retries: usize,
    hedges_sent: usize,
    hedges_won: usize,
    hedge_estimated_bytes: usize,
    hedge_first_win_ms: Option<u64>,
    tail: tail_metrics::TailSnapshot,
    work_chan_full_hits: u64,
    decoded_inline_segs: u64,
    decoded_blocking_segs: u64,
    buf_pool_hits_at_start: u64,
    buf_pool_misses_at_start: u64,
    nntp_pipeline: nzbrush_nntp::pool::PoolPipelineTelemetry,
}

impl DownloadPipelineTelemetry {
    fn disk_p95_ms(&self) -> Option<u64> {
        (self.disk_write_hist.total_ops > 0).then(|| self.disk_write_hist.p95_ms())
    }
    fn finish_stream(
        &mut self,
        summary: &nzbrush_nntp::pool::FetchStreamSummary,
        metrics: &tail_metrics::TailMetrics,
        drained: bool,
        unpack: &DirectUnpackSession,
    ) {
        self.nntp_pipeline = summary.pipeline_telemetry;
        self.tail = metrics.snapshot(drained);
        self.du_promoted_retries = unpack.promoted_retries();
    }

    fn new(
        effective_max_conns: usize,
        effective_depth: usize,
        wire_max_inflight: usize,
        limits: DownloadPipelineLimits,
    ) -> Self {
        let buf_stats = nzbrush_core::storage::article_buf_pool_stats();
        let now = Instant::now();
        Self {
            effective_max_conns,
            effective_depth,
            wire_max_inflight,
            work_cap: limits.work_cap,
            result_cap: limits.result_cap,
            inflight_byte_budget: limits.inflight_byte_budget,
            inflight_last_changed_at: Some(now),
            draining_last_changed_at: Some(now),
            buf_pool_hits_at_start: buf_stats.hits,
            buf_pool_misses_at_start: buf_stats.misses,
            ..Self::default()
        }
    }

    #[inline]
    fn record_us(counter: &mut u64, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        *counter = counter.saturating_add(us);
    }

    #[inline]
    fn integrate_inflight_until(&mut self, now: Instant) {
        if let Some(prev) = self.inflight_last_changed_at {
            let dt_us = now
                .saturating_duration_since(prev)
                .as_micros()
                .min(u64::MAX as u128) as u64;
            if dt_us > 0 {
                self.inflight_seg_us_sum = self
                    .inflight_seg_us_sum
                    .saturating_add((self.current_inflight_segs as u128) * (dt_us as u128));
                if self.wire_max_inflight > 0
                    && self.current_inflight_segs >= self.wire_max_inflight
                {
                    self.inflight_saturated_us = self.inflight_saturated_us.saturating_add(dt_us);
                }
                self.inflight_tracked_us = self.inflight_tracked_us.saturating_add(dt_us);
            }
        }
        self.inflight_last_changed_at = Some(now);
    }

    fn flush_inflight(&mut self, now: Instant) {
        self.integrate_inflight_until(now);
        self.inflight_last_changed_at = None;
    }

    #[inline]
    fn integrate_draining_until(&mut self, now: Instant) {
        if let Some(prev) = self.draining_last_changed_at {
            let dt_us = now
                .saturating_duration_since(prev)
                .as_micros()
                .min(u64::MAX as u128) as u64;
            if dt_us > 0 {
                self.draining_files_us_sum = self
                    .draining_files_us_sum
                    .saturating_add((self.current_draining_files as u128) * (dt_us as u128));
                self.draining_tracked_us = self.draining_tracked_us.saturating_add(dt_us);
            }
        }
        self.draining_last_changed_at = Some(now);
    }

    fn flush_draining(&mut self, now: Instant) {
        self.integrate_draining_until(now);
        self.draining_last_changed_at = None;
    }

    fn avg_draining_files(&self) -> f64 {
        if self.draining_tracked_us > 0 {
            (self.draining_files_us_sum as f64) / (self.draining_tracked_us as f64)
        } else {
            0.0
        }
    }

    fn avg_inflight_segs(&self) -> f64 {
        if self.inflight_tracked_us > 0 {
            (self.inflight_seg_us_sum as f64) / (self.inflight_tracked_us as f64)
        } else {
            0.0
        }
    }

    fn inflight_saturation_ratio(&self) -> f64 {
        if self.inflight_tracked_us > 0 {
            (self.inflight_saturated_us as f64 / self.inflight_tracked_us as f64).min(1.0)
        } else {
            0.0
        }
    }

    #[inline]
    fn record(&mut self, event: TelemetryEvent) {
        match event {
            TelemetryEvent::Inflight(segs, bytes) => {
                self.integrate_inflight_until(Instant::now());
                self.current_inflight_segs = segs;
                if segs > self.peak_inflight_segs {
                    self.peak_inflight_segs = segs;
                }
                if bytes > self.peak_inflight_bytes {
                    self.peak_inflight_bytes = bytes;
                }
            }
            TelemetryEvent::AcceptedBytes(bytes) => {
                self.accepted_bytes = self.accepted_bytes.saturating_add(bytes);
            }
            TelemetryEvent::PrimaryArticleReceived(at) => {
                if self.last_primary_article_at.is_none_or(|prev| at > prev) {
                    self.last_primary_article_at = Some(at);
                }
            }
            TelemetryEvent::PrimaryRequestFinished(at) => {
                if self.last_primary_request_at.is_none_or(|prev| at > prev) {
                    self.last_primary_request_at = Some(at);
                }
            }
            TelemetryEvent::SelectWait(d) => Self::record_us(&mut self.select_wait_us, d),
            TelemetryEvent::WriteSeg(d) => Self::record_us(&mut self.write_seg_us, d),
            TelemetryEvent::DiskWriteOp(d) => self.disk_write_hist.record(d),
            TelemetryEvent::DbFlush(d) => Self::record_us(&mut self.db_flush_us, d),
            TelemetryEvent::FileFinalize(d) => Self::record_us(&mut self.file_finalize_us, d),
            TelemetryEvent::BudgetThrottleHit => {
                self.budget_throttle_hits = self.budget_throttle_hits.saturating_add(1);
            }
            TelemetryEvent::BudgetBlocked(d, reasons) => {
                Self::record_us(&mut self.budget_blocked_us, d);
                if reasons.has(BudgetBlockReasons::INFLIGHT_LIMIT) {
                    Self::record_us(&mut self.inflight_limit_blocked_us, d);
                }
                if reasons.has(BudgetBlockReasons::WIRE_BYTES) {
                    Self::record_us(&mut self.wire_bytes_blocked_us, d);
                }
                if reasons.has(BudgetBlockReasons::DECODE_MEMORY) {
                    Self::record_us(&mut self.decode_memory_blocked_us, d);
                }
                if reasons.has(BudgetBlockReasons::DISK_QUEUE) {
                    Self::record_us(&mut self.disk_queue_blocked_us, d);
                }
            }
            TelemetryEvent::FileAdmissionBlocked(d) => {
                Self::record_us(&mut self.file_admission_blocked_us, d);
            }
            TelemetryEvent::DrainingFiles(count) => {
                if count > self.draining_files_peak {
                    self.draining_files_peak = count;
                }
                if count != self.current_draining_files {
                    self.integrate_draining_until(Instant::now());
                    self.current_draining_files = count;
                }
            }
            TelemetryEvent::ExtraAdmission { unpack } => {
                self.du_lookahead_admissions += usize::from(unpack);
                self.extra_admissions = self.extra_admissions.saturating_add(1);
            }
            TelemetryEvent::WorkChanFullHit => {
                self.work_chan_full_hits = self.work_chan_full_hits.saturating_add(1);
            }
            TelemetryEvent::DecodedInline => {
                self.decoded_inline_segs = self.decoded_inline_segs.saturating_add(1);
            }
            TelemetryEvent::DecodedBlocking => {
                self.decoded_blocking_segs = self.decoded_blocking_segs.saturating_add(1);
            }
        }
    }

    fn session_throughput(&self, dl_start: Instant) -> (u64, f64, f64) {
        let elapsed_secs = self
            .last_primary_request_at
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(dl_start)
            .as_secs_f64();
        let avg_mb_s = if elapsed_secs > 0.0 && self.accepted_bytes > 0 {
            (self.accepted_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs
        } else {
            0.0
        };
        (self.accepted_bytes, elapsed_secs, avg_mb_s)
    }

    fn primary_request_gap(&self, now: Instant, flight_started: Instant) -> Duration {
        now.saturating_duration_since(
            self.last_primary_request_at
                .unwrap_or(flight_started)
                .max(flight_started),
        )
    }

    fn response_gap_ms(
        &self,
        now: Instant,
        flight_started: Instant,
        awaiting_network: bool,
    ) -> Option<u64> {
        if awaiting_network {
            Some(self.primary_request_gap(now, flight_started).as_millis() as u64)
        } else {
            self.last_primary_request_at
                .map(|at| now.saturating_duration_since(at).as_millis() as u64)
        }
    }

    fn populate_tail_session(
        &self,
        dl_start: Instant,
        dl_done: Instant,
        tail: &mut nzbrush_core::state::DownloadTailTelemetry,
    ) {
        if self.tail.samples > 0 {
            tail.session_ms = Some(us_to_ms_ceil_nonzero(duration_to_us(
                self.last_primary_request_at
                    .unwrap_or(dl_done)
                    .saturating_duration_since(dl_start),
            )));
            tail.session_bytes = Some(self.accepted_bytes);
        }
    }

    fn build_perf_snapshot(
        &self,
        dl_start: Instant,
        dl_done: Instant,
        du_final: &DirectUnpackFinalState,
    ) -> DownloadPerfSnapshot {
        let last_article_received_ms = self.last_primary_article_at.map(|t| {
            let d = t.saturating_duration_since(dl_start);
            (d.as_millis() as u64).max(u64::from(!d.is_zero()))
        });
        let last_request_finished_ms = self.last_primary_request_at.map(|t| {
            let d = t.saturating_duration_since(dl_start);
            (d.as_millis() as u64).max(u64::from(!d.is_zero()))
        });
        let (network_drain_ms, network_drain_us) = match (
            self.last_primary_article_at,
            self.last_primary_request_at,
            last_article_received_ms,
            last_request_finished_ms,
        ) {
            (Some(t_art), Some(t_req), Some(art_ms), Some(req_ms)) => (
                req_ms.saturating_sub(art_ms),
                duration_to_us(t_req.saturating_duration_since(t_art)),
            ),
            _ => (0, 0),
        };
        let local_tail_started_at = self.last_primary_article_at.unwrap_or(dl_start);
        let request_tail_started_at = self
            .last_primary_request_at
            .or(self.last_primary_article_at)
            .unwrap_or(dl_start);
        let post_request_tail_ms = dl_done
            .saturating_duration_since(request_tail_started_at)
            .as_millis() as u64;
        let direct_unpack_drain_ms = du_final.drain_ms;
        let download_drain_ms = post_request_tail_ms.saturating_sub(direct_unpack_drain_ms);
        let disk_write_us = self.write_seg_us.saturating_add(self.file_finalize_us);

        let direct_unpack_ms = us_to_ms_ceil_nonzero(du_final.stats.active_unpack_us);
        let direct_unpack_bytes_per_sec =
            if direct_unpack_ms > 0 && du_final.stats.unpacked_bytes > 0 {
                du_final.stats.unpacked_bytes.saturating_mul(1000) / direct_unpack_ms
            } else {
                0
            };

        DownloadPerfSnapshot {
            timeline: Vec::new(),
            tail: nzbrush_core::state::DownloadTailTelemetry {
                session_bytes: None,
                session_ms: None,
                last_1pct_ms: self.tail.last_1pct_ms,
                last_16_articles_ms: self.tail.last_16_articles_ms,
                article_latency_samples: self.tail.samples,
                article_latency_p50_ms: self.tail.p50_ms,
                article_latency_p95_ms: self.tail.p95_ms,
                article_latency_p99_ms: self.tail.p99_ms,
                slowest_article_ms: self.tail.slowest_ms,
                hedges_sent: self.hedges_sent,
                hedges_won: self.hedges_won,
                hedge_first_win_ms: self.hedge_first_win_ms,
                hedge_copy_wire_bytes: self.nntp_pipeline.hedge_extra_wire_bytes,
            },
            last_article_received_ms,
            last_request_finished_ms,
            network_drain_ms,
            network_drain_us,
            local_tail_started_at,
            download_drain_ms,
            disk_write_wait_ms: us_to_ms_ceil_nonzero(disk_write_us),
            disk_write_p95_ms: self.disk_write_hist.p95_ms(),
            db_flush_us: self.db_flush_us,
            direct_unpack_ms,
            direct_unpack_drain_ms,
            direct_unpack_queued_peak_vols: du_final.stats.queued_peak_vols,
            direct_unpack_queued_peak_bytes: du_final.stats.queued_peak_bytes,
            direct_unpack_bytes_per_sec,
        }
    }
}

enum DownloadPrepOutcome<'a> {
    Early(DownloadPhaseOutcome),
    Ready(Box<PreparedDownload<'a>>),
}

struct PreparedDownload<'a> {
    cooldown_warnings_at_start: Vec<String>,
    all_files: Vec<JobFileRecord>,
    available_par2_slices_est: usize,
    streaming_par2: StreamingPar2Verifier,
    persisted_clean_files: HashMap<usize, CleanRestartFileRecord>,
    persisted_clean_crc_flags: HashMap<usize, (bool, bool)>,
    job_file_crc_flags: HashMap<usize, (bool, bool)>,
    du_session: DirectUnpackSession,
    _du_progress: Option<DirectUnpackProgressGuard<'a>>,
    segments_total: u64,
    segments_ok: u64,
    segments_missing: u64,
    file_total_segs: HashMap<usize, (String, u64)>,
    file_missing_segs: BTreeMap<usize, (String, u64, u64)>,
    per_server: BTreeMap<String, ServerDownloadStats>,
    pending_files: VecDeque<(usize, JobFileRecord)>,
    completed_recovery_candidates: Vec<PathBuf>,
    max_inflight: usize,
    effective_max_conns: usize,
    effective_depth: usize,
    wire_max_inflight: usize,
    wire_byte_ceiling: usize,
    pipeline_limits: DownloadPipelineLimits,
    telemetry: DownloadPipelineTelemetry,
}

struct DownloadTeardownState {
    cfg: Config,
    dl_start: Instant,
    bytes_downloaded_at_start: u64,
    available_par2_slices_est: usize,
    cooldown_warnings_at_start: Vec<String>,
    summary: nzbrush_nntp::pool::FetchStreamSummary,
    control: StreamControl,
    active_files: HashMap<usize, ActiveFileState>,
    pending_finalizations: HashMap<u64, PendingFinalizingFile>,
    deferred_tentative: Vec<DeferredTentativeFile>,
    pending_files: VecDeque<(usize, JobFileRecord)>,
    ready_to_send_empty: bool,
    persisted_clean_files: HashMap<usize, CleanRestartFileRecord>,
    persisted_clean_crc_flags: HashMap<usize, (bool, bool)>,
    streaming_par2: StreamingPar2Verifier,
    du_session: DirectUnpackSession,
    stats_dirty_segs: usize,
    last_flushed_warnings_len: usize,
    missing_data_segments: usize,
    total_bytes_tried: u64,
    segments_ok: u64,
    segments_missing: u64,
    segments_total: u64,
    per_server: BTreeMap<String, ServerDownloadStats>,
    file_missing_segs: BTreeMap<usize, (String, u64, u64)>,
    file_total_segs: HashMap<usize, (String, u64)>,
    early_outcome: Option<DownloadPhaseOutcome>,
    transport_failure: Option<String>,
    deferred_job_only_fallback: Option<(String, String, u64)>,
    can_repair: bool,
    can_recover_dedup: bool,
    has_confirmed_recovery: bool,
    uninspected_recovery_candidates: HashSet<usize>,
    dedup_groups: HashMap<String, Vec<(usize, String)>>,
    dedup_sibling_indices: HashSet<usize>,
    ignorable_aux_indices: HashSet<usize>,
    telemetry: DownloadPipelineTelemetry,
    disk_coord: DiskWriteCoordinator,
    db_writer: DownloadDbWriter,
}

enum StreamingPar2Work {
    None,
    Verified(Vec<(usize, bool)>),
    Fragments(Vec<Par2SliceCrcFragment>),
}

impl NzbEngine {
    fn compute_streaming_par2_slice_work(
        spec: &Par2FileSpec,
        offset: u64,
        data: &[u8],
        actual_crc32: u32,
        full_md5: bool,
    ) -> StreamingPar2Work {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return StreamingPar2Work::None;
        };
        if end > spec.length {
            return StreamingPar2Work::None;
        }
        if full_md5 {
            let hits =
                verify_par2_range_fast(spec, offset, data, spec.length, Some(actual_crc32), true);
            if hits.is_empty() {
                StreamingPar2Work::None
            } else {
                StreamingPar2Work::Verified(hits)
            }
        } else {
            let frags = compute_par2_range_crc_fragments(
                spec,
                offset,
                data,
                spec.length,
                Some(actual_crc32),
            );
            if frags.is_empty() {
                StreamingPar2Work::None
            } else {
                StreamingPar2Work::Fragments(frags)
            }
        }
    }

    fn compute_streaming_par2_work(
        decoded: &Result<YencFrame>,
        spec: Option<&Par2FileSpec>,
        full_md5: bool,
    ) -> StreamingPar2Work {
        let (Ok(frame), Some(spec)) = (decoded, spec) else {
            return StreamingPar2Work::None;
        };
        NzbEngine::compute_streaming_par2_slice_work(
            spec,
            frame.offset,
            &frame.data,
            frame.actual_crc32,
            full_md5,
        )
    }

    fn validate_frame_against_spec(
        decoded: Result<YencFrame>,
        spec: Option<&Par2FileSpec>,
    ) -> Result<YencFrame> {
        match (decoded, spec) {
            (Ok(frame), Some(spec)) => {
                let len = frame.data.len() as u64;
                if frame
                    .offset
                    .checked_add(len)
                    .is_none_or(|end| end > spec.length)
                {
                    let end = frame.offset.saturating_add(len);
                    nzbrush_core::storage::release_article_buf(frame.data);
                    Err(NzbError::Integrity(format!(
                        "Segment range [{}, {end}) exceeds authoritative PAR2 file size {}",
                        frame.offset, spec.length
                    )))
                } else {
                    Ok(frame)
                }
            }
            (other, _) => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_download_summary_and_stage(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        dl_start: Instant,
        segments_ok: u64,
        segments_missing: u64,
        segments_total: u64,
        available_par2_slices: usize,
        per_server: &BTreeMap<String, ServerDownloadStats>,
        file_missing_segs: &BTreeMap<usize, (String, u64, u64)>,
        streaming_par2: &StreamingPar2Verifier,
        du_final: &DirectUnpackFinalState,
        include_du_report: bool,
        failed_reason: Option<&str>,
        preserve_existing_stage_if_present: bool,
        telemetry: &DownloadPipelineTelemetry,
    ) {
        let elapsed = dl_start.elapsed();
        let elapsed_ms = elapsed.as_millis() as u64;
        let (bytes_session, elapsed_secs, avg_mb_s) = telemetry.session_throughput(dl_start);

        let final_files = self.store.get_job_files(&job.nzo_id).unwrap_or_default();
        let mut files_ok = 0usize;
        let mut files_incomplete = 0usize;
        let mut par2_set_ids: HashSet<[u8; 16]> = HashSet::new();
        let mut incomplete_files: Vec<(String, u64, u64)> = file_missing_segs
            .values()
            .filter(|(_, missing, _)| *missing > 0)
            .cloned()
            .collect();
        let seen_incomplete_names: HashSet<String> = incomplete_files
            .iter()
            .map(|(name, _, _)| name.clone())
            .collect();

        for f in &final_files {
            if let Some(spec) = streaming_par2.file_spec(&f.filename) {
                par2_set_ids.insert(spec.set_id);
            }
            if f.deleted || f.is_par2_recovery {
                continue;
            }
            if f.completed {
                files_ok += 1;
            } else {
                files_incomplete += 1;
                if !seen_incomplete_names.contains(&f.filename) {
                    if let Ok(segs) = self.store.get_file_segments(&job.nzo_id, f.file_index) {
                        let total = segs.len() as u64;
                        let missing = segs
                            .iter()
                            .filter(|s| s.state != SegmentState::Verified)
                            .count() as u64;
                        if missing > 0 {
                            incomplete_files.push((f.filename.clone(), missing, total));
                        }
                    }
                }
            }
        }
        let streaming_par2_sets =
            if par2_set_ids.is_empty() && streaming_par2.has_registered_specs() {
                1
            } else {
                par2_set_ids.len()
            };

        if segments_missing > 0 {
            let inc_summary = if incomplete_files.is_empty() {
                "none".to_string()
            } else {
                NzbEngine::format_incomplete_files(&incomplete_files, 10)
            };
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                segments_missing,
                segments_total,
                incomplete_file_count = incomplete_files.len().max(files_incomplete),
                incomplete_files = %sanitize_log_filename(&inc_summary),
                "Download completed with missing/failed segments"
            );
        }

        if let Some(reason) = failed_reason {
            let missing_pct = if segments_total > 0 {
                (segments_missing as f64 / segments_total as f64) * 100.0
            } else {
                0.0
            };
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                missing_segs = segments_missing,
                total_segs = segments_total,
                missing_pct,
                available_par2_slices,
                needed_slices_est = segments_missing,
                fail_hopeless_jobs = cfg.fail_hopeless_jobs,
                reason = %reason,
                "Download failed hopeless/unrepairable check"
            );
        }

        let (du_log_summary, du_stage_line) = du_final.format_summary(include_du_report);
        let per_server_log = NzbEngine::format_per_server_log(per_server);
        let nntp_tel = telemetry.nntp_pipeline;
        let buf_stats = nzbrush_core::storage::article_buf_pool_stats();
        let buf_pool_hits = buf_stats
            .hits
            .saturating_sub(telemetry.buf_pool_hits_at_start);
        let buf_pool_misses = buf_stats
            .misses
            .saturating_sub(telemetry.buf_pool_misses_at_start);
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let avg_inflight_segs = telemetry.avg_inflight_segs();
        let inflight_saturation_ratio = telemetry.inflight_saturation_ratio();
        let draining_files_avg = telemetry.avg_draining_files();
        let avg_active_connections = nntp_tel.avg_active_connections(elapsed_us);
        let avg_effective_pipeline_depth = nntp_tel.avg_effective_pipeline_depth();
        let worker_starved_ratio = nntp_tel.worker_starved_ratio();

        tracing::info!(
            component = "download",
            nzo_id = %job.nzo_id,
            name = %sanitize_log_filename(&job.name),
            elapsed_ms,
            bytes_downloaded = job.bytes_downloaded,
            avg_mb_s,
            files_ok,
            files_incomplete,
            segments_ok,
            segments_missing,
            segments_total,
            per_server = %per_server_log,
            direct_unpack = %du_log_summary,
            streaming_par2_sets,
            effective_max_conns = telemetry.effective_max_conns,
            effective_depth = telemetry.effective_depth,
            work_cap = telemetry.work_cap,
            result_cap = telemetry.result_cap,
            inflight_byte_budget = telemetry.inflight_byte_budget,
            peak_inflight_segs = telemetry.peak_inflight_segs,
            avg_inflight_segs,
            inflight_saturation_ratio = %format_args!("{inflight_saturation_ratio:.3}"),
            peak_inflight_bytes = telemetry.peak_inflight_bytes,
            select_wait_ms = telemetry.select_wait_us / 1000,
            write_seg_ms = telemetry.write_seg_us / 1000,
            db_flush_ms = telemetry.db_flush_us / 1000,
            file_finalize_ms = telemetry.file_finalize_us / 1000,
            budget_throttle_hits = telemetry.budget_throttle_hits,
            budget_blocked_ms = telemetry.budget_blocked_us / 1000,
            inflight_limit_blocked_ms = telemetry.inflight_limit_blocked_us / 1000,
            wire_bytes_blocked_ms = telemetry.wire_bytes_blocked_us / 1000,
            decode_memory_blocked_ms = telemetry.decode_memory_blocked_us / 1000,
            disk_queue_blocked_ms = telemetry.disk_queue_blocked_us / 1000,
            file_admission_blocked_ms = telemetry.file_admission_blocked_us / 1000,
            draining_files_peak = telemetry.draining_files_peak,
            draining_files_avg,
            extra_admissions = telemetry.extra_admissions,
            du_lookahead_admissions = telemetry.du_lookahead_admissions,
            du_promoted_retries = telemetry.du_promoted_retries,
            hedges_sent = telemetry.hedges_sent,
            hedges_won = telemetry.hedges_won,
            hedge_estimated_bytes = telemetry.hedge_estimated_bytes,
            hedge_first_win_ms = telemetry.hedge_first_win_ms,
            hedge_copy_wire_bytes = nntp_tel.hedge_extra_wire_bytes,
            last_1pct_ms = telemetry.tail.last_1pct_ms,
            last_16_articles_ms = telemetry.tail.last_16_articles_ms,
            article_latency_samples = telemetry.tail.samples,
            article_latency_p50_ms = telemetry.tail.p50_ms,
            article_latency_p95_ms = telemetry.tail.p95_ms,
            article_latency_p99_ms = telemetry.tail.p99_ms,
            slowest_article_ms = telemetry.tail.slowest_ms,
            work_chan_full_hits = telemetry.work_chan_full_hits,
            decoded_inline_segs = telemetry.decoded_inline_segs,
            decoded_blocking_segs = telemetry.decoded_blocking_segs,
            nntp_max_depth = nntp_tel.max_observed_effective_depth,
            avg_effective_pipeline_depth,
            avg_active_connections,
            nntp_starved_ms = nntp_tel.worker_starved_wait_us / 1000,
            runnable_starved_ms = nntp_tel.runnable_starved_wait_us / 1000,
            budget_starved_ms = nntp_tel.budget_starved_wait_us / 1000,
            tail_starved_ms = nntp_tel.tail_starved_wait_us / 1000,
            worker_starved_ratio = %format_args!("{worker_starved_ratio:.3}"),
            nntp_bp_ms = nntp_tel.backpressure_active_us / 1000,
            nntp_first_byte_rtt_us = nntp_tel.max_first_byte_rtt_ewma_us,
            buf_pool_hits,
            buf_pool_misses,
            "Download phase completed"
        );

        if preserve_existing_stage_if_present && job.stage_log.iter().any(|s| s.name == "Download")
        {
            return;
        }

        let mut actions = Vec::with_capacity(4);
        let seg_summary = if segments_missing > 0 {
            format!(
                "{segments_ok}/{segments_total} segments ok, {segments_missing} missing across {} file(s)",
                incomplete_files.len().max(files_incomplete)
            )
        } else {
            format!("{segments_ok}/{segments_total} segments ok")
        };
        actions.push(format!(
            "Downloaded {} in {:.1}s ({:.1} MB/s) — {}",
            NzbEngine::format_bytes_human(bytes_session),
            elapsed_secs,
            avg_mb_s,
            seg_summary
        ));
        if !per_server.is_empty() {
            actions.push(format!(
                "Servers: {}",
                NzbEngine::format_per_server_stage(per_server)
            ));
        }
        if segments_missing > 0 && !incomplete_files.is_empty() {
            actions.push(format!(
                "Incomplete files: {}",
                NzbEngine::format_incomplete_files(&incomplete_files, 5)
            ));
        }
        if let Some(du_line) = du_stage_line {
            actions.push(du_line);
        }

        NzbEngine::upsert_download_stage_log(
            job,
            StageLogEntry {
                name: "Download".to_string(),
                actions,
            },
        );
    }

    fn dedup_base_key(filename: &str) -> String {
        nzbrush_core::state::strip_dedup_filename_suffix(filename)
            .unwrap_or_else(|| filename.to_string())
            .replace('\\', "/")
            .to_lowercase()
    }

    fn dedup_group_has_intact_sibling_on_disk(
        file_index: usize,
        filename: &str,
        dedup_groups: &HashMap<String, Vec<(usize, String)>>,
        incomplete_file_indices: &HashSet<usize>,
        completed_file_indices: &HashSet<usize>,
        work_dir: &Path,
    ) -> bool {
        let base_key = NzbEngine::dedup_base_key(filename);
        let Some(group) = dedup_groups.get(&base_key) else {
            return false;
        };
        group.iter().any(|(other_idx, other_name)| {
            *other_idx != file_index
                && !incomplete_file_indices.contains(other_idx)
                && completed_file_indices.contains(other_idx)
                && work_dir.join(other_name).is_file()
        })
    }

    fn record_file_missing(
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
        file_index: usize,
        fallback_name: &str,
        delta: u64,
    ) {
        let entry = file_missing_segs.entry(file_index).or_insert_with(|| {
            file_total_segs
                .get(&file_index)
                .map(|(n, t)| (n.clone(), 0, *t))
                .unwrap_or_else(|| (fallback_name.to_string(), 0, 0))
        });
        entry.1 = entry.1.saturating_add(delta);
    }

    #[allow(clippy::too_many_arguments)]
    fn log_file_completed(
        nzo_id: &str,
        file_index: usize,
        filename: &str,
        is_par2: bool,
        size_bytes: Option<u64>,
        declared_crc32: Option<u32>,
        verified_segs: usize,
        missing_segs: u64,
    ) {
        let crc_str = declared_crc32
            .map(|c| format!("0x{c:08x}"))
            .unwrap_or_else(|| "none".to_string());
        tracing::debug!(
            component = "download",
            nzo_id = %nzo_id,
            file = %sanitize_log_filename(filename),
            file_index,
            is_par2,
            size_bytes = size_bytes.unwrap_or(0),
            declared_crc32 = %crc_str,
            verified_segs,
            missing_segs,
            "File download completed"
        );
    }

    fn format_bytes_human(bytes: u64) -> String {
        const KIB: f64 = 1024.0;
        const MIB: f64 = 1024.0 * 1024.0;
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let b = bytes as f64;
        if b >= GIB {
            format!("{:.2} GiB", b / GIB)
        } else if b >= MIB {
            format!("{:.2} MiB", b / MIB)
        } else if b >= KIB {
            format!("{:.1} KiB", b / KIB)
        } else {
            format!("{bytes} B")
        }
    }

    fn format_per_server_log(per_server: &BTreeMap<String, ServerDownloadStats>) -> String {
        if per_server.is_empty() {
            return "none".to_string();
        }
        per_server
            .iter()
            .map(|(srv, s)| {
                format!(
                    "{srv}:ok={}/missing={}/err={}/bytes={}",
                    s.ok,
                    s.missing,
                    s.err,
                    NzbEngine::format_bytes_human(s.bytes)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn format_per_server_stage(per_server: &BTreeMap<String, ServerDownloadStats>) -> String {
        per_server
            .iter()
            .map(|(srv, s)| format!("{srv} ({} ok, {} missing, {} err)", s.ok, s.missing, s.err))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn format_incomplete_files(files: &[(String, u64, u64)], cap: usize) -> String {
        let mut parts: Vec<String> = files
            .iter()
            .take(cap)
            .map(|(name, missing, total)| format!("{name} ({missing}/{total} missing)"))
            .collect();
        if files.len() > cap {
            parts.push(format!("(+{} more)", files.len() - cap));
        }
        parts.join(", ")
    }

    fn estimate_available_par2_slices(all_files: &[JobFileRecord]) -> usize {
        let mut total = 0usize;
        for f in all_files {
            if f.deleted || !f.is_par2_recovery {
                continue;
            }
            let lower = f.filename.to_ascii_lowercase();
            if let Some(vol_pos) = lower.rfind(".vol") {
                let tail = &lower[vol_pos + 4..];
                if let Some(plus_pos) = tail.find('+') {
                    let after_plus = &tail[plus_pos + 1..];
                    let digits: String = after_plus
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    if let Ok(count) = digits.parse::<usize>() {
                        total = total.saturating_add(count);
                    }
                }
            }
        }
        total
    }

    fn upsert_download_stage_log(job: &mut JobRecord, entry: StageLogEntry) {
        if let Some(existing) = job.stage_log.iter_mut().find(|s| s.name == "Download") {
            *existing = entry;
        } else {
            job.stage_log.push(entry);
        }
    }
}

#[derive(Default)]
struct ServerDownloadStats {
    ok: u64,
    missing: u64,
    err: u64,
    bytes: u64,
}

struct CorruptWarnTracker {
    nzo_id: String,
    logged: usize,
    suppressed: usize,
}

impl CorruptWarnTracker {
    const MAX_WARN_LOGS: usize = 5;

    fn new(nzo_id: String) -> Self {
        Self {
            nzo_id,
            logged: 0,
            suppressed: 0,
        }
    }

    fn allow_warn(&mut self) -> bool {
        if self.logged < Self::MAX_WARN_LOGS {
            self.logged += 1;
            true
        } else {
            self.suppressed += 1;
            false
        }
    }

    fn emit_suppressed_summary(&mut self) {
        if self.suppressed > 0 {
            tracing::warn!(
                component = "download",
                nzo_id = %self.nzo_id,
                logged = self.logged,
                suppressed = self.suppressed,
                total_corrupt_events = self.logged + self.suppressed,
                "Suppressed additional per-segment corrupt payload warnings during download"
            );
            self.suppressed = 0;
        }
    }
}

impl Drop for CorruptWarnTracker {
    fn drop(&mut self) {
        self.emit_suppressed_summary();
    }
}

#[derive(Debug)]
struct SegmentDispatchMeta {
    post_date: Option<i64>,
    file_index: usize,
    seg_number: u32,
    message_id: String,
    declared_bytes: u64,
    attempts: u32,
    group: Option<Arc<str>>,
    budget_bytes: usize,
    excluded_servers: Vec<String>,
    last_corrupt_err: Option<String>,
    is_retry: bool,
    awaiting_decode: bool,
    first_dispatched_at: Option<Instant>,
}

#[derive(Debug, Default)]
struct SegmentDispatchSlab {
    slots: Vec<Option<SegmentDispatchMeta>>,
    free_ids: Vec<usize>,
    // Do not recycle IDs while losing wire responses may still arrive.
    tail_started: bool,
    live_len: usize,
}

impl SegmentDispatchSlab {
    fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn insert(&mut self, meta: SegmentDispatchMeta) -> usize {
        self.live_len += 1;
        if let Some(id) = self.free_ids.pop() {
            debug_assert!(
                self.slots[id].is_none(),
                "recycled dispatch_meta slot must be vacant"
            );
            self.slots[id] = Some(meta);
            id
        } else {
            let id = self.slots.len();
            self.slots.push(Some(meta));
            id
        }
    }

    #[inline]
    fn get(&self, id: usize) -> &SegmentDispatchMeta {
        self.slots[id]
            .as_ref()
            .expect("valid live dispatch_meta slot")
    }

    #[inline]
    fn try_get(&self, id: usize) -> Option<&SegmentDispatchMeta> {
        self.slots.get(id).and_then(Option::as_ref)
    }

    #[inline]
    fn get_mut(&mut self, id: usize) -> &mut SegmentDispatchMeta {
        self.slots[id]
            .as_mut()
            .expect("valid live dispatch_meta slot")
    }

    #[inline]
    fn remove(&mut self, id: usize) -> SegmentDispatchMeta {
        let meta = self.slots[id]
            .take()
            .expect("valid live dispatch_meta slot");
        self.live_len -= 1;
        if !self.tail_started {
            self.free_ids.push(id);
        }
        meta
    }

    #[cfg(test)]
    #[inline]
    fn len(&self) -> usize {
        self.live_len
    }

    #[cfg(test)]
    #[inline]
    fn slot_capacity(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FieldCollector(BTreeMap<String, String>);

    impl tracing::field::Visit for FieldCollector {
        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    type CapturedEvent = (tracing::Level, BTreeMap<String, String>);

    struct CaptureSubscriber {
        events: Arc<parking_lot::Mutex<Vec<CapturedEvent>>>,
    }

    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut collector = FieldCollector(BTreeMap::new());
            event.record(&mut collector);
            self.events
                .lock()
                .push((*event.metadata().level(), collector.0));
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn corrupt_warn_tracker_emits_on_early_drop_and_deduplicates_explicit_emit() {
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sub = CaptureSubscriber {
            events: Arc::clone(&events),
        };

        tracing::subscriber::with_default(sub, || {
            // Case 1: <= MAX_WARN_LOGS events -> no suppression summary on explicit emit or Drop.
            {
                let mut tracker = CorruptWarnTracker::new("nzo_under".into());
                for _ in 0..CorruptWarnTracker::MAX_WARN_LOGS {
                    assert!(tracker.allow_warn());
                }
                tracker.emit_suppressed_summary();
            }
            assert!(events.lock().is_empty());

            // Case 2: explicit emit_suppressed_summary followed by Drop -> emits exactly once.
            {
                let mut tracker = CorruptWarnTracker::new("nzo_normal".into());
                for i in 0..8 {
                    assert_eq!(tracker.allow_warn(), i < CorruptWarnTracker::MAX_WARN_LOGS);
                }
                tracker.emit_suppressed_summary();
                assert_eq!(events.lock().len(), 1);
            }
            assert_eq!(events.lock().len(), 1);

            // Case 3: early return (`?`) drops tracker without explicit emit -> Drop still emits!
            let early_return = || -> std::result::Result<(), &'static str> {
                let mut tracker = CorruptWarnTracker::new("nzo_early".into());
                for i in 0..9 {
                    assert_eq!(tracker.allow_warn(), i < CorruptWarnTracker::MAX_WARN_LOGS);
                }
                Err("simulated storage error")
            };
            assert!(early_return().is_err());
        });

        let captured = events.lock();
        assert_eq!(captured.len(), 2);

        assert_eq!(captured[0].0, tracing::Level::WARN);
        assert_eq!(
            captured[0].1.get("nzo_id").map(String::as_str),
            Some("nzo_normal")
        );
        assert_eq!(captured[0].1.get("logged").map(String::as_str), Some("5"));
        assert_eq!(
            captured[0].1.get("suppressed").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            captured[0]
                .1
                .get("total_corrupt_events")
                .map(String::as_str),
            Some("8")
        );

        assert_eq!(captured[1].0, tracing::Level::WARN);
        assert_eq!(
            captured[1].1.get("nzo_id").map(String::as_str),
            Some("nzo_early")
        );
        assert_eq!(captured[1].1.get("logged").map(String::as_str), Some("5"));
        assert_eq!(
            captured[1].1.get("suppressed").map(String::as_str),
            Some("4")
        );
        assert_eq!(
            captured[1]
                .1
                .get("total_corrupt_events")
                .map(String::as_str),
            Some("9")
        );
    }

    pub(super) fn make_test_dispatch_meta(
        file_index: usize,
        seg_number: u32,
        group: Option<&Arc<str>>,
    ) -> SegmentDispatchMeta {
        SegmentDispatchMeta {
            post_date: Some(1_700_000_000),
            file_index,
            seg_number,
            message_id: format!("seg-{file_index}-{seg_number}@example.test"),
            declared_bytes: 768 * 1024,
            attempts: 0,
            group: group.cloned(),
            budget_bytes: 768 * 1024,
            excluded_servers: Vec::new(),
            last_corrupt_err: None,
            is_retry: false,
            awaiting_decode: false,
            first_dispatched_at: None,
        }
    }

    #[test]
    fn segment_dispatch_slab_bounds_capacity_across_100k_windowed_segments() {
        const TOTAL_SEGMENTS: u32 = 100_000;
        const MAX_CONCURRENCY: usize = 64;

        let mut slab = SegmentDispatchSlab::new();
        let shared_group: Option<Arc<str>> = Some(Arc::from("alt.binaries.nzbrush"));
        let mut active_window: VecDeque<(usize, u32)> = VecDeque::with_capacity(MAX_CONCURRENCY);
        let mut completed = 0u32;

        for seg_no in 1..=TOTAL_SEGMENTS {
            if active_window.len() == MAX_CONCURRENCY {
                // Alternate front/back completions to exercise out-of-order NNTP arrivals.
                let (done_id, expected_seg) = if seg_no % 3 == 0 {
                    active_window.pop_back().unwrap()
                } else {
                    active_window.pop_front().unwrap()
                };
                let removed = slab.remove(done_id);
                assert_eq!(removed.seg_number, expected_seg);
                assert_eq!(removed.file_index, (expected_seg as usize) / 256);
                assert_eq!(removed.group.as_deref(), Some("alt.binaries.nzbrush"));
                completed += 1;
            }

            let id = slab.insert(make_test_dispatch_meta(
                (seg_no as usize) / 256,
                seg_no,
                shared_group.as_ref(),
            ));
            assert!(
                id < MAX_CONCURRENCY,
                "recycled slot index {id} exceeded concurrency cap {MAX_CONCURRENCY}"
            );
            assert_eq!(slab.get(id).seg_number, seg_no);
            active_window.push_back((id, seg_no));
            assert_eq!(slab.len(), active_window.len());
            assert!(slab.slot_capacity() <= MAX_CONCURRENCY);
        }

        while let Some((done_id, expected_seg)) = active_window.pop_front() {
            let removed = slab.remove(done_id);
            assert_eq!(removed.seg_number, expected_seg);
            completed += 1;
        }

        assert_eq!(completed, TOTAL_SEGMENTS);
        assert_eq!(slab.len(), 0);
        assert!(slab.slot_capacity() <= MAX_CONCURRENCY);
        assert_eq!(slab.slot_capacity(), MAX_CONCURRENCY);
    }

    #[test]
    fn segment_dispatch_slab_preserves_slot_across_corrupt_frame_failover() {
        let mut slab = SegmentDispatchSlab::new();
        let group: Option<Arc<str>> = Some(Arc::from("alt.binaries.failover"));

        // Scenario A: corrupt frame fails over to backup provider, then succeeds.
        let sibling_a = slab.insert(make_test_dispatch_meta(0, 1, group.as_ref()));
        let failover_id = slab.insert(make_test_dispatch_meta(0, 2, group.as_ref()));
        let sibling_b = slab.insert(make_test_dispatch_meta(0, 3, group.as_ref()));
        assert_eq!(slab.len(), 3);

        // Sibling A finishes normally and its slot is recycled for segment 4 while
        // `failover_id` stays live across provider failover.
        let _ = slab.remove(sibling_a);
        {
            let meta_mut = slab.get_mut(failover_id);
            meta_mut.excluded_servers.push("primary-eu".to_string());
            meta_mut.last_corrupt_err = Some("yEnc CRC32 mismatch".to_string());
        }

        let recycled_for_seg4 = slab.insert(make_test_dispatch_meta(0, 4, group.as_ref()));
        assert_eq!(recycled_for_seg4, sibling_a);
        assert_ne!(recycled_for_seg4, failover_id);
        assert_eq!(slab.slot_capacity(), 3);

        // Re-queued failover segment still holds intact exclusions and metadata.
        {
            let live_meta = slab.get(failover_id);
            assert_eq!(live_meta.seg_number, 2);
            assert_eq!(live_meta.excluded_servers, vec!["primary-eu".to_string()]);
            assert_eq!(
                live_meta.last_corrupt_err.as_deref(),
                Some("yEnc CRC32 mismatch")
            );
            assert_eq!(live_meta.group.as_deref(), Some("alt.binaries.failover"));
        }

        // Backup provider returns valid payload -> terminal removal by value.
        slab.get_mut(failover_id)
            .excluded_servers
            .push("backup-us".to_string());
        let final_ok = slab.remove(failover_id);
        assert_eq!(final_ok.seg_number, 2);
        assert_eq!(
            final_ok.excluded_servers,
            vec!["primary-eu".to_string(), "backup-us".to_string()]
        );

        // Next insert LIFO-recycles `failover_id`.
        let exhausted_id = slab.insert(make_test_dispatch_meta(1, 9, group.as_ref()));
        assert_eq!(exhausted_id, failover_id);

        // Scenario B: failover exhausts all providers -> recycled only upon exhaustion.
        {
            let meta_mut = slab.get_mut(exhausted_id);
            meta_mut.excluded_servers.push("primary-eu".to_string());
            meta_mut.last_corrupt_err = Some("corrupt part 1".to_string());
        }
        assert_eq!(slab.len(), 3);
        {
            let meta_mut = slab.get_mut(exhausted_id);
            meta_mut.excluded_servers.push("backup-us".to_string());
            meta_mut.last_corrupt_err = Some("corrupt part 2".to_string());
        }
        let exhausted_meta = slab.remove(exhausted_id);
        assert_eq!(exhausted_meta.seg_number, 9);
        assert_eq!(
            exhausted_meta.last_corrupt_err.as_deref(),
            Some("corrupt part 2")
        );

        let _ = slab.remove(sibling_b);
        let _ = slab.remove(recycled_for_seg4);
        assert_eq!(slab.len(), 0);
        assert_eq!(slab.slot_capacity(), 3);
    }

    #[test]
    #[should_panic(expected = "valid live dispatch_meta slot")]
    fn segment_dispatch_slab_panics_on_double_remove() {
        let mut slab = SegmentDispatchSlab::new();
        let id = slab.insert(make_test_dispatch_meta(0, 1, None));
        let _ = slab.remove(id);
        let _ = slab.remove(id);
    }

    #[test]
    fn budget_block_reasons_split_and_combine() {
        // When in_flight_segments == 0, only disk_queue can block dispatch.
        assert!(
            BudgetBlockReasons::from_conditions(true, 0, 1, 1000, 1000, 100, 1000, 100).is_empty()
        );
        let disk_only =
            BudgetBlockReasons::from_conditions(false, 0, 1, 1000, 1000, 100, 1000, 100);
        assert!(disk_only.has(BudgetBlockReasons::DISK_QUEUE));
        assert!(!disk_only.has(BudgetBlockReasons::INFLIGHT_LIMIT));
        assert!(!disk_only.has(BudgetBlockReasons::WIRE_BYTES));
        assert!(!disk_only.has(BudgetBlockReasons::DECODE_MEMORY));

        // Individual limits with in_flight_segments > 0.
        let r_inflight =
            BudgetBlockReasons::from_conditions(true, 256, 256, 100, 10, 1000, 100, 1000);
        assert_eq!(r_inflight, BudgetBlockReasons::INFLIGHT_LIMIT);

        let r_wire = BudgetBlockReasons::from_conditions(true, 10, 256, 950, 100, 1000, 100, 1000);
        assert_eq!(r_wire, BudgetBlockReasons::WIRE_BYTES);

        let r_mem = BudgetBlockReasons::from_conditions(true, 10, 256, 100, 10, 1000, 1000, 1000);
        assert_eq!(r_mem, BudgetBlockReasons::DECODE_MEMORY);

        // Combined simultaneous limits.
        let combined =
            BudgetBlockReasons::from_conditions(false, 256, 256, 950, 100, 1000, 1000, 1000);
        assert!(combined.has(BudgetBlockReasons::DISK_QUEUE));
        assert!(combined.has(BudgetBlockReasons::INFLIGHT_LIMIT));
        assert!(combined.has(BudgetBlockReasons::WIRE_BYTES));
        assert!(combined.has(BudgetBlockReasons::DECODE_MEMORY));
    }

    #[test]
    fn download_pipeline_telemetry_tracks_split_blocks_and_inflight_saturation() {
        let limits = DownloadPipelineLimits {
            work_cap: 256,
            result_cap: 208,
            inflight_byte_budget: 64 * 1024 * 1024,
            ready_queue_cap: 128,
        };
        let mut tel = DownloadPipelineTelemetry::new(16, 4, 256, limits);
        let t0 = Instant::now();
        tel.inflight_last_changed_at = Some(t0);

        // 100 ms at 0 segs -> 200 ms at 128 segs -> 100 ms at 256 segs (saturated).
        tel.integrate_inflight_until(t0 + Duration::from_millis(100));
        tel.current_inflight_segs = 128;
        tel.integrate_inflight_until(t0 + Duration::from_millis(300));
        tel.current_inflight_segs = 256;
        tel.flush_inflight(t0 + Duration::from_millis(400));

        // Expected weighted avg = (0*100 + 128*200 + 256*100) / 400 = 128.0
        assert!((tel.avg_inflight_segs() - 128.0).abs() < 0.01);
        // Expected saturation = 100 / 400 = 0.25
        assert!((tel.inflight_saturation_ratio() - 0.25).abs() < 0.001);

        tel.record(TelemetryEvent::BudgetBlocked(
            Duration::from_millis(50),
            BudgetBlockReasons::INFLIGHT_LIMIT,
        ));
        tel.record(TelemetryEvent::BudgetBlocked(
            Duration::from_millis(20),
            BudgetBlockReasons(
                BudgetBlockReasons::DECODE_MEMORY.0 | BudgetBlockReasons::DISK_QUEUE.0,
            ),
        ));
        tel.record(TelemetryEvent::BudgetBlocked(
            Duration::from_millis(15),
            BudgetBlockReasons::WIRE_BYTES,
        ));

        assert_eq!(tel.budget_blocked_us, 85_000);
        assert_eq!(tel.inflight_limit_blocked_us, 50_000);
        assert_eq!(tel.wire_bytes_blocked_us, 15_000);
        assert_eq!(tel.decode_memory_blocked_us, 20_000);
        assert_eq!(tel.disk_queue_blocked_us, 20_000);

        // Verify draining file time-weighted average, peak, extra admissions, and admission block.
        tel.draining_last_changed_at = Some(t0);
        tel.current_draining_files = 0;
        tel.integrate_draining_until(t0 + Duration::from_millis(100));
        tel.current_draining_files = 4;
        tel.draining_files_peak = 4;
        tel.integrate_draining_until(t0 + Duration::from_millis(300));
        tel.current_draining_files = 2;
        tel.flush_draining(t0 + Duration::from_millis(400));
        // Expected weighted avg = (0*100 + 4*200 + 2*100) / 400 = 2.5
        assert!((tel.avg_draining_files() - 2.5).abs() < 0.01);
        assert_eq!(tel.draining_files_peak, 4);

        tel.record(TelemetryEvent::ExtraAdmission { unpack: false });
        tel.record(TelemetryEvent::ExtraAdmission { unpack: false });
        tel.record(TelemetryEvent::FileAdmissionBlocked(Duration::from_millis(
            35,
        )));
        assert_eq!(tel.extra_admissions, 2);
        assert_eq!(tel.file_admission_blocked_us, 35_000);
    }
}
