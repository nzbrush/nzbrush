mod direct_unpack_worker;
mod disk_write_coord;
mod par2_finalize;
mod prepare;
mod stream_loop;
mod summary;

pub(in crate::engine) use direct_unpack_worker::DirectUnpackStats;
use direct_unpack_worker::{
    is_rar_volume_header, probe_rar_volume_on_disk, DirectUnpackDrainOutcome, DirectUnpackDrainPoll,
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
use disk_write_coord::{DiskEventStep, DiskWriteCoordinator, DownstreamBackpressureGuard};

use super::checkpoint::{ActiveFileState, DeferredTentativeFile, DownloadPhaseOutcome};
use super::ingest::sanitize_log_filename;
use super::*;

pub(super) const INFLIGHT_BYTE_BUDGET: usize = 32 * 1024 * 1024; // 32 MiB minimum / single-inflight byte budget
const ARTICLES_MISSING: &str = "Download failed - Not on your server(s)";
const MAX_INFLIGHT_BYTE_BUDGET: usize = 128 * 1024 * 1024; // 128 MiB ceiling

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DownloadPipelineLimits {
    pub(super) work_cap: usize,
    pub(super) result_cap: usize,
    pub(super) inflight_byte_budget: usize,
    pub(super) ready_queue_cap: usize,
}

pub(super) fn compute_download_pipeline_limits(
    effective_max_conns: usize,
    effective_depth: usize,
    max_inflight: usize,
    article_cache_limit_bytes: usize,
) -> DownloadPipelineLimits {
    let pipeline_slots = effective_max_conns.saturating_mul(effective_depth);
    let result_cap = pipeline_slots.clamp(4, 128);
    let work_cap = pipeline_slots.clamp(4, 256);
    let ready_queue_cap = work_cap.saturating_mul(2).clamp(8, 512);
    let inflight_byte_budget = if max_inflight <= 1 {
        INFLIGHT_BYTE_BUDGET
    } else {
        article_cache_limit_bytes.clamp(INFLIGHT_BYTE_BUDGET, MAX_INFLIGHT_BYTE_BUDGET)
    };
    DownloadPipelineLimits {
        work_cap,
        result_cap,
        inflight_byte_budget,
        ready_queue_cap,
    }
}

enum TelemetryEvent {
    Inflight(usize, usize),
    PrimaryArticleReceived(Instant),
    PrimaryRequestFinished(Instant),
    SelectWait(Duration),
    WriteSeg(Duration),
    DiskWriteOp(Duration),
    DbFlush(Duration),
    FileFinalize(Duration),
    BudgetThrottleHit,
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
    effective_max_conns: usize,
    effective_depth: usize,
    work_cap: usize,
    result_cap: usize,
    inflight_byte_budget: usize,
    peak_inflight_segs: usize,
    peak_inflight_bytes: usize,
    last_primary_article_at: Option<Instant>,
    last_primary_request_at: Option<Instant>,
    select_wait_us: u64,
    write_seg_us: u64,
    db_flush_us: u64,
    file_finalize_us: u64,
    disk_write_hist: DiskWriteHistogram,
    budget_throttle_hits: u64,
    work_chan_full_hits: u64,
    decoded_inline_segs: u64,
    decoded_blocking_segs: u64,
}

impl DownloadPipelineTelemetry {
    fn new(
        effective_max_conns: usize,
        effective_depth: usize,
        limits: DownloadPipelineLimits,
    ) -> Self {
        Self {
            effective_max_conns,
            effective_depth,
            work_cap: limits.work_cap,
            result_cap: limits.result_cap,
            inflight_byte_budget: limits.inflight_byte_budget,
            ..Self::default()
        }
    }

    #[inline]
    fn record_us(counter: &mut u64, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        *counter = counter.saturating_add(us);
    }

    #[inline]
    fn record(&mut self, event: TelemetryEvent) {
        match event {
            TelemetryEvent::Inflight(segs, bytes) => {
                if segs > self.peak_inflight_segs {
                    self.peak_inflight_segs = segs;
                }
                if bytes > self.peak_inflight_bytes {
                    self.peak_inflight_bytes = bytes;
                }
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

    fn build_perf_snapshot(
        &self,
        dl_start: Instant,
        dl_done: Instant,
        du_final: &DirectUnpackFinalState,
    ) -> super::pipeline::perf_telemetry::DownloadPerfSnapshot {
        use super::pipeline::perf_telemetry::{duration_to_us, us_to_ms_ceil_nonzero};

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

        super::pipeline::perf_telemetry::DownloadPerfSnapshot {
            last_article_received_ms,
            last_request_finished_ms,
            network_drain_ms,
            network_drain_us,
            local_tail_started_at,
            download_drain_ms,
            disk_write_wait_ms: us_to_ms_ceil_nonzero(disk_write_us),
            disk_write_p95_ms: self.disk_write_hist.p95_ms(),
            db_flush_us: self.db_flush_us,
            direct_unpack_ms: du_final.stats.direct_unpack_ms(),
            direct_unpack_drain_ms,
            direct_unpack_queued_peak_vols: du_final.stats.queued_peak_vols,
            direct_unpack_queued_peak_bytes: du_final.stats.queued_peak_bytes,
            direct_unpack_bytes_per_sec: du_final.stats.bytes_per_sec(),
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
    deferred_tentative: Vec<DeferredTentativeFile>,
    pending_files: VecDeque<(usize, JobFileRecord)>,
    ready_to_send_empty: bool,
    persisted_clean_files: HashMap<usize, CleanRestartFileRecord>,
    persisted_clean_crc_flags: HashMap<usize, (bool, bool)>,
    streaming_par2: StreamingPar2Verifier,
    du_session: DirectUnpackSession,
    stats_dirty_segs: usize,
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
    fn flush_segment_db_batches(
        store: &StateStore,
        nzo_id: &str,
        file_index: usize,
        pending_verified: &mut Vec<(u32, u64, u64, u32)>,
        pending_delta_bytes: &mut u64,
        pending_states: &mut Vec<(u32, SegmentState, u32)>,
        file_meta_dirty: &mut bool,
        last_total_size: Option<u64>,
        last_declared_crc32: Option<u32>,
        has_unverified_part_crc: bool,
        declared_file_crc_conflicted: bool,
    ) -> Result<()> {
        if *file_meta_dirty {
            store.update_job_file_meta(
                nzo_id,
                file_index,
                last_total_size,
                last_declared_crc32,
                false,
            )?;
            if has_unverified_part_crc || declared_file_crc_conflicted {
                store.update_job_file_crc_flags(
                    nzo_id,
                    file_index,
                    has_unverified_part_crc,
                    declared_file_crc_conflicted,
                )?;
            }
            *file_meta_dirty = false;
        }
        if !pending_verified.is_empty() || *pending_delta_bytes > 0 {
            store.mark_segments_verified_batch(
                nzo_id,
                file_index,
                pending_verified,
                *pending_delta_bytes,
            )?;
            pending_verified.clear();
            *pending_delta_bytes = 0;
        }
        if !pending_states.is_empty() {
            store.mark_segments_state_batch(nzo_id, file_index, pending_states)?;
            pending_states.clear();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_download_summary_and_stage(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        dl_start: Instant,
        bytes_downloaded_at_start: u64,
        segments_ok: u64,
        segments_missing: u64,
        segments_total: u64,
        available_par2_slices: usize,
        per_server: &BTreeMap<String, ServerDownloadStats>,
        file_missing_segs: &BTreeMap<usize, (String, u64, u64)>,
        streaming_par2: &StreamingPar2Verifier,
        du_tracker: &DirectUnpackTracker,
        du_was_started: bool,
        du_was_aborted: bool,
        du_abort_reason: Option<&str>,
        du_report: Option<&ExtractReport>,
        failed_reason: Option<&str>,
        preserve_existing_stage_if_present: bool,
        telemetry: &DownloadPipelineTelemetry,
    ) {
        let elapsed = dl_start.elapsed();
        let elapsed_ms = elapsed.as_millis() as u64;
        let elapsed_secs = elapsed.as_secs_f64();
        let bytes_session = job
            .bytes_downloaded
            .saturating_sub(bytes_downloaded_at_start);
        let avg_mb_s = if elapsed_secs > 0.0 && bytes_session > 0 {
            (bytes_session as f64 / (1024.0 * 1024.0)) / elapsed_secs
        } else {
            0.0
        };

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

        let (du_log_summary, du_stage_line) = NzbEngine::format_direct_unpack_summary(
            du_tracker,
            du_was_started,
            du_was_aborted,
            du_abort_reason,
            du_report,
        );
        let per_server_log = NzbEngine::format_per_server_log(per_server);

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
            peak_inflight_bytes = telemetry.peak_inflight_bytes,
            select_wait_ms = telemetry.select_wait_us / 1000,
            write_seg_ms = telemetry.write_seg_us / 1000,
            db_flush_ms = telemetry.db_flush_us / 1000,
            file_finalize_ms = telemetry.file_finalize_us / 1000,
            budget_throttle_hits = telemetry.budget_throttle_hits,
            work_chan_full_hits = telemetry.work_chan_full_hits,
            decoded_inline_segs = telemetry.decoded_inline_segs,
            decoded_blocking_segs = telemetry.decoded_blocking_segs,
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
            NzbEngine::format_bytes_human(job.bytes_downloaded),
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

    fn format_direct_unpack_summary(
        du_tracker: &DirectUnpackTracker,
        du_was_started: bool,
        du_was_aborted: bool,
        du_abort_reason: Option<&str>,
        du_report: Option<&ExtractReport>,
    ) -> (String, Option<String>) {
        if !du_tracker.enabled {
            return ("disabled".to_string(), None);
        }
        if let Some(rep) = du_report {
            let n = rep.extracted_files.len();
            let noun = if n == 1 { "file" } else { "files" };
            return (
                format!("completed(extracted={n})"),
                Some(format!("Direct Unpack: completed ({n} {noun})")),
            );
        }
        if let Some((_, ref fname, ref reason)) = du_tracker.aborted_on {
            return (
                format!("aborted(reason={reason})"),
                Some(format!(
                    "Direct Unpack: aborted on {fname} ({reason}), falling back to post-processing"
                )),
            );
        }
        if du_was_aborted && (du_was_started || du_tracker.total_vols > 0) {
            let reason = du_abort_reason.unwrap_or("unknown");
            return (
                format!("aborted(reason={reason})"),
                Some(format!(
                    "Direct Unpack: aborted ({reason}), falling back to post-processing"
                )),
            );
        }
        if du_was_started {
            return (
            "aborted(reason=incomplete archive volumes)".to_string(),
            Some(
                "Direct Unpack: aborted (incomplete archive volumes), falling back to post-processing"
                    .to_string(),
            ),
        );
        }
        ("not_applicable".to_string(), None)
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

pub(in crate::engine) struct DirectUnpackTracker {
    enabled: bool,
    total_vols: usize,
    logged_started: bool,
    logged_aborted: bool,
    aborted_on: Option<(usize, String, String)>,
}

impl DirectUnpackTracker {
    pub(in crate::engine) fn new(enabled: bool, total_vols: usize) -> Self {
        Self {
            enabled,
            total_vols,
            logged_started: false,
            logged_aborted: false,
            aborted_on: None,
        }
    }

    fn mark_resumed_from_pause(&mut self, nzo_id: &str, first_vol: &str) {
        tracing::debug!(
            component = "download",
            nzo_id = %nzo_id,
            first_vol = %sanitize_log_filename(first_vol),
            total_vols = self.total_vols,
            resumed_from_pause = true,
            "Direct Unpack started (resumed from paused session)"
        );
        self.logged_started = true;
    }

    fn observe(
        &mut self,
        nzo_id: &str,
        direct_unpacker: &Option<DirectUnpacker>,
        trigger_filename: &str,
    ) {
        let Some(du) = direct_unpacker.as_ref() else {
            return;
        };
        let safe_trigger = sanitize_log_filename(trigger_filename);
        if !self.logged_started && du.is_started() {
            self.logged_started = true;
            tracing::debug!(
                component = "download",
                nzo_id = %nzo_id,
                first_vol = %safe_trigger,
                total_vols = self.total_vols,
                resumed_from_pause = false,
                "Direct Unpack started"
            );
        }
        if !self.logged_aborted && du.is_aborted() {
            self.logged_aborted = true;
            let reason = du.abort_reason().unwrap_or("unknown").to_string();
            let relevant = self.logged_started
                || self.total_vols > 0
                || reason.contains("Direct Unpack")
                || reason.contains("RAR")
                || reason.contains("password")
                || reason.contains("encrypted");
            if relevant {
                let vol_index = du.consumed_volume_count();
                let safe_reason = sanitize_log_filename(&reason);
                self.aborted_on = Some((vol_index, safe_trigger.clone(), safe_reason.clone()));
                tracing::warn!(
                    component = "download",
                    nzo_id = %nzo_id,
                    vol_index,
                    filename = %safe_trigger,
                    reason = %safe_reason,
                    "Direct Unpack aborted mid-download; falling back to post-processing unpack"
                );
            }
        }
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
}

#[derive(Debug, Default)]
struct SegmentDispatchSlab {
    slots: Vec<Option<SegmentDispatchMeta>>,
    free_ids: Vec<usize>,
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
        self.free_ids.push(id);
        meta
    }

    #[cfg_attr(not(test), allow(dead_code))]
    #[inline]
    fn len(&self) -> usize {
        self.live_len
    }

    #[cfg_attr(not(test), allow(dead_code))]
    #[inline]
    fn slot_capacity(&self) -> usize {
        self.slots.len()
    }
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

    fn make_test_dispatch_meta(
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
}
