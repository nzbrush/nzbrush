use super::super::checkpoint::DownloadPerfSnapshot;
use super::super::*;
use crate::postproc::PostProcPerfSnapshot;
use nzbrush_core::state::{JobPerfTelemetry, StageTimings};

/// Warm capacity (16 MiB) retained in the global article buffer pool between queued jobs so
/// consecutive downloads reuse 1 MiB buffers without holding the full 64 MiB peak once idle.
const INTER_JOB_WARM_BUF_POOL_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn build_job_perf_telemetry(
    dl_perf: Option<&DownloadPerfSnapshot>,
    pp_perf: &PostProcPerfSnapshot,
    supplemental_par2_download_us: u64,
    pp_start: Instant,
    extra_db_commit_us: u64,
    is_completed: bool,
) -> JobPerfTelemetry {
    let completed_at = Instant::now();
    let pp_total_us = duration_to_us(completed_at.saturating_duration_since(pp_start));
    let postproc_total_ms = us_to_ms_ceil_nonzero(pp_total_us);
    let supplemental_par2_download_ms = us_to_ms_ceil_nonzero(supplemental_par2_download_us);
    let total_db_us = dl_perf
        .map_or(0, |d| d.db_flush_us)
        .saturating_add(pp_perf.db_commit_us)
        .saturating_add(extra_db_commit_us);

    let network_drain_us = dl_perf.map_or(0, |d| d.network_drain_us);
    let (time_to_complete_ms, time_to_complete_wall_ms) = if is_completed {
        let tail_start = dl_perf.map_or(pp_start, |d| d.local_tail_started_at);
        let wall_us = duration_to_us(completed_at.saturating_duration_since(tail_start));
        let local_us = wall_us
            .saturating_sub(supplemental_par2_download_us)
            .saturating_sub(network_drain_us);
        (
            Some(us_to_ms_ceil_nonzero(local_us)),
            Some(us_to_ms_ceil_nonzero(wall_us)),
        )
    } else {
        (None, None)
    };

    JobPerfTelemetry {
        timeline: dl_perf.map(|d| d.timeline.clone()).unwrap_or_default(),
        tail: dl_perf.map(|d| d.tail),
        last_article_received_ms: dl_perf.and_then(|d| d.last_article_received_ms),
        last_request_finished_ms: dl_perf.and_then(|d| d.last_request_finished_ms),
        network_drain_ms: dl_perf.map_or(0, |d| d.network_drain_ms),
        download_drain_ms: dl_perf.map_or(0, |d| d.download_drain_ms),
        supplemental_par2_download_ms,
        disk_write_wait_ms: dl_perf.map_or(0, |d| d.disk_write_wait_ms),
        disk_write_p95_ms: dl_perf.map_or(0, |d| d.disk_write_p95_ms),
        db_commit_ms: us_to_ms_ceil_nonzero(total_db_us),
        direct_unpack_ms: dl_perf.map_or(0, |d| d.direct_unpack_ms),
        direct_unpack_drain_ms: dl_perf.map_or(0, |d| d.direct_unpack_drain_ms),
        direct_unpack_queued_peak_vols: dl_perf.map_or(0, |d| d.direct_unpack_queued_peak_vols),
        direct_unpack_queued_peak_bytes: dl_perf.map_or(0, |d| d.direct_unpack_queued_peak_bytes),
        direct_unpack_bytes_per_sec: dl_perf.map_or(0, |d| d.direct_unpack_bytes_per_sec),
        par2_verify_ms: pp_perf.par2_verify_ms,
        par2_reread_bytes: pp_perf.par2_reread_bytes,
        par2_repair_ms: pp_perf.par2_repair_ms,
        unpack_ms: pp_perf.unpack_ms,
        publish_ms: pp_perf.publish_ms,
        script_ms: pp_perf.script_ms,
        publish_method: pp_perf.publish_method.clone(),
        postproc_total_ms,
        time_to_complete_ms,
        time_to_complete_wall_ms,
    }
}

pub(super) fn build_stage_timings(
    download_time: u64,
    pp_perf: &PostProcPerfSnapshot,
) -> StageTimings {
    let verify_ms = pp_perf
        .par2_verify_ms
        .saturating_add(pp_perf.sfv_rar_verify_ms)
        .saturating_add(pp_perf.completeness_ms);
    StageTimings {
        download_secs: download_time,
        verify_secs: verify_ms / 1000,
        repair_secs: pp_perf.par2_repair_ms / 1000,
        unpack_secs: pp_perf.unpack_ms / 1000,
        move_secs: pp_perf.publish_ms / 1000,
        script_secs: pp_perf.script_ms / 1000,
    }
}

pub(super) fn log_postproc_completed(
    job: &JobRecord,
    final_dir: &Path,
    download_time: u64,
    pp_time: u64,
    perf: &JobPerfTelemetry,
) {
    tracing::info!(
        component = "pipeline",
        nzo_id = %job.nzo_id,
        outcome = "Completed",
        name = %job.name,
        category = %job.category,
        storage = %final_dir.display(),
        download_secs = download_time,
        postproc_secs = pp_time,
        last_article_received_ms = perf.last_article_received_ms.unwrap_or(0),
        last_request_finished_ms = perf.last_request_finished_ms.unwrap_or(0),
        network_drain_ms = perf.network_drain_ms,
        download_drain_ms = perf.download_drain_ms,
        time_to_complete_ms = perf.time_to_complete_ms.unwrap_or(0),
        time_to_complete_wall_ms = perf.time_to_complete_wall_ms.unwrap_or(0),
        postproc_total_ms = perf.postproc_total_ms,
        direct_unpack_ms = perf.direct_unpack_ms,
        direct_unpack_drain_ms = perf.direct_unpack_drain_ms,
        par2_verify_ms = perf.par2_verify_ms,
        par2_reread_bytes = perf.par2_reread_bytes,
        par2_repair_ms = perf.par2_repair_ms,
        supplemental_par2_download_ms = perf.supplemental_par2_download_ms,
        unpack_ms = perf.unpack_ms,
        publish_ms = perf.publish_ms,
        publish_method = perf.publish_method.as_deref().unwrap_or("none"),
        "Post-processing completed"
    );
}

impl NzbEngine {
    /// Ensure no working directory or target-FS staging directory lingers if `delete_job(..., true)`
    /// raced with an active download or background `DirectUnpacker` OS thread.
    pub(super) fn cleanup_cancelled_download_dir(&self, cfg: &Config, job: &JobRecord) {
        if !self.cancelled_del_files_jobs.lock().remove(&job.nzo_id) {
            return;
        }
        let work_dir = &job.work_dir;
        let deletable_roots = deletable_roots_for_config(cfg);
        let canon_admin = canonical_or_normalized(&cfg.admin_dir);
        let canon_work = canonical_or_normalized(work_dir);
        let is_protected =
            is_protected_root_dir(&canon_work, cfg) || canon_work.starts_with(&canon_admin);
        if !is_protected
            && work_dir.exists()
            && !self.is_dir_shared_with_other_records(&canon_work, &job.nzo_id)
            && assert_within_allowed_roots(work_dir, &deletable_roots).is_ok()
        {
            let _ = std::fs::remove_dir_all(work_dir);
        }
        let _ = self.sweep_target_fs_staging_for_job(cfg, &job.nzo_id);
    }

    /// Run inter-job SQLite passive WAL compaction and article buffer pool trimming once a worker
    /// releases its job claim and no live NNTP streams are active.
    pub(super) fn run_post_job_housekeeping(&self) {
        if !self.active_streams.lock().is_empty() {
            return;
        }
        if self.is_shutdown_requested() {
            nzbrush_core::storage::trim_article_buf_pool(0);
            return;
        }
        let _ = self.store.passive_wal_checkpoint();
        let has_runnable_work = !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
            || self.select_next_downloadable_job().ok().flatten().is_some()
            || self
                .select_next_postproc_job(false)
                .ok()
                .flatten()
                .is_some();
        let retain_bytes = if has_runnable_work {
            INTER_JOB_WARM_BUF_POOL_BYTES
        } else {
            0
        };
        nzbrush_core::storage::trim_article_buf_pool(retain_bytes);
    }
}

#[cfg(test)]
mod control_housekeeping_tests {
    use super::*;

    const SAMPLE_NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester@example.com" date="1700000000" subject="&quot;payload.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="512" number="1">seg-hk@example.com</segment></segments>
  </file>
</nzb>"#;

    #[test]
    fn post_job_housekeeping_trims_to_16_mib_between_jobs_and_zero_when_idle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::with_base_dir(dir.path());
        let engine = NzbEngine::new(cfg).expect("engine");

        let seed_24_mib = || {
            let bufs: Vec<Vec<u8>> = (0..24).map(|_| Vec::with_capacity(1024 * 1024)).collect();
            nzbrush_core::storage::release_article_bufs(bufs);
        };

        // 1. With a runnable queued job, housekeeping retains up to 16 MiB of warm buffers.
        let nzb = parse_nzb(SAMPLE_NZB.as_bytes(), false)
            .expect("parse nzb")
            .document;
        let job = JobRecord {
            nzo_id: "hk_job".into(),
            name: "hk".into(),
            source: JobSource {
                kind: "upload".into(),
                origin: "hk.nzb".into(),
                original_filename: None,
            },
            category: String::new(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::default(),
            script: String::new(),
            password: None,
            status: JobStatus::Queued,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: "hk-hash".into(),
            failure_url: None,
            work_dir: dir.path().join("incomplete").join("hk_job"),
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 512,
            bytes_downloaded: 0,
            post_date: Some(1_700_000_000),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        engine.store.insert_job(&job, &nzb).expect("insert job");

        seed_24_mib();
        assert!(nzbrush_core::storage::article_buf_pool_stats().retained_bytes >= 20 * 1024 * 1024);

        // Active stream suppresses mid-stream trimming.
        engine.active_streams.lock().push(ActiveStreamEntry {
            id: 99,
            nzo_id: "hk_job".into(),
            category_lower: String::new(),
            is_force: false,
            control: StreamControl::new(),
        });
        engine.run_post_job_housekeeping();
        assert!(nzbrush_core::storage::article_buf_pool_stats().retained_bytes >= 20 * 1024 * 1024);
        engine.active_streams.lock().clear();

        // Once stream finishes with queued work still runnable, trims down to 16 MiB warm budget.
        engine.run_post_job_housekeeping();
        let between_retained = nzbrush_core::storage::article_buf_pool_stats().retained_bytes;
        assert!(
            (15 * 1024 * 1024..=INTER_JOB_WARM_BUF_POOL_BYTES).contains(&between_retained),
            "expected ~16 MiB warm pool between jobs, got {between_retained}"
        );

        // 2. Once no runnable jobs remain (engine transitioning to idle), trims retained pool to 0.
        engine.store.delete_job("hk_job").expect("delete job");
        engine.run_post_job_housekeeping();
        assert_eq!(
            nzbrush_core::storage::article_buf_pool_stats().retained_bytes,
            0
        );
    }

    #[test]
    fn build_stage_timings_maps_postproc_perf_milliseconds_to_seconds() {
        let pp = PostProcPerfSnapshot {
            par2_verify_ms: 1_500,
            sfv_rar_verify_ms: 400,
            completeness_ms: 200,
            par2_repair_ms: 3_100,
            unpack_ms: 4_900,
            publish_ms: 1_250,
            script_ms: 2_000,
            ..Default::default()
        };
        let timings = build_stage_timings(12, &pp);
        assert_eq!(
            timings,
            StageTimings {
                download_secs: 12,
                verify_secs: 2,
                repair_secs: 3,
                unpack_secs: 4,
                move_secs: 1,
                script_secs: 2,
            }
        );
    }
}
