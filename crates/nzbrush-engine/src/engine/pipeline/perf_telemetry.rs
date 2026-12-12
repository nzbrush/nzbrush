use super::super::*;
use crate::postproc::PostProcPerfSnapshot;
use nzbrush_core::state::JobPerfTelemetry;

#[inline]
pub(in crate::engine) fn duration_to_us(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1)
    }
}

#[inline]
pub(in crate::engine) fn us_to_ms_ceil_nonzero(us: u64) -> u64 {
    if us == 0 {
        0
    } else {
        (us / 1000).max(1)
    }
}

/// Millisecond performance snapshot captured during the download phase (including DirectUnpack).
#[derive(Debug, Clone)]
pub(in crate::engine) struct DownloadPerfSnapshot {
    pub(in crate::engine) last_article_received_ms: Option<u64>,
    pub(in crate::engine) last_request_finished_ms: Option<u64>,
    pub(in crate::engine) network_drain_ms: u64,
    pub(in crate::engine) network_drain_us: u64,
    pub(in crate::engine) local_tail_started_at: Instant,
    pub(in crate::engine) download_drain_ms: u64,
    pub(in crate::engine) disk_write_wait_ms: u64,
    pub(in crate::engine) disk_write_p95_ms: u64,
    pub(in crate::engine) db_flush_us: u64,
    pub(in crate::engine) direct_unpack_ms: u64,
    pub(in crate::engine) direct_unpack_drain_ms: u64,
    pub(in crate::engine) direct_unpack_queued_peak_vols: usize,
    pub(in crate::engine) direct_unpack_queued_peak_bytes: u64,
    pub(in crate::engine) direct_unpack_bytes_per_sec: u64,
}

pub(in crate::engine) fn build_job_perf_telemetry(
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
}
