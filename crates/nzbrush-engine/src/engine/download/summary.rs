use super::super::checkpoint::{
    file_has_par2_recovery_slices_intact, ActiveFileState, DeferredTentativeFile,
    DirectUnpackStats, DownloadPhaseOutcome,
};
use super::super::*;
use super::{
    DirectUnpackDrainOutcome, DirectUnpackDrainPoll, DirectUnpackSession, DirectUnpackVolume,
    DiskFileOp, DownloadTeardownState, TelemetryEvent,
};

fn close_all_assemblers(
    active_files: &mut HashMap<usize, ActiveFileState>,
    deferred_tentative: &mut [DeferredTentativeFile],
) {
    for af in active_files.values_mut() {
        af.assembler.close_open_file();
    }
    for df in deferred_tentative {
        df.assembler.close_open_file();
    }
}

impl NzbEngine {
    #[allow(clippy::too_many_arguments)]
    fn save_paused_download_parts(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: StreamingPar2Verifier,
        mut direct_unpacker: Option<DirectUnpacker>,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        du_stats: DirectUnpackStats,
        check_user_pause: bool,
    ) -> Result<()> {
        self.save_clean_resume_state(
            &job.nzo_id,
            active_files,
            deferred_tentative,
            streaming_par2,
            cfg.direct_write,
            cfg.article_cache_limit_bytes,
        );
        self.save_paused_direct_unpack(
            &job.nzo_id,
            &mut direct_unpacker,
            next_du_order,
            completed_for_du,
            cfg.flat_unpack,
            du_stats,
        );
        if check_user_pause && self.paused_jobs.lock().contains(&job.nzo_id) {
            job.paused = true;
            job.status = JobStatus::Paused;
        }
        self.store.update_job_progress(job)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn save_paused_download_session(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: StreamingPar2Verifier,
        mut du_session: DirectUnpackSession,
        check_user_pause: bool,
    ) -> Result<()> {
        let (direct_unpacker, next_du_order, completed_for_du, du_stats) =
            du_session.pause_and_into_parts().await;
        self.save_paused_download_parts(
            job,
            cfg,
            active_files,
            deferred_tentative,
            streaming_par2,
            direct_unpacker,
            next_du_order,
            completed_for_du,
            du_stats,
            check_user_pause,
        )
    }

    pub(super) async fn complete_download_phase(
        &self,
        job: &mut JobRecord,
        state: DownloadTeardownState,
    ) -> Result<DownloadPhaseOutcome> {
        let DownloadTeardownState {
            cfg,
            dl_start,
            bytes_downloaded_at_start,
            available_par2_slices_est,
            cooldown_warnings_at_start,
            summary,
            control,
            mut active_files,
            mut pending_finalizations,
            mut deferred_tentative,
            pending_files,
            ready_to_send_empty,
            mut persisted_clean_files,
            mut persisted_clean_crc_flags,
            mut streaming_par2,
            mut du_session,
            mut stats_dirty_segs,
            mut last_flushed_warnings_len,
            mut missing_data_segments,
            total_bytes_tried,
            segments_ok,
            mut segments_missing,
            segments_total,
            per_server,
            mut file_missing_segs,
            file_total_segs,
            mut early_outcome,
            transport_failure,
            deferred_job_only_fallback,
            can_repair,
            can_recover_dedup,
            mut has_confirmed_recovery,
            mut uninspected_recovery_candidates,
            dedup_groups,
            dedup_sibling_indices,
            ignorable_aux_indices,
            mut telemetry,
            mut disk_coord,
            mut db_writer,
        } = state;
        if !summary.quota_alerts.is_empty() {
            let msg = format!(
                "Provider quota exceeded: {}",
                summary.quota_alerts.join(", ")
            );
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::QuotaReached,
                    "Provider Quota Exceeded",
                    &msg,
                    Some(&job.category),
                    Some(&job.nzo_id),
                )
                .await;
        }

        // Coordinate DiskWriter teardown before touching SQLite or clean-resume disk signatures:
        // - On Cancel: abort unstarted queued batches immediately and await handle closure.
        // - On DiskFull / I/O Error: abort subsequent queued batches, roll back unwritten RAM
        //   bytes from `job.bytes_downloaded`, and commit only prior `BatchFlushed` segments.
        // - On Pause / Shutdown / Provider backoff / Auth / Quota / Transport exit: drain all
        //   remaining `FileAssembler` cached bytes through `DiskWriter` and await handle closure
        //   so zero downloaded segments are lost and SQLite Verified rows match on-disk bytes 1:1.
        let is_cancelled = matches!(early_outcome, Some(DownloadPhaseOutcome::Cancelled))
            || self.is_job_cancelled(&job.nzo_id);
        let mut disk_abort_active = matches!(
            early_outcome,
            Some(
                DownloadPhaseOutcome::PausedByDiskFull(_)
                    | DownloadPhaseOutcome::InterruptedForRecovery(_)
            )
        );
        let has_unfinished_work_now = !summary.cancelled_items.is_empty()
            || !pending_files.is_empty()
            || !active_files.is_empty()
            || !ready_to_send_empty;
        let will_exit_before_finalize = early_outcome.is_some()
            || summary.required_failure.is_some()
            || summary.temporary_unavailable.is_some()
            || deferred_job_only_fallback.is_some()
            || summary.auth_failure.is_some()
            || self.is_shutdown_requested()
            || !summary.cancelled_items.is_empty()
            || ((control.is_stop_sending() || self.should_pause_download(job))
                && has_unfinished_work_now);

        if is_cancelled {
            let _ = disk_coord
                .shutdown(
                    true,
                    &mut active_files,
                    &mut deferred_tentative,
                    &mut telemetry,
                )
                .await;
            for pf in pending_finalizations.values_mut() {
                pf.af.assembler.close_open_file();
            }
            pending_finalizations.clear();
            for af in active_files.values_mut() {
                job.bytes_downloaded = job
                    .bytes_downloaded
                    .saturating_sub(af.accepted_unflushed_bytes);
                af.accepted_unflushed_bytes = 0;
            }
            close_all_assemblers(&mut active_files, &mut deferred_tentative);
            db_writer.abort_and_shutdown(&mut telemetry).await;
        } else if disk_abort_active {
            let _ = disk_coord
                .shutdown(
                    true,
                    &mut active_files,
                    &mut deferred_tentative,
                    &mut telemetry,
                )
                .await;
            for (op_id, _fidx, disk_outcome) in disk_coord.take_completed_finalizations() {
                if disk_outcome.is_ok() {
                    if let Some(pending) = pending_finalizations.remove(&op_id) {
                        let _ = NzbEngine::complete_pending_async_finalization(
                            job,
                            &cfg,
                            pending,
                            disk_outcome,
                            &mut active_files,
                            &mut persisted_clean_files,
                            &mut persisted_clean_crc_flags,
                            &mut deferred_tentative,
                            &mut streaming_par2,
                            &mut du_session,
                            &mut disk_coord,
                            &mut db_writer,
                            &mut telemetry,
                            &mut missing_data_segments,
                            &self.limiter.metrics,
                            &mut has_confirmed_recovery,
                            &uninspected_recovery_candidates,
                            &mut segments_missing,
                            &mut file_missing_segs,
                            &file_total_segs,
                        )
                        .await;
                    }
                }
            }
            for (_, mut pf) in pending_finalizations.drain() {
                let _ = db_writer
                    .enqueue_single_file(&mut pf.af, false, &mut telemetry)
                    .await;
                pf.af.assembler.close_open_file();
            }
        } else if will_exit_before_finalize {
            if let Some(drain_err) = disk_coord
                .shutdown(
                    false,
                    &mut active_files,
                    &mut deferred_tentative,
                    &mut telemetry,
                )
                .await
            {
                disk_abort_active = true;
                if !matches!(
                    early_outcome,
                    Some(
                        DownloadPhaseOutcome::PausedByDiskFull(_)
                            | DownloadPhaseOutcome::InterruptedForRecovery(_)
                    )
                ) {
                    early_outcome = Some(drain_err);
                }
            }
            for (op_id, _fidx, disk_outcome) in disk_coord.take_completed_finalizations() {
                if let Some(pending) = pending_finalizations.remove(&op_id) {
                    if let Some(fail_out) = NzbEngine::complete_pending_async_finalization(
                        job,
                        &cfg,
                        pending,
                        disk_outcome,
                        &mut active_files,
                        &mut persisted_clean_files,
                        &mut persisted_clean_crc_flags,
                        &mut deferred_tentative,
                        &mut streaming_par2,
                        &mut du_session,
                        &mut disk_coord,
                        &mut db_writer,
                        &mut telemetry,
                        &mut missing_data_segments,
                        &self.limiter.metrics,
                        &mut has_confirmed_recovery,
                        &uninspected_recovery_candidates,
                        &mut segments_missing,
                        &mut file_missing_segs,
                        &file_total_segs,
                    )
                    .await?
                    {
                        if early_outcome.is_none() {
                            early_outcome = Some(fail_out);
                        }
                    }
                }
            }
            for (_, mut pf) in pending_finalizations.drain() {
                if disk_abort_active {
                    let _ = db_writer
                        .enqueue_single_file(&mut pf.af, false, &mut telemetry)
                        .await;
                    pf.af.assembler.close_open_file();
                } else {
                    pf.af.awaiting_finalize_op = None;
                    active_files.insert(pf.af.file.file_index, pf.af);
                }
            }
        } else {
            if !pending_finalizations.is_empty() {
                if let Some(fail_out) = NzbEngine::drain_pending_finalizations(
                    job,
                    &cfg,
                    &mut active_files,
                    &mut pending_finalizations,
                    &mut persisted_clean_files,
                    &mut persisted_clean_crc_flags,
                    &mut deferred_tentative,
                    &mut streaming_par2,
                    &mut du_session,
                    &mut disk_coord,
                    &mut db_writer,
                    &mut telemetry,
                    &mut missing_data_segments,
                    &self.limiter.metrics,
                    &mut has_confirmed_recovery,
                    &uninspected_recovery_candidates,
                    &mut segments_missing,
                    &mut file_missing_segs,
                    &file_total_segs,
                )
                .await?
                {
                    early_outcome = Some(fail_out);
                }
            }
            let _ = disk_coord
                .run_file_op(
                    DiskFileOp::DrainDeferred,
                    None,
                    Some(&mut active_files),
                    &mut telemetry,
                )
                .await;
        }

        if !is_cancelled {
            if disk_abort_active {
                for af in active_files.values_mut() {
                    if af.accepted_unflushed_bytes > 0 || af.assembler.cached_bytes() > 0 {
                        job.bytes_downloaded = job
                            .bytes_downloaded
                            .saturating_sub(af.accepted_unflushed_bytes);
                        af.accepted_unflushed_bytes = 0;
                        streaming_par2.clear_file_state(&af.file.filename);
                        af.assembler.close_open_file();
                    }
                }
            }
            let extra_unflushed: u64 = pending_finalizations
                .values()
                .map(|pf| pf.af.accepted_unflushed_bytes)
                .sum();
            db_writer
                .flush_dirty_active_files(
                    job,
                    &mut active_files,
                    extra_unflushed,
                    &self.pool,
                    &mut stats_dirty_segs,
                    1,
                    false,
                    &mut last_flushed_warnings_len,
                    &mut telemetry,
                )
                .await?;
        }

        if missing_data_segments > 0 {
            self.record_provider_warnings_for_job(job, &cooldown_warnings_at_start);
        }

        // Preserve an exhausted transport error when assembly only knows
        // that data is missing. Never replace a more specific integrity error.
        let explain_missing = |mut outcome: DownloadPhaseOutcome| {
            if let (DownloadPhaseOutcome::Failed(reason), Some(cause)) =
                (&mut outcome, &transport_failure)
            {
                if reason == super::ARTICLES_MISSING {
                    reason.clone_from(cause);
                }
            }
            outcome
        };
        let remaining_segs = segments_total
            .saturating_sub(segments_ok)
            .saturating_sub(segments_missing);
        let mut unfinished_stream_logged = false;
        let exit_outcome = if let Some(early) = early_outcome {
            Some(explain_missing(early))
        } else if let Some(req_fail) = summary.required_failure {
            Some(DownloadPhaseOutcome::PausedByRequiredServer(req_fail))
        } else if let Some(temp_unavail) = summary.temporary_unavailable.or_else(|| {
            deferred_job_only_fallback.map(|(srv, reason, success_epoch_at_failure)| {
                let (retry_after_secs, manual_resume_required, wave_id) =
                    self.pool.next_escalated_pause_for_server_name(&srv);
                let scope = self.pool.wait_scope_for_server_name(&srv);
                TemporaryProviderUnavailable {
                    server_name: srv,
                    reason,
                    retry_after_secs,
                    manual_resume_required,
                    scope,
                    wave_id,
                    from_active_backoff: false,
                    success_epoch_at_failure,
                    single_retry_only: false,
                }
            })
        }) {
            Some(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                temp_unavail,
            ))
        } else if let Some(auth_fail) = summary.auth_failure {
            Some(DownloadPhaseOutcome::PausedByProviderAuth(auth_fail))
        } else if self.is_job_cancelled(&job.nzo_id) {
            Some(DownloadPhaseOutcome::Cancelled)
        } else if self.is_shutdown_requested() {
            Some(DownloadPhaseOutcome::PausedByShutdown)
        } else if (control.is_stop_sending() || self.should_pause_download(job))
            && has_unfinished_work_now
        {
            Some(DownloadPhaseOutcome::PausedByUser)
        } else if !summary.cancelled_items.is_empty() {
            // If all active providers died on terminal NNTP transport errors (with no required-server,
            // temporary-backoff, auth, cancel, shutdown, or user pause), report the terminal transport
            // failure directly rather than masking it behind 8 rounds of fake `'NNTP pool'` retries.
            if let Some(fail_reason) = transport_failure.clone() {
                Some(DownloadPhaseOutcome::Failed(fail_reason))
            } else {
                // Defensive safeguard: if the stream returned unfinished segments without an explicit
                // pause, stop, or provider failure, preserve verified progress and schedule a bounded
                // per-job retry rather than falsely finalizing pending segments as missing.
                let msg = format!(
                    "Download stream left {} segment(s) unfinished; retrying",
                    summary.cancelled_items.len()
                );
                tracing::warn!(
                    component = "download",
                    nzo_id = %job.nzo_id,
                    outcome = "paused_by_unfinished_stream",
                    server = "NNTP pool",
                    reason = %msg,
                    completed_segs = segments_ok,
                    remaining_segs = summary.cancelled_items.len(),
                    "Download stream ended with unfinished segments; scheduling retry"
                );
                if !job.warnings.iter().any(|w| w == &msg) {
                    job.warnings.push(msg.clone());
                }
                unfinished_stream_logged = true;
                Some(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                    TemporaryProviderUnavailable {
                        server_name: "NNTP pool".to_string(),
                        reason: msg,
                        retry_after_secs: 1,
                        manual_resume_required: false,
                        scope: ProviderWaitScope::JobOnly,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure: 0,
                        single_retry_only: false,
                    },
                ))
            }
        } else {
            None
        };

        if let Some(outcome) = exit_outcome {
            if !is_cancelled {
                db_writer.barrier_and_shutdown(&mut telemetry).await?;
            }
            match &outcome {
                DownloadPhaseOutcome::PausedByRequiredServer(rf) => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "paused_by_required_server",
                        server = %rf.server_name,
                        reason = %rf.reason,
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download paused due to required server failure"
                    );
                    self.save_paused_download_session(
                        job,
                        &cfg,
                        &mut active_files,
                        &mut deferred_tentative,
                        streaming_par2,
                        du_session,
                        false,
                    )
                    .await?;
                }
                DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu) => {
                    if !unfinished_stream_logged {
                        tracing::warn!(
                            component = "download",
                            nzo_id = %job.nzo_id,
                            outcome = "paused_by_temporary_provider_limit",
                            server = %tu.server_name,
                            scope = ?tu.scope,
                            retry_after_secs = tu.retry_after_secs,
                            manual_resume_required = tu.manual_resume_required,
                            reason = %tu.reason,
                            completed_segs = segments_ok,
                            remaining_segs,
                            "Download paused/deferred due to temporary provider limit"
                        );
                    }
                    self.save_paused_download_session(
                        job,
                        &cfg,
                        &mut active_files,
                        &mut deferred_tentative,
                        streaming_par2,
                        du_session,
                        false,
                    )
                    .await?;
                }
                DownloadPhaseOutcome::PausedByProviderAuth(af) => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "paused_by_provider_auth",
                        server = %af.server_name,
                        reason = %af.reason,
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download paused due to provider authentication failure"
                    );
                    self.save_paused_download_session(
                        job,
                        &cfg,
                        &mut active_files,
                        &mut deferred_tentative,
                        streaming_par2,
                        du_session,
                        false,
                    )
                    .await?;
                }
                DownloadPhaseOutcome::PausedByQuota(reason) => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "paused_by_quota",
                        server = "global",
                        reason = %reason,
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download paused due to global quota limit"
                    );
                    self.save_paused_download_session(
                        job,
                        &cfg,
                        &mut active_files,
                        &mut deferred_tentative,
                        streaming_par2,
                        du_session,
                        false,
                    )
                    .await?;
                }
                DownloadPhaseOutcome::PausedByUser => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "paused_by_user",
                        server = "none",
                        reason = "paused by user/queue/category",
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download paused"
                    );
                    self.save_paused_download_session(
                        job,
                        &cfg,
                        &mut active_files,
                        &mut deferred_tentative,
                        streaming_par2,
                        du_session,
                        true,
                    )
                    .await?;
                }
                DownloadPhaseOutcome::PausedByShutdown => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "paused_by_shutdown",
                        server = "none",
                        reason = "shutdown requested",
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download paused due to shutdown"
                    );
                    let _ = du_session.abort_and_shutdown().await;
                    self.persist_clean_restart_checkpoint(
                        job,
                        &cfg,
                        &mut active_files,
                        &mut deferred_tentative,
                        persisted_clean_files,
                        persisted_clean_crc_flags,
                        &mut streaming_par2,
                    );
                    self.store.update_job_progress(job)?;
                }
                DownloadPhaseOutcome::Cancelled => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "cancelled",
                        server = "none",
                        reason = "job cancelled",
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download cancelled"
                    );
                    let _ = du_session.abort_and_shutdown().await;
                    close_all_assemblers(&mut active_files, &mut deferred_tentative);
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                }
                DownloadPhaseOutcome::PausedByDiskFull(msg) => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "paused_by_disk_full",
                        server = "local_disk",
                        reason = %msg,
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download paused due to disk full"
                    );
                    let _ = du_session.abort_and_shutdown().await;
                    close_all_assemblers(&mut active_files, &mut deferred_tentative);
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.store.update_job_progress(job)?;
                }
                DownloadPhaseOutcome::InterruptedForRecovery(msg) => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "interrupted_for_recovery",
                        server = "local_disk",
                        reason = %msg,
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download interrupted for storage recovery"
                    );
                    let _ = du_session.abort_and_shutdown().await;
                    close_all_assemblers(&mut active_files, &mut deferred_tentative);
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.store.update_job_progress(job)?;
                }
                DownloadPhaseOutcome::Failed(reason) => {
                    close_all_assemblers(&mut active_files, &mut deferred_tentative);
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    let du_final = du_session.abort_and_shutdown().await;
                    self.finalize_download_summary_and_stage(
                        job,
                        &cfg,
                        dl_start,
                        bytes_downloaded_at_start,
                        segments_ok,
                        segments_missing,
                        segments_total,
                        available_par2_slices_est,
                        &per_server,
                        &file_missing_segs,
                        &streaming_par2,
                        &du_final,
                        false,
                        Some(reason.as_str()),
                        false,
                        &telemetry,
                    );
                    self.store.update_job_progress(job)?;
                }
                DownloadPhaseOutcome::ReadyForPostProc { .. } => {
                    self.store.update_job_progress(job)?;
                }
            }
            return Ok(outcome);
        }

        // Finalize any leftover active files (defensive fallback if all segments finished)
        let remaining_keys: Vec<usize> = active_files.keys().copied().collect();
        for (idx, file_idx) in remaining_keys.iter().copied().enumerate() {
            if let Some(af) = active_files.remove(&file_idx) {
                let has_more_files = idx + 1 < remaining_keys.len();
                let af_idx = af.file.file_index;
                let af_name = af.file.filename.clone();
                let af_is_par2 = af.file.is_par2;
                let af_verified = af.verified_segment_count;
                let af_size = af.assembler.total_size().or(af.last_total_size);
                let af_crc = af
                    .assembler
                    .declared_file_crc32()
                    .or(af.last_declared_crc32);
                let missing_before = missing_data_segments;
                let finalize_started = Instant::now();
                let fin_res = NzbEngine::finalize_or_defer_active_file(
                    job,
                    &cfg,
                    af,
                    None,
                    0,
                    &mut active_files,
                    &mut persisted_clean_files,
                    &mut persisted_clean_crc_flags,
                    &mut deferred_tentative,
                    &mut streaming_par2,
                    &mut du_session,
                    &mut disk_coord,
                    &mut db_writer,
                    &mut telemetry,
                    &mut missing_data_segments,
                    &self.limiter.metrics,
                    &mut has_confirmed_recovery,
                    &mut uninspected_recovery_candidates,
                    has_more_files,
                    dedup_sibling_indices.contains(&af_idx),
                    ignorable_aux_indices.contains(&af_idx),
                )
                .await;
                telemetry.record(TelemetryEvent::FileFinalize(finalize_started.elapsed()));
                let fin_res = fin_res?;
                NzbEngine::record_completed_file_accounting(
                    &job.nzo_id,
                    af_idx,
                    &af_name,
                    af_is_par2,
                    af_size,
                    af_crc,
                    af_verified,
                    missing_before,
                    missing_data_segments,
                    &mut segments_missing,
                    &mut file_missing_segs,
                    &file_total_segs,
                );
                if let Some(fail_out) = fin_res.map(explain_missing) {
                    let abort_disk = matches!(
                        fail_out,
                        DownloadPhaseOutcome::PausedByDiskFull(_)
                            | DownloadPhaseOutcome::InterruptedForRecovery(_)
                    );
                    let _ = disk_coord
                        .shutdown(
                            abort_disk,
                            &mut active_files,
                            &mut deferred_tentative,
                            &mut telemetry,
                        )
                        .await;
                    db_writer.barrier_and_shutdown(&mut telemetry).await?;
                    let du_final = du_session.abort_and_shutdown().await;
                    if let DownloadPhaseOutcome::Failed(ref reason) = fail_out {
                        self.finalize_download_summary_and_stage(
                            job,
                            &cfg,
                            dl_start,
                            bytes_downloaded_at_start,
                            segments_ok,
                            segments_missing,
                            segments_total,
                            available_par2_slices_est,
                            &per_server,
                            &file_missing_segs,
                            &streaming_par2,
                            &du_final,
                            false,
                            Some(reason.as_str()),
                            false,
                            &telemetry,
                        );
                    }
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.store.update_job_progress(job)?;
                    return Ok(fail_out);
                }
            }
        }

        if let Some(drain_err) = disk_coord
            .shutdown(
                false,
                &mut active_files,
                &mut deferred_tentative,
                &mut telemetry,
            )
            .await
        {
            let _ = db_writer.barrier_and_shutdown(&mut telemetry).await;
            let _ = du_session.abort_and_shutdown().await;
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            self.store.update_job_progress(job)?;
            return Ok(drain_err);
        }

        // Strict durability barrier: ensure every coalesced segment batch, file completion, and
        // server stat update is committed in SQLite and `nzbrush-dl-db` has exited cleanly before
        // any teardown `StateStore` reads, checkpoint saves, summary logs, or phase handoff.
        db_writer.barrier_and_shutdown(&mut telemetry).await?;

        // Final safety net: before failing due to missing segments or unmatched deferred files,
        // scan `work_dir` off-thread for any regular file containing PAR2 recovery slices or
        // `.rev` volumes, or verify that every incomplete non-PAR2 file is covered either by an
        // embedded RAR4/RAR5 recovery record or by an intact dedup sibling on disk (all only when
        // `pp >= Repair`) so PostProc gets a chance to repair/unpack it.
        if can_repair
            && !has_confirmed_recovery
            && (missing_data_segments > 0 || !deferred_tentative.is_empty())
        {
            let work_dir_scan = job.work_dir.clone();
            let incomplete_files: Vec<(usize, String)> = if deferred_tentative.is_empty() {
                file_missing_segs
                    .iter()
                    .map(|(&fidx, (fname, _, _))| (fidx, fname.clone()))
                    .collect()
            } else {
                Vec::new()
            };
            let incomplete_file_indices: HashSet<usize> =
                incomplete_files.iter().map(|(fidx, _)| *fidx).collect();
            let completed_file_indices: HashSet<usize> =
                if can_recover_dedup && !incomplete_files.is_empty() {
                    self.store
                        .get_job_files(&job.nzo_id)
                        .map(|files| {
                            files
                                .into_iter()
                                .filter(|f| !f.deleted && f.completed)
                                .map(|f| f.file_index)
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    HashSet::new()
                };
            let intact_paths = crate::postproc::collect_intact_prefix_paths(
                &self.store,
                &job.nzo_id,
                &job.work_dir,
                true,
            );
            let ignorable_aux_scan = ignorable_aux_indices.clone();
            let span = tracing::error_span!("download", nzo_id = %job.nzo_id);
            has_confirmed_recovery = tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                let Ok(entries) = std::fs::read_dir(&work_dir_scan) else {
                    return false;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && (nzbrush_core::rar_recovery::is_rar_rev_file(&p)
                            || file_has_par2_recovery_slices_intact(&p, intact_paths.contains(&p)))
                    {
                        return true;
                    }
                }
                let non_par2_incomplete: Vec<(usize, String, PathBuf)> = incomplete_files
                    .into_iter()
                    .map(|(fidx, fname)| {
                        let p = work_dir_scan.join(&fname);
                        (fidx, fname, p)
                    })
                    .filter(|(fidx, _, p)| {
                        if ignorable_aux_scan.contains(fidx) {
                            return false;
                        }
                        if intact_paths.contains(p) {
                            !crate::postproc::is_primary_par2_file_path(p)
                        } else {
                            !crate::postproc::is_par2_file_path(p)
                        }
                    })
                    .collect();
                !non_par2_incomplete.is_empty()
                    && non_par2_incomplete.iter().all(|(fidx, fname, p)| {
                        (can_repair
                            && p.is_file()
                            && nzbrush_core::rar_recovery::file_has_embedded_rar_recovery_record(p))
                            || (can_recover_dedup
                                && NzbEngine::dedup_group_has_intact_sibling_on_disk(
                                    *fidx,
                                    fname,
                                    &dedup_groups,
                                    &incomplete_file_indices,
                                    &completed_file_indices,
                                    &work_dir_scan,
                                ))
                    })
            })
            .await
            .unwrap_or(false);
        }

        // Any file still in `deferred_tentative` after every `.par2` file in the job has been
        // downloaded has contradictory yEnc size/overlap assembly and NO matching PAR2 descriptor.
        let missing_before_deferred = missing_data_segments;
        if let Some(fail_out) = NzbEngine::finalize_unmatched_deferred_files(
            job,
            &mut deferred_tentative,
            &streaming_par2,
            &mut du_session,
            &mut missing_data_segments,
            has_confirmed_recovery,
        ) {
            let missing_delta =
                missing_data_segments.saturating_sub(missing_before_deferred) as u64;
            if missing_delta > 0 {
                segments_missing = segments_missing.saturating_add(missing_delta);
            }
            let du_final = du_session.abort_and_shutdown().await;
            if let DownloadPhaseOutcome::Failed(ref reason) = fail_out {
                self.finalize_download_summary_and_stage(
                    job,
                    &cfg,
                    dl_start,
                    bytes_downloaded_at_start,
                    segments_ok,
                    segments_missing,
                    segments_total,
                    available_par2_slices_est,
                    &per_server,
                    &file_missing_segs,
                    &streaming_par2,
                    &du_final,
                    false,
                    Some(reason.as_str()),
                    false,
                    &telemetry,
                );
            }
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            self.store.update_job_progress(job)?;
            return Ok(fail_out);
        }
        let missing_delta_deferred =
            missing_data_segments.saturating_sub(missing_before_deferred) as u64;
        if missing_delta_deferred > 0 {
            segments_missing = segments_missing.saturating_add(missing_delta_deferred);
        }

        let zero_progress_transport_failure = transport_failure.is_some()
            && segments_ok == 0
            && bytes_downloaded_at_start == 0
            && job.bytes_downloaded == 0;

        if (missing_data_segments > 0 && !has_confirmed_recovery) || zero_progress_transport_failure
        {
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            let fail_reason =
                transport_failure.unwrap_or_else(|| super::ARTICLES_MISSING.to_owned());
            let du_final = du_session.abort_and_shutdown().await;
            self.finalize_download_summary_and_stage(
                job,
                &cfg,
                dl_start,
                bytes_downloaded_at_start,
                segments_ok,
                segments_missing,
                segments_total,
                available_par2_slices_est,
                &per_server,
                &file_missing_segs,
                &streaming_par2,
                &du_final,
                false,
                Some(&fail_reason),
                false,
                &telemetry,
            );
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::Failed(fail_reason));
        }

        let drain_outcome = du_session
            .finish_and_commit_interruptible(
                &self.local_unpack_ids,
                &job.nzo_id,
                &self.shutdown_notify,
                &self.drain_interrupt_notify,
                || {
                    if self.is_job_cancelled(&job.nzo_id) {
                        DirectUnpackDrainPoll::Cancel
                    } else if self.is_shutdown_requested() {
                        DirectUnpackDrainPoll::Shutdown
                    } else if control.is_stop_sending() || self.should_pause_download(job) {
                        DirectUnpackDrainPoll::Pause
                    } else {
                        DirectUnpackDrainPoll::Continue
                    }
                },
            )
            .await;

        let du_final = match drain_outcome {
            DirectUnpackDrainOutcome::Cancelled => {
                tracing::warn!(
                    component = "download",
                    nzo_id = %job.nzo_id,
                    outcome = "cancelled",
                    server = "none",
                    reason = "job cancelled during Direct Unpack drain",
                    completed_segs = segments_ok,
                    remaining_segs = 0u64,
                    "Download cancelled during Direct Unpack drain"
                );
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                return Ok(DownloadPhaseOutcome::Cancelled);
            }
            DirectUnpackDrainOutcome::PausedByShutdown => {
                tracing::warn!(
                    component = "download",
                    nzo_id = %job.nzo_id,
                    outcome = "paused_by_shutdown",
                    server = "none",
                    reason = "shutdown requested during Direct Unpack drain",
                    completed_segs = segments_ok,
                    remaining_segs = 0u64,
                    "Download paused due to shutdown during Direct Unpack drain"
                );
                self.persist_clean_restart_checkpoint(
                    job,
                    &cfg,
                    &mut active_files,
                    &mut deferred_tentative,
                    persisted_clean_files,
                    persisted_clean_crc_flags,
                    &mut streaming_par2,
                );
                self.store.update_job_progress(job)?;
                return Ok(DownloadPhaseOutcome::PausedByShutdown);
            }
            DirectUnpackDrainOutcome::PausedByUser(paused) => {
                tracing::warn!(
                    component = "download",
                    nzo_id = %job.nzo_id,
                    outcome = "paused_by_user",
                    server = "none",
                    reason = "paused by user/queue/category during Direct Unpack drain",
                    completed_segs = segments_ok,
                    remaining_segs = 0u64,
                    "Download paused during Direct Unpack drain"
                );
                self.save_paused_download_parts(
                    job,
                    &cfg,
                    &mut active_files,
                    &mut deferred_tentative,
                    streaming_par2,
                    paused.unpacker,
                    paused.next_du_order,
                    paused.completed_for_du,
                    paused.stats,
                    true,
                )?;
                return Ok(DownloadPhaseOutcome::PausedByUser);
            }
            DirectUnpackDrainOutcome::Committed(final_state) => *final_state,
        };

        self.clear_clean_resume_cache_for_job(&job.nzo_id);
        self.finalize_download_summary_and_stage(
            job,
            &cfg,
            dl_start,
            bytes_downloaded_at_start,
            segments_ok,
            segments_missing,
            segments_total,
            available_par2_slices_est,
            &per_server,
            &file_missing_segs,
            &streaming_par2,
            &du_final,
            true,
            None,
            false,
            &telemetry,
        );
        let db_t = Instant::now();
        self.store.update_job_progress(job)?;
        telemetry.record(TelemetryEvent::DbFlush(db_t.elapsed()));
        let dl_done = Instant::now();
        let mut dl_perf = telemetry.build_perf_snapshot(dl_start, dl_done, &du_final);
        if telemetry.tail.samples > 0 {
            dl_perf.tail.session_ms = Some(us_to_ms_ceil_nonzero(duration_to_us(
                dl_done.saturating_duration_since(dl_start),
            )));
            dl_perf.tail.session_bytes =
                job.bytes_downloaded.checked_sub(bytes_downloaded_at_start);
        }

        Ok(DownloadPhaseOutcome::ReadyForPostProc {
            streaming_par2: Box::new(streaming_par2),
            direct_unpack_report: du_final.report.map(Box::new),
            segments_missing,
            bytes_tried: total_bytes_tried.max(job.bytes_downloaded),
            dl_perf: Box::new(dl_perf),
        })
    }

    fn finalize_unmatched_deferred_files(
        job: &mut JobRecord,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: &StreamingPar2Verifier,
        du_session: &mut DirectUnpackSession,
        missing_data_segments: &mut usize,
        has_par2_recovery: bool,
    ) -> Option<DownloadPhaseOutcome> {
        for mut df in deferred_tentative.drain(..) {
            let reason = df
                .assembler
                .tentative_size_conflict()
                .or_else(|| df.assembler.overlap_conflict())
                .unwrap_or("Conflicting yEnc segment layout without matching PAR2 descriptor")
                .to_string();
            df.assembler.close_open_file();
            if df.overlap_reject_count > 0 {
                *missing_data_segments += df.overlap_reject_count;
            }
            job.warnings.push(format!(
                "File '{}' verification failed without matching PAR2: {reason}",
                df.file.filename
            ));
            du_session.record_volume(
                df.order_idx,
                &df.file.filename,
                DirectUnpackVolume::Failed {
                    abort_reason: Some("Conflicting yEnc file assembly without matching PAR2"),
                },
            );
            let par2_verify_enabled = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
            let file_missing_hash16k_prefix =
                df.assembler.contiguous_verified_prefix() < 16384 && df.verified_segment_count > 0;
            let can_attempt_par2_rolling_rescue = par2_verify_enabled
                && file_missing_hash16k_prefix
                && has_par2_recovery
                && streaming_par2.has_registered_specs();
            if !can_attempt_par2_rolling_rescue {
                return Some(DownloadPhaseOutcome::Failed(format!(
                    "Download failed - {reason}"
                )));
            }
        }
        None
    }
}
