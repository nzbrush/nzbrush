use super::super::checkpoint::{
    file_has_par2_recovery_slices_intact, DeferredTentativeFile, DownloadPhaseOutcome,
};
use super::super::*;
use super::{
    DirectUnpackDrainOutcome, DirectUnpackDrainPoll, DirectUnpackSession, DownloadTeardownState,
    TelemetryEvent,
};

impl NzbEngine {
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
            mut deferred_tentative,
            pending_files,
            ready_to_send_empty,
            persisted_clean_files,
            persisted_clean_crc_flags,
            mut streaming_par2,
            mut du_session,
            stats_dirty_segs,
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
            || self.cancelled_jobs.lock().contains(&job.nzo_id);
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
            disk_coord
                .abort_and_join(&mut active_files, &mut telemetry)
                .await;
            for af in active_files.values_mut() {
                job.bytes_downloaded = job
                    .bytes_downloaded
                    .saturating_sub(af.accepted_unflushed_bytes);
                af.accepted_unflushed_bytes = 0;
                af.assembler.close_open_file();
            }
            for df in &mut deferred_tentative {
                df.assembler.close_open_file();
            }
        } else if disk_abort_active {
            disk_coord
                .abort_and_join(&mut active_files, &mut telemetry)
                .await;
        } else if will_exit_before_finalize {
            if let Some(drain_err) = disk_coord
                .drain_and_shutdown(&mut active_files, &mut deferred_tentative, &mut telemetry)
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
        } else {
            disk_coord.drain_deferred_flushes(&mut active_files);
        }

        if !is_cancelled {
            for af in active_files.values_mut() {
                if disk_abort_active
                    && (af.accepted_unflushed_bytes > 0 || af.assembler.cached_bytes() > 0)
                {
                    job.bytes_downloaded = job
                        .bytes_downloaded
                        .saturating_sub(af.accepted_unflushed_bytes);
                    af.accepted_unflushed_bytes = 0;
                    streaming_par2.clear_file_state(&af.file.filename);
                    af.assembler.close_open_file();
                }
                let db_flush_started = Instant::now();
                let db_flush_res = NzbEngine::flush_segment_db_batches(
                    &self.store,
                    &job.nzo_id,
                    af.file.file_index,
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
            }
        }
        if stats_dirty_segs > 0 {
            for st in self.pool.all_stats() {
                let _ = self.store.upsert_server_stats(&st);
            }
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
        if let Some(outcome) = early_outcome.map(explain_missing) {
            let remaining_segs = segments_total
                .saturating_sub(segments_ok)
                .saturating_sub(segments_missing);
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
                }
                DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu) => {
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
                }
                DownloadPhaseOutcome::Cancelled => {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        outcome = "cancelled",
                        server = "none",
                        reason = "job cancelled during download",
                        completed_segs = segments_ok,
                        remaining_segs,
                        "Download cancelled"
                    );
                }
                DownloadPhaseOutcome::Failed(reason) => {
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
                        &du_final.tracker,
                        du_final.was_started,
                        du_final.was_aborted,
                        du_final.abort_reason.as_deref(),
                        None,
                        Some(reason.as_str()),
                        false,
                        &telemetry,
                    );
                }
                DownloadPhaseOutcome::PausedByUser
                | DownloadPhaseOutcome::PausedByShutdown
                | DownloadPhaseOutcome::ReadyForPostProc { .. } => {}
            }
            match &outcome {
                DownloadPhaseOutcome::PausedByRequiredServer(_)
                | DownloadPhaseOutcome::PausedByTemporaryProviderLimit(_)
                | DownloadPhaseOutcome::PausedByProviderAuth(_)
                | DownloadPhaseOutcome::PausedByQuota(_) => {
                    self.save_clean_resume_state(
                        &job.nzo_id,
                        &mut active_files,
                        &mut deferred_tentative,
                        streaming_par2,
                        cfg.direct_write,
                        cfg.article_cache_limit_bytes,
                    );
                    let (
                        mut direct_unpacker,
                        _du_tracker,
                        next_du_order,
                        completed_for_du,
                        du_stats,
                    ) = du_session.pause_and_into_parts().await;
                    self.save_paused_direct_unpack(
                        &job.nzo_id,
                        &mut direct_unpacker,
                        next_du_order,
                        completed_for_du,
                        cfg.flat_unpack,
                        du_stats,
                    );
                }
                _ => {
                    let _ = du_session.abort_and_shutdown().await;
                    for af in active_files.values_mut() {
                        af.assembler.close_open_file();
                    }
                    for df in &mut deferred_tentative {
                        df.assembler.close_open_file();
                    }
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                }
            }
            self.store.update_job_progress(job)?;
            return Ok(outcome);
        }

        let remaining_segs = segments_total
            .saturating_sub(segments_ok)
            .saturating_sub(segments_missing);

        if let Some(req_fail) = summary.required_failure {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                outcome = "paused_by_required_server",
                server = %req_fail.server_name,
                reason = %req_fail.reason,
                completed_segs = segments_ok,
                remaining_segs,
                "Download paused due to required server failure"
            );
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                &mut deferred_tentative,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            let (mut direct_unpacker, _du_tracker, next_du_order, completed_for_du, du_stats) =
                du_session.pause_and_into_parts().await;
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
                du_stats,
            );
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::PausedByRequiredServer(req_fail));
        }

        let final_temp_unavail = summary.temporary_unavailable.or_else(|| {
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
        });
        if let Some(temp_unavail) = final_temp_unavail {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                outcome = "paused_by_temporary_provider_limit",
                server = %temp_unavail.server_name,
                scope = ?temp_unavail.scope,
                retry_after_secs = temp_unavail.retry_after_secs,
                manual_resume_required = temp_unavail.manual_resume_required,
                reason = %temp_unavail.reason,
                completed_segs = segments_ok,
                remaining_segs,
                "Download paused/deferred due to temporary provider unavailability"
            );
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                &mut deferred_tentative,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            let (mut direct_unpacker, _du_tracker, next_du_order, completed_for_du, du_stats) =
                du_session.pause_and_into_parts().await;
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
                du_stats,
            );
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                temp_unavail,
            ));
        }

        if let Some(auth_fail) = summary.auth_failure {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                outcome = "paused_by_provider_auth",
                server = %auth_fail.server_name,
                reason = %auth_fail.reason,
                completed_segs = segments_ok,
                remaining_segs,
                "Download paused due to provider authentication failure"
            );
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                &mut deferred_tentative,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            let (mut direct_unpacker, _du_tracker, next_du_order, completed_for_du, du_stats) =
                du_session.pause_and_into_parts().await;
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
                du_stats,
            );
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::PausedByProviderAuth(auth_fail));
        }

        if self.cancelled_jobs.lock().contains(&job.nzo_id) {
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
            for af in active_files.values_mut() {
                af.assembler.close_open_file();
            }
            for df in &mut deferred_tentative {
                df.assembler.close_open_file();
            }
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Cancelled);
        }

        if self.is_shutdown_requested() {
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
            return Ok(DownloadPhaseOutcome::PausedByShutdown);
        }

        let has_unfinished_work = !summary.cancelled_items.is_empty()
            || !pending_files.is_empty()
            || !active_files.is_empty()
            || !ready_to_send_empty;
        if (control.is_stop_sending() || self.should_pause_download(job)) && has_unfinished_work {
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
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                &mut deferred_tentative,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            let (mut direct_unpacker, _du_tracker, next_du_order, completed_for_du, du_stats) =
                du_session.pause_and_into_parts().await;
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
                du_stats,
            );
            if self.paused_jobs.lock().contains(&job.nzo_id) {
                job.paused = true;
                job.status = JobStatus::Paused;
            }
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::PausedByUser);
        }

        if !summary.cancelled_items.is_empty() {
            // If all active providers died on terminal NNTP transport errors (with no required-server,
            // temporary-backoff, auth, cancel, shutdown, or user pause), report the terminal transport
            // failure directly rather than masking it behind 8 rounds of fake `'NNTP pool'` retries.
            if let Some(fail_reason) = transport_failure {
                for af in active_files.values_mut() {
                    af.assembler.close_open_file();
                }
                for df in &mut deferred_tentative {
                    df.assembler.close_open_file();
                }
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
                    &du_final.tracker,
                    du_final.was_started,
                    du_final.was_aborted,
                    du_final.abort_reason.as_deref(),
                    None,
                    Some(&fail_reason),
                    false,
                    &telemetry,
                );
                self.store.update_job_progress(job)?;
                return Ok(DownloadPhaseOutcome::Failed(fail_reason));
            }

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
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                &mut deferred_tentative,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            let (mut direct_unpacker, _du_tracker, next_du_order, completed_for_du, du_stats) =
                du_session.pause_and_into_parts().await;
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
                du_stats,
            );
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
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
            ));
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
                    &self.store,
                    job,
                    &cfg,
                    af,
                    None,
                    &mut active_files,
                    &mut deferred_tentative,
                    &mut streaming_par2,
                    &mut du_session,
                    &mut disk_coord,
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
                let missing_delta = missing_data_segments.saturating_sub(missing_before) as u64;
                if missing_delta > 0 {
                    segments_missing = segments_missing.saturating_add(missing_delta);
                    NzbEngine::record_file_missing(
                        &mut file_missing_segs,
                        &file_total_segs,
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
                if let Some(fail_out) = fin_res.map(explain_missing) {
                    if matches!(
                        fail_out,
                        DownloadPhaseOutcome::PausedByDiskFull(_)
                            | DownloadPhaseOutcome::InterruptedForRecovery(_)
                    ) {
                        disk_coord
                            .abort_and_join(&mut active_files, &mut telemetry)
                            .await;
                    } else {
                        let _ = disk_coord
                            .drain_and_shutdown(
                                &mut active_files,
                                &mut deferred_tentative,
                                &mut telemetry,
                            )
                            .await;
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
                            &du_final.tracker,
                            du_final.was_started,
                            du_final.was_aborted,
                            du_final.abort_reason.as_deref(),
                            None,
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
            .drain_and_shutdown(&mut active_files, &mut deferred_tentative, &mut telemetry)
            .await
        {
            let _ = du_session.abort_and_shutdown().await;
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            self.store.update_job_progress(job)?;
            return Ok(drain_err);
        }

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
                    &du_final.tracker,
                    du_final.was_started,
                    du_final.was_aborted,
                    du_final.abort_reason.as_deref(),
                    None,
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
                &du_final.tracker,
                du_final.was_started,
                du_final.was_aborted,
                du_final.abort_reason.as_deref(),
                None,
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
                    if self.cancelled_jobs.lock().contains(&job.nzo_id) {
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
                let mut unpacker = paused.unpacker;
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
                self.save_clean_resume_state(
                    &job.nzo_id,
                    &mut active_files,
                    &mut deferred_tentative,
                    streaming_par2,
                    cfg.direct_write,
                    cfg.article_cache_limit_bytes,
                );
                self.save_paused_direct_unpack(
                    &job.nzo_id,
                    &mut unpacker,
                    paused.next_du_order,
                    paused.completed_for_du,
                    cfg.flat_unpack,
                    paused.stats,
                );
                if self.paused_jobs.lock().contains(&job.nzo_id) {
                    job.paused = true;
                    job.status = JobStatus::Paused;
                }
                self.store.update_job_progress(job)?;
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
            &du_final.tracker,
            du_final.was_started,
            du_final.was_aborted,
            du_final.abort_reason.as_deref(),
            du_final.report.as_ref(),
            None,
            false,
            &telemetry,
        );
        let db_t = Instant::now();
        self.store.update_job_progress(job)?;
        telemetry.record(TelemetryEvent::DbFlush(db_t.elapsed()));
        let dl_perf = telemetry.build_perf_snapshot(dl_start, Instant::now(), &du_final);

        Ok(DownloadPhaseOutcome::ReadyForPostProc {
            streaming_par2: Box::new(streaming_par2),
            direct_unpack_report: du_final.report.map(Box::new),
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
            du_session.abort(
                "Conflicting yEnc file assembly without matching PAR2",
                &df.file.filename,
            );
            du_session.record_completed_volume(df.order_idx, &df.file.filename, None);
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
