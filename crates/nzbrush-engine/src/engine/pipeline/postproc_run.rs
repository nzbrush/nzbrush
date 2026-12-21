use super::super::checkpoint::disk_signature_matches;
use super::super::*;
use super::par2_fetch::EnginePar2Fetcher;
use super::par2_select::{count_par2_sets_in_dir, Par2FetchPause};
use super::perf_telemetry;
use super::ProviderPauseKind;
use tracing::Instrument;

impl NzbEngine {
    /// Execute the post-processing phase (verify -> repair -> unpack -> script -> publish)
    /// for the next job waiting in `JobStatus::Verifying`.
    /// Runs independently and concurrently with `download_next_job()`.
    /// Streaming PAR2 state that a clean shutdown saved for a job waiting for
    /// post-processing. Files whose disk signature changed since then lose their state
    /// and are read again by verification.
    fn restore_postproc_par2(&self, job: &JobRecord) -> Option<Arc<StreamingPar2Verifier>> {
        let (clean_files, snap_json) = self.store.take_clean_restart_state(&job.nzo_id).ok()?;
        let cfg = self.config_snapshot();
        if !cfg.par2_streaming_verify {
            return None;
        }
        let snap: StreamingPar2Snapshot = serde_json::from_str(snap_json.as_deref()?).ok()?;
        if cfg.par2_full_md5_verify && !snap.full_md5_verified {
            return None;
        }
        let mut sv = StreamingPar2Verifier::default();
        sv.restore_snapshot(&snap);
        for file in self.store.get_job_files(&job.nzo_id).ok()? {
            if file.deleted || file.is_par2 {
                continue;
            }
            let fpath = job.work_dir.join(&file.filename);
            let clean = clean_files
                .get(&file.file_index)
                .is_some_and(|rec| rec.completed && disk_signature_matches(&fpath, rec));
            if !clean {
                sv.clear_file_state(&file.filename);
            } else {
                sv.record_file_disk_signature(&file.filename, &fpath);
            }
        }
        Some(Arc::new(sv))
    }

    pub(in crate::engine) async fn run_claimed_postproc_job(
        &self,
        mut job: JobRecord,
        claim_token: u64,
        pp_cancel: PostProcCancel,
        fast_lane: bool,
    ) -> Result<bool> {
        struct PostProcCancelGuard<'a> {
            map: &'a Mutex<HashMap<String, (u64, PostProcCancel)>>,
            nzo_id: String,
            claim_token: u64,
        }
        impl Drop for PostProcCancelGuard<'_> {
            fn drop(&mut self) {
                let mut map = self.map.lock();
                if map
                    .get(&self.nzo_id)
                    .is_some_and(|(tok, _)| *tok == self.claim_token)
                {
                    map.remove(&self.nzo_id);
                }
            }
        }
        let _pp_cancel_guard = PostProcCancelGuard {
            map: &self.postproc_cancel,
            nzo_id: job.nzo_id.clone(),
            claim_token,
        };
        // Claiming and releasing a PP slot changes the History row ("Queued" waiting vs. a
        // running stage) without necessarily writing the job, so bump the update marker on
        // both edges. Declared before `_guard` so it drops after the claim is released.
        struct HistoryUpdateOnDrop<'a>(&'a StateStore, &'a tokio::sync::Notify);
        impl Drop for HistoryUpdateOnDrop<'_> {
            fn drop(&mut self) {
                let _ = self.0.bump_history_update();
                self.1.notify_waiters();
            }
        }
        let _ = self.store.bump_history_update();
        let _history_update = HistoryUpdateOnDrop(&self.store, &self.queue_notify);
        let _guard = ActiveJobGuard {
            set: &self.active_postproc_ids,
            nzo_id: job.nzo_id.clone(),
        };
        let _pp_worker_guard =
            ActiveWorkerGuard::enter(&self.active_postproc_workers, &self.flush_done_notify);
        let _awake = self.wake.enter();

        if self.postproc_holds_downloads() {
            self.stop_active_streams_global();
        }
        let handoff = self.pending_postproc.lock().remove(&job.nzo_id);
        // After a restart the handoff is gone; a clean shutdown saved its PAR2 state.
        let restored = handoff
            .is_none()
            .then(|| self.restore_postproc_par2(&job))
            .flatten();
        let (
            streaming_par2,
            direct_unpack_report,
            handoff_segments_missing,
            download_time,
            download_duration_ms,
            bytes_tried,
            dl_perf,
        ) = match handoff {
            Some(d) => (
                Some(d.streaming_par2),
                d.direct_unpack_report,
                d.segments_missing,
                d.download_time,
                d.download_duration_ms,
                d.bytes_tried,
                d.dl_perf,
            ),
            None => (
                restored,
                None,
                0,
                0,
                0,
                job.bytes_downloaded.max(job.bytes_total),
                None,
            ),
        };
        let retry_streaming_par2 = streaming_par2.clone();
        let retry_direct_unpack_report = direct_unpack_report.clone();
        let retry_dl_perf = dl_perf.clone();
        struct ActivePostProcPar2Guard<'a> {
            map: &'a Mutex<HashMap<String, Arc<StreamingPar2Verifier>>>,
            nzo_id: String,
        }
        impl Drop for ActivePostProcPar2Guard<'_> {
            fn drop(&mut self) {
                self.map.lock().remove(&self.nzo_id);
            }
        }
        if let Some(ref sv) = streaming_par2 {
            self.active_postproc_par2
                .lock()
                .insert(job.nzo_id.clone(), Arc::clone(sv));
        }
        let _active_pp_par2_guard = ActivePostProcPar2Guard {
            map: &self.active_postproc_par2,
            nzo_id: job.nzo_id.clone(),
        };

        // `request_shutdown` raises the flags it finds registered; cover one made just before.
        if self.is_shutdown_requested() {
            pp_cancel.stop.store(true, Ordering::SeqCst);
        }

        let pp_start = Instant::now();
        let cfg = self.config_snapshot();
        let streaming_par2_sets = if streaming_par2
            .as_ref()
            .is_some_and(|sv| sv.has_registered_specs())
        {
            count_par2_sets_in_dir(&job.work_dir)
        } else {
            0
        };
        let streaming_par2_slices = streaming_par2
            .as_ref()
            .map(|sv| sv.streaming_verified_slices)
            .unwrap_or(0);
        let script_label = if job.script.trim().is_empty() {
            "none"
        } else {
            job.script.trim()
        };
        let pp_lane = if fast_lane { "fast" } else { "standard" };
        tracing::info!(
            component = "pipeline",
            nzo_id = %job.nzo_id,
            name = %job.name,
            category = %job.category,
            pp_level = ?job.pp_level,
            lane = pp_lane,
            direct_unpack_completed = direct_unpack_report.is_some(),
            streaming_par2_sets,
            streaming_par2_slices,
            script = %script_label,
            "Post-processing started"
        );
        let notify_start = Instant::now();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::PostProcessStart,
                &format!("Post-processing: {}", job.name),
                "Starting verification and unpack",
                Some(&job.category),
                Some(&job.nzo_id),
            )
            .await;

        let notify_ms = notify_start.elapsed().as_millis() as u64;
        let idx_pw = self
            .indexer_passwords
            .lock()
            .get(&job.nzo_id)
            .cloned()
            .or_else(|| {
                self.store
                    .get_job_indexer_password(&job.nzo_id)
                    .ok()
                    .flatten()
            });
        // Refresh config in case category or settings changed during download
        let pp_cfg = self.config_snapshot();
        let fetcher = EnginePar2Fetcher::new(
            pp_cfg.clone(),
            Arc::clone(&self.store),
            Arc::clone(&self.pool),
            Arc::clone(&self.limiter),
            Arc::clone(&self.faults),
            Arc::clone(&pp_cancel.stop),
            Arc::clone(&pp_cancel.fetch),
            job.nzo_id.clone(),
            job.work_dir.clone(),
        );
        let primary_group = self
            .store
            .get_job_files(&job.nzo_id)
            .ok()
            .and_then(|files| {
                files
                    .into_iter()
                    .find_map(|f| f.groups.into_iter().find(|g| !g.trim().is_empty()))
            })
            .unwrap_or_default();
        let job_id = job.nzo_id.clone();
        let exit_start = Instant::now();
        self.await_direct_unpack_worker_exit(&job.nzo_id).await;
        tracing::info!(component="postproc", nzo_id=%job.nzo_id, notify_ms, worker_exit_ms=exit_start.elapsed().as_millis() as u64, setup_ms=pp_start.elapsed().as_millis() as u64, "Post-processing setup finished");
        #[cfg(test)]
        {
            let gate = self
                .postproc_before_run_hook
                .lock()
                .as_ref()
                .and_then(|hook| hook(&job_id));
            if let Some(notify) = gate {
                notify.notified().await;
            }
        }
        let pp_span = tracing::error_span!("postproc", nzo_id = %job_id, lane = pp_lane);
        let pp_outcome = {
            let pp = run_post_processing_for_lane(
                &pp_cfg,
                &self.store,
                &mut job,
                &primary_group,
                download_time,
                download_duration_ms,
                bytes_tried,
                streaming_par2.clone(),
                direct_unpack_report,
                idx_pw.as_deref(),
                &fetcher,
                &self.faults,
                Arc::clone(&pp_cancel.stop),
                Some(Arc::clone(&self.publish_lock)),
                fast_lane,
            )
            .instrument(pp_span);
            // The stage future contains the whole verification and extraction
            // state machine. Move it to the heap once before wrapping it in
            // multiple task-local scopes, even on small-stack executors.
            let pp = crate::postproc::with_progress(pp_cancel.progress.clone(), Box::pin(pp));
            let pp = self.scope_stage_pause(pp);
            tokio::pin!(pp);
            // The stages poll `stop` themselves; the post-processing script does not, so a
            // `cancel_pp` that arrives while it runs drops the future, which kills the script.
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    res = &mut pp => break res,
                    _ = tick.tick() => {
                        if pp_cancel.user.load(Ordering::SeqCst)
                            && matches!(
                                self.store.get_job(&job_id),
                                Ok(Some(ref j)) if j.status == JobStatus::RunningScript
                            )
                        {
                            break Err(NzbError::Cancelled);
                        }
                    }
                }
            }
        };
        let (par2_warnings, par2_pause, supp_par2_us) = fetcher.into_results();
        if !par2_warnings.is_empty() {
            self.record_provider_warnings(&par2_warnings);
        }
        let finished = matches!(
            pp_outcome,
            Ok(PostProcResult::Completed { .. } | PostProcResult::CompletedPartial { .. })
        );
        if !finished && pp_cancel.user.load(Ordering::SeqCst) && !self.is_shutdown_requested() {
            // `cancel_pp`: whatever stage stopped (or failed because it was stopped), the
            // attempt ends here. A pending provider pause no longer applies.
            drop(par2_pause);
            let (mut stages, script_log) = match pp_outcome {
                Ok(PostProcResult::Failed {
                    stages, script_log, ..
                }) => (stages, script_log),
                Ok(PostProcResult::Paused { stages, .. }) => (stages, None),
                _ => (Vec::new(), None),
            };
            if let Some(ref sl) = script_log {
                let _ = self.store.insert_script_log(sl);
            }
            // Publishing may have committed inside the dropped future.
            if let Ok(Some(stored)) = self.store.get_job(&job_id) {
                if stored.published {
                    job.published = true;
                    job.final_dir = stored.final_dir;
                }
            }
            stages.push(StageLogEntry {
                name: "Abort".into(),
                actions: vec!["Post-processing was aborted by the user".into()],
            });
            job.stage_log.extend(stages);
            job.paused = false;
            let pp_time = pp_start.elapsed().as_secs();
            tracing::warn!(
                component = "pipeline",
                nzo_id = %job.nzo_id,
                outcome = "Aborted",
                reason = "Post-processing was aborted by the user",
                download_secs = download_time,
                postproc_secs = pp_time,
                "Post-processing aborted"
            );
            self.finalize_aborted_job(
                &mut job,
                "Post-processing was aborted".into(),
                download_time,
                pp_time,
            )
            .await?;
            drop(_guard);
            self.run_post_job_housekeeping();
            self.check_idle_and_end_of_queue().await?;
            return Ok(true);
        }
        match pp_outcome {
            Ok(
                res @ (PostProcResult::Completed { .. } | PostProcResult::CompletedPartial { .. }),
            ) => {
                let (final_dir, partial_reason, stages, script_log, pp_perf) = match res {
                    PostProcResult::Completed {
                        final_dir,
                        stages,
                        script_log,
                        perf,
                        ..
                    } => (final_dir, None, stages, script_log, perf),
                    PostProcResult::CompletedPartial {
                        final_dir,
                        reason,
                        stages,
                        script_log,
                        perf,
                        ..
                    } => (final_dir, Some(reason), stages, script_log, perf),
                    _ => unreachable!(),
                };
                let pp_time = pp_start.elapsed().as_secs();
                let db_t = Instant::now();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                let clean_reason =
                    partial_reason.map(|r| sanitize_error_paths_for_config(&r, &pp_cfg));
                if let Some(ref clean) = clean_reason {
                    job.status = JobStatus::Failed;
                    job.fail_message = clean.clone();
                } else {
                    self.clear_job_provider_deferral_state(&mut job);
                    job.status = JobStatus::Completed;
                }
                job.final_dir = Some(final_dir.clone());
                job.published = true;
                job.completed_at = Some(Timestamp::now().as_second());
                job.stage_log.extend(stages);
                self.refresh_user_editable_job_fields(&mut job);
                self.store.update_job_progress(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
                let extra_db_us = duration_to_us(db_t.elapsed());
                let is_completed = clean_reason.is_none();
                let perf = perf_telemetry::build_job_perf_telemetry(
                    dl_perf.as_ref(),
                    &pp_perf,
                    supp_par2_us,
                    pp_start,
                    extra_db_us,
                    is_completed,
                );
                let stage_timings = perf_telemetry::build_stage_timings(download_time, &pp_perf);
                self.record_history_entry_with_perf(
                    &job,
                    download_time,
                    pp_time,
                    Some(perf.clone()),
                    Some(stage_timings),
                )?;
                if is_completed {
                    self.completed_since_idle.fetch_add(1, Ordering::SeqCst);
                }
                self.processed_since_idle.fetch_add(1, Ordering::SeqCst);
                if let Some(clean_reason) = clean_reason {
                    tracing::warn!(
                        component = "pipeline",
                        nzo_id = %job.nzo_id,
                        outcome = "Failed",
                        partial = true,
                        name = %job.name,
                        reason = %clean_reason,
                        storage = %final_dir.display(),
                        download_secs = download_time,
                        postproc_secs = pp_time,
                        "Post-processing finished with partial/broken output"
                    );
                    self.notifier
                        .dispatch(
                            &pp_cfg,
                            NotifyEvent::Failed,
                            &format!("Partial/Broken: {}", job.name),
                            &format!("{clean_reason} (published to {})", final_dir.display()),
                            Some(&job.category),
                            Some(&job.nzo_id),
                        )
                        .await;
                } else {
                    perf_telemetry::log_postproc_completed(
                        &job,
                        &final_dir,
                        download_time,
                        pp_time,
                        &perf,
                    );
                    self.notifier
                        .dispatch(
                            &pp_cfg,
                            NotifyEvent::Complete,
                            &format!("Completed: {}", job.name),
                            &format!("Published to {}", final_dir.display()),
                            Some(&job.category),
                            Some(&job.nzo_id),
                        )
                        .await;
                }
            }
            Ok(PostProcResult::Paused { reason, stages }) => {
                job.stage_log.extend(stages);
                self.pause_job_on_failure(
                    &pp_cfg,
                    &mut job,
                    &reason,
                    (true, pp_start.elapsed().as_secs()),
                    "Post-processing paused",
                    None,
                )
                .await
                .map_err(|(e, _)| e)?;
            }
            Ok(PostProcResult::Failed {
                reason,
                stages,
                script_log,
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                tracing::warn!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Failed",
                    name = %job.name,
                    reason = %reason,
                    storage = %job.work_dir.display(),
                    download_secs = download_time,
                    postproc_secs = pp_time,
                    "Post-processing failed"
                );
                job.stage_log.extend(stages);
                self.finalize_failed_job_with(
                    &mut job,
                    reason,
                    download_time,
                    pp_time,
                    true,
                    dl_perf
                        .as_ref()
                        .map_or(&[][..], |dl| dl.timeline.as_slice()),
                )
                .await?;
            }
            Ok(PostProcResult::DeferToStandardLane {
                reason,
                updated_direct_unpack_report,
            }) => {
                let sv = retry_streaming_par2
                    .unwrap_or_else(|| Arc::new(StreamingPar2Verifier::default()));
                let handoff_du = updated_direct_unpack_report
                    .map(|b| *b)
                    .or(retry_direct_unpack_report);
                self.pending_postproc.lock().insert(
                    job.nzo_id.clone(),
                    PendingPostProcData {
                        streaming_par2: sv,
                        direct_unpack_report: handoff_du,
                        segments_missing: handoff_segments_missing,
                        download_time,
                        download_duration_ms,
                        bytes_tried,
                        dl_perf: retry_dl_perf,
                        fast_lane_disqualified: true,
                    },
                );
                if job.status != JobStatus::Verifying {
                    job.status = JobStatus::Verifying;
                    self.store.update_job_progress(&job)?;
                }
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    name = %job.name,
                    reason = %reason,
                    "Deferring fast-lane post-processing job to standard worker"
                );
                drop(_active_pp_par2_guard);
                drop(_guard);
                drop(_pp_cancel_guard);
                self.queue_notify.notify_waiters();
                return Ok(true);
            }
            Err(NzbError::Cancelled) => {
                if let Some(pause) = par2_pause {
                    if let Some(sv) = retry_streaming_par2 {
                        self.pending_postproc.lock().insert(
                            job.nzo_id.clone(),
                            PendingPostProcData {
                                streaming_par2: sv,
                                direct_unpack_report: retry_direct_unpack_report,
                                // Job already required supplemental PAR2 recovery fetch; keep it off fast lane on retry.
                                segments_missing: handoff_segments_missing.max(1),
                                download_time,
                                download_duration_ms,
                                bytes_tried,
                                dl_perf: retry_dl_perf,
                                fast_lane_disqualified: true,
                            },
                        );
                    }
                    let kind = match pause {
                        Par2FetchPause::TemporaryLimit(tu) => ProviderPauseKind::TemporaryLimit(tu),
                        Par2FetchPause::AuthFailure(af) => ProviderPauseKind::ProviderAuth(af),
                        Par2FetchPause::RequiredServer(rf) => ProviderPauseKind::RequiredServer(rf),
                    };
                    let failed_exhausted = self
                        .handle_provider_pause(
                            &mut job,
                            kind,
                            "postproc_par2_fetch",
                            JobStatus::Verifying,
                            download_time,
                            pp_start.elapsed().as_secs(),
                        )
                        .await?;
                    drop(_guard);
                    if failed_exhausted {
                        self.check_idle_and_end_of_queue().await?;
                    }
                    return Ok(true);
                }
                tracing::info!(
                    component = "pipeline",
                    nzo_id = %job.nzo_id,
                    outcome = "Aborted",
                    reason = "shutdown",
                    postproc_secs = pp_start.elapsed().as_secs(),
                    "Post-processing interrupted by shutdown"
                );
                // Shutdown interrupted post-processing cleanly before publish; leave job status
                // untouched so `queue_repair` resumes it on restart without marking it Paused.
                drop(_guard);
                return Ok(false);
            }
            Err(NzbError::DiskFull(msg)) => {
                self.pause_job_on_failure(
                    &pp_cfg,
                    &mut job,
                    &msg,
                    (true, pp_start.elapsed().as_secs()),
                    "Post-processing paused: destination disk full",
                    Some("Complete Disk Full"),
                )
                .await
                .map_err(|(e, _)| e)?;
            }
            Err(e) => {
                // Recoverable fault (e.g., publish boundary fault): preserve job state!
                self.pause_job_on_failure(
                    &pp_cfg,
                    &mut job,
                    &e.to_string(),
                    (true, pp_start.elapsed().as_secs()),
                    "Post-processing paused on recoverable error",
                    None,
                )
                .await
                .map_err(|(e, _)| e)?;
            }
        }

        drop(_guard);
        self.run_post_job_housekeeping();
        self.check_idle_and_end_of_queue().await?;
        Ok(true)
    }
}
