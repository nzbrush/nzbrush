use super::super::checkpoint::{
    file_has_par2_recovery_slices_intact, may_hide_obfuscated_recovery, ActiveFileState,
    DeferredTentativeFile, DownloadPhaseOutcome,
};
use super::super::ingest::sanitize_log_filename;
use super::super::*;
use super::admission;
use super::{
    BudgetBlockReasons, CorruptWarnTracker, DiskEventStep, DiskPollStep, DiskQueueBudget,
    DiskWriteCoordinator, DownloadDbWriter, DownloadPrepOutcome, DownloadTeardownState,
    PendingFinalizingFile, PreparedDownload, SegmentDispatchSlab, StreamingPar2Work,
    TelemetryEvent,
};
use nzbrush_nntp::pool::StarvationPhase;

struct DownstreamBackpressureGuard<'a> {
    pool: &'a ProviderPool,
}

impl<'a> DownstreamBackpressureGuard<'a> {
    fn new(pool: &'a ProviderPool) -> Self {
        pool.set_downstream_backpressure(false);
        Self { pool }
    }
}

impl Drop for DownstreamBackpressureGuard<'_> {
    fn drop(&mut self) {
        self.pool.set_downstream_backpressure(false);
    }
}

impl NzbEngine {
    pub(in crate::engine) async fn download_job_files(
        &self,
        job: &mut JobRecord,
    ) -> Result<DownloadPhaseOutcome> {
        let res = self.download_job_files_inner(job).await;
        self.await_direct_unpack_worker_exit(&job.nzo_id).await;
        res
    }

    async fn download_job_files_inner(&self, job: &mut JobRecord) -> Result<DownloadPhaseOutcome> {
        const DB_BATCH_SIZE: usize = 512;
        const DB_FLUSH_INTERVAL: Duration = Duration::from_millis(250);

        let _downstream_bp_guard = DownstreamBackpressureGuard::new(&self.pool);
        let dl_start = Instant::now();
        let bytes_downloaded_at_start = job.bytes_downloaded;
        let cfg = self.config_snapshot();

        let PreparedDownload {
            cooldown_warnings_at_start,
            all_files,
            available_par2_slices_est,
            mut streaming_par2,
            mut persisted_clean_files,
            mut persisted_clean_crc_flags,
            job_file_crc_flags,
            mut du_session,
            _du_progress,
            segments_total,
            mut segments_ok,
            mut segments_missing,
            file_total_segs,
            mut file_missing_segs,
            mut per_server,
            mut pending_files,
            completed_recovery_candidates,
            max_inflight,
            effective_max_conns,
            effective_depth,
            wire_max_inflight,
            wire_byte_ceiling,
            pipeline_limits,
            mut telemetry,
        } = match self.prepare_download_phase(job, &cfg, dl_start).await? {
            DownloadPrepOutcome::Early(outcome) => return Ok(outcome),
            DownloadPrepOutcome::Ready(prep) => *prep,
        };

        self.refresh_user_editable_job_fields(job);
        let control = StreamControl::new();
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        {
            self.active_streams.lock().push(ActiveStreamEntry {
                id: stream_id,
                nzo_id: job.nzo_id.clone(),
                category_lower: job.category.to_ascii_lowercase(),
                is_force: job.priority == Priority::Force,
                control: control.clone(),
            });
        }
        let _stream_guard = ActiveStreamGuard {
            streams: &self.active_streams,
            id: stream_id,
        };

        // Race-free check after registering `ActiveStreamEntry`
        if self.is_job_cancelled(&job.nzo_id) {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                outcome = "cancelled",
                server = "none",
                reason = "job cancelled before stream start",
                completed_segs = segments_ok,
                remaining_segs = segments_total.saturating_sub(segments_ok).saturating_sub(segments_missing),
                "Download stopped before stream start"
            );
            control.request_abort();
            let _ = du_session.abort_and_shutdown().await;
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Cancelled);
        }
        if self.is_shutdown_requested() {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                outcome = "paused_by_shutdown",
                server = "none",
                reason = "shutdown requested before stream start",
                completed_segs = segments_ok,
                remaining_segs = segments_total.saturating_sub(segments_ok).saturating_sub(segments_missing),
                "Download paused due to shutdown"
            );
            control.request_stop_sending();
            let _ = du_session.abort_and_shutdown().await;
            let mut empty_active = HashMap::new();
            let mut empty_deferred = Vec::new();
            self.persist_clean_restart_checkpoint(
                job,
                &cfg,
                &mut empty_active,
                &mut empty_deferred,
                persisted_clean_files,
                persisted_clean_crc_flags,
                &mut streaming_par2,
            );
            self.store.update_job_progress(job)?;
            return Ok(DownloadPhaseOutcome::PausedByShutdown);
        }
        if self.should_pause_download(job) {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                outcome = "paused_by_user",
                server = "none",
                reason = "paused by user/queue/category before stream start",
                completed_segs = segments_ok,
                remaining_segs = segments_total.saturating_sub(segments_ok).saturating_sub(segments_missing),
                "Download paused before stream start"
            );
            control.request_stop_sending();
            self.clean_par2_cache
                .lock()
                .insert(job.nzo_id.clone(), streaming_par2);
            let (mut direct_unpacker, next_du_order, completed_for_du, du_stats) =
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

        let mut missing_data_segments = 0usize;
        let mut transport_failure = None;
        let mut total_bytes_tried: u64 = 0;
        let can_repair = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
        let mut has_confirmed_recovery = can_repair
            && all_files.iter().any(|f| {
                !f.deleted
                    && (f.is_par2_recovery
                        || nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&f.filename)))
            });
        if can_repair && !has_confirmed_recovery && !completed_recovery_candidates.is_empty() {
            let span = tracing::error_span!("download", nzo_id = %job.nzo_id);
            has_confirmed_recovery = tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                completed_recovery_candidates.into_iter().any(|p| {
                    p.is_file()
                        && (nzbrush_core::rar_recovery::is_rar_rev_file(&p)
                            || file_has_par2_recovery_slices_intact(&p, true))
                })
            })
            .await
            .unwrap_or(false);
        }
        let can_recover_dedup = can_repair;
        let mut dedup_groups: HashMap<String, Vec<(usize, String)>> = HashMap::new();
        for f in &all_files {
            if f.deleted || f.is_par2 || f.is_par2_recovery {
                continue;
            }
            dedup_groups
                .entry(NzbEngine::dedup_base_key(&f.filename))
                .or_default()
                .push((f.file_index, f.filename.clone()));
        }
        let dedup_sibling_indices: HashSet<usize> = if can_recover_dedup {
            dedup_groups
                .values()
                .filter(|group| group.len() >= 2)
                .flat_map(|group| group.iter().map(|(fidx, _)| *fidx))
                .collect()
        } else {
            HashSet::new()
        };
        let mut uninspected_recovery_candidates: HashSet<usize> = if can_repair {
            pending_files
                .iter()
                .filter(|(_, f)| may_hide_obfuscated_recovery(f))
                .map(|(_, f)| f.file_index)
                .collect()
        } else {
            HashSet::new()
        };
        let has_non_aux_data_file = all_files.iter().any(|f| {
            !f.deleted
                && !f.is_par2
                && !f.is_par2_recovery
                && !nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&f.filename))
                && !nzbrush_core::par2::is_quick_check_ignored_file(
                    &f.filename,
                    &cfg.quick_check_ext_ignore,
                )
        });
        let ignorable_aux_indices: HashSet<usize> = all_files
            .iter()
            .filter(|f| {
                !f.deleted
                    && (nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&f.filename))
                        || (has_non_aux_data_file
                            && nzbrush_core::par2::is_quick_check_ignored_file(
                                &f.filename,
                                &cfg.quick_check_ext_ignore,
                            )))
            })
            .map(|f| f.file_index)
            .collect();
        let decode_limit = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8)
            .min(max_inflight)
            .max(1);
        let decode_budget = AsyncDecodeBudget::new(pipeline_limits.inflight_byte_budget);
        let mut disk_coord = DiskWriteCoordinator::spawn(
            &job.nzo_id,
            &job.work_dir,
            &cfg,
            pipeline_limits,
            self.pool.clone(),
            Arc::clone(decode_budget.budget()),
            self.limiter.metrics.clone(),
            self.faults.storage_fault_probe(),
        )?;
        let mut db_writer =
            DownloadDbWriter::spawn(Arc::clone(&self.store), &job.nzo_id, control.clone())?;

        let mut par2_pending_files: usize = pending_files.iter().filter(|(_, f)| f.is_par2).count();

        let (work_tx_inner, work_rx) = mpsc::channel(pipeline_limits.work_cap);
        let mut work_tx = Some(work_tx_inner);
        let (res_tx, mut rx) = mpsc::channel::<FetchWorkResult>(pipeline_limits.result_cap);

        let stream_opts = FetchStreamOptions {
            group: None,
            post_date: JobFileRecord::stream_date(pending_files.iter().map(|(_, f)| f)),
            excluded_servers: HashSet::new(),
            max_connections: effective_max_conns,
            decode_yenc: effective_depth >= 2,
            high_priority: false,
            decode_budget: Some(decode_budget.clone()),
            max_inflight_hint: Some(wire_max_inflight),
        };
        let pool_clone = self.pool.clone();
        let tail_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let control_for_stream = control.clone().with_tail_stop(tail_stop.clone());
        use crate::engine::live_download::{Reading, Signal};
        let mut probe = self.live_downloads.register(&job.nzo_id);
        let mut flight_started = Instant::now();
        let mut tail_metrics = super::tail_metrics::TailMetrics::new();
        let mut hedges = super::tail_hedges::TailHedges::default();
        let stream_handle = tokio::spawn(async move {
            pool_clone
                .fetch_stream_ordered(work_rx, stream_opts, res_tx, control_for_stream)
                .await
        });

        let mut active_files: HashMap<usize, ActiveFileState> = HashMap::new();
        let mut pending_finalizations: HashMap<u64, PendingFinalizingFile> = HashMap::new();
        let mut deferred_tentative: Vec<DeferredTentativeFile> = Vec::new();
        let mut dispatch_meta = SegmentDispatchSlab::new();
        let mut ready_to_send: VecDeque<(DynamicWorkItem, usize)> = VecDeque::new();
        let mut in_flight_budget_bytes: usize = 0;
        let mut in_flight_segments: usize = 0;
        // Use the same predicate on both sides of the dispatch pump so the
        // post-dispatch immediate admission check cannot spin.
        let waiting_order = |du: &super::DirectUnpackSession, empty: bool, inflight: usize| {
            if empty && inflight < effective_max_conns.min(wire_max_inflight) {
                du.waiting_order()
            } else {
                None
            }
        };
        let mut budget_blocked_since: Option<(Instant, BudgetBlockReasons)> = None;
        let mut file_admission_blocked_since: Option<Instant> = None;

        type DecodeTaskOutput = (
            usize,
            String,
            Instant,
            Result<YencFrame>,
            StreamingPar2Work,
            Option<DecodeMemoryPermit>,
        );
        let mut decode_tasks: FuturesUnordered<tokio::task::JoinHandle<DecodeTaskOutput>> =
            FuturesUnordered::new();
        let mut rx_closed = false;
        let mut last_db_flush = Instant::now();
        let mut stats_dirty_segs = 0usize;
        let mut last_flushed_warnings_len = job.warnings.len();
        let mut early_outcome: Option<DownloadPhaseOutcome> = None;
        let mut deferred_job_only_fallback: Option<(String, String, u64)> = None;
        const DOWNLOAD_STALL_WARN_SECS: u64 = 60;
        let mut last_progress_at = Instant::now();
        let mut last_stall_warn_at: Option<Instant> = None;
        let mut corrupt_warns = CorruptWarnTracker::new(job.nzo_id.clone());
        let pause_drain_grace = self.pause_drain_grace();
        let mut pause_drain_started_at: Option<Instant> = None;
        let mut poll_tick = tokio::time::interval(Duration::from_millis(250));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let open_handles_cap = self.open_handles_capacity.load(Ordering::Acquire);
            let DiskPollStep {
                ready_to_finalize,
                completed_finalizations,
                admission_policy,
            } = match disk_coord.poll_step(&mut active_files, &cfg, open_handles_cap) {
                Ok(step) => step,
                Err(err_out) => {
                    control.request_abort();
                    work_tx.take();
                    admission::clear_ready_to_send(
                        &mut ready_to_send,
                        &mut dispatch_meta,
                        &mut active_files,
                    );
                    early_outcome = Some(err_out);
                    break;
                }
            };
            for (done_op_id, _done_fidx, disk_outcome) in completed_finalizations {
                if let Some(pending) = pending_finalizations.remove(&done_op_id) {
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
                        control.request_abort();
                        early_outcome = Some(fail_out);
                        break;
                    }
                }
            }
            if early_outcome.is_some() {
                break;
            }
            for (done_op_id, done_fidx, flushed_len) in ready_to_finalize {
                if active_files
                    .get(&done_fidx)
                    .is_some_and(|af| af.awaiting_finalize_op == Some(done_op_id))
                {
                    if let Some(af) = active_files.remove(&done_fidx) {
                        if let Some(fail_out) = self
                            .complete_or_enqueue_barriered_file(
                                job,
                                &cfg,
                                af,
                                flushed_len,
                                !pending_files.is_empty(),
                                &mut par2_pending_files,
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
                                &mut has_confirmed_recovery,
                                &mut uninspected_recovery_candidates,
                                &dedup_sibling_indices,
                                &ignorable_aux_indices,
                                &mut segments_missing,
                                &mut file_missing_segs,
                                &file_total_segs,
                            )
                            .await?
                        {
                            control.request_abort();
                            early_outcome = Some(fail_out);
                            break;
                        }
                    }
                }
            }
            if early_outcome.is_some() {
                break;
            }
            if !control.is_abort_reads() {
                disk_coord.spill_assemblers_under_memory_pressure(
                    &mut active_files,
                    pipeline_limits.inflight_byte_budget,
                )?;
            }

            // 1. Check stop / cancel / pause signals
            if self.is_job_cancelled(&job.nzo_id) {
                control.request_abort();
                work_tx.take();
                admission::clear_ready_to_send(
                    &mut ready_to_send,
                    &mut dispatch_meta,
                    &mut active_files,
                );
                early_outcome = Some(DownloadPhaseOutcome::Cancelled);
                break;
            }
            if !control.is_stop_sending()
                && (self.is_shutdown_requested() || self.should_pause_download(job))
            {
                control.request_stop_sending();
            }
            if control.is_stop_sending() {
                if let Some((stalled_at, reasons)) = budget_blocked_since.take() {
                    telemetry.record(TelemetryEvent::BudgetBlocked(stalled_at.elapsed(), reasons));
                }
                if let Some(since) = file_admission_blocked_since.take() {
                    telemetry.record(TelemetryEvent::FileAdmissionBlocked(since.elapsed()));
                }
                control.set_starvation_phase(StarvationPhase::TailDrain);
                work_tx.take();
                admission::clear_ready_to_send(
                    &mut ready_to_send,
                    &mut dispatch_meta,
                    &mut active_files,
                );
                if self.is_shutdown_requested() {
                    pause_drain_started_at = None;
                } else if !control.is_abort_reads() {
                    let started = *pause_drain_started_at.get_or_insert_with(Instant::now);
                    if !rx_closed && started.elapsed() >= pause_drain_grace {
                        tracing::info!(
                            component = "download",
                            nzo_id = %job.nzo_id,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "Pause drain grace elapsed; aborting slow in-flight NNTP reads"
                        );
                        control.request_abort();
                    }
                }
            } else {
                // 2. Admit next files lazily via 3-stage Active/Draining admission (HDD: 6 normal
                //    active + up to 10 tail-draining files capped at `open_handles_cap`, disabled
                //    under disk backpressure; SSD: up to 32) without blocking on a handle permit
                //    while live work requires `stream_loop` polling to complete.
                let awaiting_fail_fast_for_admit = missing_data_segments > 0
                    && !(can_repair
                        && (has_confirmed_recovery || !uninspected_recovery_candidates.is_empty()))
                    && (!pending_finalizations.is_empty()
                        || active_files
                            .values()
                            .any(|af| af.awaiting_finalize_op.is_some()));
                while work_tx.is_some()
                    && ((active_files.is_empty() && pending_finalizations.is_empty())
                        || self.open_handles_sem.available_permits() > 0)
                    && ready_to_send.len() < pipeline_limits.ready_queue_cap
                    && !pending_files.is_empty()
                {
                    let (admit_snap, unpack_credit) = admission::classify_active_files(
                        &active_files,
                        &dispatch_meta,
                        &control,
                        waiting_order(&du_session, ready_to_send.is_empty(), in_flight_segments),
                    );
                    let disk_bp_for_admit = disk_coord
                        .queue_budget(awaiting_fail_fast_for_admit)
                        .disk_backpressured;
                    if !admission::can_admit_next_file(
                        admit_snap,
                        admission_policy,
                        disk_bp_for_admit,
                    ) {
                        break;
                    }
                    if par2_pending_files > 0
                        && !pending_files
                            .front()
                            .map(|(_, f)| f.is_par2)
                            .unwrap_or(false)
                    {
                        break;
                    }
                    let must_not_block_for_permit = !active_files.is_empty()
                        || !pending_finalizations.is_empty()
                        || in_flight_segments > 0
                        || !decode_tasks.is_empty();
                    let handle_permit = match self.open_handles_sem.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(tokio::sync::TryAcquireError::Closed) => {
                            return Err(NzbError::Storage(
                                "Open file handle limiter closed".into(),
                            ));
                        }
                        Err(tokio::sync::TryAcquireError::NoPermits)
                            if must_not_block_for_permit =>
                        {
                            break;
                        }
                        Err(tokio::sync::TryAcquireError::NoPermits) => {
                            if ready_to_send.is_empty() {
                                file_admission_blocked_since.get_or_insert_with(Instant::now);
                                control.set_starvation_phase(StarvationPhase::Runnable);
                            }
                            probe.record(
                                Instant::now(),
                                Reading {
                                    signal: Signal::Handles,
                                    disk_p95_ms: (telemetry.disk_write_hist.total_ops > 0)
                                        .then(|| telemetry.disk_write_hist.p95_ms()),
                                    request_limit: wire_max_inflight,
                                    decode_bytes: decode_budget.used_bytes(),
                                    decode_limit: decode_budget.budget().capacity_bytes(),
                                    remaining: segments_total
                                        .saturating_sub(segments_ok)
                                        .saturating_sub(segments_missing),
                                    ..Default::default()
                                },
                            );
                            let permit_res = self.acquire_handle_permit_interruptible(job).await;
                            probe.clear_handle_wait();
                            if let Some(since) = file_admission_blocked_since.take() {
                                telemetry
                                    .record(TelemetryEvent::FileAdmissionBlocked(since.elapsed()));
                            }
                            match permit_res? {
                                Ok(permit) => permit,
                                Err(stop_out) => {
                                    if matches!(stop_out, DownloadPhaseOutcome::Cancelled) {
                                        control.request_abort();
                                    } else {
                                        control.request_stop_sending();
                                    }
                                    work_tx.take();
                                    admission::clear_ready_to_send(
                                        &mut ready_to_send,
                                        &mut dispatch_meta,
                                        &mut active_files,
                                    );
                                    early_outcome = Some(stop_out);
                                    break;
                                }
                            }
                        }
                    };
                    if let Some(since) = file_admission_blocked_since.take() {
                        telemetry.record(TelemetryEvent::FileAdmissionBlocked(since.elapsed()));
                    }
                    let pre_active_len = active_files.len();
                    let (order_idx, file) = pending_files.pop_front().unwrap();
                    if let Some(fail_out) = self
                        .admit_next_pending_file(
                            job,
                            &cfg,
                            order_idx,
                            file,
                            handle_permit,
                            DB_BATCH_SIZE,
                            pending_files.is_empty(),
                            &mut par2_pending_files,
                            &mut streaming_par2,
                            &mut persisted_clean_files,
                            &mut persisted_clean_crc_flags,
                            &job_file_crc_flags,
                            &mut active_files,
                            &mut pending_finalizations,
                            &mut deferred_tentative,
                            &mut du_session,
                            &mut missing_data_segments,
                            &mut has_confirmed_recovery,
                            &mut uninspected_recovery_candidates,
                            &dedup_sibling_indices,
                            &ignorable_aux_indices,
                            &mut segments_ok,
                            &mut segments_missing,
                            &mut file_missing_segs,
                            &file_total_segs,
                            &mut telemetry,
                            &mut disk_coord,
                            &mut db_writer,
                            &mut dispatch_meta,
                            &mut ready_to_send,
                        )
                        .await?
                    {
                        control.request_abort();
                        early_outcome = Some(fail_out);
                        break;
                    }
                    if pre_active_len >= admission_policy.max_active_files
                        && active_files.len() > pre_active_len
                    {
                        telemetry.record(TelemetryEvent::ExtraAdmission);
                        if unpack_credit
                            && admit_snap.normal_active + 1 == admission_policy.max_active_files
                        {
                            telemetry.du_lookahead_admissions += 1;
                        }
                    }
                    disk_coord.observe_admission_snapshot(
                        admission::classify_active_files(
                            &active_files,
                            &dispatch_meta,
                            &control,
                            waiting_order(
                                &du_session,
                                ready_to_send.is_empty(),
                                in_flight_segments,
                            ),
                        )
                        .0,
                    );
                }

                if early_outcome.is_some() {
                    break;
                }

                // 3. Pump ready segments into the single job-level stream within the decoupled
                //    resident decoded RAM budget, wire command window, and async disk queue cap.
                let awaiting_fail_fast_finalize = missing_data_segments > 0
                    && !(can_repair
                        && (has_confirmed_recovery || !uninspected_recovery_candidates.is_empty()))
                    && (!pending_finalizations.is_empty()
                        || active_files
                            .values()
                            .any(|af| af.awaiting_finalize_op.is_some()));
                let disk_budget_ok = disk_coord
                    .queue_budget(awaiting_fail_fast_finalize)
                    .can_dispatch_work;
                if let Some(ref tx) = work_tx {
                    control.set_remaining_articles(
                        segments_total
                            .saturating_sub(segments_ok)
                            .saturating_sub(segments_missing),
                    );
                    let mut dispatched_this_step = 0usize;
                    let mut stopped_reasons = BudgetBlockReasons::NONE;
                    while let Some(&(_, next_budget)) = ready_to_send.front() {
                        let resident_payload_bytes = decode_budget.used_bytes();
                        let reasons = BudgetBlockReasons::from_conditions(
                            disk_budget_ok,
                            in_flight_segments + hedges.extra,
                            wire_max_inflight,
                            in_flight_budget_bytes + hedges.extra_bytes,
                            next_budget,
                            wire_byte_ceiling,
                            resident_payload_bytes,
                            pipeline_limits.inflight_byte_budget,
                        );
                        if !reasons.is_empty() {
                            stopped_reasons = reasons;
                            break;
                        }
                        let (work, budget) = ready_to_send.pop_front().unwrap();
                        let work_id = work.item.id;
                        let (date, dispatched_fidx) = {
                            let meta_ref = dispatch_meta.get(work.item.id);
                            (meta_ref.post_date, meta_ref.file_index)
                        };
                        let hint = active_files
                            .get(&dispatched_fidx)
                            .and_then(|af| du_session.article_hint(af.order_idx));
                        match tx.try_send((work, date, hint)) {
                            Ok(()) => {
                                dispatched_this_step += 1;
                                let sent = Instant::now();
                                if in_flight_segments == decode_tasks.len() {
                                    flight_started = sent;
                                }
                                tail_metrics.start(
                                    segments_total
                                        .saturating_sub(segments_ok)
                                        .saturating_sub(segments_missing),
                                    sent,
                                );
                                dispatch_meta
                                    .get_mut(work_id)
                                    .first_dispatched_at
                                    .get_or_insert(sent);
                                if let Some(af) = active_files.get_mut(&dispatched_fidx) {
                                    af.undispatched_segments =
                                        af.undispatched_segments.saturating_sub(1);
                                }
                                if let Some((stalled_at, prev_reasons)) =
                                    budget_blocked_since.take()
                                {
                                    telemetry.record(TelemetryEvent::BudgetBlocked(
                                        stalled_at.elapsed(),
                                        prev_reasons,
                                    ));
                                }
                                in_flight_budget_bytes =
                                    in_flight_budget_bytes.saturating_add(budget);
                                in_flight_segments += 1;
                                telemetry.record(TelemetryEvent::Inflight(
                                    in_flight_segments,
                                    in_flight_budget_bytes,
                                ));
                            }
                            Err(mpsc::error::TrySendError::Full((work, _, _))) => {
                                telemetry.record(TelemetryEvent::WorkChanFullHit);
                                ready_to_send.push_front((work, budget));
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed((work, _, _))) => {
                                let meta = dispatch_meta.remove(work.item.id);
                                if let Some(af) = active_files.get_mut(&meta.file_index) {
                                    af.undispatched_segments =
                                        af.undispatched_segments.saturating_sub(1);
                                    if meta.is_retry {
                                        af.pending_retry_segments =
                                            af.pending_retry_segments.saturating_sub(1);
                                    }
                                }
                                work_tx.take();
                                break;
                            }
                        }
                    }
                    if dispatched_this_step != 0 {
                        hedges.reset_grace();
                    }
                    hedges.dispatch(
                        &mut dispatch_meta,
                        &control,
                        effective_depth >= 2
                            && pending_files.is_empty()
                            && ready_to_send.is_empty()
                            && disk_budget_ok
                            && !control.is_stop_sending()
                            && decode_budget.used_bytes() < pipeline_limits.inflight_byte_budget,
                        in_flight_segments,
                        segments_total,
                        wire_max_inflight.saturating_sub(in_flight_segments),
                        wire_byte_ceiling.saturating_sub(in_flight_budget_bytes),
                        |work, date| control.try_dispatch_hedge(work, date),
                        &mut telemetry,
                    );
                    if !stopped_reasons.is_empty() {
                        if dispatched_this_step == 0 {
                            telemetry.record(TelemetryEvent::BudgetThrottleHit);
                        }
                        match budget_blocked_since {
                            None => {
                                budget_blocked_since = Some((Instant::now(), stopped_reasons));
                            }
                            Some((stalled_at, prev_reasons)) if prev_reasons != stopped_reasons => {
                                telemetry.record(TelemetryEvent::BudgetBlocked(
                                    stalled_at.elapsed(),
                                    prev_reasons,
                                ));
                                budget_blocked_since = Some((Instant::now(), stopped_reasons));
                            }
                            Some(_) => {}
                        }
                    } else if let Some((stalled_at, prev_reasons)) = budget_blocked_since.take() {
                        telemetry.record(TelemetryEvent::BudgetBlocked(
                            stalled_at.elapsed(),
                            prev_reasons,
                        ));
                    }
                }
            }

            // A pause or shutdown can start before the winning BODY arrives.
            // Continue draining useful work, then stop only the redundant reads
            // before waiting for the result channel to close.
            if in_flight_segments == 0
                && decode_tasks.is_empty()
                && (control.is_stop_sending()
                    || (pending_files.is_empty() && ready_to_send.is_empty()))
            {
                if hedges.extra > 0 && !tail_stop.swap(true, Ordering::SeqCst) {
                    control.notify.notify_waiters();
                }
                work_tx.take();
            }

            if !control.is_abort_reads() {
                disk_coord.spill_assemblers_under_memory_pressure(
                    &mut active_files,
                    pipeline_limits.inflight_byte_budget,
                )?;
            }

            if disk_coord.has_queued_completions() {
                continue;
            }

            let awaiting_fail_fast_for_wait = missing_data_segments > 0
                && !(can_repair
                    && (has_confirmed_recovery || !uninspected_recovery_candidates.is_empty()))
                && (!pending_finalizations.is_empty()
                    || active_files
                        .values()
                        .any(|af| af.awaiting_finalize_op.is_some()));
            let DiskQueueBudget {
                has_pending_work: has_disk_work,
                can_dispatch_work: disk_ok_for_wait,
                disk_backpressured: disk_bp_for_wait,
            } = disk_coord.queue_budget(awaiting_fail_fast_for_wait);
            let (post_snapshot, _) = admission::classify_active_files(
                &active_files,
                &dispatch_meta,
                &control,
                waiting_order(&du_session, ready_to_send.is_empty(), in_flight_segments),
            );
            telemetry.record(TelemetryEvent::DrainingFiles(post_snapshot.draining));
            disk_coord.observe_admission_snapshot(post_snapshot);

            let par2_barrier_active = par2_pending_files > 0
                && !pending_files
                    .front()
                    .map(|(_, f)| f.is_par2)
                    .unwrap_or(false);
            if !control.is_stop_sending()
                && work_tx.is_some()
                && !pending_files.is_empty()
                && !par2_barrier_active
                && ready_to_send.len() < pipeline_limits.ready_queue_cap
                && self.open_handles_sem.available_permits() > 0
                && admission::can_admit_next_file(post_snapshot, admission_policy, disk_bp_for_wait)
            {
                if let Some(since) = file_admission_blocked_since.take() {
                    telemetry.record(TelemetryEvent::FileAdmissionBlocked(since.elapsed()));
                }
                continue;
            }
            if rx_closed
                && decode_tasks.is_empty()
                && !has_disk_work
                && pending_finalizations.is_empty()
            {
                break;
            }

            let resident_for_wait = decode_budget.used_bytes();
            let has_dispatch_budget_headroom = disk_ok_for_wait
                && (in_flight_segments + hedges.extra == 0
                    || (in_flight_segments + hedges.extra < wire_max_inflight
                        && in_flight_budget_bytes + hedges.extra_bytes < wire_byte_ceiling
                        && resident_for_wait < pipeline_limits.inflight_byte_budget));
            let handle_permits_available = (active_files.is_empty()
                && pending_finalizations.is_empty())
                || self.open_handles_sem.available_permits() > 0;
            admission::update_wait_admission_telemetry(
                &control,
                work_tx.is_some(),
                !pending_files.is_empty(),
                par2_barrier_active,
                ready_to_send.is_empty(),
                budget_blocked_since.is_some(),
                has_dispatch_budget_headroom,
                disk_bp_for_wait,
                handle_permits_available,
                post_snapshot,
                admission_policy,
                &mut file_admission_blocked_since,
                &mut telemetry,
            );

            enum StepEvent {
                DiskWrite(DiskEventStep),
                Received(Option<FetchWorkResult>),
                Decoded(std::result::Result<DecodeTaskOutput, tokio::task::JoinError>),
                CanFeed,
                Tick,
            }

            let can_recv = !rx_closed && decode_tasks.len() < decode_limit;
            let has_decodes = !decode_tasks.is_empty();
            let can_feed_wire = !control.is_stop_sending()
                && work_tx.is_some()
                && disk_ok_for_wait
                && ready_to_send.front().is_some_and(|&(_, b)| {
                    in_flight_segments + hedges.extra == 0
                        || (in_flight_budget_bytes.saturating_add(b) + hedges.extra_bytes
                            <= wire_byte_ceiling
                            && in_flight_segments + hedges.extra < wire_max_inflight)
                });
            let can_feed_wait = can_feed_wire
                && (in_flight_segments + hedges.extra == 0
                    || resident_for_wait < pipeline_limits.inflight_byte_budget);
            let wait_decode_budget = can_feed_wire && !can_feed_wait;
            let has_assembler_cache = !control.is_abort_reads()
                && active_files
                    .values()
                    .any(|af| af.awaiting_finalize_op.is_none() && af.assembler.cached_bytes() > 0);

            let select_started = Instant::now();
            if probe.due(select_started) {
                let reasons = budget_blocked_since.map_or(BudgetBlockReasons::NONE, |(_, r)| r);
                let remaining = segments_total
                    .saturating_sub(segments_ok)
                    .saturating_sub(segments_missing);
                let inflight = in_flight_segments + hedges.extra;
                let gap = select_started.saturating_duration_since(
                    telemetry
                        .last_primary_request_at
                        .unwrap_or(flight_started)
                        .max(flight_started),
                );
                let signal = if control.is_stop_sending() || remaining == 0 {
                    Signal::Draining
                } else if awaiting_fail_fast_for_wait {
                    Signal::Unknown
                } else if disk_bp_for_wait {
                    Signal::Disk
                } else if reasons.has(BudgetBlockReasons::DECODE_MEMORY)
                    || decode_budget.budget().max_waiting_bytes()
                        > decode_budget.budget().available_bytes()
                {
                    Signal::Memory
                } else if in_flight_segments > decode_tasks.len()
                    && can_recv
                    && gap >= Duration::from_secs(3)
                {
                    if remaining <= 16 {
                        Signal::Tail
                    } else {
                        Signal::AwaitingResponse
                    }
                } else if reasons.has(BudgetBlockReasons::WIRE_BYTES) {
                    Signal::ByteLimit
                } else if reasons.has(BudgetBlockReasons::INFLIGHT_LIMIT) {
                    Signal::RequestLimit
                } else if file_admission_blocked_since.is_some() {
                    Signal::Admission
                } else {
                    Signal::Unknown
                };
                probe.record(
                    select_started,
                    Reading {
                        signal,
                        inflight,
                        request_limit: wire_max_inflight,
                        remaining,
                        decode_bytes: resident_for_wait,
                        decode_limit: decode_budget.budget().capacity_bytes(),
                        disk_p95_ms: (telemetry.disk_write_hist.total_ops > 0)
                            .then(|| telemetry.disk_write_hist.p95_ms()),
                        response_gap_ms: if in_flight_segments > decode_tasks.len() {
                            Some(gap.as_millis() as u64)
                        } else {
                            telemetry.last_primary_request_at.map(|at| {
                                select_started.saturating_duration_since(at).as_millis() as u64
                            })
                        },
                    },
                );
            }
            let event = tokio::select! {
                biased;
                disk_step = disk_coord.next_event_step(&mut active_files, &mut telemetry), if has_disk_work => {
                    match disk_step {
                        Some(step) => StepEvent::DiskWrite(step),
                        None => StepEvent::Tick,
                    }
                }
                decoded = decode_tasks.next(), if has_decodes => {
                    match decoded {
                        Some(res) => StepEvent::Decoded(res),
                        None => StepEvent::Tick,
                    }
                }
                recv = rx.recv(), if can_recv => StepEvent::Received(recv),
                res = async {
                    match work_tx.as_ref() {
                        Some(tx) => tx.reserve().await.is_ok(),
                        None => false,
                    }
                }, if can_feed_wait => {
                    if !res {
                        work_tx.take();
                    }
                    StepEvent::CanFeed
                }
                _ = decode_budget.wait_below(pipeline_limits.inflight_byte_budget), if wait_decode_budget => {
                    StepEvent::CanFeed
                }
                _ = decode_budget.wait_memory_pressure(), if has_assembler_cache => {
                    StepEvent::Tick
                }
                _ = self.shutdown_notify.notified(), if !control.is_stop_sending() || pause_drain_started_at.is_some() => {
                    control.request_stop_sending();
                    pause_drain_started_at = None;
                    StepEvent::Tick
                }
                _ = self.drain_interrupt_notify.notified(), if !control.is_abort_reads() && pause_drain_started_at.is_none() => {
                    StepEvent::Tick
                }
                _ = async {
                    if let Some(started) = pause_drain_started_at {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(
                            started + pause_drain_grace,
                        ))
                        .await;
                    }
                }, if pause_drain_started_at.is_some()
                    && !self.is_shutdown_requested()
                    && !control.is_abort_reads()
                    && !rx_closed =>
                {
                    StepEvent::Tick
                }
                _ = poll_tick.tick() => StepEvent::Tick,
            };
            telemetry.record(TelemetryEvent::SelectWait(select_started.elapsed()));

            let mut ready_decoded = None;

            match event {
                StepEvent::DiskWrite(disk_step) => match disk_step {
                    DiskEventStep::BatchFlushed => {
                        stats_dirty_segs += 1;
                        let total_dirty_rows: usize = active_files
                            .values()
                            .map(|af| af.pending_db_verified.len() + af.pending_db_states.len())
                            .sum();
                        if total_dirty_rows >= DB_BATCH_SIZE
                            || last_db_flush.elapsed() >= DB_FLUSH_INTERVAL
                        {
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
                                    DB_BATCH_SIZE,
                                    !control.is_stop_sending(),
                                    &mut last_flushed_warnings_len,
                                    &mut telemetry,
                                )
                                .await?;
                            last_db_flush = Instant::now();
                        }
                    }
                    DiskEventStep::ReadyToFinalize {
                        file_index,
                        flushed_len,
                    } => {
                        if let Some(af) = active_files.remove(&file_index) {
                            if let Some(fail_out) = self
                                .complete_or_enqueue_barriered_file(
                                    job,
                                    &cfg,
                                    af,
                                    flushed_len,
                                    !pending_files.is_empty(),
                                    &mut par2_pending_files,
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
                                    &mut has_confirmed_recovery,
                                    &mut uninspected_recovery_candidates,
                                    &dedup_sibling_indices,
                                    &ignorable_aux_indices,
                                    &mut segments_missing,
                                    &mut file_missing_segs,
                                    &file_total_segs,
                                )
                                .await?
                            {
                                control.request_abort();
                                early_outcome = Some(fail_out);
                                break;
                            }
                        }
                    }
                    DiskEventStep::OtherOpCompleted => {}
                    DiskEventStep::FatalError(fail_out) => {
                        control.request_abort();
                        early_outcome = Some(fail_out);
                        break;
                    }
                },
                StepEvent::CanFeed => {
                    // Loop top will immediately try_send the front of `ready_to_send`.
                }
                StepEvent::Tick => {
                    if last_db_flush.elapsed() >= DB_FLUSH_INTERVAL {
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
                                DB_BATCH_SIZE,
                                !control.is_stop_sending(),
                                &mut last_flushed_warnings_len,
                                &mut telemetry,
                            )
                            .await?;
                        last_db_flush = Instant::now();
                    }
                    if !control.is_stop_sending()
                        && (in_flight_segments > 0 || !decode_tasks.is_empty())
                        && last_progress_at.elapsed()
                            >= Duration::from_secs(DOWNLOAD_STALL_WARN_SECS)
                        && last_stall_warn_at.is_none_or(|t| {
                            t.elapsed() >= Duration::from_secs(DOWNLOAD_STALL_WARN_SECS)
                        })
                    {
                        tracing::warn!(
                            component = "download",
                            nzo_id = %job.nzo_id,
                            stalled_secs = last_progress_at.elapsed().as_secs(),
                            in_flight_segments,
                            ready_to_send = ready_to_send.len(),
                            decode_tasks = decode_tasks.len(),
                            active_files = active_files.len(),
                            segments_ok,
                            segments_missing,
                            bytes_downloaded = job.bytes_downloaded,
                            "Download stalled with no segment progress"
                        );
                        last_stall_warn_at = Some(Instant::now());
                    }
                }
                StepEvent::Received(None) => {
                    rx_closed = true;
                }
                StepEvent::Received(Some(work_res)) => {
                    let Some(work_res) = hedges.accept(
                        work_res,
                        &dispatch_meta,
                        &streaming_par2,
                        &active_files,
                        &mut telemetry,
                    ) else {
                        continue;
                    };
                    let received_at = Instant::now();
                    hedges.reset_grace();
                    last_progress_at = received_at;
                    last_stall_warn_at = None;
                    telemetry.record(TelemetryEvent::PrimaryRequestFinished(received_at));
                    let (declared_bytes, file_index) = if work_res.tried_providers.is_empty() {
                        let meta_ref = dispatch_meta.get(work_res.id);
                        (meta_ref.declared_bytes, meta_ref.file_index)
                    } else {
                        let meta_mut = dispatch_meta.get_mut(work_res.id);
                        for srv in &work_res.tried_providers {
                            if !srv.is_empty()
                                && !meta_mut.excluded_servers.iter().any(|s| s == srv)
                            {
                                meta_mut.excluded_servers.push(srv.clone());
                            }
                        }
                        (meta_mut.declared_bytes, meta_mut.file_index)
                    };
                    total_bytes_tried =
                        total_bytes_tried.saturating_add(work_res.wire_bytes.max(declared_bytes));
                    let srv_stat_key = if work_res.provider_id.is_empty() {
                        "pool".to_string()
                    } else {
                        work_res.provider_id.clone()
                    };
                    let mut memory_permit = work_res.memory_permit;
                    match work_res.outcome {
                        Ok(raw_body) => {
                            {
                                let entry = per_server.entry(srv_stat_key).or_default();
                                entry.ok = entry.ok.saturating_add(1);
                                entry.bytes = entry
                                    .bytes
                                    .saturating_add(work_res.wire_bytes.max(raw_body.len() as u64));
                            }
                            let id = work_res.id;
                            let provider_id = work_res.provider_id;
                            let pre_decoded = work_res.decoded;
                            let par2_spec = if cfg.par2_streaming_verify {
                                active_files
                                    .get(&file_index)
                                    .filter(|af| !af.file.is_par2)
                                    .and_then(|af| streaming_par2.file_spec(&af.file.filename))
                            } else {
                                None
                            };
                            let full_md5 = cfg.par2_full_md5_verify;
                            if pre_decoded.is_none() || (par2_spec.is_some() && full_md5) {
                                telemetry.record(TelemetryEvent::DecodedBlocking);
                                dispatch_meta.get_mut(id).awaiting_decode = true;
                                decode_tasks.push(tokio::task::spawn_blocking(move || {
                                    let decoded = match pre_decoded {
                                        Some(d) => {
                                            if !raw_body.is_empty() {
                                                nzbrush_core::storage::release_article_buf(
                                                    raw_body,
                                                );
                                            }
                                            d
                                        }
                                        None => {
                                            let d = decode_yenc(&raw_body);
                                            nzbrush_core::storage::release_article_buf(raw_body);
                                            d
                                        }
                                    };
                                    if let Some(ref mut p) = memory_permit {
                                        let len = decoded.as_ref().ok().map_or(0, |f| f.data.len());
                                        p.adjust_to(len);
                                    }
                                    let par2_work = NzbEngine::compute_streaming_par2_work(
                                        &decoded,
                                        par2_spec.as_deref(),
                                        full_md5,
                                    );
                                    (
                                        id,
                                        provider_id,
                                        received_at,
                                        decoded,
                                        par2_work,
                                        memory_permit,
                                    )
                                }));
                            } else if let Some(decoded) = pre_decoded {
                                if !raw_body.is_empty() {
                                    nzbrush_core::storage::release_article_buf(raw_body);
                                }
                                if let Some(ref mut p) = memory_permit {
                                    let len = decoded.as_ref().ok().map_or(0, |f| f.data.len());
                                    p.adjust_to(len);
                                }
                                telemetry.record(TelemetryEvent::DecodedInline);
                                // Fast CRC32-first streaming verification reuses yEnc's already-verified
                                // segment CRC32 for segments inside a slice and combines partial runs
                                // across unaligned or multi-article slices with zero disk re-reads.
                                let par2_work = NzbEngine::compute_streaming_par2_work(
                                    &decoded,
                                    par2_spec.as_deref(),
                                    false,
                                );
                                ready_decoded = Some((
                                    id,
                                    provider_id,
                                    received_at,
                                    decoded,
                                    par2_work,
                                    memory_permit,
                                ));
                            }
                        }
                        Err(err) => {
                            drop(memory_permit);
                            let mut meta = dispatch_meta.remove(work_res.id);
                            if meta.is_retry {
                                if let Some(af) = active_files.get_mut(&meta.file_index) {
                                    af.pending_retry_segments =
                                        af.pending_retry_segments.saturating_sub(1);
                                }
                            }
                            in_flight_budget_bytes =
                                in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
                            in_flight_segments = in_flight_segments.saturating_sub(1);
                            telemetry.record(TelemetryEvent::Inflight(
                                in_flight_segments,
                                in_flight_budget_bytes,
                            ));

                            if matches!(err, NntpError::ArticleNotFound) {
                                if !(work_res.provider_id.is_empty()
                                    && meta.last_corrupt_err.is_some())
                                {
                                    per_server.entry(srv_stat_key.clone()).or_default().missing +=
                                        1;
                                }
                            } else {
                                per_server.entry(srv_stat_key.clone()).or_default().err += 1;
                            }

                            if err.is_temporary_provider_backoff() {
                                // Temporary concurrent IP/connection limit or temporary auth
                                // backend outage: preserve this segment as Pending.
                                let srv = if work_res.provider_id.is_empty() {
                                    "NNTP provider".to_string()
                                } else {
                                    work_res.provider_id.clone()
                                };
                                let scope = self.pool.wait_scope_for_server_name(&srv);
                                if scope == ProviderWaitScope::JobOnly {
                                    // Keep draining all segments served by healthy providers in
                                    // this wave; defer only after the stream finishes naturally.
                                    if deferred_job_only_fallback.is_none() {
                                        let epoch = self.pool.provider_success_epoch(&srv);
                                        deferred_job_only_fallback =
                                            Some((srv, err.to_string(), epoch));
                                    }
                                    let file_idx = meta.file_index;
                                    let mut finished_deferred_file = false;
                                    if let Some(af) = active_files.get_mut(&file_idx) {
                                        af.deferred_segments += 1;
                                        af.remaining_segments =
                                            af.remaining_segments.saturating_sub(1);
                                        finished_deferred_file = af.remaining_segments == 0;
                                    }
                                    if finished_deferred_file {
                                        disk_coord.flush_assembler_batches(
                                            file_idx,
                                            &mut active_files,
                                            &cfg,
                                            None,
                                            pipeline_limits.inflight_byte_budget,
                                            true,
                                        )?;
                                    }
                                    continue;
                                }
                                let success_epoch_at_failure =
                                    self.pool.provider_success_epoch(&srv);
                                let (retry_after_secs, manual_resume_required, wave_id) =
                                    self.pool.next_escalated_pause_for_server_name(&srv);
                                control.request_stop_sending();
                                early_outcome =
                                    Some(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                                        TemporaryProviderUnavailable {
                                            server_name: srv,
                                            reason: err.to_string(),
                                            retry_after_secs,
                                            manual_resume_required,
                                            scope,
                                            wave_id,
                                            from_active_backoff: false,
                                            success_epoch_at_failure,
                                            single_retry_only: false,
                                        },
                                    ));
                                break;
                            }
                            if let NntpError::AuthFailed(_) = &err {
                                // Credential rejection across all available providers: keep segments
                                // Pending and surface the provider's verbatim authentication error.
                                let srv = if work_res.provider_id.is_empty() {
                                    "NNTP provider".to_string()
                                } else {
                                    work_res.provider_id.clone()
                                };
                                control.request_stop_sending();
                                early_outcome = Some(DownloadPhaseOutcome::PausedByProviderAuth(
                                    ProviderAuthFailure {
                                        server_name: srv,
                                        reason: err.to_string(),
                                    },
                                ));
                                break;
                            }

                            segments_missing = segments_missing.saturating_add(1);
                            tail_metrics.terminal(
                                segments_total,
                                segments_ok,
                                segments_missing,
                                received_at,
                            );

                            let file_idx = meta.file_index;
                            let seg_number = meta.seg_number;
                            let attempts = meta.attempts + 1;
                            let mut finished_file = false;
                            if transport_failure.is_none()
                                && matches!(
                                    err,
                                    NntpError::ConnectFailed(_)
                                        | NntpError::Proxy(_)
                                        | NntpError::Tls(_)
                                        | NntpError::Timeout
                                        | NntpError::ConnectionClosed
                                        | NntpError::ServiceUnavailable(_)
                                )
                            {
                                transport_failure = Some(match &err {
                                    NntpError::ConnectFailed(reason)
                                        if work_res.provider_id.is_empty() =>
                                    {
                                        format!("Download failed - {reason}")
                                    }
                                    _ => format!("Download failed - {srv_stat_key}: {err}"),
                                });
                            }
                            if let Some(af) = active_files.get_mut(&file_idx) {
                                if !(af.file.is_par2
                                    || af.file.is_par2_recovery
                                    || af.detected_par2_payload
                                    || ignorable_aux_indices.contains(&af.file.file_index))
                                {
                                    missing_data_segments += 1;
                                    af.counted_missing_data_segs += 1;
                                }
                                NzbEngine::record_file_missing(
                                    &mut file_missing_segs,
                                    &file_total_segs,
                                    file_idx,
                                    &af.file.filename,
                                    1,
                                );
                                match err {
                                    NntpError::CorruptPayload(ref reason) => {
                                        if !work_res.provider_id.is_empty()
                                            && !meta
                                                .excluded_servers
                                                .iter()
                                                .any(|s| s == &work_res.provider_id)
                                        {
                                            meta.excluded_servers
                                                .push(work_res.provider_id.clone());
                                        }
                                        af.pending_db_states.push((
                                            seg_number,
                                            SegmentState::Failed,
                                            attempts,
                                        ));
                                        job.warnings.push(format!(
                                            "Segment {} of '{}' failed integrity check: {reason}",
                                            seg_number, af.file.filename
                                        ));
                                        let log_fname = sanitize_log_filename(&af.file.filename);
                                        if corrupt_warns.allow_warn() {
                                            tracing::warn!(
                                                component = "download",
                                                nzo_id = %job.nzo_id,
                                                server = %srv_stat_key,
                                                file = %log_fname,
                                                segment = seg_number,
                                                reason = %reason,
                                                excluded_servers = ?meta.excluded_servers,
                                                "Segment failed integrity check across all providers"
                                            );
                                        } else {
                                            tracing::debug!(
                                                component = "download",
                                                nzo_id = %job.nzo_id,
                                                server = %srv_stat_key,
                                                file = %log_fname,
                                                segment = seg_number,
                                                reason = %reason,
                                                excluded_servers = ?meta.excluded_servers,
                                                "Segment failed integrity check across all providers"
                                            );
                                        }
                                    }
                                    NntpError::ArticleNotFound => {
                                        if let Some(ref prev_err) = meta.last_corrupt_err {
                                            af.pending_db_states.push((
                                                seg_number,
                                                SegmentState::Failed,
                                                attempts,
                                            ));
                                            job.warnings.push(format!(
                                                "Segment {} of '{}' failed integrity check: {prev_err}",
                                                seg_number, af.file.filename
                                            ));
                                        } else {
                                            af.pending_db_states.push((
                                                seg_number,
                                                SegmentState::Missing,
                                                attempts,
                                            ));
                                        }
                                    }
                                    other => {
                                        af.pending_db_states.push((
                                            seg_number,
                                            SegmentState::Failed,
                                            attempts,
                                        ));
                                        job.warnings.push(format!(
                                            "Segment {} of '{}' download error: {other}",
                                            seg_number, af.file.filename
                                        ));
                                    }
                                }
                                af.remaining_segments = af.remaining_segments.saturating_sub(1);
                                finished_file = af.remaining_segments == 0;
                            } else if !ignorable_aux_indices.contains(&file_idx) {
                                missing_data_segments += 1;
                            }
                            if finished_file {
                                disk_coord.flush_assembler_batches(
                                    file_idx,
                                    &mut active_files,
                                    &cfg,
                                    None,
                                    pipeline_limits.inflight_byte_budget,
                                    true,
                                )?;
                            }
                        }
                    }
                }
                StepEvent::Decoded(Err(join_err)) => {
                    control.request_abort();
                    let _ = disk_coord
                        .shutdown(
                            true,
                            &mut active_files,
                            &mut deferred_tentative,
                            &mut telemetry,
                        )
                        .await;
                    db_writer.abort_and_shutdown(&mut telemetry).await;
                    return Err(NzbError::Storage(format!(
                        "yEnc decode worker panicked: {join_err}"
                    )));
                }
                StepEvent::Decoded(Ok((
                    id,
                    provider_id,
                    received_at,
                    decoded,
                    par2_work,
                    memory_permit,
                ))) => {
                    last_progress_at = Instant::now();
                    last_stall_warn_at = None;
                    ready_decoded = Some((
                        id,
                        provider_id,
                        received_at,
                        decoded,
                        par2_work,
                        memory_permit,
                    ));
                }
            }

            if let Some((
                work_id,
                first_srv,
                received_at,
                decoded_res,
                mut par2_work,
                mut memory_permit,
            )) = ready_decoded
            {
                let (budget_bytes, file_index, post_date, seg_number) = {
                    let meta_ref = dispatch_meta.get_mut(work_id);
                    meta_ref.awaiting_decode = false;
                    (
                        meta_ref.budget_bytes,
                        meta_ref.file_index,
                        meta_ref.post_date,
                        meta_ref.seg_number,
                    )
                };
                in_flight_budget_bytes = in_flight_budget_bytes.saturating_sub(budget_bytes);
                in_flight_segments = in_flight_segments.saturating_sub(1);
                telemetry.record(TelemetryEvent::Inflight(
                    in_flight_segments,
                    in_flight_budget_bytes,
                ));

                let current_spec = active_files
                    .get(&file_index)
                    .filter(|af| !af.file.is_par2)
                    .and_then(|af| streaming_par2.file_spec(&af.file.filename));
                let checked_decoded =
                    NzbEngine::validate_frame_against_spec(decoded_res, current_spec.as_deref());

                // On corrupt yEnc / CRC mismatch / PAR2 boundary violation, re-inject ONLY this
                // segment into the live dynamic stream with failed providers excluded rather than
                // blocking the consumer loop on a separate `fetch_batch_excluding` call.
                let (final_decoded, meta) = match checked_decoded {
                    Ok(frame) => (Ok(frame), dispatch_meta.remove(work_id)),
                    Err(first_err) => {
                        drop(memory_permit.take());
                        let failover_fname = active_files
                            .get(&file_index)
                            .map(|af| sanitize_log_filename(&af.file.filename))
                            .unwrap_or_else(|| "unknown".to_string());
                        {
                            let meta_mut = dispatch_meta.get_mut(work_id);
                            if !first_srv.is_empty() {
                                let entry = per_server.entry(first_srv.clone()).or_default();
                                entry.ok = entry.ok.saturating_sub(1);
                                entry.err = entry.err.saturating_add(1);
                                if !meta_mut.excluded_servers.iter().any(|s| s == &first_srv) {
                                    meta_mut.excluded_servers.push(first_srv.clone());
                                }
                            }
                            meta_mut.last_corrupt_err = Some(first_err.to_string());
                        }
                        let has_remaining_provider = self.pool.has_configured_provider_excluding(
                            post_date,
                            &dispatch_meta.get(work_id).excluded_servers,
                        );
                        if corrupt_warns.allow_warn() {
                            tracing::warn!(
                                component = "download",
                                nzo_id = %job.nzo_id,
                                server = %first_srv,
                                file = %failover_fname,
                                segment = seg_number,
                                reason = %first_err,
                                has_remaining_provider,
                                excluded_servers = ?dispatch_meta.get(work_id).excluded_servers,
                                "yEnc decode/CRC/boundary check failed; evaluating provider failover"
                            );
                        } else {
                            tracing::debug!(
                                component = "download",
                                nzo_id = %job.nzo_id,
                                server = %first_srv,
                                file = %failover_fname,
                                segment = seg_number,
                                reason = %first_err,
                                has_remaining_provider,
                                excluded_servers = ?dispatch_meta.get(work_id).excluded_servers,
                                "yEnc decode/CRC/boundary check failed; evaluating provider failover"
                            );
                        }
                        if has_remaining_provider {
                            if control.is_stop_sending() || work_tx.is_none() {
                                let meta = dispatch_meta.remove(work_id);
                                if meta.is_retry {
                                    if let Some(af) = active_files.get_mut(&meta.file_index) {
                                        af.pending_retry_segments =
                                            af.pending_retry_segments.saturating_sub(1);
                                    }
                                }
                                continue;
                            }
                            let was_retry = {
                                let meta_mut = dispatch_meta.get_mut(work_id);
                                let prev = meta_mut.is_retry;
                                meta_mut.is_retry = true;
                                prev
                            };
                            if let Some(af) = active_files.get_mut(&file_index) {
                                af.undispatched_segments += 1;
                                if !was_retry {
                                    af.pending_retry_segments += 1;
                                }
                            }
                            let work_item = {
                                let meta_ref = dispatch_meta.get(work_id);
                                let bid = format!(
                                    "<{}>",
                                    meta_ref.message_id.trim_matches(|c| c == '<' || c == '>')
                                );
                                DynamicWorkItem {
                                    item: FetchWorkItem {
                                        id: work_id,
                                        message_id: bid,
                                        expected_bytes: meta_ref
                                            .declared_bytes
                                            .min(nzbrush_nntp::protocol::MAX_BODY_BYTES as u64)
                                            as usize,
                                    },
                                    group: meta_ref.group.as_deref().map(str::to_owned),
                                    excluded_servers: meta_ref.excluded_servers.clone(),
                                }
                            };
                            ready_to_send.push_front((work_item, budget_bytes));
                            continue;
                        }
                        (Err(first_err), dispatch_meta.remove(work_id))
                    }
                };

                let file_idx = meta.file_index;
                if meta.is_retry {
                    if let Some(af) = active_files.get_mut(&file_idx) {
                        af.pending_retry_segments = af.pending_retry_segments.saturating_sub(1);
                    }
                }
                let pre_caching_files = active_files
                    .values()
                    .filter(|af| af.assembler.cached_bytes() > 0)
                    .count();
                let pre_had_cache = active_files
                    .get(&file_idx)
                    .is_some_and(|af| af.assembler.cached_bytes() > 0);
                let other_unflushed_ram_bytes: u64 = active_files
                    .iter()
                    .filter(|(&idx, _)| idx != file_idx)
                    .map(|(_, af)| af.accepted_unflushed_bytes)
                    .sum::<u64>()
                    .saturating_add(
                        pending_finalizations
                            .values()
                            .map(|pf| pf.af.accepted_unflushed_bytes)
                            .sum::<u64>(),
                    );
                let mut accepted_caching_now = None;
                let mut stop_for_quota = false;
                let mut active_file_present = false;

                if let Some(af) = active_files.get_mut(&file_idx) {
                    active_file_present = true;
                    match final_decoded {
                        Ok(frame) => {
                            let decoded_len = frame.data.len() as u64;
                            let frame_offset = frame.offset;
                            let frame_crc32 = frame.actual_crc32;
                            let single_part_exact_len = frame.part.is_none().then_some(decoded_len);
                            let starts_with_par2_magic = frame_offset == 0
                                && frame.data.len() >= 8
                                && &frame.data[..8] == b"PAR2\0PKT";
                            // If PAR2 metadata arrived while this segment was decoding in parallel,
                            // compute slice verification against the current authoritative boundary.
                            if cfg.par2_streaming_verify
                                && !af.file.is_par2
                                && matches!(par2_work, StreamingPar2Work::None)
                            {
                                if let Some(ref spec) = current_spec {
                                    par2_work = NzbEngine::compute_streaming_par2_slice_work(
                                        spec,
                                        frame_offset,
                                        &frame.data,
                                        frame_crc32,
                                        cfg.par2_full_md5_verify,
                                    );
                                }
                            }

                            let missing_part_crc = frame.declared_part_crc32.is_none();
                            let write_seg_res = af.assembler.accept_segment_staged_with_permit(
                                meta.seg_number,
                                frame_offset,
                                frame.data,
                                frame_crc32,
                                frame.total_size,
                                frame.declared_file_crc32,
                                memory_permit.take(),
                            );
                            match write_seg_res {
                                Ok(accepted_new) => {
                                    telemetry.record(TelemetryEvent::PrimaryArticleReceived(
                                        received_at,
                                    ));
                                    if missing_part_crc {
                                        af.assembler.mark_missing_part_crc();
                                    }
                                    if starts_with_par2_magic && !af.detected_par2_payload {
                                        af.detected_par2_payload = true;
                                        if af.counted_missing_data_segs > 0 {
                                            missing_data_segments = missing_data_segments
                                                .saturating_sub(af.counted_missing_data_segs);
                                            af.counted_missing_data_segs = 0;
                                        }
                                    }
                                    // Only accepted, non-conflicting ranges count toward verified PAR2 slices.
                                    if accepted_new && cfg.par2_streaming_verify && !af.file.is_par2
                                    {
                                        match par2_work {
                                            StreamingPar2Work::None => {}
                                            StreamingPar2Work::Verified(hits) => {
                                                streaming_par2.record_verified_slices(
                                                    &af.file.filename,
                                                    &hits,
                                                );
                                            }
                                            StreamingPar2Work::Fragments(frags) => {
                                                streaming_par2.record_slice_crc_fragments(
                                                    &af.file.filename,
                                                    &frags,
                                                );
                                            }
                                        }
                                    }

                                    let effective_total = af.assembler.total_size();
                                    let effective_crc = af.assembler.declared_file_crc32();
                                    let effective_unverified =
                                        af.assembler.has_unverified_part_crc();
                                    let effective_crc_conflicted =
                                        af.assembler.declared_file_crc_conflicted();
                                    if af.last_total_size != effective_total
                                        || af.last_declared_crc32 != effective_crc
                                        || af.last_has_unverified_part_crc != effective_unverified
                                        || af.last_declared_file_crc_conflicted
                                            != effective_crc_conflicted
                                    {
                                        af.last_total_size = effective_total;
                                        af.last_declared_crc32 = effective_crc;
                                        af.last_has_unverified_part_crc = effective_unverified;
                                        af.last_declared_file_crc_conflicted =
                                            effective_crc_conflicted;
                                        af.file_meta_dirty = true;
                                    }

                                    let mut quota_exceeded = false;
                                    if accepted_new {
                                        // NOTE: SQLite `pending_db_verified` / `pending_delta_bytes`
                                        // MUST NOT be recorded here while bytes sit only in RAM;
                                        // they are populated exclusively upon `DiskWriteEvent::BatchFlushed`.
                                        af.verified_segment_count += 1;
                                        segments_ok = segments_ok.saturating_add(1);
                                        if let Some(sent) = meta.first_dispatched_at {
                                            tail_metrics.record(
                                                received_at.saturating_duration_since(sent),
                                            );
                                        }
                                        tail_metrics.terminal(
                                            segments_total,
                                            segments_ok,
                                            segments_missing,
                                            received_at,
                                        );
                                        job.bytes_downloaded += decoded_len;
                                        telemetry.accepted_bytes += decoded_len;
                                        af.accepted_unflushed_bytes += decoded_len;
                                        quota_exceeded = self.charge_quota(decoded_len);
                                    } else if af
                                        .assembler
                                        .is_range_written(frame_offset, decoded_len)
                                    {
                                        af.pending_db_verified.push((
                                            meta.seg_number,
                                            frame_offset,
                                            decoded_len,
                                            frame_crc32,
                                        ));
                                        stats_dirty_segs += 1;
                                    } else {
                                        af.pending_dup_verified.push((
                                            meta.seg_number,
                                            frame_offset,
                                            decoded_len,
                                            frame_crc32,
                                        ));
                                    }

                                    // Generation-gated `hash_16k` binding: served from in-memory
                                    // 16 KiB prefix cache without blocking on disk or `DiskWriter`.
                                    if !af.file.is_par2
                                        && !af.detected_par2_payload
                                        && af.assembler.authoritative_size().is_none()
                                    {
                                        if let Some(bound_spec) =
                                            NzbEngine::resolve_par2_spec_with_gen_cache(
                                                &mut streaming_par2,
                                                &af.file.filename,
                                                &mut af.assembler,
                                                af.file.declared_bytes,
                                                af.total_segments,
                                                single_part_exact_len,
                                                single_part_exact_len,
                                                &mut af.cached_prefix_16k_md5,
                                                &mut af.last_bind_attempt_key,
                                                &mut af.detected_par2_payload,
                                            )
                                        {
                                            let missing_before = missing_data_segments;
                                            NzbEngine::apply_par2_spec_to_active_file(
                                                job,
                                                &cfg,
                                                af,
                                                &bound_spec,
                                                other_unflushed_ram_bytes,
                                                &mut streaming_par2,
                                                &mut disk_coord,
                                                &mut db_writer,
                                                &mut telemetry,
                                                &mut missing_data_segments,
                                                &self.limiter.metrics,
                                            )
                                            .await?;
                                            let evicted = missing_data_segments
                                                .saturating_sub(missing_before)
                                                as u64;
                                            if evicted > 0 {
                                                segments_ok = segments_ok.saturating_sub(evicted);
                                                segments_missing =
                                                    segments_missing.saturating_add(evicted);
                                                NzbEngine::record_file_missing(
                                                    &mut file_missing_segs,
                                                    &file_total_segs,
                                                    af.file.file_index,
                                                    &af.file.filename,
                                                    evicted,
                                                );
                                            }
                                        }
                                    }

                                    accepted_caching_now = Some(
                                        (pre_caching_files + usize::from(!pre_had_cache)).max(1),
                                    );
                                    stop_for_quota = quota_exceeded;
                                }
                                Err(NzbError::Integrity(e)) => {
                                    if cfg.par2_streaming_verify && !af.file.is_par2 {
                                        streaming_par2.invalidate_byte_range(
                                            &af.file.filename,
                                            frame_offset,
                                            decoded_len,
                                        );
                                    }
                                    af.pending_db_states.push((
                                        meta.seg_number,
                                        SegmentState::Failed,
                                        meta.attempts + 1,
                                    ));
                                    let is_overlap_err = e.contains("overlapping")
                                        || e.contains("Conflicting duplicate segment");
                                    job.warnings.push(format!(
                                        "Segment {} of '{}' failed integrity check: {e}",
                                        meta.seg_number, af.file.filename
                                    ));
                                    if is_overlap_err {
                                        af.overlap_reject_count += 1;
                                    } else {
                                        if !(af.file.is_par2
                                            || af.file.is_par2_recovery
                                            || af.detected_par2_payload
                                            || ignorable_aux_indices.contains(&af.file.file_index))
                                        {
                                            missing_data_segments += 1;
                                            af.counted_missing_data_segs += 1;
                                        }
                                        segments_missing = segments_missing.saturating_add(1);
                                        tail_metrics.terminal(
                                            segments_total,
                                            segments_ok,
                                            segments_missing,
                                            received_at,
                                        );
                                        NzbEngine::record_file_missing(
                                            &mut file_missing_segs,
                                            &file_total_segs,
                                            af.file.file_index,
                                            &af.file.filename,
                                            1,
                                        );
                                    }
                                }
                                Err(NzbError::DiskFull(msg)) => {
                                    control.request_abort();
                                    early_outcome =
                                        Some(DownloadPhaseOutcome::PausedByDiskFull(msg));
                                    break;
                                }
                                Err(e) => {
                                    control.request_abort();
                                    early_outcome = Some(
                                        DownloadPhaseOutcome::InterruptedForRecovery(e.to_string()),
                                    );
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            af.pending_db_states.push((
                                meta.seg_number,
                                SegmentState::Failed,
                                meta.attempts + 1,
                            ));
                            job.warnings.push(format!(
                                "Segment {} of '{}' failed integrity check: {e}",
                                meta.seg_number, af.file.filename
                            ));
                            if !(af.file.is_par2
                                || af.file.is_par2_recovery
                                || af.detected_par2_payload
                                || ignorable_aux_indices.contains(&af.file.file_index))
                            {
                                missing_data_segments += 1;
                                af.counted_missing_data_segs += 1;
                            }
                            segments_missing = segments_missing.saturating_add(1);
                            tail_metrics.terminal(
                                segments_total,
                                segments_ok,
                                segments_missing,
                                received_at,
                            );
                            NzbEngine::record_file_missing(
                                &mut file_missing_segs,
                                &file_total_segs,
                                af.file.file_index,
                                &af.file.filename,
                                1,
                            );
                        }
                    }

                    if !stop_for_quota {
                        af.remaining_segments = af.remaining_segments.saturating_sub(1);
                    }
                } else {
                    if let Ok(frame) = final_decoded {
                        nzbrush_core::storage::release_article_buf(frame.data);
                    }
                    drop(memory_permit);
                }

                if active_file_present {
                    disk_coord.flush_assembler_batches(
                        file_idx,
                        &mut active_files,
                        &cfg,
                        accepted_caching_now,
                        pipeline_limits.inflight_byte_budget,
                        !stop_for_quota,
                    )?;
                    disk_coord.spill_assemblers_under_memory_pressure(
                        &mut active_files,
                        pipeline_limits.inflight_byte_budget,
                    )?;
                }
                if stop_for_quota {
                    control.request_abort();
                    early_outcome = Some(DownloadPhaseOutcome::PausedByQuota(format!(
                        "Global download quota ({} bytes) reached",
                        self.config.lock().download_quota_limit()
                    )));
                    break;
                }

                let total_dirty_rows: usize = active_files
                    .values()
                    .map(|af| af.pending_db_verified.len() + af.pending_db_states.len())
                    .sum();
                if total_dirty_rows >= DB_BATCH_SIZE || last_db_flush.elapsed() >= DB_FLUSH_INTERVAL
                {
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
                            DB_BATCH_SIZE,
                            !control.is_stop_sending(),
                            &mut last_flushed_warnings_len,
                            &mut telemetry,
                        )
                        .await?;
                    last_db_flush = Instant::now();
                }
            }
        }

        if let Some((stalled_at, reasons)) = budget_blocked_since.take() {
            telemetry.record(TelemetryEvent::BudgetBlocked(stalled_at.elapsed(), reasons));
        }
        if let Some(since) = file_admission_blocked_since.take() {
            telemetry.record(TelemetryEvent::FileAdmissionBlocked(since.elapsed()));
        }
        let exit_now = Instant::now();
        telemetry.flush_inflight(exit_now);
        telemetry.flush_draining(exit_now);
        control.set_starvation_phase(StarvationPhase::TailDrain);

        // Clean shutdown of stream & decode tasks
        work_tx.take();
        if hedges.extra > 0 {
            // The consumer is exiting early (for example a provider pause).
            // A peer still waiting for a BODY must not delay teardown.
            tail_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
        }
        drop(probe);
        drop(rx);
        drop(decode_tasks);
        let mut summary = stream_handle.await.unwrap_or_default();
        if telemetry.hedges_sent > 0 {
            normalize_hedge_cancellations(&mut summary.cancelled_items, |id| hedges.redundant(id));
        }
        let drained = segments_ok.saturating_add(segments_missing) == segments_total
            && deferred_job_only_fallback.is_none()
            && early_outcome.is_none()
            && summary.cancelled_items.is_empty()
            && !control.is_stop_sending();
        hedges.reconcile_deferral(&mut summary, drained && segments_missing == 0);
        telemetry.nntp_pipeline = summary.pipeline_telemetry;
        telemetry.tail = tail_metrics.snapshot(drained);
        telemetry.du_promoted_retries = du_session.promoted_retries();
        nzbrush_core::storage::trim_article_buf_pool(16 * 1024 * 1024);
        self.record_provider_warnings_for_job(job, &summary.provider_warnings);

        corrupt_warns.emit_suppressed_summary();

        self.complete_download_phase(
            job,
            DownloadTeardownState {
                cfg,
                dl_start,
                bytes_downloaded_at_start,
                available_par2_slices_est,
                cooldown_warnings_at_start,
                summary,
                control,
                active_files,
                pending_finalizations,
                deferred_tentative,
                pending_files,
                ready_to_send_empty: ready_to_send.is_empty(),
                persisted_clean_files,
                persisted_clean_crc_flags,
                streaming_par2,
                du_session,
                stats_dirty_segs,
                last_flushed_warnings_len,
                missing_data_segments,
                total_bytes_tried,
                segments_ok,
                segments_missing,
                segments_total,
                per_server,
                file_missing_segs,
                file_total_segs,
                early_outcome,
                transport_failure,
                deferred_job_only_fallback,
                can_repair,
                can_recover_dedup,
                has_confirmed_recovery,
                uninspected_recovery_candidates,
                dedup_groups,
                dedup_sibling_indices,
                ignorable_aux_indices,
                telemetry,
                disk_coord,
                db_writer,
            },
        )
        .await
    }
}

// A cancelled pair represents one pending segment, even if only the
// complemented (speculative) ID survived the socket teardown.
fn normalize_hedge_cancellations(items: &mut Vec<FetchWorkItem>, settled: impl Fn(usize) -> bool) {
    let mut pending = HashSet::new();
    items.retain_mut(|item| {
        item.id = item.id.min(!item.id);
        !settled(item.id) && pending.insert(item.id)
    });
}

#[test]
fn hedged_tail_cancellations_keep_only_unique_unsettled_logical_ids() {
    let mut items: Vec<_> = [!1, 1, 2, !2, !3, 4, 5, !5]
        .into_iter()
        .map(|id: usize| FetchWorkItem {
            id,
            message_id: String::new(),
            expected_bytes: 1,
        })
        .collect();
    normalize_hedge_cancellations(&mut items, |id| id == 2);
    assert_eq!(
        items.iter().map(|item| item.id).collect::<Vec<_>>(),
        [1, 3, 4, 5]
    );
}
