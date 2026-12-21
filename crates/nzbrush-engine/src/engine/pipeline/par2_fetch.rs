use super::super::*;
use super::par2_select::{
    describe_par2_pause, find_existing_par2_files_for_stem, find_par2_stems_for_set,
    format_par2_server_counts, format_selected_par2_vols, inspect_discovered_par2_coverage,
    par2_base_stem, parse_par2_volume_slice_count, select_costed_batch, DiscoveredPar2Coverage,
    Par2FetchPause, Par2ServerSegCounts,
};

/// On-demand PAR2 recovery volume fetcher invoked during post-processing repair.
pub(super) struct EnginePar2Fetcher {
    cfg: Config,
    store: Arc<StateStore>,
    pool: Arc<ProviderPool>,
    limiter: Arc<ResourceLimiter>,
    faults: Arc<FaultInjector>,
    shutdown_requested: Arc<AtomicBool>,
    progress: Arc<Par2FetchProgress>,
    nzo_id: String,
    work_dir: PathBuf,
    paused_outcome: Mutex<Option<Par2FetchPause>>,
    provider_warnings: Mutex<Vec<String>>,
    fetch_elapsed_us: AtomicU64,
}

impl EnginePar2Fetcher {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        cfg: Config,
        store: Arc<StateStore>,
        pool: Arc<ProviderPool>,
        limiter: Arc<ResourceLimiter>,
        faults: Arc<FaultInjector>,
        shutdown_requested: Arc<AtomicBool>,
        progress: Arc<Par2FetchProgress>,
        nzo_id: String,
        work_dir: PathBuf,
    ) -> Self {
        Self {
            cfg,
            store,
            pool,
            limiter,
            faults,
            shutdown_requested,
            progress,
            nzo_id,
            work_dir,
            paused_outcome: Mutex::new(None),
            provider_warnings: Mutex::new(Vec::new()),
            fetch_elapsed_us: AtomicU64::new(0),
        }
    }

    pub(super) fn into_results(self) -> (Vec<String>, Option<Par2FetchPause>, u64) {
        (
            self.provider_warnings.into_inner(),
            self.paused_outcome.into_inner(),
            self.fetch_elapsed_us.into_inner(),
        )
    }

    fn push_provider_warnings(&self, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        let mut out = self.provider_warnings.lock();
        for w in warnings {
            if !out.contains(w) {
                out.push(w.clone());
            }
        }
    }
}

/// Accumulates wall time spent actively fetching supplemental PAR2 volumes over NNTP.
struct FetchWallTimerGuard<'a>(&'a AtomicU64, Instant);
impl Drop for FetchWallTimerGuard<'_> {
    fn drop(&mut self) {
        let d = self.1.elapsed();
        if !d.is_zero() {
            let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1);
            self.0.fetch_add(us, Ordering::Relaxed);
        }
    }
}

/// Expose on-demand PAR2 recovery transfers to the Queue for as long as articles are in flight.
/// The job leaves History meanwhile, so both edges move the History update marker.
struct FetchActiveGuard<'a>(&'a Par2FetchProgress, &'a StateStore);
impl Drop for FetchActiveGuard<'_> {
    fn drop(&mut self) {
        if self.0.active.swap(false, Ordering::AcqRel) {
            let _ = self.1.bump_history_update();
        }
    }
}

struct Par2VolLogMeta {
    filename: String,
    status: &'static str,
    segments_ok: usize,
    segments_missing: usize,
    segments_err: usize,
    segments_total: usize,
    bytes_written: u64,
    expected_bytes: u64,
    per_server: String,
}

struct Par2FetchBatchResult {
    vol_log_metas: Vec<Par2VolLogMeta>,
    disk_targets: Vec<(usize, PathBuf, bool)>,
}

#[derive(Default)]
struct Par2FetchAccum {
    complete_volumes: usize,
    partial_volumes: usize,
    failed_volumes: usize,
    total_fetched_bytes: u64,
    fetched_slices: usize,
    overall_per_server: BTreeMap<String, Par2ServerSegCounts>,
}

struct Par2FetchBatchCtx<'a> {
    cfg: &'a Config,
    set_id_short: &'a str,
    batch_round: usize,
    want_slices: usize,
    candidate_vols_now: usize,
    candidate_slices_now: usize,
    fetch_start: Instant,
}

impl EnginePar2Fetcher {
    fn init_fetch_progress(&self, files: &[JobFileRecord]) -> Result<()> {
        let progress = &*self.progress;
        let mut missing_bytes = 0u64;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            for seg in self.store.get_file_segments(&self.nzo_id, f.file_index)? {
                if matches!(seg.state, SegmentState::Missing | SegmentState::Failed) {
                    missing_bytes = missing_bytes.saturating_add(seg.declared_bytes);
                }
            }
        }
        let failed_recovery = progress.failed_recovery_bytes.load(Ordering::Relaxed);
        progress.missing_bytes.store(
            missing_bytes.saturating_add(failed_recovery),
            Ordering::Relaxed,
        );
        progress.selected_bytes.store(0, Ordering::Relaxed);
        progress.done_bytes.store(0, Ordering::Relaxed);
        Ok(())
    }

    async fn fetch_volume_batch(
        &self,
        batch_vols: Vec<JobFileRecord>,
        ctx: &Par2FetchBatchCtx<'_>,
        acc: &mut Par2FetchAccum,
    ) -> Result<Par2FetchBatchResult> {
        struct RecoverySegMeta {
            vol_idx: usize,
            seg_number: u32,
            declared_bytes: u64,
        }

        let cfg = ctx.cfg;
        let progress = &*self.progress;
        let mut assemblers: Vec<FileAssembler> = Vec::with_capacity(batch_vols.len());
        let mut verified_batches: Vec<Vec<(u32, u64, u64, u32)>> =
            Vec::with_capacity(batch_vols.len());
        let mut vol_bytes: Vec<u64> = vec![0u64; batch_vols.len()];
        let mut vol_expected_segs: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_prior_verified: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_paths: Vec<PathBuf> = Vec::with_capacity(batch_vols.len());
        let mut vol_segs_ok: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_segs_missing: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_segs_err: Vec<usize> = vec![0usize; batch_vols.len()];
        let mut vol_per_server: Vec<BTreeMap<String, Par2ServerSegCounts>> =
            vec![BTreeMap::new(); batch_vols.len()];
        let mut work_items: Vec<(DynamicWorkItem, Option<i64>)> = Vec::new();
        let mut work_meta: Vec<RecoverySegMeta> = Vec::new();
        let mut default_group: Option<String> = None;

        let job_file_crc_flags = self
            .store
            .get_job_file_crc_flags(&self.nzo_id)
            .unwrap_or_default();

        for (vol_idx, vol) in batch_vols.iter().enumerate() {
            let segs = self.store.get_file_segments(&self.nzo_id, vol.file_index)?;
            let grp = vol.groups.first().cloned();
            if default_group.is_none() {
                default_group = grp.clone();
            }
            let fpath = self.work_dir.join(&vol.filename);
            let mut asm = FileAssembler::new(
                fpath.clone(),
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
                self.limiter.metrics.clone(),
            )
            .with_fault_probe(self.faults.storage_fault_probe());
            let persisted_verified = self
                .store
                .get_verified_segments_for_file(&self.nzo_id, vol.file_index)?;
            let (db_unverified, db_conflicted) = job_file_crc_flags
                .get(&vol.file_index)
                .copied()
                .unwrap_or((false, false));
            let mut kept_segs: HashSet<u32> = HashSet::new();
            if !persisted_verified.is_empty() {
                asm.restore_crc_flags(db_unverified, db_conflicted);
                let file_total_size = vol.actual_total_size;
                let file_declared_crc32 = vol.declared_crc32;
                let span = tracing::Span::current();
                let (reconciled_asm, rep) = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    let rep = asm.reconcile_from_disk(
                        file_total_size,
                        file_declared_crc32,
                        persisted_verified,
                    );
                    rep.map(|r| (asm, r))
                })
                .await
                .map_err(|je| {
                    NzbError::Storage(format!("PAR2 disk reconcile worker panicked: {je}"))
                })??;
                asm = reconciled_asm;
                for seg_num in rep.kept_segments {
                    kept_segs.insert(seg_num);
                }
                if kept_segs.is_empty() && (db_unverified || db_conflicted) {
                    let _ = self
                        .store
                        .reset_job_file_crc_flags(&self.nzo_id, vol.file_index);
                }
                if !rep.invalidated_segments.is_empty() {
                    let reset_batch: Vec<(u32, SegmentState, u32)> = rep
                        .invalidated_segments
                        .into_iter()
                        .map(|bad_seg| (bad_seg, SegmentState::Pending, 0))
                        .collect();
                    self.store.mark_segments_state_batch(
                        &self.nzo_id,
                        vol.file_index,
                        &reset_batch,
                    )?;
                }
            } else if db_unverified || db_conflicted {
                let _ = self
                    .store
                    .reset_job_file_crc_flags(&self.nzo_id, vol.file_index);
            }
            vol_prior_verified[vol_idx] = kept_segs.len();
            assemblers.push(asm);
            verified_batches.push(Vec::with_capacity(segs.len()));
            vol_paths.push(fpath);
            vol_expected_segs[vol_idx] = segs.len();

            for seg in segs {
                if kept_segs.contains(&seg.seg_number) {
                    continue;
                }
                let mid = format!(
                    "<{}>",
                    seg.message_id.trim_matches(|c| c == '<' || c == '>')
                );
                let id = work_meta.len();
                work_meta.push(RecoverySegMeta {
                    vol_idx,
                    seg_number: seg.seg_number,
                    declared_bytes: seg.declared_bytes,
                });
                work_items.push((
                    DynamicWorkItem {
                        item: FetchWorkItem {
                            id,
                            message_id: mid,
                            expected_bytes: seg.declared_bytes as usize,
                        },
                        group: grp.clone(),
                        excluded_servers: Vec::new(),
                    },
                    vol.article_date(),
                ));
            }
        }

        let selected_segments = work_items.len();
        let selected_bytes: u64 = work_meta.iter().map(|m| m.declared_bytes).sum();
        tracing::info!(
            component = "par2",
            nzo_id = %self.nzo_id,
            set_id = %ctx.set_id_short,
            round = ctx.batch_round,
            needed_slices = ctx.want_slices,
            candidate_vols = ctx.candidate_vols_now,
            candidate_slices_total = ctx.candidate_slices_now,
            selected_vols = %format_selected_par2_vols(&batch_vols),
            selected_segments,
            selected_bytes,
            "PAR2 recovery fetch started"
        );

        if !work_items.is_empty() {
            let batch_bytes = selected_bytes;
            let transfer = crate::postproc::measure("fetch", batch_bytes);
            progress
                .selected_bytes
                .fetch_add(batch_bytes, Ordering::Relaxed);
            if !progress.active.swap(true, Ordering::AcqRel) {
                let _ = self.store.bump_history_update();
            }
            let total_items = work_items.len();
            let chan_cap = total_items.clamp(32, 512);
            let (work_tx, work_rx) = mpsc::channel::<(DynamicWorkItem, Option<i64>)>(chan_cap);
            let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(chan_cap);
            let control = StreamControl::new();

            let shutdown_flag = Arc::clone(&self.shutdown_requested);
            let shutdown_ctrl = control.clone();
            let shutdown_watcher = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(10));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    if shutdown_flag.load(Ordering::Acquire) {
                        shutdown_ctrl.request_abort();
                        break;
                    }
                }
            });

            let feeder_ctrl = control.clone();
            let feeder = tokio::spawn(async move {
                for w in work_items {
                    if feeder_ctrl.is_stop_sending() || work_tx.send(w).await.is_err() {
                        break;
                    }
                }
            });

            let stream_opts = FetchStreamOptions {
                group: default_group,
                post_date: JobFileRecord::stream_date(batch_vols.iter()),
                excluded_servers: HashSet::new(),
                max_connections: total_items.max(1),
                decode_yenc: true,
                high_priority: true,
                decode_budget: None,
                max_inflight_hint: None,
            };
            let pool = Arc::clone(&self.pool);
            let stream_ctrl = control.clone();
            let stream_handle = tokio::spawn(async move {
                pool.fetch_stream_by_file(work_rx, stream_opts, res_tx, stream_ctrl)
                    .await
            });

            let mut stream_pause: Option<Par2FetchPause> = None;
            let mut deferred_par2_fallback: Option<(String, String, u64)> = None;
            let mut stream_summary = nzbrush_nntp::pool::FetchStreamSummary::default();

            while let Some(res) = res_rx.recv().await {
                if self.shutdown_requested.load(Ordering::Acquire) {
                    control.request_abort();
                    break;
                }
                let Some(meta) = work_meta.get(res.id) else {
                    continue;
                };
                let vol_name = batch_vols[meta.vol_idx].filename.as_str();
                let wire_bytes = res.wire_bytes;

                let mut record_seg = |srv: &str,
                                      kind: &str,
                                      wire: u64,
                                      decoded_len: Option<usize>,
                                      reason: Option<&str>,
                                      debug_level: bool,
                                      msg: &str| {
                    let v_entry = vol_per_server[meta.vol_idx]
                        .entry(srv.to_string())
                        .or_default();
                    let o_entry = acc.overall_per_server.entry(srv.to_string()).or_default();
                    match kind {
                        "ok" => {
                            vol_segs_ok[meta.vol_idx] += 1;
                            v_entry.ok += 1;
                            o_entry.ok += 1;
                        }
                        "missing_430" => {
                            vol_segs_missing[meta.vol_idx] += 1;
                            v_entry.missing += 1;
                            o_entry.missing += 1;
                        }
                        _ => {
                            vol_segs_err[meta.vol_idx] += 1;
                            v_entry.err += 1;
                            o_entry.err += 1;
                        }
                    }
                    v_entry.wire_bytes = v_entry.wire_bytes.saturating_add(wire);
                    o_entry.wire_bytes = o_entry.wire_bytes.saturating_add(wire);
                    if debug_level {
                        tracing::debug!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            outcome = kind,
                            reason = reason.unwrap_or(""),
                            "{msg}"
                        );
                    } else if let Some(decoded_bytes) = decoded_len {
                        tracing::trace!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            decoded_bytes,
                            wire_bytes = wire,
                            outcome = kind,
                            "{msg}"
                        );
                    } else {
                        tracing::trace!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            server = %srv,
                            volume = %vol_name,
                            seg = meta.seg_number,
                            outcome = kind,
                            reason = reason.unwrap_or(""),
                            "{msg}"
                        );
                    }
                };
                let srv_or = |default: &str| {
                    if res.provider_id.is_empty() {
                        default.to_string()
                    } else {
                        res.provider_id.clone()
                    }
                };

                if let Err(
                    NntpError::ConnectionLimit(ref reason)
                    | NntpError::TemporaryAuthUnavailable(ref reason)
                    | NntpError::ProviderDeferred(ref reason),
                ) = res.outcome
                {
                    let srv = srv_or("NNTP provider");
                    record_seg(
                        &srv,
                        "provider_limit",
                        0,
                        None,
                        Some(reason),
                        false,
                        "PAR2 recovery segment deferred/limited",
                    );
                    let scope = self.pool.wait_scope_for_server_name(&srv);
                    if scope == ProviderWaitScope::JobOnly {
                        if deferred_par2_fallback.is_none() {
                            let epoch = self.pool.provider_success_epoch(&srv);
                            deferred_par2_fallback = Some((srv, reason.clone(), epoch));
                        }
                        continue;
                    }
                    let success_epoch_at_failure = self.pool.provider_success_epoch(&srv);
                    let (retry_after_secs, manual_resume_required, wave_id) =
                        self.pool.next_escalated_pause_for_server_name(&srv);
                    stream_pause = Some(Par2FetchPause::TemporaryLimit(
                        TemporaryProviderUnavailable {
                            server_name: srv,
                            reason: reason.clone(),
                            retry_after_secs,
                            manual_resume_required,
                            scope,
                            wave_id,
                            from_active_backoff: false,
                            success_epoch_at_failure,
                            single_retry_only: false,
                        },
                    ));
                    control.request_stop_sending();
                    break;
                }
                if let Err(NntpError::AuthFailed(ref reason)) = res.outcome {
                    let srv = srv_or("NNTP provider");
                    record_seg(
                        &srv,
                        "auth_failed",
                        0,
                        None,
                        Some(reason),
                        false,
                        "PAR2 recovery segment auth failed",
                    );
                    stream_pause = Some(Par2FetchPause::AuthFailure(ProviderAuthFailure {
                        server_name: srv,
                        reason: reason.clone(),
                    }));
                    control.request_stop_sending();
                    break;
                }

                let srv_unknown = srv_or("unknown");
                let srv_missing = srv_or("all_servers");
                let decoded_frame: Option<YencFrame> = match (res.outcome, res.decoded) {
                    (Ok(raw), predecoded) => {
                        let pre = predecoded.is_some();
                        match predecoded.unwrap_or_else(|| decode_yenc(&raw)) {
                            Ok(frame) => {
                                record_seg(
                                    &srv_unknown,
                                    "ok",
                                    wire_bytes,
                                    Some(frame.data.len()),
                                    None,
                                    false,
                                    "PAR2 recovery segment fetched",
                                );
                                Some(frame)
                            }
                            Err(e) => {
                                record_seg(
                                    &srv_unknown,
                                    "yenc_error",
                                    wire_bytes,
                                    None,
                                    Some(&e.to_string()),
                                    pre,
                                    "PAR2 recovery segment yEnc decode failed",
                                );
                                None
                            }
                        }
                    }
                    (Err(NntpError::CorruptPayload(reason)), _) => {
                        record_seg(
                            &srv_unknown,
                            "corrupt_payload",
                            wire_bytes,
                            None,
                            Some(&reason),
                            true,
                            "PAR2 recovery segment corrupt across all providers",
                        );
                        None
                    }
                    (Err(NntpError::ArticleNotFound), _) => {
                        record_seg(
                            &srv_missing,
                            "missing_430",
                            0,
                            None,
                            None,
                            false,
                            "PAR2 recovery segment missing (430)",
                        );
                        None
                    }
                    (Err(err), _) => {
                        if matches!(
                            err,
                            NntpError::ConnectFailed(_)
                                | NntpError::Proxy(_)
                                | NntpError::Tls(_)
                                | NntpError::Timeout
                                | NntpError::ConnectionClosed
                                | NntpError::ServiceUnavailable(_)
                        ) {
                            let warn_msg = match &err {
                                NntpError::ConnectFailed(reason) if srv_unknown == "unknown" => {
                                    format!("PAR2 recovery fetch error: {reason}")
                                }
                                _ => format!("PAR2 recovery fetch error on '{srv_unknown}': {err}"),
                            };
                            self.push_provider_warnings(std::slice::from_ref(&warn_msg));
                        }
                        record_seg(
                            &srv_unknown,
                            "error",
                            wire_bytes,
                            None,
                            Some(&err.to_string()),
                            false,
                            "PAR2 recovery segment fetch error",
                        );
                        None
                    }
                };
                transfer.add(meta.declared_bytes);
                progress
                    .done_bytes
                    .fetch_add(meta.declared_bytes, Ordering::Relaxed);
                if decoded_frame.is_none() {
                    progress
                        .missing_bytes
                        .fetch_add(meta.declared_bytes, Ordering::Relaxed);
                    progress
                        .failed_recovery_bytes
                        .fetch_add(meta.declared_bytes, Ordering::Relaxed);
                }

                if let Some(frame) = decoded_frame {
                    let decoded_len = frame.data.len() as u64;
                    let missing_part_crc = frame.declared_part_crc32.is_none();
                    match assemblers[meta.vol_idx].write_segment(
                        meta.seg_number,
                        frame.offset,
                        frame.data,
                        frame.actual_crc32,
                        frame.total_size,
                        frame.declared_file_crc32,
                    ) {
                        Ok(accepted_new) => {
                            if missing_part_crc {
                                assemblers[meta.vol_idx].mark_missing_part_crc();
                            }
                            verified_batches[meta.vol_idx].push((
                                meta.seg_number,
                                frame.offset,
                                decoded_len,
                                frame.actual_crc32,
                            ));
                            if accepted_new {
                                vol_bytes[meta.vol_idx] =
                                    vol_bytes[meta.vol_idx].saturating_add(decoded_len);
                            }
                        }
                        Err(
                            e @ (NzbError::DiskFull(_) | NzbError::Io(_) | NzbError::Storage(_)),
                        ) => {
                            control.request_abort();
                            drop(res_rx);
                            let _ = feeder.await;
                            let _ = stream_handle.await;
                            shutdown_watcher.abort();
                            for mut asm in assemblers {
                                asm.close_open_file();
                            }
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                }
            }

            drop(res_rx);
            let _ = feeder.await;
            if let Ok(summary) = stream_handle.await {
                self.push_provider_warnings(&summary.provider_warnings);
                if stream_pause.is_none() {
                    if let Some(rf) = summary.required_failure.clone() {
                        stream_pause = Some(Par2FetchPause::RequiredServer(rf));
                    } else if let Some(tu) = summary.temporary_unavailable.clone().or_else(|| {
                        deferred_par2_fallback.map(|(srv, reason, success_epoch_at_failure)| {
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
                        stream_pause = Some(Par2FetchPause::TemporaryLimit(tu));
                    } else if let Some(af) = summary.auth_failure.clone() {
                        stream_pause = Some(Par2FetchPause::AuthFailure(af));
                    }
                }
                stream_summary = summary;
            }
            shutdown_watcher.abort();

            if self.shutdown_requested.load(Ordering::Acquire) {
                tracing::info!(
                    component = "par2",
                    nzo_id = %self.nzo_id,
                    set_id = %ctx.set_id_short,
                    complete_volumes = acc.complete_volumes,
                    partial_volumes = acc.partial_volumes,
                    failed_volumes = acc.failed_volumes,
                    fetched_slices = acc.fetched_slices,
                    bytes_downloaded = acc.total_fetched_bytes,
                    elapsed_ms = ctx.fetch_start.elapsed().as_millis() as u64,
                    per_server = %format_par2_server_counts(&acc.overall_per_server),
                    pause_reason = "shutdown_or_cancelled",
                    "PAR2 recovery fetch aborted"
                );
                return Err(NzbError::Cancelled);
            }

            if let Some(pause) = stream_pause {
                let pause_desc = describe_par2_pause(&pause);
                // Persist any verified segments already fetched, but do NOT mark incomplete
                // volumes completed so they resume cleanly once the provider recovers.
                for (vol_idx, (vol, mut asm)) in batch_vols.into_iter().zip(assemblers).enumerate()
                {
                    let vbatch = &verified_batches[vol_idx];
                    let vbytes = vol_bytes[vol_idx];
                    if asm.has_unverified_part_crc() || asm.declared_file_crc_conflicted() {
                        let _ = self.store.update_job_file_crc_flags(
                            &self.nzo_id,
                            vol.file_index,
                            asm.has_unverified_part_crc(),
                            asm.declared_file_crc_conflicted(),
                        );
                    }
                    let total_verified = vol_prior_verified[vol_idx] + vbatch.len();
                    let finalized = if total_verified >= vol_expected_segs[vol_idx]
                        && vol_expected_segs[vol_idx] > 0
                    {
                        match asm.finalize() {
                            Ok(_) => true,
                            Err(
                                e
                                @ (NzbError::DiskFull(_) | NzbError::Io(_) | NzbError::Storage(_)),
                            ) => {
                                asm.close_open_file();
                                return Err(e);
                            }
                            Err(_) => false,
                        }
                    } else {
                        false
                    };
                    if finalized {
                        if !vbatch.is_empty() || vbytes > 0 {
                            let _ = self.store.mark_segments_verified_batch(
                                &self.nzo_id,
                                vol.file_index,
                                vbatch,
                                vbytes,
                            );
                        }
                        let _ = self.store.update_job_file_meta(
                            &self.nzo_id,
                            vol.file_index,
                            asm.total_size(),
                            asm.declared_file_crc32(),
                            true,
                        );
                    } else if !vbatch.is_empty() {
                        match asm.flush_all() {
                            Ok(()) => {
                                let _ = self.store.mark_segments_verified_batch(
                                    &self.nzo_id,
                                    vol.file_index,
                                    vbatch,
                                    vbytes,
                                );
                                let _ = self.store.update_job_file_meta(
                                    &self.nzo_id,
                                    vol.file_index,
                                    asm.total_size(),
                                    asm.declared_file_crc32(),
                                    false,
                                );
                            }
                            Err(
                                e
                                @ (NzbError::DiskFull(_) | NzbError::Io(_) | NzbError::Storage(_)),
                            ) => {
                                asm.close_open_file();
                                return Err(e);
                            }
                            Err(_) => {}
                        }
                    }
                    asm.close_open_file();
                }
                tracing::warn!(
                    component = "par2",
                    nzo_id = %self.nzo_id,
                    set_id = %ctx.set_id_short,
                    complete_volumes = acc.complete_volumes,
                    partial_volumes = acc.partial_volumes,
                    failed_volumes = acc.failed_volumes,
                    fetched_slices = acc.fetched_slices,
                    bytes_downloaded = acc.total_fetched_bytes,
                    elapsed_ms = ctx.fetch_start.elapsed().as_millis() as u64,
                    per_server = %format_par2_server_counts(&acc.overall_per_server),
                    pause_reason = %pause_desc,
                    "PAR2 recovery fetch paused/deferred"
                );
                *self.paused_outcome.lock() = Some(pause);
                return Err(NzbError::Cancelled);
            }
            let _ = stream_summary;
        }

        let mut vol_log_metas: Vec<Par2VolLogMeta> = Vec::with_capacity(batch_vols.len());
        let mut disk_targets: Vec<(usize, PathBuf, bool)> = Vec::with_capacity(batch_vols.len());

        for (vol_idx, (vol, mut asm)) in batch_vols.into_iter().zip(assemblers).enumerate() {
            let vbatch = &verified_batches[vol_idx];
            let vbytes = vol_bytes[vol_idx];
            if asm.has_unverified_part_crc() || asm.declared_file_crc_conflicted() {
                let _ = self.store.update_job_file_crc_flags(
                    &self.nzo_id,
                    vol.file_index,
                    asm.has_unverified_part_crc(),
                    asm.declared_file_crc_conflicted(),
                );
            }

            let segments_ok = vol_prior_verified[vol_idx] + vol_segs_ok[vol_idx];
            let segments_missing = vol_segs_missing[vol_idx];
            let segments_err = vol_segs_err[vol_idx];
            let segments_total = vol_expected_segs[vol_idx];
            let expected_bytes = asm.total_size().unwrap_or(vol.declared_bytes);
            let per_server = format_par2_server_counts(&vol_per_server[vol_idx]);

            let (status, bytes_written) = match asm.finalize() {
                Ok(_) => {
                    if !vbatch.is_empty() || vbytes > 0 {
                        let _ = self.store.mark_segments_verified_batch(
                            &self.nzo_id,
                            vol.file_index,
                            vbatch,
                            vbytes,
                        );
                        acc.total_fetched_bytes = acc.total_fetched_bytes.saturating_add(vbytes);
                    }
                    let _ = self.store.update_job_file_meta(
                        &self.nzo_id,
                        vol.file_index,
                        asm.total_size(),
                        asm.declared_file_crc32(),
                        true,
                    );
                    let disk_bytes = std::fs::metadata(&vol_paths[vol_idx])
                        .map(|m| m.len())
                        .unwrap_or(vbytes);
                    disk_targets.push((vol_idx, vol_paths[vol_idx].clone(), true));
                    acc.complete_volumes += 1;
                    ("complete", disk_bytes)
                }
                Err(e @ (NzbError::DiskFull(_) | NzbError::Io(_) | NzbError::Storage(_))) => {
                    asm.close_open_file();
                    return Err(e);
                }
                Err(_) => {
                    match asm.flush_all() {
                        Ok(()) => {
                            if !vbatch.is_empty() || vbytes > 0 {
                                let _ = self.store.mark_segments_verified_batch(
                                    &self.nzo_id,
                                    vol.file_index,
                                    vbatch,
                                    vbytes,
                                );
                                acc.total_fetched_bytes =
                                    acc.total_fetched_bytes.saturating_add(vbytes);
                            }
                        }
                        Err(
                            e @ (NzbError::DiskFull(_) | NzbError::Io(_) | NzbError::Storage(_)),
                        ) => {
                            asm.close_open_file();
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                    asm.close_open_file();
                    let disk_bytes = std::fs::metadata(&vol_paths[vol_idx])
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                        .unwrap_or(0);
                    if disk_bytes > 0 {
                        if !vbatch.is_empty() {
                            let _ = self.store.update_job_file_meta(
                                &self.nzo_id,
                                vol.file_index,
                                asm.total_size(),
                                asm.declared_file_crc32(),
                                false,
                            );
                        }
                        disk_targets.push((vol_idx, vol_paths[vol_idx].clone(), false));
                        acc.partial_volumes += 1;
                        ("partial", disk_bytes)
                    } else {
                        acc.failed_volumes += 1;
                        ("failed", 0)
                    }
                }
            };
            vol_log_metas.push(Par2VolLogMeta {
                filename: vol.filename,
                status,
                segments_ok,
                segments_missing,
                segments_err,
                segments_total,
                bytes_written,
                expected_bytes,
                per_server,
            });
        }

        Ok(Par2FetchBatchResult {
            vol_log_metas,
            disk_targets,
        })
    }

    async fn collect_missing_index_groups(
        &self,
        discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> Result<(Vec<JobFileRecord>, BTreeMap<String, Vec<JobFileRecord>>)> {
        let files = self.store.get_job_files(&self.nzo_id)?;
        let all_remaining: Vec<JobFileRecord> = files
            .iter()
            .filter(|f| !f.deleted && f.is_par2_recovery && !f.completed)
            .cloned()
            .collect();
        if all_remaining.is_empty() {
            return Ok((files, BTreeMap::new()));
        }

        let coverage = if discovered_set_ids.is_empty() {
            DiscoveredPar2Coverage {
                stems: HashSet::new(),
                obfuscated_par2_names: HashSet::new(),
                protected_filenames_lower: HashSet::new(),
            }
        } else {
            let wanted: HashSet<_> = all_remaining
                .iter()
                .map(|v| {
                    par2_base_stem(&v.filename)
                        .unwrap_or_else(|| v.filename.trim().to_ascii_lowercase())
                })
                .collect();
            let work_dir_stems = self.work_dir.clone();
            let set_ids_owned = discovered_set_ids.clone();
            tokio::task::spawn_blocking(move || {
                inspect_discovered_par2_coverage(&work_dir_stems, &set_ids_owned, Some(&wanted))
            })
            .await
            .unwrap_or(DiscoveredPar2Coverage {
                stems: HashSet::new(),
                obfuscated_par2_names: HashSet::new(),
                protected_filenames_lower: HashSet::new(),
            })
        };

        // Base `.par2` stems declared in the NZB: if one failed to produce a discovered set
        // (i.e. not in `coverage.stems`), always bootstrap from its deferred `.vol` files.
        let base_par2_stems: HashSet<String> = files
            .iter()
            .filter(|f| !f.deleted && f.is_par2 && !f.is_par2_recovery)
            .filter_map(|f| par2_base_stem(&f.filename))
            .collect();

        // When an index file had an obfuscated non-`.par2` name (e.g. `idx_blob.bin` alongside
        // deferred `volume.vol00+04.par2`), `coverage.stems` will not contain `"volume"`, yet all
        // job data files are already covered by the loaded obfuscated PAR2 set. Only bootstrap
        // stemless/no-base-par2 recovery groups when no sets were discovered yet or when at least
        // one non-PAR2 data file is still uncovered by the discovered obfuscated PAR2 set(s).
        let has_uncovered_data_file = discovered_set_ids.is_empty()
            || files.iter().any(|f| {
                if f.deleted || f.is_par2 || f.is_par2_recovery {
                    return false;
                }
                let lower = f.filename.to_ascii_lowercase();
                !coverage.obfuscated_par2_names.contains(&lower)
                    && !coverage.protected_filenames_lower.contains(&lower)
            });

        let mut uncovered_groups: BTreeMap<String, Vec<JobFileRecord>> = BTreeMap::new();
        for vol in all_remaining {
            let stem = par2_base_stem(&vol.filename)
                .unwrap_or_else(|| vol.filename.trim().to_ascii_lowercase());
            if coverage.stems.contains(&stem) {
                continue;
            }
            if !base_par2_stems.contains(&stem) && !has_uncovered_data_file {
                continue;
            }
            uncovered_groups.entry(stem).or_default().push(vol);
        }
        Ok((files, uncovered_groups))
    }
}

fn replay_pause(
    result: &nzbrush_nntp::BatchFetchOutcome,
    last_resort: bool,
) -> Option<Par2FetchPause> {
    if !last_resort || result.results.first().is_some_and(|r| r.is_ok()) {
        return None;
    }
    result
        .required_failure
        .clone()
        .map(Par2FetchPause::RequiredServer)
        .or_else(|| {
            result
                .temporary_unavailable
                .clone()
                .map(Par2FetchPause::TemporaryLimit)
        })
        .or_else(|| result.auth_failure.clone().map(Par2FetchPause::AuthFailure))
}

impl Par2VolumeFetcher for EnginePar2Fetcher {
    async fn recover_original(
        &self,
        set: &nzbrush_core::par2::Par2Set,
        report: &nzbrush_core::par2::Par2VerifyReport,
        cancel: &Arc<AtomicBool>,
    ) -> Result<Option<(usize, u64)>> {
        if self.shutdown_requested.load(Ordering::Acquire) {
            return Err(NzbError::Cancelled);
        }
        let mut pause = None;
        let recovered = super::original_article::recover(
            &self.store,
            &self.pool,
            &self.cfg,
            &self.nzo_id,
            &self.work_dir,
            set,
            report,
            cancel,
            |result, last_resort| {
                self.push_provider_warnings(&result.provider_warnings);
                pause = replay_pause(result, last_resort);
            },
        )
        .await;
        if let Some(reason) = pause {
            *self.paused_outcome.lock() = Some(reason);
            return Err(NzbError::Cancelled);
        }
        Ok(recovered)
    }

    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport> {
        let fetch_start = Instant::now();
        let set_id_short = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            target_set_id[0], target_set_id[1], target_set_id[2], target_set_id[3]
        );
        let cfg = self.cfg.clone();
        let files = self.store.get_job_files(&self.nzo_id)?;
        let _fetch_active = FetchActiveGuard(&self.progress, &self.store);
        self.init_fetch_progress(&files)?;
        let all_remaining: Vec<JobFileRecord> = files
            .into_iter()
            .filter(|f| !f.deleted && f.is_par2_recovery && !f.completed)
            .collect();

        // Prioritize recovery volumes whose base stem matches an already-downloaded `.par2`
        // file belonging to `target_set_id` so multi-set jobs fetch only the needed set first,
        // and seed `seen_exponents` with any verified recovery slices for `target_set_id` already
        // present on disk (e.g. from partial bootstrap volumes) so `acc.fetched_slices` counts
        // strictly net-new distinct verified slice exponents.
        let work_dir_stems = self.work_dir.clone();
        let (target_stems, mut seen_exponents) = tokio::task::spawn_blocking(move || {
            let stems = find_par2_stems_for_set(&work_dir_stems, target_set_id);
            let existing_exps = collect_existing_verified_exponents(&work_dir_stems, target_set_id);
            (stems, existing_exps)
        })
        .await
        .unwrap_or_default();
        let mut matching_vols: Vec<JobFileRecord> = Vec::new();
        let mut fallback_vols: Vec<JobFileRecord> = Vec::new();
        for vol in all_remaining {
            let matches_stem =
                par2_base_stem(&vol.filename).is_some_and(|s| target_stems.contains(&s));
            if matches_stem {
                matching_vols.push(vol);
            } else {
                fallback_vols.push(vol);
            }
        }
        // Sort smallest recovery volumes first within each tier to minimize wasted transfer
        matching_vols.sort_by_key(|f| f.declared_bytes);
        fallback_vols.sort_by_key(|f| f.declared_bytes);

        let initial_candidate_vols = matching_vols.len() + fallback_vols.len();

        if initial_candidate_vols == 0 {
            tracing::info!(
                component = "par2",
                nzo_id = %self.nzo_id,
                set_id = %set_id_short,
                needed_slices,
                candidate_vols = 0usize,
                candidate_slices_total = 0usize,
                "PAR2 recovery fetch skipped: no undownloaded recovery volumes remain"
            );
            return Ok(Par2RecoveryFetchReport::default());
        }

        let _wall_timer = FetchWallTimerGuard(&self.fetch_elapsed_us, fetch_start);
        let mut acc = Par2FetchAccum::default();
        let mut batch_round = 0usize;

        while !matching_vols.is_empty() || !fallback_vols.is_empty() {
            if acc.fetched_slices >= needed_slices
                && (acc.complete_volumes > 0 || acc.partial_volumes > 0)
            {
                break;
            }
            if self.shutdown_requested.load(Ordering::Acquire) {
                tracing::info!(
                    component = "par2",
                    nzo_id = %self.nzo_id,
                    set_id = %set_id_short,
                    complete_volumes = acc.complete_volumes,
                    partial_volumes = acc.partial_volumes,
                    failed_volumes = acc.failed_volumes,
                    fetched_slices = acc.fetched_slices,
                    bytes_downloaded = acc.total_fetched_bytes,
                    elapsed_ms = fetch_start.elapsed().as_millis() as u64,
                    per_server = %format_par2_server_counts(&acc.overall_per_server),
                    pause_reason = "shutdown_or_cancelled",
                    "PAR2 recovery fetch aborted"
                );
                return Err(NzbError::Cancelled);
            }

            let candidate_vols_now = matching_vols.len() + fallback_vols.len();
            let candidate_slices_now: usize = matching_vols
                .iter()
                .chain(fallback_vols.iter())
                .filter_map(|v| parse_par2_volume_slice_count(&v.filename))
                .fold(0usize, usize::saturating_add);
            let want_slices = needed_slices.saturating_sub(acc.fetched_slices).max(1);
            let active_pool = if !matching_vols.is_empty() {
                &mut matching_vols
            } else {
                &mut fallback_vols
            };
            let setup = if self.pool.is_downstream_backpressured() {
                256 * 1024
            } else {
                (self.pool.current_bytes_per_sec() * 0.002).clamp(16. * 1024., 128. * 1024.) as u64
            };
            let batch_vols = select_costed_batch(active_pool, want_slices, setup, &seen_exponents);
            if batch_vols.is_empty() {
                // The entire tier may already be covered. Proceed to the
                // other tier rather than fetching duplicates or giving up.
                if active_pool.is_empty() {
                    continue;
                }
                break;
            }
            batch_round += 1;

            let batch_ctx = Par2FetchBatchCtx {
                cfg: &cfg,
                set_id_short: &set_id_short,
                batch_round,
                want_slices,
                candidate_vols_now,
                candidate_slices_now,
                fetch_start,
            };
            let batch_res = self
                .fetch_volume_batch(batch_vols, &batch_ctx, &mut acc)
                .await?;
            let vol_log_metas = batch_res.vol_log_metas;
            let slice_count_targets = batch_res.disk_targets;

            // Count ONLY net-new distinct MD5-verified recovery slice exponents belonging to
            // `target_set_id` (even on finalized complete volumes!) so partial bootstrap volumes,
            // duplicate/overlapping reposted `.vol` exponents, and corrupt `RecvSlic` bodies can
            // never cause `fetch_recovery_volumes` to stop short of `needed_slices`.
            let mut per_vol_usable: Vec<usize> = vec![0usize; vol_log_metas.len()];
            if !slice_count_targets.is_empty() {
                let span = tracing::Span::current();
                let verified_exps_per_vol = tokio::task::spawn_blocking(move || {
                    let _enter = span.enter();
                    slice_count_targets
                        .into_iter()
                        .map(|(idx, path, _is_complete)| {
                            let exps = load_verified_exponents_from_file(&path, target_set_id);
                            (idx, exps)
                        })
                        .collect::<Vec<(usize, Vec<u32>)>>()
                })
                .await
                .unwrap_or_default();
                let mut batch_counted = 0usize;
                for (idx, exps) in verified_exps_per_vol {
                    let mut net_new = 0usize;
                    for exp in exps {
                        if seen_exponents.insert(exp) {
                            net_new += 1;
                        }
                    }
                    if let Some(slot) = per_vol_usable.get_mut(idx) {
                        *slot = net_new;
                    }
                    batch_counted = batch_counted.saturating_add(net_new);
                }
                acc.fetched_slices = acc.fetched_slices.saturating_add(batch_counted);
            }

            for (vol_idx, meta) in vol_log_metas.iter().enumerate() {
                let usable_slices = per_vol_usable[vol_idx];
                if meta.status == "complete" {
                    tracing::debug!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        set_id = %set_id_short,
                        filename = %meta.filename,
                        status = meta.status,
                        segments_ok = meta.segments_ok,
                        segments_missing = meta.segments_missing,
                        segments_err = meta.segments_err,
                        segments_total = meta.segments_total,
                        bytes_written = meta.bytes_written,
                        expected_bytes = meta.expected_bytes,
                        usable_slices,
                        per_server = %meta.per_server,
                        "PAR2 recovery volume fetched"
                    );
                } else {
                    tracing::warn!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        set_id = %set_id_short,
                        filename = %meta.filename,
                        status = meta.status,
                        segments_ok = meta.segments_ok,
                        segments_missing = meta.segments_missing,
                        segments_err = meta.segments_err,
                        segments_total = meta.segments_total,
                        bytes_written = meta.bytes_written,
                        expected_bytes = meta.expected_bytes,
                        usable_slices,
                        per_server = %meta.per_server,
                        "PAR2 recovery volume incomplete or failed"
                    );
                }
            }
        }

        if initial_candidate_vols > 0 {
            tracing::info!(
                component = "par2",
                nzo_id = %self.nzo_id,
                set_id = %set_id_short,
                needed_slices,
                complete_volumes = acc.complete_volumes,
                partial_volumes = acc.partial_volumes,
                failed_volumes = acc.failed_volumes,
                fetched_slices = acc.fetched_slices,
                bytes_downloaded = acc.total_fetched_bytes,
                elapsed_ms = fetch_start.elapsed().as_millis() as u64,
                per_server = %format_par2_server_counts(&acc.overall_per_server),
                "PAR2 recovery fetch finished"
            );
        }

        Ok(Par2RecoveryFetchReport {
            complete_volumes: acc.complete_volumes,
            partial_volumes: acc.partial_volumes,
            failed_volumes: acc.failed_volumes,
            bytes_downloaded: acc.total_fetched_bytes,
        })
    }

    async fn has_missing_index_volumes(
        &self,
        discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> Result<bool> {
        let (_, uncovered_groups) = self
            .collect_missing_index_groups(discovered_set_ids)
            .await?;
        Ok(!uncovered_groups.is_empty())
    }

    async fn fetch_missing_index_volumes(
        &self,
        discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> Result<Par2RecoveryFetchReport> {
        let (files, mut uncovered_groups) = self
            .collect_missing_index_groups(discovered_set_ids)
            .await?;
        if uncovered_groups.is_empty() {
            return Ok(Par2RecoveryFetchReport::default());
        }
        for group in uncovered_groups.values_mut() {
            group.sort_by_key(|f| (f.declared_bytes, f.file_index));
        }

        let fetch_start = Instant::now();
        let _wall_timer = FetchWallTimerGuard(&self.fetch_elapsed_us, fetch_start);
        let cfg = self.cfg.clone();
        let _fetch_active = FetchActiveGuard(&self.progress, &self.store);
        self.init_fetch_progress(&files)?;

        let stem_count = uncovered_groups.len();
        let mut acc = Par2FetchAccum::default();
        let mut batch_round = 0usize;

        for (stem, group) in uncovered_groups {
            let mut stem_disk_paths = find_existing_par2_files_for_stem(&self.work_dir, &stem);
            let total_group_vols = group.len();
            let total_group_slices: usize = group
                .iter()
                .filter_map(|v| parse_par2_volume_slice_count(&v.filename))
                .sum();
            let ctx_label = format!("bootstrap:{stem}");

            for (idx, vol) in group.into_iter().enumerate() {
                if self.shutdown_requested.load(Ordering::Acquire) {
                    tracing::info!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        set_id = %ctx_label,
                        complete_volumes = acc.complete_volumes,
                        partial_volumes = acc.partial_volumes,
                        failed_volumes = acc.failed_volumes,
                        bytes_downloaded = acc.total_fetched_bytes,
                        elapsed_ms = fetch_start.elapsed().as_millis() as u64,
                        per_server = %format_par2_server_counts(&acc.overall_per_server),
                        pause_reason = "shutdown_or_cancelled",
                        "PAR2 missing-index bootstrap aborted"
                    );
                    return Err(NzbError::Cancelled);
                }

                batch_round += 1;
                let batch_ctx = Par2FetchBatchCtx {
                    cfg: &cfg,
                    set_id_short: &ctx_label,
                    batch_round,
                    want_slices: 1,
                    candidate_vols_now: total_group_vols.saturating_sub(idx),
                    candidate_slices_now: total_group_slices,
                    fetch_start,
                };
                let batch_res = self
                    .fetch_volume_batch(vec![vol], &batch_ctx, &mut acc)
                    .await?;

                let mut discovered_complete = false;
                if let Some((_, path, _)) = batch_res.disk_targets.first() {
                    if !stem_disk_paths.contains(path) {
                        stem_disk_paths.push(path.clone());
                    }
                    let check_paths = stem_disk_paths.clone();
                    let span = tracing::Span::current();
                    discovered_complete = tokio::task::spawn_blocking(move || {
                        let _enter = span.enter();
                        load_par2_metadata_files(&check_paths)
                            .ok()
                            .is_some_and(|sets| {
                                sets.values()
                                    .any(crate::postproc::par2_set_has_complete_index)
                            })
                    })
                    .await
                    .unwrap_or(false);
                }

                for meta in &batch_res.vol_log_metas {
                    if meta.status == "complete" {
                        tracing::debug!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            set_id = %ctx_label,
                            filename = %meta.filename,
                            status = meta.status,
                            segments_ok = meta.segments_ok,
                            segments_missing = meta.segments_missing,
                            segments_err = meta.segments_err,
                            segments_total = meta.segments_total,
                            bytes_written = meta.bytes_written,
                            expected_bytes = meta.expected_bytes,
                            discovered_complete,
                            per_server = %meta.per_server,
                            "PAR2 missing-index bootstrap volume fetched"
                        );
                    } else {
                        tracing::warn!(
                            component = "par2",
                            nzo_id = %self.nzo_id,
                            set_id = %ctx_label,
                            filename = %meta.filename,
                            status = meta.status,
                            segments_ok = meta.segments_ok,
                            segments_missing = meta.segments_missing,
                            segments_err = meta.segments_err,
                            segments_total = meta.segments_total,
                            bytes_written = meta.bytes_written,
                            expected_bytes = meta.expected_bytes,
                            discovered_complete,
                            per_server = %meta.per_server,
                            "PAR2 missing-index bootstrap volume incomplete or failed"
                        );
                    }
                }

                if discovered_complete {
                    tracing::info!(
                        component = "par2",
                        nzo_id = %self.nzo_id,
                        stem = %stem,
                        "PAR2 missing-index bootstrap discovered complete PAR2 index for stem"
                    );
                    break;
                }
            }
        }

        tracing::info!(
            component = "par2",
            nzo_id = %self.nzo_id,
            uncovered_stems = stem_count,
            complete_volumes = acc.complete_volumes,
            partial_volumes = acc.partial_volumes,
            failed_volumes = acc.failed_volumes,
            bytes_downloaded = acc.total_fetched_bytes,
            elapsed_ms = fetch_start.elapsed().as_millis() as u64,
            per_server = %format_par2_server_counts(&acc.overall_per_server),
            "PAR2 missing-index bootstrap finished"
        );

        Ok(Par2RecoveryFetchReport {
            complete_volumes: acc.complete_volumes,
            partial_volumes: acc.partial_volumes,
            failed_volumes: acc.failed_volumes,
            bytes_downloaded: acc.total_fetched_bytes,
        })
    }
}

fn empty_par2_set_for_id(set_id: [u8; 16]) -> nzbrush_core::par2::Par2Set {
    nzbrush_core::par2::Par2Set {
        set_id,
        slice_size: 0,
        recovery_file_ids: Vec::new(),
        non_recovery_file_ids: Vec::new(),
        files: HashMap::new(),
        checksums: HashMap::new(),
        recovery_slices: BTreeMap::new(),
        creator: None,
    }
}

fn load_verified_exponents_from_file(path: &Path, target_set_id: [u8; 16]) -> Vec<u32> {
    let mut set = empty_par2_set_for_id(target_set_id);
    let _ = nzbrush_core::par2::load_recovery_slices_from_files(
        &mut set,
        std::slice::from_ref(&path.to_path_buf()),
    );
    set.recovery_slices.into_keys().collect()
}

fn collect_existing_verified_exponents(work_dir: &Path, target_set_id: [u8; 16]) -> HashSet<u32> {
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return HashSet::new();
    };
    let mut paths = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("__nzbrush_")
            || name_str.starts_with("._nzbrush_")
            || name_str.starts_with("_UNPACK_")
            || name_str.starts_with("_PUBLISH_")
        {
            continue;
        }
        if crate::postproc::is_par2_file_path(&p) {
            paths.push(p);
        }
    }
    if paths.is_empty() {
        return HashSet::new();
    }
    let mut set = empty_par2_set_for_id(target_set_id);
    let _ = nzbrush_core::par2::load_recovery_slices_from_files(&mut set, &paths);
    set.recovery_slices.into_keys().collect()
}

#[test]
fn replay_pauses_only_when_provider_failure_blocks_the_last_route() {
    let mut result = nzbrush_nntp::BatchFetchOutcome {
        results: vec![Err(nzbrush_nntp::NntpError::ArticleNotFound)],
        required_failure: None,
        temporary_unavailable: None,
        auth_failure: Some(ProviderAuthFailure {
            server_name: "test".into(),
            reason: "auth".into(),
        }),
        provider_warnings: vec![],
        quota_alerts: vec![],
    };
    assert!(replay_pause(&result, false).is_none());
    assert!(matches!(
        replay_pause(&result, true),
        Some(Par2FetchPause::AuthFailure(_))
    ));
    result.temporary_unavailable = Some(TemporaryProviderUnavailable {
        server_name: "test".into(),
        reason: "quota".into(),
        retry_after_secs: 10,
        manual_resume_required: false,
        scope: ProviderWaitScope::GlobalQueue,
        wave_id: 0,
        from_active_backoff: false,
        success_epoch_at_failure: 0,
        single_retry_only: false,
    });
    assert!(matches!(
        replay_pause(&result, true),
        Some(Par2FetchPause::TemporaryLimit(_))
    ));
    result.required_failure = Some(RequiredServerFailure {
        server_name: "test".into(),
        reason: "required".into(),
    });
    assert!(matches!(
        replay_pause(&result, true),
        Some(Par2FetchPause::RequiredServer(_))
    ));
    result.results[0] = Ok(("test".into(), vec![]));
    assert!(replay_pause(&result, true).is_none());
}
