use super::checkpoint::{
    apply_par2_spec_to_active_file, backfill_par2_for_assembler_async, cached_resume_matches_disk,
    compute_streaming_par2_slice_work, compute_streaming_par2_work, disk_signature_matches,
    drain_direct_unpack_ordered, file_has_par2_recovery_slices_intact,
    finalize_or_defer_active_file, finalize_unmatched_deferred_files, flush_segment_db_batches,
    may_hide_obfuscated_recovery, probe_disk_prefix, reconcile_legacy_par2_renamed_files,
    register_existing_par2_in_dir_async, resolve_par2_spec_for_assembler,
    resolve_par2_spec_from_probe, resolve_par2_spec_with_gen_cache, validate_frame_against_spec,
    ActiveFileState, DeferredTentativeFile, DiskPrefixProbe, DownloadPhaseOutcome,
    StreamingPar2Work,
};
use super::ingest::{extract_braced_password_after_cat_prefix, sanitize_log_filename};
use super::*;

pub(super) const INFLIGHT_BYTE_BUDGET: usize = 32 * 1024 * 1024; // 32 MiB minimum / single-inflight byte budget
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

#[derive(Debug, Default, Clone, Copy)]
struct DownloadPipelineTelemetry {
    effective_max_conns: usize,
    effective_depth: usize,
    work_cap: usize,
    result_cap: usize,
    inflight_byte_budget: usize,
    peak_inflight_segs: usize,
    peak_inflight_bytes: usize,
    select_wait_us: u64,
    write_seg_us: u64,
    db_flush_us: u64,
    file_finalize_us: u64,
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
    fn observe_inflight(&mut self, segs: usize, bytes: usize) {
        if segs > self.peak_inflight_segs {
            self.peak_inflight_segs = segs;
        }
        if bytes > self.peak_inflight_bytes {
            self.peak_inflight_bytes = bytes;
        }
    }

    #[inline]
    fn record_us(counter: &mut u64, elapsed: Duration) {
        let us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        *counter = counter.saturating_add(us);
    }
}

impl NzbEngine {
    pub(super) async fn download_job_files(
        &self,
        job: &mut JobRecord,
    ) -> Result<DownloadPhaseOutcome> {
        const DB_BATCH_SIZE: usize = 512;
        const DB_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
        const DIRECT_WRITE_FLUSH_THRESHOLD: usize = 4 * 1024 * 1024; // 4 MiB sequential flush
        const DIRECT_WRITE_SPILL_THRESHOLD: usize = 24 * 1024 * 1024; // 24 MiB out-of-order spill

        let dl_start = Instant::now();
        let bytes_downloaded_at_start = job.bytes_downloaded;
        let cfg = self.config_snapshot();
        std::fs::create_dir_all(&job.work_dir)?;
        self.pool.allow_backup_auth_probe_for_new_job();
        let cooldown_warnings_at_start = self.pool.active_backup_auth_cooldown_warnings();

        let _ = self
            .store
            .reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let all_files = self.store.get_job_files(&job.nzo_id)?;
        let available_par2_slices_est = estimate_available_par2_slices(&all_files);
        // Order: base .par2 index files FIRST (so StreamingPar2Verifier can verify data files in memory
        // without re-reading disk!), then regular files in order; hold back.volXX+YY.par2 recovery volumes
        // for on-demand fetch during repair!
        let mut ordered_files: Vec<JobFileRecord> = all_files
            .iter()
            .filter(|f| !f.deleted && !f.is_par2_recovery)
            .cloned()
            .collect();
        if ordered_files.is_empty() {
            tracing::warn!(
                component = "download",
                nzo_id = %job.nzo_id,
                name = %sanitize_log_filename(&job.name),
                outcome = "failed",
                reason = "Job contains no downloadable files (missing or empty NZB)",
                "Download failed before start: empty job"
            );
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Failed(
                "Job contains no downloadable files (missing or empty NZB)".into(),
            ));
        }
        ordered_files.sort_by_key(|f| (!f.is_par2, f.file_index));
        // NZBs often list volumes alphabetically (`.r00`..`.r99`, `.rar`, `.s00`, ...). Download
        // and DirectUnpack feed in this order, so keep each named RAR set in volume order.
        nzbrush_core::archive::sort_rar_volumes_within_sets(&mut ordered_files, |f| {
            (!f.is_par2).then_some(f.filename.as_str())
        });

        let (mut streaming_par2, from_in_memory_cache) =
            match self.clean_par2_cache.lock().remove(&job.nzo_id) {
                Some(sv) => (sv, true),
                None => (StreamingPar2Verifier::default(), false),
            };
        streaming_par2.register_job_filenames(
            all_files
                .iter()
                .filter(|f| !f.deleted)
                .map(|f| f.filename.as_str()),
        );
        let (mut persisted_clean_files, mut persisted_clean_crc_flags, persisted_par2_json) = self
            .store
            .take_clean_restart_state_with_crc_flags(&job.nzo_id)?;
        let job_file_crc_flags = self
            .store
            .get_job_file_crc_flags(&job.nzo_id)
            .unwrap_or_default();
        if !from_in_memory_cache && cfg.par2_streaming_verify {
            if let Some(ref snap_json) = persisted_par2_json {
                if let Ok(snap) = serde_json::from_str::<StreamingPar2Snapshot>(snap_json) {
                    if !cfg.par2_full_md5_verify || snap.full_md5_verified {
                        streaming_par2.restore_snapshot(&snap);
                    }
                }
            }
        }
        let cached_du = self.paused_direct_unpack_cache.lock().remove(&job.nzo_id);
        let mut next_du_order: usize = 0;
        let mut completed_for_du: BTreeMap<usize, Option<PathBuf>> = BTreeMap::new();
        let mut du_resumed_from_pause = false;
        let mut direct_unpacker: Option<DirectUnpacker> = if cfg.direct_unpack
            && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32()
        {
            let name_pw = extract_braced_password_after_cat_prefix(&job.name).or_else(|| {
                job.source
                    .original_filename
                    .as_deref()
                    .and_then(extract_braced_password_after_cat_prefix)
            });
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
            let nzb_meta_pw = crate::postproc::load_job_nzb_meta_password(&self.store, job);
            let candidates = resolve_password_candidates(
                job.password.as_deref(),
                name_pw.as_deref(),
                nzb_meta_pw.as_deref(),
                idx_pw.as_deref(),
                cfg.password_file.as_deref(),
            );
            let du_unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
            let reusable_du = cached_du.and_then(|mut st| {
                let prior_volumes_intact = st.next_du_order <= ordered_files.len()
                    && ordered_files
                        .iter()
                        .take(st.next_du_order)
                        .all(|f| f.completed && job.work_dir.join(&f.filename).is_file());
                if st.flat_unpack == cfg.flat_unpack
                    && st.unpack_dir == du_unpack_dir
                    && !st.unpacker.is_aborted()
                    && (!st.unpacker.is_started() || du_unpack_dir.is_dir())
                    && prior_volumes_intact
                {
                    st.unpacker.set_passwords(candidates.clone());
                    Some(st)
                } else {
                    drop(st);
                    None
                }
            });
            if let Some(st) = reusable_du {
                next_du_order = st.next_du_order;
                completed_for_du = st.completed_for_du;
                du_resumed_from_pause = st.unpacker.is_started();
                Some(st.unpacker)
            } else {
                if du_unpack_dir.exists() {
                    if let Err(e) = std::fs::remove_dir_all(&du_unpack_dir) {
                        let warn_msg = sanitize_error_paths_for_config(
                            &format!("Failed to clear stale Direct Unpack staging directory: {e}"),
                            &cfg,
                        );
                        tracing::warn!(
                            component = "download",
                            nzo_id = %job.nzo_id,
                            error = %sanitize_log_filename(&warn_msg),
                            "Failed to clear stale Direct Unpack staging directory"
                        );
                        let _ = self.store.record_warning("WARNING", &warn_msg);
                    }
                }
                Some(DirectUnpacker::with_passwords(
                    du_unpack_dir,
                    cfg.flat_unpack,
                    candidates,
                ))
            }
        } else {
            drop(cached_du);
            None
        };
        let du_total_vols = single_rar_set_volume_count(
            all_files
                .iter()
                .filter(|f| !f.deleted && !f.is_par2 && !f.is_par2_recovery)
                .map(|f| f.filename.as_str()),
        );
        let mut du_tracker = DirectUnpackTracker {
            enabled: direct_unpacker.is_some(),
            total_vols: du_total_vols.unwrap_or(0),
            logged_started: false,
            logged_aborted: false,
            aborted_on: None,
        };
        if du_resumed_from_pause {
            let first_vol = ordered_files
                .iter()
                .find(|f| !f.is_par2)
                .map(|f| f.filename.as_str())
                .unwrap_or("unknown");
            tracing::debug!(
                component = "download",
                nzo_id = %job.nzo_id,
                first_vol = %sanitize_log_filename(first_vol),
                total_vols = du_tracker.total_vols,
                resumed_from_pause = true,
                "Direct Unpack started (resumed from paused session)"
            );
            du_tracker.logged_started = true;
        }
        let _du_progress = direct_unpacker.as_ref().map(|du| {
            self.direct_unpack_progress
                .lock()
                .insert(job.nzo_id.clone(), (du.progress_handle(), du_total_vols));
            DirectUnpackProgressGuard {
                map: &self.direct_unpack_progress,
                nzo_id: job.nzo_id.clone(),
            }
        });

        // Always register any `.par2` metadata packets already present in `work_dir` once off-thread
        // (skipping `RecvSlic` bodies via `seek`) before inspecting or admitting data files.
        let intact_existing_paths = crate::postproc::collect_intact_prefix_paths_for_files(
            &self.store,
            &job.nzo_id,
            &job.work_dir,
            &ordered_files,
            false,
        );
        register_existing_par2_in_dir_async(
            &job.nzo_id,
            job.work_dir.clone(),
            intact_existing_paths,
            &mut streaming_par2,
        )
        .await;

        // Safety net for resumed jobs whose files were already renamed on disk by PAR2 or
        // captured in a post-processing checkpoint: when a persisted postproc checkpoint exists
        // or a previously completed DB file is no longer at its original obfuscated filename,
        // verify local files before inspecting DB filenames so we hand off directly to
        // post-processing with zero NNTP article fetches (and a fresh StreamingPar2Verifier so
        // postproc performs authoritative slice verification).
        let has_pp_checkpoint = self.store.get_postproc_checkpoint(&job.nzo_id)?.is_some();
        let any_completed_renamed = ordered_files
            .iter()
            .any(|f| f.completed && !job.work_dir.join(&f.filename).is_file());
        if (has_pp_checkpoint || any_completed_renamed)
            && self.can_resume_in_postproc_async(job).await?
        {
            tracing::debug!(
                component = "download",
                nzo_id = %job.nzo_id,
                has_pp_checkpoint,
                any_completed_renamed,
                "Resuming directly in post-processing from verified disk state"
            );
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            let du_was_started = direct_unpacker.as_ref().is_some_and(|du| du.is_started());
            let du_was_aborted = direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
            let du_abort_reason = direct_unpacker
                .as_ref()
                .and_then(|du| du.abort_reason().map(str::to_string));
            let du_report = direct_unpacker.and_then(|du| du.finish());
            let (du_log_summary, _) = format_direct_unpack_summary(
                &du_tracker,
                du_was_started,
                du_was_aborted,
                du_abort_reason.as_deref(),
                du_report.as_ref(),
            );
            tracing::info!(
                component = "download",
                nzo_id = %job.nzo_id,
                name = %sanitize_log_filename(&job.name),
                elapsed_ms = dl_start.elapsed().as_millis() as u64,
                bytes_downloaded = job.bytes_downloaded,
                avg_mb_s = 0.0_f64,
                files_ok = ordered_files.len(),
                files_incomplete = 0usize,
                segments_ok = 0u64,
                segments_missing = 0u64,
                segments_total = 0u64,
                per_server = "none",
                direct_unpack = %du_log_summary,
                streaming_par2_sets = 0usize,
                resumed_directly_to_postproc = true,
                "Download phase skipped (verified files already on disk)"
            );
            return Ok(DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2: Box::new(StreamingPar2Verifier::default()),
                direct_unpack_report: du_report.map(Box::new),
                bytes_tried: job.bytes_downloaded.max(job.bytes_total),
            });
        }

        // Pre-download legacy PAR2-rename reconciliation: when `.par2` metadata is already on disk
        // and some completed non-PAR2 files are missing at their stored DB filenames (e.g. a
        // pre-upgrade job paused after PAR2 renamed obfuscated volumes, then resumed with one
        // volume deleted), reconcile intact canonical PAR2 files into `job_files` via exact
        // `(len, full_crc32)` matching so only genuinely missing files are re-fetched over NNTP.
        if streaming_par2.has_registered_specs()
            && ordered_files
                .iter()
                .any(|f| f.completed && !f.is_par2 && !job.work_dir.join(&f.filename).is_file())
        {
            let store_for_reconcile = Arc::clone(&self.store);
            let nzo_id_for_reconcile = job.nzo_id.clone();
            let work_dir_for_reconcile = job.work_dir.clone();
            let ordered_snap = ordered_files.clone();
            let active_names: HashSet<String> = all_files
                .iter()
                .filter(|f| !f.deleted)
                .map(|f| f.filename.replace('\\', "/"))
                .collect();
            let renames = tokio::task::spawn_blocking(move || {
                reconcile_legacy_par2_renamed_files(
                    &store_for_reconcile,
                    &nzo_id_for_reconcile,
                    &work_dir_for_reconcile,
                    &ordered_snap,
                    &active_names,
                )
            })
            .await
            .unwrap_or_default();
            for (file_index, old_name, new_name) in renames {
                if self
                    .store
                    .rename_job_file(&job.nzo_id, &old_name, &new_name)?
                {
                    if let Some(f) = ordered_files
                        .iter_mut()
                        .find(|f| f.file_index == file_index)
                    {
                        f.filename = new_name;
                        streaming_par2.register_job_filenames(std::iter::once(f.filename.as_str()));
                    }
                }
            }
        }

        // Completed data files whose names do not match a registered descriptor need their leading
        // 16 KiB read and hashed for `hash_16k` binding; do that disk I/O off the async worker.
        let mut disk_prefix_probes: HashMap<usize, DiskPrefixProbe> = HashMap::new();
        if streaming_par2.has_registered_specs() {
            let probe_targets: Vec<(usize, PathBuf)> = ordered_files
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    f.completed && !f.is_par2 && streaming_par2.file_spec(&f.filename).is_none()
                })
                .map(|(order_idx, f)| (order_idx, job.work_dir.join(&f.filename)))
                .collect();
            if !probe_targets.is_empty() {
                disk_prefix_probes = tokio::task::spawn_blocking(move || {
                    probe_targets
                        .into_iter()
                        .filter_map(|(order_idx, p)| {
                            probe_disk_prefix(&p).map(|probe| (order_idx, probe))
                        })
                        .collect()
                })
                .await
                .unwrap_or_default();
            }
        }

        // Pre-filter already completed on-disk files (fast-path for resumed/migrated jobs)
        let files_total = ordered_files.len();
        let mut files_resumed = 0usize;
        let mut segments_total: u64 = 0;
        let mut segments_pending: u64 = 0;
        let mut segments_ok: u64 = 0;
        let mut segments_missing: u64 = 0;
        let mut file_total_segs: HashMap<usize, (String, u64)> =
            HashMap::with_capacity(files_total);
        let mut file_missing_segs: BTreeMap<usize, (String, u64, u64)> = BTreeMap::new();
        let mut per_server: BTreeMap<String, ServerDownloadStats> = BTreeMap::new();
        let mut pending_files: VecDeque<(usize, JobFileRecord)> = VecDeque::new();
        let mut completed_recovery_candidates: Vec<PathBuf> = Vec::new();
        for (order_idx, mut file) in ordered_files.into_iter().enumerate() {
            let fpath = job.work_dir.join(&file.filename);
            if file.completed && fpath.is_file() {
                let auth_spec = if !file.is_par2 {
                    resolve_par2_spec_from_probe(
                        &mut streaming_par2,
                        &file.filename,
                        disk_prefix_probes.get(&order_idx),
                    )
                } else {
                    None
                };
                let expected_sz = auth_spec
                    .as_ref()
                    .map(|s| s.length)
                    .or(file.actual_total_size);
                let on_disk_ok = std::fs::metadata(&fpath)
                    .map(|m| expected_sz.map(|sz| m.len() == sz).unwrap_or(m.len() > 0))
                    .unwrap_or(false);
                if on_disk_ok {
                    if may_hide_obfuscated_recovery(&file) {
                        completed_recovery_candidates.push(fpath.clone());
                    }
                    if let Some(ref spec) = auth_spec {
                        if file.actual_total_size != Some(spec.length) {
                            file.actual_total_size = Some(spec.length);
                            let _ = self.store.update_job_file_meta(
                                &job.nzo_id,
                                file.file_index,
                                Some(spec.length),
                                file.declared_crc32,
                                true,
                            );
                        }
                    }
                    if !file.is_par2 && !from_in_memory_cache {
                        let clean_match = persisted_clean_files
                            .remove(&file.file_index)
                            .is_some_and(|rec| {
                                rec.completed && disk_signature_matches(&fpath, &rec)
                            });
                        if !clean_match {
                            streaming_par2.clear_file_state(&file.filename);
                        }
                    }
                    let file_seg_count = self
                        .store
                        .get_file_segments(&job.nzo_id, file.file_index)
                        .map(|s| s.len() as u64)
                        .unwrap_or(0);
                    segments_total = segments_total.saturating_add(file_seg_count);
                    segments_ok = segments_ok.saturating_add(file_seg_count);
                    file_total_segs
                        .insert(file.file_index, (file.filename.clone(), file_seg_count));
                    files_resumed += 1;
                    if order_idx >= next_du_order {
                        let du_fname = file.filename.clone();
                        completed_for_du.insert(order_idx, Some(fpath));
                        drain_direct_unpack_ordered(
                            &mut direct_unpacker,
                            &mut completed_for_du,
                            &mut next_du_order,
                            |du, path| {
                                self.local_unpack_ids.lock().insert(job.nzo_id.clone());
                                let _activity = ActiveJobGuard {
                                    set: &self.local_unpack_ids,
                                    nzo_id: job.nzo_id.clone(),
                                };
                                du.feed_volume(path)
                            },
                        );
                        du_tracker.observe(&job.nzo_id, &direct_unpacker, &du_fname);
                    }
                    continue;
                } else {
                    // Authoritative PAR2 length (or on-disk length) invalidated a stale `completed` flag.
                    if let Some(ref spec) = auth_spec {
                        file.actual_total_size = Some(spec.length);
                    }
                    file.completed = false;
                    self.store.update_job_file_meta(
                        &job.nzo_id,
                        file.file_index,
                        file.actual_total_size,
                        file.declared_crc32,
                        false,
                    )?;
                }
            }
            if let Ok(segs) = self.store.get_file_segments(&job.nzo_id, file.file_index) {
                let total = segs.len() as u64;
                let verified = segs
                    .iter()
                    .filter(|s| s.state == SegmentState::Verified)
                    .count() as u64;
                segments_total = segments_total.saturating_add(total);
                segments_ok = segments_ok.saturating_add(verified);
                segments_pending = segments_pending.saturating_add(total.saturating_sub(verified));
                file_total_segs.insert(file.file_index, (file.filename.clone(), total));
            }
            pending_files.push_back((order_idx, file));
        }

        let files_pending = pending_files.len();
        tracing::info!(
            component = "download",
            nzo_id = %job.nzo_id,
            name = %sanitize_log_filename(&job.name),
            category = %job.category,
            files_total,
            files_pending,
            files_resumed,
            segments_pending,
            segments_total,
            bytes_total = job.bytes_total,
            bytes_left = job.bytes_total.saturating_sub(job.bytes_downloaded),
            direct_unpack = direct_unpacker.is_some(),
            streaming_par2 = cfg.par2_streaming_verify,
            "Download phase started"
        );

        let max_conns_concurrency: usize = cfg
            .servers
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.connections)
            .sum::<usize>()
            .max(1);
        let max_inflight = cfg.max_inflight_articles.max(1);
        let effective_max_conns = if max_inflight == 1 {
            1
        } else {
            max_conns_concurrency.min(max_inflight).max(1)
        };
        let effective_depth = cfg.articles_per_request.max(1);
        let pipeline_limits = compute_download_pipeline_limits(
            effective_max_conns,
            effective_depth,
            max_inflight,
            cfg.article_cache_limit_bytes,
        );
        let mut telemetry =
            DownloadPipelineTelemetry::new(effective_max_conns, effective_depth, pipeline_limits);

        if pending_files.is_empty() {
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            let du_was_started = direct_unpacker.as_ref().is_some_and(|du| du.is_started());
            let du_was_aborted = direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
            let du_abort_reason = direct_unpacker
                .as_ref()
                .and_then(|du| du.abort_reason().map(str::to_string));
            let du_report = direct_unpacker.and_then(|du| du.finish());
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
                &du_tracker,
                du_was_started,
                du_was_aborted,
                du_abort_reason.as_deref(),
                du_report.as_ref(),
                None,
                true,
                &telemetry,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2: Box::new(streaming_par2),
                direct_unpack_report: du_report.map(Box::new),
                bytes_tried: job.bytes_downloaded,
            });
        }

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
        if self.cancelled_jobs.lock().contains(&job.nzo_id) {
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
            self.store.update_job(job)?;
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
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByUser);
        }

        let mut missing_data_segments = 0usize;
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
                .entry(dedup_base_key(&f.filename))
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
        let max_active_files = cfg.max_open_file_handles.clamp(4, 32);
        let direct_write_flush_bytes = cfg
            .article_cache_limit_bytes
            .clamp(64 * 1024, DIRECT_WRITE_FLUSH_THRESHOLD);
        let direct_write_spill_bytes = cfg
            .article_cache_limit_bytes
            .clamp(64 * 1024, DIRECT_WRITE_SPILL_THRESHOLD);

        let mut par2_pending_files: usize = pending_files.iter().filter(|(_, f)| f.is_par2).count();

        let (work_tx_inner, work_rx) = mpsc::channel::<DynamicWorkItem>(pipeline_limits.work_cap);
        let mut work_tx: Option<mpsc::Sender<DynamicWorkItem>> = Some(work_tx_inner);
        let (res_tx, mut rx) = mpsc::channel::<FetchWorkResult>(pipeline_limits.result_cap);

        let stream_opts = FetchStreamOptions {
            group: None,
            post_date: job.post_date,
            excluded_servers: HashSet::new(),
            max_connections: effective_max_conns,
            decode_yenc: effective_depth >= 2,
            high_priority: false,
        };
        let pool_clone = self.pool.clone();
        let control_for_stream = control.clone();
        let stream_handle = tokio::spawn(async move {
            pool_clone
                .fetch_stream_dynamic(work_rx, stream_opts, res_tx, control_for_stream)
                .await
        });

        let mut active_files: HashMap<usize, ActiveFileState> = HashMap::new();
        let mut deferred_tentative: Vec<DeferredTentativeFile> = Vec::new();
        let mut dispatch_meta: Vec<SegmentDispatchMeta> = Vec::new();
        let mut ready_to_send: VecDeque<(DynamicWorkItem, usize)> = VecDeque::new();
        let mut in_flight_budget_bytes: usize = 0;
        let mut in_flight_segments: usize = 0;

        type DecodeTaskOutput = (usize, String, Result<YencFrame>, StreamingPar2Work);
        let mut decode_tasks: FuturesUnordered<tokio::task::JoinHandle<DecodeTaskOutput>> =
            FuturesUnordered::new();
        let mut rx_closed = false;
        let mut last_db_flush = Instant::now();
        let mut stats_dirty_segs = 0usize;
        let mut early_outcome: Option<DownloadPhaseOutcome> = None;
        let mut deferred_job_only_fallback: Option<(String, String, u64)> = None;
        const DOWNLOAD_STALL_WARN_SECS: u64 = 60;
        let mut last_progress_at = Instant::now();
        let mut last_stall_warn_at: Option<Instant> = None;
        let mut corrupt_warns = CorruptWarnTracker::new(job.nzo_id.clone());
        let mut poll_tick = tokio::time::interval(Duration::from_millis(250));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            // 1. Check stop / cancel / pause signals
            if self.cancelled_jobs.lock().contains(&job.nzo_id) {
                control.request_abort();
                work_tx.take();
                ready_to_send.clear();
                early_outcome = Some(DownloadPhaseOutcome::Cancelled);
                break;
            }
            if !control.is_stop_sending()
                && (self.is_shutdown_requested() || self.should_pause_download(job))
            {
                control.request_stop_sending();
            }
            if control.is_stop_sending() {
                work_tx.take();
                ready_to_send.clear();
            } else {
                // 2. Admit next files lazily while keeping `active_files` bounded by `max_active_files`
                while active_files.len() < max_active_files
                    && ready_to_send.len() < pipeline_limits.ready_queue_cap
                    && !pending_files.is_empty()
                {
                    if par2_pending_files > 0
                        && !pending_files
                            .front()
                            .map(|(_, f)| f.is_par2)
                            .unwrap_or(false)
                    {
                        break;
                    }
                    let (order_idx, mut file) = pending_files.pop_front().unwrap();
                    let handle_permit = self
                        .open_handles_sem
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| NzbError::Storage("Open file handle limiter closed".into()))?;

                    let fpath = job.work_dir.join(&file.filename);
                    let mut assembler = FileAssembler::new(
                        fpath.clone(),
                        cfg.direct_write,
                        cfg.article_cache_limit_bytes,
                        self.limiter.metrics.clone(),
                    )
                    .with_fault_probe(self.faults.storage_fault_probe());

                    // Guard against edge-case migrated/resumed rows marked Verified without offset/len
                    let raw_segments =
                        self.store.get_file_segments(&job.nzo_id, file.file_index)?;
                    let mut untracked_bytes = 0u64;
                    let untracked_verified: Vec<(u32, SegmentState, u32)> = raw_segments
                        .iter()
                        .filter(|s| {
                            s.state == SegmentState::Verified
                                && (s.offset.is_none() || s.decoded_len.is_none())
                        })
                        .map(|s| {
                            if let Some(dl) = s.decoded_len {
                                untracked_bytes = untracked_bytes.saturating_add(dl);
                            }
                            (s.seg_number, SegmentState::Pending, s.attempts)
                        })
                        .collect();
                    if !untracked_verified.is_empty() {
                        segments_ok = segments_ok.saturating_sub(untracked_verified.len() as u64);
                        self.store.mark_segments_state_batch(
                            &job.nzo_id,
                            file.file_index,
                            &untracked_verified,
                        )?;
                        if untracked_bytes > 0 {
                            job.bytes_downloaded =
                                job.bytes_downloaded.saturating_sub(untracked_bytes);
                            self.store.update_job(job)?;
                        }
                    }

                    let mut matched_par2_spec = if !file.is_par2 {
                        streaming_par2.file_spec(&file.filename)
                    } else {
                        None
                    };

                    // Restore cleanly paused files with zero disk re-reads, or reconcile off-thread
                    // on crash recovery / restart / external file modification.
                    let persisted_verified = self
                        .store
                        .get_verified_segments_for_file(&job.nzo_id, file.file_index)?;
                    let persisted_verified_len = persisted_verified.len();
                    let mut verified_segment_count = persisted_verified_len;
                    let cached_resume = self
                        .clean_resume_cache
                        .lock()
                        .remove(&(job.nzo_id.clone(), file.file_index));
                    let persisted_clean = persisted_clean_files.remove(&file.file_index);
                    let (clean_unverified, clean_conflicted) = persisted_clean_crc_flags
                        .remove(&file.file_index)
                        .unwrap_or((false, false));
                    let (db_unverified, db_conflicted) = job_file_crc_flags
                        .get(&file.file_index)
                        .copied()
                        .unwrap_or((false, false));
                    if persisted_verified.is_empty() && (db_unverified || db_conflicted) {
                        let _ = self
                            .store
                            .reset_job_file_crc_flags(&job.nzo_id, file.file_index);
                    }
                    if !persisted_verified.is_empty() {
                        let mut restored_clean = false;
                        let mut resume_mode = "disk_reconcile";
                        let mut invalidated_segs: Vec<u32> = Vec::new();
                        let mut invalidated_bytes: u64 = 0;

                        if untracked_verified.is_empty() {
                            if let Some(mut cached) = cached_resume {
                                let meta_matches = persisted_verified.len()
                                    == cached.verified_segment_count
                                    && cached_resume_matches_disk(&fpath, &cached);
                                if meta_matches {
                                    if cached.direct_write == cfg.direct_write
                                        && cached.cache_limit_bytes == cfg.article_cache_limit_bytes
                                    {
                                        if let Some(cached_asm) = cached.assembler.take() {
                                            assembler = cached_asm;
                                            assembler.restore_crc_flags(
                                                cached.has_unverified_part_crc || db_unverified,
                                                cached.declared_file_crc_conflicted
                                                    || db_conflicted,
                                            );
                                            restored_clean = true;
                                            resume_mode = "clean_memory_cache";
                                        }
                                    }
                                    if !restored_clean {
                                        let skipped = assembler
                                            .restore_verified_segments(persisted_verified.clone());
                                        if skipped.is_empty()
                                            && assembler.overlap_conflict().is_none()
                                        {
                                            assembler.mark_preexisting_ranges(&cached.ranges);
                                            assembler.set_expected_meta(
                                                cached.total_size.or(file.actual_total_size),
                                                cached.declared_crc32.or(file.declared_crc32),
                                            );
                                            assembler.restore_crc_flags(
                                                cached.has_unverified_part_crc || db_unverified,
                                                cached.declared_file_crc_conflicted
                                                    || db_conflicted,
                                            );
                                            restored_clean = true;
                                            resume_mode = "clean_memory_cache";
                                        } else {
                                            assembler = FileAssembler::new(
                                                fpath.clone(),
                                                cfg.direct_write,
                                                cfg.article_cache_limit_bytes,
                                                self.limiter.metrics.clone(),
                                            )
                                            .with_fault_probe(self.faults.storage_fault_probe());
                                        }
                                    }
                                }
                            } else if let Some(rec) = persisted_clean {
                                if !rec.completed
                                    && persisted_verified.len() == rec.verified_segment_count
                                    && disk_signature_matches(&fpath, &rec)
                                {
                                    let skipped = assembler
                                        .restore_verified_segments(persisted_verified.clone());
                                    if skipped.is_empty() && assembler.overlap_conflict().is_none()
                                    {
                                        assembler.mark_preexisting_ranges(&rec.ranges);
                                        assembler.set_expected_meta(
                                            rec.total_size.or(file.actual_total_size),
                                            rec.declared_crc32.or(file.declared_crc32),
                                        );
                                        assembler.restore_crc_flags(
                                            clean_unverified || db_unverified,
                                            clean_conflicted || db_conflicted,
                                        );
                                        restored_clean = true;
                                        resume_mode = "clean_restart_checkpoint";
                                    } else {
                                        assembler = FileAssembler::new(
                                            fpath.clone(),
                                            cfg.direct_write,
                                            cfg.article_cache_limit_bytes,
                                            self.limiter.metrics.clone(),
                                        )
                                        .with_fault_probe(self.faults.storage_fault_probe());
                                    }
                                }
                            }
                        }

                        if !restored_clean {
                            if cfg.par2_streaming_verify {
                                streaming_par2.clear_file_state(&file.filename);
                            }
                            assembler.restore_crc_flags(db_unverified, db_conflicted);
                            let reconcile_par2_spec = matched_par2_spec.clone();
                            let file_total_size = file.actual_total_size;
                            let file_declared_crc32 = file.declared_crc32;
                            let (reconciled_assembler, rep) =
                                tokio::task::spawn_blocking(move || {
                                    let rep = assembler.reconcile_from_disk_with_par2(
                                        file_total_size,
                                        file_declared_crc32,
                                        persisted_verified,
                                        reconcile_par2_spec.as_deref(),
                                    );
                                    rep.map(|r| (assembler, r))
                                })
                                .await
                                .map_err(|je| {
                                    NzbError::Storage(format!(
                                        "Disk reconcile worker panicked: {je}"
                                    ))
                                })??;
                            assembler = reconciled_assembler;
                            verified_segment_count = rep.kept_segments.len();
                            if rep.kept_segments.is_empty() && (db_unverified || db_conflicted) {
                                let _ = self
                                    .store
                                    .reset_job_file_crc_flags(&job.nzo_id, file.file_index);
                            }
                            invalidated_segs.extend(rep.invalidated_segments);
                            invalidated_bytes =
                                invalidated_bytes.saturating_add(rep.invalidated_bytes);
                            if cfg.par2_streaming_verify
                                && !cfg.par2_full_md5_verify
                                && !rep.par2_fragments.is_empty()
                            {
                                streaming_par2.record_slice_crc_fragments(
                                    &file.filename,
                                    &rep.par2_fragments,
                                );
                            }
                        }

                        // If filename was obfuscated, try binding PAR2 identity from CRC-verified prefix `[0..16384)`.
                        if matched_par2_spec.is_none() && !file.is_par2 {
                            matched_par2_spec = resolve_par2_spec_for_assembler(
                                &mut streaming_par2,
                                &file.filename,
                                &mut assembler,
                                file.declared_bytes,
                                raw_segments.len() as u64,
                                None,
                            );
                        }

                        if let Some(ref spec) = matched_par2_spec {
                            let was_auth = assembler.authoritative_size() == Some(spec.length);
                            let resize_rep = assembler.apply_authoritative_size(spec.length)?;
                            if !resize_rep.evicted_segments.is_empty() {
                                invalidated_segs
                                    .extend(resize_rep.evicted_segments.iter().copied());
                                invalidated_bytes =
                                    invalidated_bytes.saturating_add(resize_rep.evicted_bytes);
                                if cfg.par2_streaming_verify {
                                    streaming_par2.clear_file_state(&file.filename);
                                }
                            }
                            verified_segment_count = assembler.verified_segments().len();
                            let need_backfill = if restored_clean
                                && resize_rep.evicted_segments.is_empty()
                                && streaming_par2.has_file_progress(&file.filename)
                            {
                                false
                            } else {
                                !was_auth
                                    || !resize_rep.evicted_segments.is_empty()
                                    || (!restored_clean && cfg.par2_full_md5_verify)
                            };
                            if cfg.par2_streaming_verify && need_backfill {
                                backfill_par2_for_assembler_async(
                                    &job.nzo_id,
                                    &assembler,
                                    &fpath,
                                    spec,
                                    &file.filename,
                                    &mut streaming_par2,
                                    cfg.par2_full_md5_verify,
                                    &self.limiter.metrics,
                                )
                                .await?;
                            }
                        }

                        if !invalidated_segs.is_empty() {
                            invalidated_segs.sort_unstable();
                            invalidated_segs.dedup();
                            segments_ok = segments_ok.saturating_sub(invalidated_segs.len() as u64);
                            let reset_batch: Vec<(u32, SegmentState, u32)> = invalidated_segs
                                .iter()
                                .copied()
                                .map(|bad_seg| (bad_seg, SegmentState::Pending, 0))
                                .collect();
                            self.store.mark_segments_state_batch(
                                &job.nzo_id,
                                file.file_index,
                                &reset_batch,
                            )?;
                        }
                        if invalidated_bytes > 0 {
                            job.bytes_downloaded =
                                job.bytes_downloaded.saturating_sub(invalidated_bytes);
                            self.store.update_job(job)?;
                        }
                        tracing::debug!(
                            component = "download",
                            nzo_id = %job.nzo_id,
                            file = %sanitize_log_filename(&file.filename),
                            file_index = file.file_index,
                            resume_mode,
                            persisted_verified = persisted_verified_len,
                            kept_segs = verified_segment_count,
                            invalidated_segs = invalidated_segs.len(),
                            invalidated_bytes,
                            "Resumed partial file state"
                        );
                    }

                    if let Some(ref spec) = matched_par2_spec {
                        if assembler.authoritative_size() != Some(spec.length) {
                            let _ = assembler.apply_authoritative_size(spec.length)?;
                        }
                        if file.actual_total_size != Some(spec.length) {
                            file.actual_total_size = Some(spec.length);
                            self.store.update_job_file_meta(
                                &job.nzo_id,
                                file.file_index,
                                Some(spec.length),
                                assembler.declared_file_crc32().or(file.declared_crc32),
                                false,
                            )?;
                        }
                    }

                    let segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
                    let total_segments = segments.len() as u64;
                    let pending: Vec<JobSegmentRecord> = segments
                        .into_iter()
                        .filter(|s| s.state != SegmentState::Verified)
                        .collect();

                    if pending.is_empty() {
                        let last_has_unverified_part_crc = assembler.has_unverified_part_crc();
                        let last_declared_file_crc_conflicted =
                            assembler.declared_file_crc_conflicted();
                        let af = ActiveFileState {
                            order_idx,
                            last_total_size: assembler.total_size().or(file.actual_total_size),
                            last_declared_crc32: assembler
                                .declared_file_crc32()
                                .or(file.declared_crc32),
                            last_has_unverified_part_crc,
                            last_declared_file_crc_conflicted,
                            file,
                            fpath,
                            assembler,
                            _handle_permit: handle_permit,
                            remaining_segments: 0,
                            deferred_segments: 0,
                            verified_segment_count,
                            total_segments,
                            pending_db_verified: Vec::new(),
                            pending_db_states: Vec::new(),
                            pending_delta_bytes: 0,
                            file_meta_dirty: false,
                            cached_prefix_16k_md5: None,
                            last_bind_attempt_key: None,
                            detected_par2_payload: false,
                            counted_missing_data_segs: 0,
                            overlap_reject_count: 0,
                        };
                        let has_more_files = !pending_files.is_empty() || !active_files.is_empty();
                        if af.file.is_par2 {
                            par2_pending_files = par2_pending_files.saturating_sub(1);
                        }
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
                        let fin_res = finalize_or_defer_active_file(
                            &self.store,
                            job,
                            &cfg,
                            af,
                            &mut active_files,
                            &mut deferred_tentative,
                            &mut streaming_par2,
                            &mut direct_unpacker,
                            &mut completed_for_du,
                            &mut next_du_order,
                            &mut missing_data_segments,
                            &self.limiter.metrics,
                            &mut has_confirmed_recovery,
                            &mut uninspected_recovery_candidates,
                            has_more_files,
                            dedup_sibling_indices.contains(&af_idx),
                            ignorable_aux_indices.contains(&af_idx),
                        )
                        .await;
                        DownloadPipelineTelemetry::record_us(
                            &mut telemetry.file_finalize_us,
                            finalize_started.elapsed(),
                        );
                        let fin_res = fin_res?;
                        let missing_delta =
                            missing_data_segments.saturating_sub(missing_before) as u64;
                        if missing_delta > 0 {
                            segments_missing = segments_missing.saturating_add(missing_delta);
                            record_file_missing(
                                &mut file_missing_segs,
                                &file_total_segs,
                                af_idx,
                                &af_name,
                                missing_delta,
                            );
                        }
                        du_tracker.observe(&job.nzo_id, &direct_unpacker, &af_name);
                        log_file_completed(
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
                        if let Some(fail_out) = fin_res {
                            control.request_abort();
                            early_outcome = Some(fail_out);
                            break;
                        }
                        continue;
                    }

                    let group = file.groups.first().cloned();
                    let remaining_segments = pending.len();
                    for seg in pending {
                        let work_id = dispatch_meta.len();
                        let budget_bytes =
                            (seg.declared_bytes as usize).clamp(64 * 1024, 4 * 1024 * 1024);
                        let bid = format!(
                            "<{}>",
                            seg.message_id.trim_matches(|c| c == '<' || c == '>')
                        );
                        dispatch_meta.push(SegmentDispatchMeta {
                            file_index: file.file_index,
                            seg_number: seg.seg_number,
                            message_id: seg.message_id,
                            declared_bytes: seg.declared_bytes,
                            attempts: seg.attempts,
                            group: group.clone(),
                            budget_bytes,
                            excluded_servers: Vec::new(),
                            last_corrupt_err: None,
                        });
                        ready_to_send.push_back((
                            DynamicWorkItem {
                                item: FetchWorkItem {
                                    id: work_id,
                                    message_id: bid,
                                    expected_bytes: seg.declared_bytes.min(4 * 1024 * 1024)
                                        as usize,
                                },
                                group: group.clone(),
                                excluded_servers: Vec::new(),
                            },
                            budget_bytes,
                        ));
                    }

                    let file_index = file.file_index;
                    let last_total_size = assembler.total_size().or(file.actual_total_size);
                    let last_declared_crc32 =
                        assembler.declared_file_crc32().or(file.declared_crc32);
                    let last_has_unverified_part_crc = assembler.has_unverified_part_crc();
                    let last_declared_file_crc_conflicted =
                        assembler.declared_file_crc_conflicted();
                    active_files.insert(
                        file_index,
                        ActiveFileState {
                            order_idx,
                            file,
                            fpath,
                            assembler,
                            _handle_permit: handle_permit,
                            remaining_segments,
                            deferred_segments: 0,
                            verified_segment_count,
                            total_segments,
                            pending_db_verified: Vec::with_capacity(DB_BATCH_SIZE),
                            pending_db_states: Vec::new(),
                            pending_delta_bytes: 0,
                            last_total_size,
                            last_declared_crc32,
                            last_has_unverified_part_crc,
                            last_declared_file_crc_conflicted,
                            file_meta_dirty: false,
                            cached_prefix_16k_md5: None,
                            last_bind_attempt_key: None,
                            detected_par2_payload: false,
                            counted_missing_data_segs: 0,
                            overlap_reject_count: 0,
                        },
                    );
                }

                if early_outcome.is_some() {
                    break;
                }

                // 3. Pump ready segments into the single job-level stream within the dynamic byte budget
                if let Some(ref tx) = work_tx {
                    while let Some(&(_, next_budget)) = ready_to_send.front() {
                        let within_budget = in_flight_segments == 0
                            || (in_flight_budget_bytes.saturating_add(next_budget)
                                <= pipeline_limits.inflight_byte_budget
                                && in_flight_segments < max_inflight);
                        if !within_budget {
                            telemetry.budget_throttle_hits =
                                telemetry.budget_throttle_hits.saturating_add(1);
                            break;
                        }
                        let (work, budget) = ready_to_send.pop_front().unwrap();
                        match tx.try_send(work) {
                            Ok(()) => {
                                in_flight_budget_bytes =
                                    in_flight_budget_bytes.saturating_add(budget);
                                in_flight_segments += 1;
                                telemetry
                                    .observe_inflight(in_flight_segments, in_flight_budget_bytes);
                            }
                            Err(mpsc::error::TrySendError::Full(work)) => {
                                telemetry.work_chan_full_hits =
                                    telemetry.work_chan_full_hits.saturating_add(1);
                                ready_to_send.push_front((work, budget));
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                work_tx.take();
                                break;
                            }
                        }
                    }
                }

                if pending_files.is_empty()
                    && ready_to_send.is_empty()
                    && in_flight_segments == 0
                    && decode_tasks.is_empty()
                {
                    work_tx.take();
                }
            }

            if rx_closed && decode_tasks.is_empty() {
                break;
            }

            enum StepEvent {
                Received(Option<FetchWorkResult>),
                Decoded(std::result::Result<DecodeTaskOutput, tokio::task::JoinError>),
                CanFeed,
                Tick,
            }

            let can_recv = !rx_closed && decode_tasks.len() < decode_limit;
            let has_decodes = !decode_tasks.is_empty();
            let can_feed_wait = !control.is_stop_sending()
                && work_tx.is_some()
                && ready_to_send.front().is_some_and(|&(_, b)| {
                    in_flight_segments == 0
                        || (in_flight_budget_bytes.saturating_add(b)
                            <= pipeline_limits.inflight_byte_budget
                            && in_flight_segments < max_inflight)
                });

            let select_started = Instant::now();
            let event = tokio::select! {
                biased;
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
                _ = self.shutdown_notify.notified(), if !control.is_stop_sending() => {
                    control.request_stop_sending();
                    StepEvent::Tick
                }
                _ = poll_tick.tick() => StepEvent::Tick,
            };
            DownloadPipelineTelemetry::record_us(
                &mut telemetry.select_wait_us,
                select_started.elapsed(),
            );

            let mut ready_decoded = None;

            match event {
                StepEvent::CanFeed => {
                    // Loop top will immediately try_send the front of `ready_to_send`.
                }
                StepEvent::Tick => {
                    if last_db_flush.elapsed() >= DB_FLUSH_INTERVAL {
                        for af in active_files.values_mut() {
                            if !af.pending_db_verified.is_empty()
                                || !af.pending_db_states.is_empty()
                                || af.file_meta_dirty
                            {
                                let db_flush_started = Instant::now();
                                let db_flush_res = flush_segment_db_batches(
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
                                DownloadPipelineTelemetry::record_us(
                                    &mut telemetry.db_flush_us,
                                    db_flush_started.elapsed(),
                                );
                                db_flush_res?;
                            }
                        }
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
                    last_progress_at = Instant::now();
                    last_stall_warn_at = None;
                    {
                        let meta_mut = &mut dispatch_meta[work_res.id];
                        for srv in &work_res.tried_providers {
                            if !srv.is_empty()
                                && !meta_mut.excluded_servers.iter().any(|s| s == srv)
                            {
                                meta_mut.excluded_servers.push(srv.clone());
                            }
                        }
                        if !work_res.provider_id.is_empty()
                            && !meta_mut
                                .excluded_servers
                                .iter()
                                .any(|s| s == &work_res.provider_id)
                        {
                            meta_mut.excluded_servers.push(work_res.provider_id.clone());
                        }
                    }
                    let meta = &dispatch_meta[work_res.id];
                    total_bytes_tried = total_bytes_tried
                        .saturating_add(work_res.wire_bytes.max(meta.declared_bytes));
                    let srv_stat_key = if work_res.provider_id.is_empty() {
                        "pool".to_string()
                    } else {
                        work_res.provider_id.clone()
                    };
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
                                    .get(&meta.file_index)
                                    .filter(|af| !af.file.is_par2)
                                    .and_then(|af| streaming_par2.file_spec(&af.file.filename))
                            } else {
                                None
                            };
                            let full_md5 = cfg.par2_full_md5_verify;
                            if pre_decoded.is_none() || (par2_spec.is_some() && full_md5) {
                                telemetry.decoded_blocking_segs =
                                    telemetry.decoded_blocking_segs.saturating_add(1);
                                decode_tasks.push(tokio::task::spawn_blocking(move || {
                                    let decoded = match pre_decoded {
                                        Some(d) => d,
                                        None => {
                                            let d = decode_yenc(&raw_body);
                                            nzbrush_core::storage::release_article_buf(raw_body);
                                            d
                                        }
                                    };
                                    let par2_work = compute_streaming_par2_work(
                                        &decoded,
                                        par2_spec.as_deref(),
                                        full_md5,
                                    );
                                    (id, provider_id, decoded, par2_work)
                                }));
                            } else if let Some(decoded) = pre_decoded {
                                telemetry.decoded_inline_segs =
                                    telemetry.decoded_inline_segs.saturating_add(1);
                                // Fast CRC32-first streaming verification reuses yEnc's already-verified
                                // segment CRC32 for segments inside a slice and combines partial runs
                                // across unaligned or multi-article slices with zero disk re-reads.
                                let par2_work = compute_streaming_par2_work(
                                    &decoded,
                                    par2_spec.as_deref(),
                                    false,
                                );
                                ready_decoded = Some((id, provider_id, decoded, par2_work));
                            }
                        }
                        Err(err) => {
                            in_flight_budget_bytes =
                                in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
                            in_flight_segments = in_flight_segments.saturating_sub(1);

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
                                        if let Some(mut af) = active_files.remove(&file_idx) {
                                            let db_flush_started = Instant::now();
                                            let db_flush_res = flush_segment_db_batches(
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
                                            DownloadPipelineTelemetry::record_us(
                                                &mut telemetry.db_flush_us,
                                                db_flush_started.elapsed(),
                                            );
                                            db_flush_res?;
                                            let is_par2 = af.file.is_par2;
                                            self.save_clean_resume_state_for_file(
                                                &job.nzo_id,
                                                file_idx,
                                                af,
                                                cfg.direct_write,
                                                cfg.article_cache_limit_bytes,
                                            );
                                            if is_par2 {
                                                par2_pending_files =
                                                    par2_pending_files.saturating_sub(1);
                                            }
                                        }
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

                            let file_idx = meta.file_index;
                            let seg_number = meta.seg_number;
                            let attempts = meta.attempts + 1;
                            let mut finished_file = false;
                            if let Some(af) = active_files.get_mut(&file_idx) {
                                if !(af.file.is_par2
                                    || af.file.is_par2_recovery
                                    || af.detected_par2_payload
                                    || ignorable_aux_indices.contains(&af.file.file_index))
                                {
                                    missing_data_segments += 1;
                                    af.counted_missing_data_segs += 1;
                                }
                                record_file_missing(
                                    &mut file_missing_segs,
                                    &file_total_segs,
                                    file_idx,
                                    &af.file.filename,
                                    1,
                                );
                                match err {
                                    NntpError::CorruptPayload(ref reason) => {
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
                                if let Some(mut af) = active_files.remove(&file_idx) {
                                    if af.deferred_segments > 0 {
                                        let db_flush_started = Instant::now();
                                        let db_flush_res = flush_segment_db_batches(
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
                                        DownloadPipelineTelemetry::record_us(
                                            &mut telemetry.db_flush_us,
                                            db_flush_started.elapsed(),
                                        );
                                        db_flush_res?;
                                        let is_par2 = af.file.is_par2;
                                        self.save_clean_resume_state_for_file(
                                            &job.nzo_id,
                                            file_idx,
                                            af,
                                            cfg.direct_write,
                                            cfg.article_cache_limit_bytes,
                                        );
                                        if is_par2 {
                                            par2_pending_files =
                                                par2_pending_files.saturating_sub(1);
                                        }
                                    } else {
                                        if af.file.is_par2 {
                                            par2_pending_files =
                                                par2_pending_files.saturating_sub(1);
                                        }
                                        let has_more_files =
                                            !pending_files.is_empty() || !active_files.is_empty();
                                        let af_idx = af.file.file_index;
                                        let af_name = af.file.filename.clone();
                                        let af_is_par2 = af.file.is_par2;
                                        let af_verified = af.verified_segment_count;
                                        let af_size =
                                            af.assembler.total_size().or(af.last_total_size);
                                        let af_crc = af
                                            .assembler
                                            .declared_file_crc32()
                                            .or(af.last_declared_crc32);
                                        let missing_before = missing_data_segments;
                                        let finalize_started = Instant::now();
                                        let fin_res = finalize_or_defer_active_file(
                                            &self.store,
                                            job,
                                            &cfg,
                                            af,
                                            &mut active_files,
                                            &mut deferred_tentative,
                                            &mut streaming_par2,
                                            &mut direct_unpacker,
                                            &mut completed_for_du,
                                            &mut next_du_order,
                                            &mut missing_data_segments,
                                            &self.limiter.metrics,
                                            &mut has_confirmed_recovery,
                                            &mut uninspected_recovery_candidates,
                                            has_more_files,
                                            dedup_sibling_indices.contains(&af_idx),
                                            ignorable_aux_indices.contains(&af_idx),
                                        )
                                        .await;
                                        DownloadPipelineTelemetry::record_us(
                                            &mut telemetry.file_finalize_us,
                                            finalize_started.elapsed(),
                                        );
                                        let fin_res = fin_res?;
                                        let missing_delta = missing_data_segments
                                            .saturating_sub(missing_before)
                                            as u64;
                                        if missing_delta > 0 {
                                            segments_missing =
                                                segments_missing.saturating_add(missing_delta);
                                            record_file_missing(
                                                &mut file_missing_segs,
                                                &file_total_segs,
                                                af_idx,
                                                &af_name,
                                                missing_delta,
                                            );
                                        }
                                        du_tracker.observe(&job.nzo_id, &direct_unpacker, &af_name);
                                        log_file_completed(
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
                                        if let Some(fail_out) = fin_res {
                                            control.request_abort();
                                            early_outcome = Some(fail_out);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                StepEvent::Decoded(Err(join_err)) => {
                    control.request_abort();
                    return Err(NzbError::Storage(format!(
                        "yEnc decode worker panicked: {join_err}"
                    )));
                }
                StepEvent::Decoded(Ok(item)) => {
                    last_progress_at = Instant::now();
                    last_stall_warn_at = None;
                    ready_decoded = Some(item);
                }
            }

            if let Some((work_id, first_srv, decoded_res, mut par2_work)) = ready_decoded {
                let meta = dispatch_meta[work_id].clone();
                in_flight_budget_bytes = in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
                in_flight_segments = in_flight_segments.saturating_sub(1);

                let current_spec = active_files
                    .get(&meta.file_index)
                    .filter(|af| !af.file.is_par2)
                    .and_then(|af| streaming_par2.file_spec(&af.file.filename));
                let checked_decoded =
                    validate_frame_against_spec(decoded_res, current_spec.as_deref());

                // On corrupt yEnc / CRC mismatch / PAR2 boundary violation, re-inject ONLY this
                // segment into the live dynamic stream with failed providers excluded rather than
                // blocking the consumer loop on a separate `fetch_batch_excluding` call.
                let final_decoded = match checked_decoded {
                    Ok(frame) => Ok(frame),
                    Err(first_err) => {
                        let failover_fname = active_files
                            .get(&meta.file_index)
                            .map(|af| sanitize_log_filename(&af.file.filename))
                            .unwrap_or_else(|| "unknown".to_string());
                        if !first_srv.is_empty() {
                            let entry = per_server.entry(first_srv.clone()).or_default();
                            entry.ok = entry.ok.saturating_sub(1);
                            entry.err = entry.err.saturating_add(1);
                            if !dispatch_meta[work_id]
                                .excluded_servers
                                .iter()
                                .any(|s| s == &first_srv)
                            {
                                dispatch_meta[work_id]
                                    .excluded_servers
                                    .push(first_srv.clone());
                            }
                        }
                        dispatch_meta[work_id].last_corrupt_err = Some(first_err.to_string());
                        let has_remaining_provider = self.pool.has_configured_provider_excluding(
                            job.post_date,
                            &dispatch_meta[work_id].excluded_servers,
                        );
                        if corrupt_warns.allow_warn() {
                            tracing::warn!(
                                component = "download",
                                nzo_id = %job.nzo_id,
                                server = %first_srv,
                                file = %failover_fname,
                                segment = meta.seg_number,
                                reason = %first_err,
                                has_remaining_provider,
                                excluded_servers = ?dispatch_meta[work_id].excluded_servers,
                                "yEnc decode/CRC/boundary check failed; evaluating provider failover"
                            );
                        } else {
                            tracing::debug!(
                                component = "download",
                                nzo_id = %job.nzo_id,
                                server = %first_srv,
                                file = %failover_fname,
                                segment = meta.seg_number,
                                reason = %first_err,
                                has_remaining_provider,
                                excluded_servers = ?dispatch_meta[work_id].excluded_servers,
                                "yEnc decode/CRC/boundary check failed; evaluating provider failover"
                            );
                        }
                        if has_remaining_provider {
                            if control.is_stop_sending() || work_tx.is_none() {
                                continue;
                            }
                            let bid = format!(
                                "<{}>",
                                meta.message_id.trim_matches(|c| c == '<' || c == '>')
                            );
                            ready_to_send.push_front((
                                DynamicWorkItem {
                                    item: FetchWorkItem {
                                        id: work_id,
                                        message_id: bid,
                                        expected_bytes: meta.declared_bytes.min(4 * 1024 * 1024)
                                            as usize,
                                    },
                                    group: meta.group.clone(),
                                    excluded_servers: dispatch_meta[work_id]
                                        .excluded_servers
                                        .clone(),
                                },
                                meta.budget_bytes,
                            ));
                            continue;
                        }
                        Err(first_err)
                    }
                };

                let file_idx = meta.file_index;
                let mut finished_file = false;
                let mut should_flush_db = false;

                if let Some(af) = active_files.get_mut(&file_idx) {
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
                                    par2_work = compute_streaming_par2_slice_work(
                                        spec,
                                        frame_offset,
                                        &frame.data,
                                        frame_crc32,
                                        cfg.par2_full_md5_verify,
                                    );
                                }
                            }

                            let missing_part_crc = frame.declared_part_crc32.is_none();
                            let write_seg_started = Instant::now();
                            let write_seg_res = af.assembler.write_segment(
                                meta.seg_number,
                                frame_offset,
                                frame.data,
                                frame_crc32,
                                frame.total_size,
                                frame.declared_file_crc32,
                            );
                            DownloadPipelineTelemetry::record_us(
                                &mut telemetry.write_seg_us,
                                write_seg_started.elapsed(),
                            );
                            match write_seg_res {
                                Ok(accepted_new) => {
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
                                    af.pending_db_verified.push((
                                        meta.seg_number,
                                        frame_offset,
                                        decoded_len,
                                        frame_crc32,
                                    ));
                                    stats_dirty_segs += 1;

                                    let mut quota_exceeded = false;
                                    if accepted_new {
                                        af.verified_segment_count += 1;
                                        segments_ok = segments_ok.saturating_add(1);
                                        job.bytes_downloaded += decoded_len;
                                        af.pending_delta_bytes += decoded_len;
                                        let used = self
                                            .quota_bytes_used
                                            .fetch_add(decoded_len, Ordering::SeqCst)
                                            + decoded_len;
                                        if cfg.quota_size_bytes > 0 && used >= cfg.quota_size_bytes
                                        {
                                            quota_exceeded = true;
                                        }
                                    }

                                    // Generation-gated `hash_16k` binding: hashes first 16 KiB at most once
                                    // and only re-queries when a new PAR2 set is registered.
                                    if !af.file.is_par2
                                        && !af.detected_par2_payload
                                        && af.assembler.authoritative_size().is_none()
                                    {
                                        if let Some(bound_spec) = resolve_par2_spec_with_gen_cache(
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
                                        ) {
                                            let missing_before = missing_data_segments;
                                            apply_par2_spec_to_active_file(
                                                &self.store,
                                                job,
                                                &cfg,
                                                af,
                                                &bound_spec,
                                                &mut streaming_par2,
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
                                                record_file_missing(
                                                    &mut file_missing_segs,
                                                    &file_total_segs,
                                                    af.file.file_index,
                                                    &af.file.filename,
                                                    evicted,
                                                );
                                            }
                                        }
                                    }

                                    // In direct_write mode, flush contiguous prefix runs at 4 MiB
                                    // so normal multi-connection downloads write sequentially without
                                    // APFS sparse-extent fragmentation, while still spilling out-of-order
                                    // gaps directly to final offsets once cached_bytes reaches 24 MiB.
                                    if cfg.direct_write
                                        && af.assembler.cached_bytes() >= direct_write_flush_bytes
                                    {
                                        let flush_started = Instant::now();
                                        let flush_res =
                                            af.assembler.flush_direct_write_prefer_sequential(
                                                direct_write_flush_bytes,
                                                direct_write_spill_bytes,
                                            );
                                        DownloadPipelineTelemetry::record_us(
                                            &mut telemetry.write_seg_us,
                                            flush_started.elapsed(),
                                        );
                                        if let Err(e) = flush_res {
                                            control.request_abort();
                                            early_outcome = Some(match e {
                                                NzbError::DiskFull(msg) => {
                                                    DownloadPhaseOutcome::PausedByDiskFull(msg)
                                                }
                                                other => {
                                                    DownloadPhaseOutcome::InterruptedForRecovery(
                                                        other.to_string(),
                                                    )
                                                }
                                            });
                                            break;
                                        }
                                    }

                                    if quota_exceeded {
                                        control.request_abort();
                                        early_outcome =
                                            Some(DownloadPhaseOutcome::PausedByQuota(format!(
                                                "Global download quota ({} bytes) reached",
                                                cfg.quota_size_bytes
                                            )));
                                        break;
                                    }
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
                                        record_file_missing(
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
                            record_file_missing(
                                &mut file_missing_segs,
                                &file_total_segs,
                                af.file.file_index,
                                &af.file.filename,
                                1,
                            );
                        }
                    }

                    af.remaining_segments = af.remaining_segments.saturating_sub(1);
                    finished_file = af.remaining_segments == 0;
                    should_flush_db = !finished_file
                        && (af.pending_db_verified.len() >= DB_BATCH_SIZE
                            || af.pending_db_states.len() >= DB_BATCH_SIZE
                            || last_db_flush.elapsed() >= DB_FLUSH_INTERVAL);
                }

                if finished_file {
                    if let Some(mut af) = active_files.remove(&file_idx) {
                        if af.deferred_segments > 0 {
                            let db_flush_started = Instant::now();
                            let db_flush_res = flush_segment_db_batches(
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
                            DownloadPipelineTelemetry::record_us(
                                &mut telemetry.db_flush_us,
                                db_flush_started.elapsed(),
                            );
                            db_flush_res?;
                            let is_par2 = af.file.is_par2;
                            self.save_clean_resume_state_for_file(
                                &job.nzo_id,
                                file_idx,
                                af,
                                cfg.direct_write,
                                cfg.article_cache_limit_bytes,
                            );
                            if is_par2 {
                                par2_pending_files = par2_pending_files.saturating_sub(1);
                            }
                        } else {
                            if af.file.is_par2 {
                                par2_pending_files = par2_pending_files.saturating_sub(1);
                            }
                            let has_more_files =
                                !pending_files.is_empty() || !active_files.is_empty();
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
                            let fin_res = finalize_or_defer_active_file(
                                &self.store,
                                job,
                                &cfg,
                                af,
                                &mut active_files,
                                &mut deferred_tentative,
                                &mut streaming_par2,
                                &mut direct_unpacker,
                                &mut completed_for_du,
                                &mut next_du_order,
                                &mut missing_data_segments,
                                &self.limiter.metrics,
                                &mut has_confirmed_recovery,
                                &mut uninspected_recovery_candidates,
                                has_more_files,
                                dedup_sibling_indices.contains(&af_idx),
                                ignorable_aux_indices.contains(&af_idx),
                            )
                            .await;
                            DownloadPipelineTelemetry::record_us(
                                &mut telemetry.file_finalize_us,
                                finalize_started.elapsed(),
                            );
                            let fin_res = fin_res?;
                            let missing_delta =
                                missing_data_segments.saturating_sub(missing_before) as u64;
                            if missing_delta > 0 {
                                segments_missing = segments_missing.saturating_add(missing_delta);
                                record_file_missing(
                                    &mut file_missing_segs,
                                    &file_total_segs,
                                    af_idx,
                                    &af_name,
                                    missing_delta,
                                );
                            }
                            du_tracker.observe(&job.nzo_id, &direct_unpacker, &af_name);
                            log_file_completed(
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
                            if let Some(fail_out) = fin_res {
                                control.request_abort();
                                early_outcome = Some(fail_out);
                                break;
                            }
                        }
                    }
                } else if should_flush_db {
                    if let Some(af) = active_files.get_mut(&file_idx) {
                        let db_flush_started = Instant::now();
                        let db_flush_res = flush_segment_db_batches(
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
                        DownloadPipelineTelemetry::record_us(
                            &mut telemetry.db_flush_us,
                            db_flush_started.elapsed(),
                        );
                        db_flush_res?;
                    }
                    last_db_flush = Instant::now();
                    if stats_dirty_segs >= DB_BATCH_SIZE {
                        stats_dirty_segs = 0;
                        for st in self.pool.all_stats() {
                            let _ = self.store.upsert_server_stats(&st);
                        }
                    }
                }
            }
        }

        // Clean shutdown of stream & decode tasks
        work_tx.take();
        drop(rx);
        drop(decode_tasks);
        let summary = stream_handle.await.unwrap_or_default();
        nzbrush_core::storage::clear_article_buf_pool();
        self.record_provider_warnings_for_job(job, &summary.provider_warnings);

        corrupt_warns.emit_suppressed_summary();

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

        // Flush batched SQLite updates for every remaining active file
        for af in active_files.values_mut() {
            let db_flush_started = Instant::now();
            let db_flush_res = flush_segment_db_batches(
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
            DownloadPipelineTelemetry::record_us(
                &mut telemetry.db_flush_us,
                db_flush_started.elapsed(),
            );
            db_flush_res?;
        }
        if stats_dirty_segs > 0 {
            for st in self.pool.all_stats() {
                let _ = self.store.upsert_server_stats(&st);
            }
        }

        if missing_data_segments > 0 {
            self.record_provider_warnings_for_job(job, &cooldown_warnings_at_start);
        }

        if let Some(outcome) = early_outcome {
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
                    let du_was_started = direct_unpacker.as_ref().is_some_and(|du| du.is_started());
                    let du_was_aborted = direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
                    let du_abort_reason = direct_unpacker
                        .as_ref()
                        .and_then(|du| du.abort_reason().map(str::to_string));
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
                        &du_tracker,
                        du_was_started,
                        du_was_aborted,
                        du_abort_reason.as_deref(),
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
                    self.save_paused_direct_unpack(
                        &job.nzo_id,
                        &mut direct_unpacker,
                        next_du_order,
                        completed_for_du,
                        cfg.flat_unpack,
                    );
                }
                _ => {
                    for af in active_files.values_mut() {
                        let _ = af.assembler.flush_available();
                    }
                    for df in &mut deferred_tentative {
                        let _ = df.assembler.flush_available();
                    }
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                }
            }
            self.store.update_job(job)?;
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
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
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
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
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
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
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
            for af in active_files.values_mut() {
                let _ = af.assembler.flush_available();
            }
            for df in &mut deferred_tentative {
                let _ = df.assembler.flush_available();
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
            self.persist_clean_restart_checkpoint(
                job,
                &cfg,
                &mut active_files,
                &mut deferred_tentative,
                persisted_clean_files,
                persisted_clean_crc_flags,
                &mut streaming_par2,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByShutdown);
        }

        let has_unfinished_work = !summary.cancelled_items.is_empty()
            || !pending_files.is_empty()
            || !active_files.is_empty()
            || !ready_to_send.is_empty();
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
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByUser);
        }

        if !summary.cancelled_items.is_empty() {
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
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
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
                let fin_res = finalize_or_defer_active_file(
                    &self.store,
                    job,
                    &cfg,
                    af,
                    &mut active_files,
                    &mut deferred_tentative,
                    &mut streaming_par2,
                    &mut direct_unpacker,
                    &mut completed_for_du,
                    &mut next_du_order,
                    &mut missing_data_segments,
                    &self.limiter.metrics,
                    &mut has_confirmed_recovery,
                    &mut uninspected_recovery_candidates,
                    has_more_files,
                    dedup_sibling_indices.contains(&af_idx),
                    ignorable_aux_indices.contains(&af_idx),
                )
                .await;
                DownloadPipelineTelemetry::record_us(
                    &mut telemetry.file_finalize_us,
                    finalize_started.elapsed(),
                );
                let fin_res = fin_res?;
                let missing_delta = missing_data_segments.saturating_sub(missing_before) as u64;
                if missing_delta > 0 {
                    segments_missing = segments_missing.saturating_add(missing_delta);
                    record_file_missing(
                        &mut file_missing_segs,
                        &file_total_segs,
                        af_idx,
                        &af_name,
                        missing_delta,
                    );
                }
                du_tracker.observe(&job.nzo_id, &direct_unpacker, &af_name);
                log_file_completed(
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
                if let Some(fail_out) = fin_res {
                    if let DownloadPhaseOutcome::Failed(ref reason) = fail_out {
                        let du_was_started =
                            direct_unpacker.as_ref().is_some_and(|du| du.is_started());
                        let du_was_aborted =
                            direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
                        let du_abort_reason = direct_unpacker
                            .as_ref()
                            .and_then(|du| du.abort_reason().map(str::to_string));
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
                            &du_tracker,
                            du_was_started,
                            du_was_aborted,
                            du_abort_reason.as_deref(),
                            None,
                            Some(reason.as_str()),
                            false,
                            &telemetry,
                        );
                    }
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.store.update_job(job)?;
                    return Ok(fail_out);
                }
            }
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
                                && dedup_group_has_intact_sibling_on_disk(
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
        let deferred_first_name = deferred_tentative
            .first()
            .map(|df| df.file.filename.clone())
            .unwrap_or_else(|| "deferred_file".to_string());
        let missing_before_deferred = missing_data_segments;
        if let Some(fail_out) = finalize_unmatched_deferred_files(
            job,
            &mut deferred_tentative,
            &streaming_par2,
            &mut direct_unpacker,
            &mut completed_for_du,
            &mut next_du_order,
            &mut missing_data_segments,
            has_confirmed_recovery,
        ) {
            let missing_delta =
                missing_data_segments.saturating_sub(missing_before_deferred) as u64;
            if missing_delta > 0 {
                segments_missing = segments_missing.saturating_add(missing_delta);
            }
            du_tracker.observe(&job.nzo_id, &direct_unpacker, &deferred_first_name);
            if let DownloadPhaseOutcome::Failed(ref reason) = fail_out {
                let du_was_started = direct_unpacker.as_ref().is_some_and(|du| du.is_started());
                let du_was_aborted = direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
                let du_abort_reason = direct_unpacker
                    .as_ref()
                    .and_then(|du| du.abort_reason().map(str::to_string));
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
                    &du_tracker,
                    du_was_started,
                    du_was_aborted,
                    du_abort_reason.as_deref(),
                    None,
                    Some(reason.as_str()),
                    false,
                    &telemetry,
                );
            }
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            self.store.update_job(job)?;
            return Ok(fail_out);
        }
        let missing_delta_deferred =
            missing_data_segments.saturating_sub(missing_before_deferred) as u64;
        if missing_delta_deferred > 0 {
            segments_missing = segments_missing.saturating_add(missing_delta_deferred);
        }
        du_tracker.observe(&job.nzo_id, &direct_unpacker, &deferred_first_name);

        self.clear_clean_resume_cache_for_job(&job.nzo_id);

        if missing_data_segments > 0 && !has_confirmed_recovery {
            let fail_reason = "Download failed - Not on your server(s)".to_string();
            let du_was_started = direct_unpacker.as_ref().is_some_and(|du| du.is_started());
            let du_was_aborted = direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
            let du_abort_reason = direct_unpacker
                .as_ref()
                .and_then(|du| du.abort_reason().map(str::to_string));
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
                &du_tracker,
                du_was_started,
                du_was_aborted,
                du_abort_reason.as_deref(),
                None,
                Some(&fail_reason),
                false,
                &telemetry,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::Failed(fail_reason));
        }

        let du_was_started = direct_unpacker.as_ref().is_some_and(|du| du.is_started());
        let du_was_aborted = direct_unpacker.as_ref().is_some_and(|du| du.is_aborted());
        let du_abort_reason = direct_unpacker
            .as_ref()
            .and_then(|du| du.abort_reason().map(str::to_string));
        let du_report = direct_unpacker.and_then(|du| du.finish());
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
            &du_tracker,
            du_was_started,
            du_was_aborted,
            du_abort_reason.as_deref(),
            du_report.as_ref(),
            None,
            false,
            &telemetry,
        );
        self.store.update_job(job)?;

        Ok(DownloadPhaseOutcome::ReadyForPostProc {
            streaming_par2: Box::new(streaming_par2),
            direct_unpack_report: du_report.map(Box::new),
            bytes_tried: total_bytes_tried.max(job.bytes_downloaded),
        })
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
                format_incomplete_files(&incomplete_files, 10)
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

        let (du_log_summary, du_stage_line) = format_direct_unpack_summary(
            du_tracker,
            du_was_started,
            du_was_aborted,
            du_abort_reason,
            du_report,
        );
        let per_server_log = format_per_server_log(per_server);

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
            format_bytes_human(job.bytes_downloaded),
            elapsed_secs,
            avg_mb_s,
            seg_summary
        ));
        if !per_server.is_empty() {
            actions.push(format!("Servers: {}", format_per_server_stage(per_server)));
        }
        if segments_missing > 0 && !incomplete_files.is_empty() {
            actions.push(format!(
                "Incomplete files: {}",
                format_incomplete_files(&incomplete_files, 5)
            ));
        }
        if let Some(du_line) = du_stage_line {
            actions.push(du_line);
        }

        upsert_download_stage_log(
            job,
            StageLogEntry {
                name: "Download".to_string(),
                actions,
            },
        );
    }
}

#[derive(Default)]
struct ServerDownloadStats {
    ok: u64,
    missing: u64,
    err: u64,
    bytes: u64,
}

struct DirectUnpackTracker {
    enabled: bool,
    total_vols: usize,
    logged_started: bool,
    logged_aborted: bool,
    aborted_on: Option<(usize, String, String)>,
}

impl DirectUnpackTracker {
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
    let base_key = dedup_base_key(filename);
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
                format_bytes_human(s.bytes)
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

#[derive(Clone)]
struct SegmentDispatchMeta {
    file_index: usize,
    seg_number: u32,
    message_id: String,
    declared_bytes: u64,
    attempts: u32,
    group: Option<String>,
    budget_bytes: usize,
    excluded_servers: Vec<String>,
    last_corrupt_err: Option<String>,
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
}
