use super::checkpoint::{
    apply_par2_spec_to_active_file, backfill_par2_for_assembler_async, cached_resume_matches_disk,
    compute_streaming_par2_slice_work, compute_streaming_par2_work, disk_signature_matches,
    drain_direct_unpack_ordered, finalize_or_defer_active_file,
    finalize_unmatched_deferred_files, flush_segment_db_batches, probe_disk_prefix,
    register_existing_par2_in_dir_async, resolve_par2_spec_for_assembler,
    resolve_par2_spec_from_probe, resolve_par2_spec_with_gen_cache, validate_frame_against_spec,
    ActiveFileState, DeferredTentativeFile, DiskPrefixProbe, DownloadPhaseOutcome,
    StreamingPar2Work,
};
use super::*;

impl NzbEngine {
    pub(super) async fn run_pre_check(&self, job: &mut JobRecord) -> Result<bool> {
        let _ = self.store.reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let files = self.store.get_job_files(&job.nzo_id)?;
        let mut checked = 0usize;
        let mut missing = 0usize;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            let segs = self.store.get_file_segments(&job.nzo_id, f.file_index)?;
            let group = f.groups.first().map(|s| s.as_str());
            if let Some(first) = segs.first() {
                checked += 1;
                let bid = format!("<{}>", first.message_id.trim_matches(|c| c == '<' || c == '>'));
                match self.pool.stat_article(&bid, group, job.post_date).await {
                    Ok(true) => {}
                    Ok(false) => {
                        missing += 1;
                    }
                    Err(
                        NntpError::ConnectionLimit(_)
                        | NntpError::TemporaryAuthUnavailable(_)
                        | NntpError::ProviderDeferred(_)
                        | NntpError::AuthFailed(_),
                    ) => {
                        // Temporary connection/IP limit, temporary auth outage, or credential
                        // rejection is not a missing article; defer to main download handling.
                        return Ok(true);
                    }
                    Err(_) => {
                        missing += 1;
                    }
                }
            }
        }
        job.pre_check_done = true;
        self.store.update_job(job)?;
        let has_par2 = files.iter().any(|f| f.is_par2);
        // Fail early if all sampled non-recovery files are missing and no recovery can save them
        if checked > 0 && missing == checked && !has_par2 {
            Ok(false)
        } else {
            Ok(true)
        }
    }

    pub(super) async fn download_job_files(&self, job: &mut JobRecord) -> Result<DownloadPhaseOutcome> {
        const DB_BATCH_SIZE: usize = 512;
        const DB_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
        const INFLIGHT_BYTE_BUDGET: usize = 32 * 1024 * 1024; // 32 MiB byte budget
        const DIRECT_WRITE_FLUSH_THRESHOLD: usize = 4 * 1024 * 1024; // 4 MiB sequential flush
        const DIRECT_WRITE_SPILL_THRESHOLD: usize = 24 * 1024 * 1024; // 24 MiB out-of-order spill

        let cfg = self.config_snapshot();
        std::fs::create_dir_all(&job.work_dir)?;
        self.pool.allow_backup_auth_probe_for_new_job();
        let cooldown_warnings_at_start = self.pool.active_backup_auth_cooldown_warnings();

        let _ = self.store.reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let all_files = self.store.get_job_files(&job.nzo_id)?;
        // Order: base .par2 index files FIRST (so StreamingPar2Verifier can verify data files in memory
        // without re-reading disk!), then regular files in order; hold back.volXX+YY.par2 recovery volumes
        // for on-demand fetch during repair!
        let mut ordered_files: Vec<JobFileRecord> = all_files
            .iter()
            .filter(|f| !f.deleted && !f.is_par2_recovery)
            .cloned()
            .collect();
        if ordered_files.is_empty() {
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
        let (mut persisted_clean_files, persisted_par2_json) =
            self.store.take_clean_restart_state(&job.nzo_id)?;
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
        let mut direct_unpacker: Option<DirectUnpacker> = if cfg.direct_unpack
            && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32()
        {
            let name_pw = extract_braced_password(&job.name).or_else(|| {
                job.source
                    .original_filename
                    .as_deref()
                    .and_then(extract_braced_password)
            });
            let idx_pw = self.indexer_passwords.lock().get(&job.nzo_id).cloned();
            let candidates = resolve_password_candidates(
                job.password.as_deref(),
                name_pw.as_deref(),
                None,
                idx_pw.as_deref(),
                cfg.password_file.as_deref(),
            );
            let du_unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
            let reusable_du = cached_du.and_then(|mut st| {
                let prior_volumes_intact = st.next_du_order <= ordered_files.len()
                    && ordered_files.iter().take(st.next_du_order).all(|f| {
                        f.completed && job.work_dir.join(&f.filename).is_file()
                    });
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
                Some(st.unpacker)
            } else {
                if du_unpack_dir.exists() {
                    if let Err(e) = std::fs::remove_dir_all(&du_unpack_dir) {
                        let warn_msg = sanitize_error_paths_for_config(
                            &format!("Failed to clear stale Direct Unpack staging directory: {e}"),
                            &cfg,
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
        let _du_progress = direct_unpacker.as_ref().map(|du| {
            let total = single_rar_set_volume_count(
                all_files
                    .iter()
                    .filter(|f| !f.deleted && !f.is_par2 && !f.is_par2_recovery)
                    .map(|f| f.filename.as_str()),
            );
            self.direct_unpack_progress
                .lock()
                .insert(job.nzo_id.clone(), (du.progress_handle(), total));
            DirectUnpackProgressGuard {
                map: &self.direct_unpack_progress,
                nzo_id: job.nzo_id.clone(),
            }
        });

        // Always register any `.par2` metadata packets already present in `work_dir` once off-thread
        // (skipping `RecvSlic` bodies via `seek`) before inspecting or admitting data files.
        register_existing_par2_in_dir_async(job.work_dir.clone(), &mut streaming_par2).await;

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
        let mut pending_files: VecDeque<(usize, JobFileRecord)> = VecDeque::new();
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
                    if order_idx >= next_du_order {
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
            pending_files.push_back((order_idx, file));
        }

        if pending_files.is_empty() {
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            let du_report = direct_unpacker.and_then(|du| du.finish());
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
            control.request_abort();
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Cancelled);
        }
        if self.is_shutdown_requested() {
            control.request_stop_sending();
            let mut empty_active = HashMap::new();
            let mut empty_deferred = Vec::new();
            self.persist_clean_restart_checkpoint(
                job,
                &cfg,
                &mut empty_active,
                &mut empty_deferred,
                persisted_clean_files,
                &mut streaming_par2,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByShutdown);
        }
        if self.should_pause_download(job) {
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
        let has_par2_recovery = all_files.iter().any(|f| {
            !f.deleted
                && (f.is_par2_recovery
                    || nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&f.filename)))
        });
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
        let result_cap = (effective_max_conns * effective_depth).clamp(4, 32);
        let work_cap = (effective_max_conns * effective_depth).clamp(4, 64);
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

        let (work_tx_inner, work_rx) = mpsc::channel::<DynamicWorkItem>(work_cap);
        let mut work_tx: Option<mpsc::Sender<DynamicWorkItem>> = Some(work_tx_inner);
        let (res_tx, mut rx) = mpsc::channel::<FetchWorkResult>(result_cap);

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
        let mut deferred_job_only_tu: Option<TemporaryProviderUnavailable> = None;
        let mut deferred_job_only_fallback: Option<(String, String, u64)> = None;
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
                    && ready_to_send.len() < work_cap * 2
                    && !pending_files.is_empty()
                {
                    if par2_pending_files > 0
                        && !pending_files.front().map(|(_, f)| f.is_par2).unwrap_or(false)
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
                    let raw_segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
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
                    let mut verified_segment_count = persisted_verified.len();
                    let cached_resume = self
                        .clean_resume_cache
                        .lock()
                        .remove(&(job.nzo_id.clone(), file.file_index));
                    let persisted_clean = persisted_clean_files.remove(&file.file_index);
                    if !persisted_verified.is_empty() {
                        let mut restored_clean = false;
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
                                            restored_clean = true;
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
                                            restored_clean = true;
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
                                        restored_clean = true;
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
                            invalidated_segs.extend(rep.invalidated_segments);
                            invalidated_bytes =
                                invalidated_bytes.saturating_add(rep.invalidated_bytes);
                            if cfg.par2_streaming_verify
                                && !cfg.par2_full_md5_verify
                                && !rep.par2_fragments.is_empty()
                            {
                                streaming_par2
                                    .record_slice_crc_fragments(&file.filename, &rep.par2_fragments);
                            }
                        }

                        // If filename was obfuscated, try binding PAR2 identity from CRC-verified prefix `[0..16384)`.
                        if matched_par2_spec.is_none() && !file.is_par2 {
                            matched_par2_spec = resolve_par2_spec_for_assembler(
                                &mut streaming_par2,
                                &file.filename,
                                &mut assembler,
                                None,
                            );
                        }

                        if let Some(ref spec) = matched_par2_spec {
                            let was_auth = assembler.authoritative_size() == Some(spec.length);
                            let resize_rep = assembler.apply_authoritative_size(spec.length)?;
                            if !resize_rep.evicted_segments.is_empty() {
                                invalidated_segs.extend(resize_rep.evicted_segments.iter().copied());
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
                            let reset_batch: Vec<(u32, SegmentState, u32)> = invalidated_segs
                                .into_iter()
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
                    let pending: Vec<JobSegmentRecord> = segments
                        .into_iter()
                        .filter(|s| s.state != SegmentState::Verified)
                        .collect();

                    if pending.is_empty() {
                        let af = ActiveFileState {
                            order_idx,
                            last_total_size: assembler.total_size().or(file.actual_total_size),
                            last_declared_crc32: assembler
                                .declared_file_crc32()
                                .or(file.declared_crc32),
                            file,
                            fpath,
                            assembler,
                            _handle_permit: handle_permit,
                            remaining_segments: 0,
                            deferred_segments: 0,
                            verified_segment_count,
                            pending_db_verified: Vec::new(),
                            pending_db_states: Vec::new(),
                            pending_delta_bytes: 0,
                            file_meta_dirty: false,
                            cached_prefix_16k_md5: None,
                            last_bind_attempt_gen: None,
                            detected_par2_payload: false,
                            overlap_reject_count: 0,
                        };
                        let has_more_files = !pending_files.is_empty() || !active_files.is_empty();
                        if af.file.is_par2 {
                            par2_pending_files = par2_pending_files.saturating_sub(1);
                        }
                        if let Some(fail_out) = finalize_or_defer_active_file(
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
                            has_par2_recovery,
                            has_more_files,
                        )
                        .await?
                        {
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
                        });
                        ready_to_send.push_back((
                            DynamicWorkItem {
                                item: FetchWorkItem {
                                    id: work_id,
                                    message_id: bid,
                                    expected_bytes: seg.declared_bytes.min(4 * 1024 * 1024) as usize,
                                },
                                group: group.clone(),
                            },
                            budget_bytes,
                        ));
                    }

                    let file_index = file.file_index;
                    let last_total_size = assembler.total_size().or(file.actual_total_size);
                    let last_declared_crc32 = assembler
                        .declared_file_crc32()
                        .or(file.declared_crc32);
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
                            pending_db_verified: Vec::with_capacity(DB_BATCH_SIZE),
                            pending_db_states: Vec::new(),
                            pending_delta_bytes: 0,
                            last_total_size,
                            last_declared_crc32,
                            file_meta_dirty: false,
                            cached_prefix_16k_md5: None,
                            last_bind_attempt_gen: None,
                            detected_par2_payload: false,
                            overlap_reject_count: 0,
                        },
                    );
                }

                if early_outcome.is_some() {
                    break;
                }

                // 3. Pump ready segments into the single job-level stream within the 32 MiB byte budget
                if let Some(ref tx) = work_tx {
                    while let Some(&(_, next_budget)) = ready_to_send.front() {
                        let within_budget = in_flight_segments == 0
                            || (in_flight_budget_bytes.saturating_add(next_budget)
                                <= INFLIGHT_BYTE_BUDGET
                                && in_flight_segments < max_inflight);
                        if !within_budget {
                            break;
                        }
                        let (work, budget) = ready_to_send.pop_front().unwrap();
                        match tx.try_send(work) {
                            Ok(()) => {
                                in_flight_budget_bytes =
                                    in_flight_budget_bytes.saturating_add(budget);
                                in_flight_segments += 1;
                            }
                            Err(mpsc::error::TrySendError::Full(work)) => {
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

                if pending_files.is_empty() && ready_to_send.is_empty() {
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
                        || (in_flight_budget_bytes.saturating_add(b) <= INFLIGHT_BYTE_BUDGET
                            && in_flight_segments < max_inflight)
                });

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
                                flush_segment_db_batches(
                                    &self.store,
                                    &job.nzo_id,
                                    af.file.file_index,
                                    &mut af.pending_db_verified,
                                    &mut af.pending_delta_bytes,
                                    &mut af.pending_db_states,
                                    &mut af.file_meta_dirty,
                                    af.last_total_size,
                                    af.last_declared_crc32,
                                )?;
                            }
                        }
                        last_db_flush = Instant::now();
                    }
                }
                StepEvent::Received(None) => {
                    rx_closed = true;
                }
                StepEvent::Received(Some(work_res)) => {
                    let meta = &dispatch_meta[work_res.id];
                    total_bytes_tried = total_bytes_tried
                        .saturating_add(work_res.wire_bytes.max(meta.declared_bytes));
                    match work_res.outcome {
                        Ok(raw_body) => {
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
                                            flush_segment_db_batches(
                                                &self.store,
                                                &job.nzo_id,
                                                af.file.file_index,
                                                &mut af.pending_db_verified,
                                                &mut af.pending_delta_bytes,
                                                &mut af.pending_db_states,
                                                &mut af.file_meta_dirty,
                                                af.last_total_size,
                                                af.last_declared_crc32,
                                            )?;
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
                                early_outcome = Some(
                                    DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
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
                                    ),
                                );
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

                            missing_data_segments += 1;

                            let file_idx = meta.file_index;
                            let seg_number = meta.seg_number;
                            let attempts = meta.attempts + 1;
                            let mut finished_file = false;
                            if let Some(af) = active_files.get_mut(&file_idx) {
                                match err {
                                    NntpError::ArticleNotFound => {
                                        af.pending_db_states.push((
                                            seg_number,
                                            SegmentState::Missing,
                                            attempts,
                                        ));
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
                            }
                            if finished_file {
                                if let Some(mut af) = active_files.remove(&file_idx) {
                                    if af.deferred_segments > 0 {
                                        flush_segment_db_batches(
                                            &self.store,
                                            &job.nzo_id,
                                            af.file.file_index,
                                            &mut af.pending_db_verified,
                                            &mut af.pending_delta_bytes,
                                            &mut af.pending_db_states,
                                            &mut af.file_meta_dirty,
                                            af.last_total_size,
                                            af.last_declared_crc32,
                                        )?;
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
                                        if let Some(fail_out) = finalize_or_defer_active_file(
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
                                            has_par2_recovery,
                                            has_more_files,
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
                    ready_decoded = Some(item);
                }
            }

            if let Some((work_id, first_srv, decoded_res, mut par2_work)) = ready_decoded {
                    let meta = dispatch_meta[work_id].clone();
                    in_flight_budget_bytes =
                        in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
                    in_flight_segments = in_flight_segments.saturating_sub(1);

                    let current_spec = active_files
                        .get(&meta.file_index)
                        .filter(|af| !af.file.is_par2)
                        .and_then(|af| streaming_par2.file_spec(&af.file.filename));
                    let checked_decoded =
                        validate_frame_against_spec(decoded_res, current_spec.as_deref());

                    // On corrupt yEnc / CRC mismatch / PAR2 boundary violation, fail over ONLY this segment to remaining providers
                    let final_decoded = match checked_decoded {
                        Ok(frame) => Ok(frame),
                        Err(first_err) => {
                            let failover_spec = current_spec.clone();
                            let compute_par2_in_failover = cfg.par2_streaming_verify;
                            let mut excluded_srvs = HashSet::new();
                            if !first_srv.is_empty() {
                                excluded_srvs.insert(first_srv);
                            }
                            let mut last_err = first_err;
                            let mut recovered = None;
                            let bid = format!(
                                "<{}>",
                                meta.message_id.trim_matches(|c| c == '<' || c == '>')
                            );
                            let mut req_fail_hit = None;
                            let mut temp_unavail_hit = None;
                            let mut auth_fail_hit = None;
                            loop {
                                if control.is_stop_sending() {
                                    break;
                                }
                                let fb = self
                                    .pool
                                    .fetch_batch_excluding(
                                        std::slice::from_ref(&bid),
                                        meta.group.as_deref(),
                                        job.post_date,
                                        &excluded_srvs,
                                    )
                                    .await;
                                self.record_provider_warnings_for_job(job, &fb.provider_warnings);
                                if let Some(rf) = fb.required_failure {
                                    req_fail_hit = Some(rf);
                                    break;
                                }
                                if let Some(tu) = fb.temporary_unavailable {
                                    temp_unavail_hit = Some(tu);
                                    break;
                                }
                                if let Some(af) = fb.auth_failure {
                                    auth_fail_hit = Some(af);
                                    break;
                                }
                                match fb.results.into_iter().next() {
                                    Some(Ok((backup_srv, backup_raw))) => {
                                        let spec_clone = failover_spec.clone();
                                        let full_md5 = cfg.par2_full_md5_verify;
                                        let (dec, work) = tokio::task::spawn_blocking(move || {
                                            let r = validate_frame_against_spec(
                                                decode_yenc(&backup_raw),
                                                spec_clone.as_deref(),
                                            );
                                            nzbrush_core::storage::release_article_buf(backup_raw);
                                            let work = if compute_par2_in_failover {
                                                compute_streaming_par2_work(
                                                    &r,
                                                    spec_clone.as_deref(),
                                                    full_md5,
                                                )
                                            } else {
                                                StreamingPar2Work::None
                                            };
                                            (r, work)
                                        })
                                        .await
                                        .map_err(|je| {
                                            NzbError::Storage(format!(
                                                "yEnc failover decode panicked: {je}"
                                            ))
                                        })?;
                                        match dec {
                                            Ok(frame) => {
                                                par2_work = work;
                                                recovered = Some(frame);
                                                break;
                                            }
                                            Err(e2) => {
                                                last_err = e2;
                                                if !excluded_srvs.insert(backup_srv) {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            if let Some(rf) = req_fail_hit {
                                control.request_abort();
                                early_outcome =
                                    Some(DownloadPhaseOutcome::PausedByRequiredServer(rf));
                                break;
                            }
                            if let Some(tu) = temp_unavail_hit {
                                if tu.scope == ProviderWaitScope::JobOnly {
                                    if deferred_job_only_tu.is_none() {
                                        deferred_job_only_tu = Some(tu);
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
                                            flush_segment_db_batches(
                                                &self.store,
                                                &job.nzo_id,
                                                af.file.file_index,
                                                &mut af.pending_db_verified,
                                                &mut af.pending_delta_bytes,
                                                &mut af.pending_db_states,
                                                &mut af.file_meta_dirty,
                                                af.last_total_size,
                                                af.last_declared_crc32,
                                            )?;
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
                                control.request_stop_sending();
                                early_outcome = Some(
                                    DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu),
                                );
                                break;
                            }
                            if let Some(af) = auth_fail_hit {
                                control.request_stop_sending();
                                early_outcome =
                                    Some(DownloadPhaseOutcome::PausedByProviderAuth(af));
                                break;
                            }
                            match recovered {
                                Some(frame) => Ok(frame),
                                None => Err(last_err),
                            }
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
                                let single_part_exact_len =
                                    frame.part.is_none().then_some(decoded_len);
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

                                match af.assembler.write_segment(
                                    meta.seg_number,
                                    frame_offset,
                                    frame.data,
                                    frame_crc32,
                                    frame.total_size,
                                    frame.declared_file_crc32,
                                ) {
                                    Ok(accepted_new) => {
                                        // Only accepted, non-conflicting ranges count toward verified PAR2 slices.
                                        if accepted_new
                                            && cfg.par2_streaming_verify
                                            && !af.file.is_par2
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
                                        if af.last_total_size != effective_total
                                            || af.last_declared_crc32 != effective_crc
                                        {
                                            af.last_total_size = effective_total;
                                            af.last_declared_crc32 = effective_crc;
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
                                            job.bytes_downloaded += decoded_len;
                                            af.pending_delta_bytes += decoded_len;
                                            let used = self
                                                .quota_bytes_used
                                                .fetch_add(decoded_len, Ordering::SeqCst)
                                                + decoded_len;
                                            if cfg.quota_size_bytes > 0
                                                && used >= cfg.quota_size_bytes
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
                                            if let Some(bound_spec) =
                                                resolve_par2_spec_with_gen_cache(
                                                    &mut streaming_par2,
                                                    &af.file.filename,
                                                    &mut af.assembler,
                                                    single_part_exact_len,
                                                    &mut af.cached_prefix_16k_md5,
                                                    &mut af.last_bind_attempt_gen,
                                                    &mut af.detected_par2_payload,
                                                )
                                            {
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
                                            }
                                        }

                                        // In direct_write mode, flush contiguous prefix runs at 4 MiB
                                        // so normal multi-connection downloads write sequentially without
                                        // APFS sparse-extent fragmentation, while still spilling out-of-order
                                        // gaps directly to final offsets once cached_bytes reaches 24 MiB.
                                        if cfg.direct_write
                                            && af.assembler.cached_bytes()
                                                >= direct_write_flush_bytes
                                        {
                                            if let Err(e) = af
                                                .assembler
                                                .flush_direct_write_prefer_sequential(
                                                    direct_write_flush_bytes,
                                                    direct_write_spill_bytes,
                                                )
                                            {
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
                                            early_outcome = Some(
                                                DownloadPhaseOutcome::PausedByQuota(format!(
                                                    "Global download quota ({} bytes) reached",
                                                    cfg.quota_size_bytes
                                                )),
                                            );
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
                                            missing_data_segments += 1;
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
                                            DownloadPhaseOutcome::InterruptedForRecovery(
                                                e.to_string(),
                                            ),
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
                                missing_data_segments += 1;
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
                                flush_segment_db_batches(
                                    &self.store,
                                    &job.nzo_id,
                                    af.file.file_index,
                                    &mut af.pending_db_verified,
                                    &mut af.pending_delta_bytes,
                                    &mut af.pending_db_states,
                                    &mut af.file_meta_dirty,
                                    af.last_total_size,
                                    af.last_declared_crc32,
                                )?;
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
                                if let Some(fail_out) = finalize_or_defer_active_file(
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
                                    has_par2_recovery,
                                    has_more_files,
                                )
                                .await?
                                {
                                    control.request_abort();
                                    early_outcome = Some(fail_out);
                                    break;
                                }
                            }
                        }
                    } else if should_flush_db {
                        if let Some(af) = active_files.get_mut(&file_idx) {
                            flush_segment_db_batches(
                                &self.store,
                                &job.nzo_id,
                                af.file.file_index,
                                &mut af.pending_db_verified,
                                &mut af.pending_delta_bytes,
                                &mut af.pending_db_states,
                                &mut af.file_meta_dirty,
                                af.last_total_size,
                                af.last_declared_crc32,
                            )?;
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
            flush_segment_db_batches(
                &self.store,
                &job.nzo_id,
                af.file.file_index,
                &mut af.pending_db_verified,
                &mut af.pending_delta_bytes,
                &mut af.pending_db_states,
                &mut af.file_meta_dirty,
                af.last_total_size,
                af.last_declared_crc32,
            )?;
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

        if let Some(req_fail) = summary.required_failure {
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

        let final_temp_unavail = summary
            .temporary_unavailable
            .or(deferred_job_only_tu)
            .or_else(|| {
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
            self.persist_clean_restart_checkpoint(
                job,
                &cfg,
                &mut active_files,
                &mut deferred_tentative,
                persisted_clean_files,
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
                if let Some(fail_out) = finalize_or_defer_active_file(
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
                    has_par2_recovery,
                    has_more_files,
                )
                .await?
                {
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.store.update_job(job)?;
                    return Ok(fail_out);
                }
            }
        }

        // Any file still in `deferred_tentative` after every `.par2` file in the job has been
        // downloaded has contradictory yEnc size/overlap assembly and NO matching PAR2 descriptor.
        if let Some(fail_out) = finalize_unmatched_deferred_files(
            job,
            &mut deferred_tentative,
            &streaming_par2,
            &mut direct_unpacker,
            &mut completed_for_du,
            &mut next_du_order,
            &mut missing_data_segments,
            has_par2_recovery,
        ) {
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            self.store.update_job(job)?;
            return Ok(fail_out);
        }

        self.clear_clean_resume_cache_for_job(&job.nzo_id);
        self.store.update_job(job)?;

        if missing_data_segments > 0 && !has_par2_recovery {
            return Ok(DownloadPhaseOutcome::Failed(
                "Download failed - Not on your server(s)".to_string(),
            ));
        }

        let du_report = direct_unpacker.and_then(|du| du.finish());
        Ok(DownloadPhaseOutcome::ReadyForPostProc {
            streaming_par2: Box::new(streaming_par2),
            direct_unpack_report: du_report.map(Box::new),
            bytes_tried: total_bytes_tried.max(job.bytes_downloaded),
        })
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
}


