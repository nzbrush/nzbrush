use super::super::checkpoint::{
    cached_resume_matches_disk, disk_signature_matches, may_hide_obfuscated_recovery,
    reconcile_legacy_par2_renamed_files, ActiveFileState, DeferredTentativeFile,
    DownloadPhaseOutcome,
};
use super::super::ingest::sanitize_log_filename;
use super::super::*;
use super::{
    check_rar_volume, DirectUnpackDrainOutcome, DirectUnpackDrainPoll, DirectUnpackSession,
    DirectUnpackStats, DirectUnpackVolume, DiskFileOp, DownloadDbWriter, DownloadPipelineLimits,
    DownloadPipelineTelemetry, DownloadPrepOutcome, OwnedDownloadDbFlush, OwnedFileDbFlush,
    PendingFinalizingFile, PreparedDownload, SegmentDispatchMeta, ServerDownloadStats,
    TelemetryEvent, INFLIGHT_BYTE_BUDGET, MAX_INFLIGHT_BYTE_BUDGET,
};

#[cfg(test)]
pub(in crate::engine) fn compute_download_pipeline_limits(
    effective_max_conns: usize,
    effective_depth: usize,
    max_inflight: usize,
    article_cache_limit_bytes: usize,
) -> DownloadPipelineLimits {
    compute_download_pipeline_limits_inner(
        effective_max_conns,
        effective_depth,
        effective_depth,
        max_inflight,
        article_cache_limit_bytes,
    )
}

#[cfg(test)]
pub(in crate::engine) fn compute_download_pipeline_limits_adaptive(
    effective_max_conns: usize,
    effective_depth: usize,
    adaptive_max_depth: usize,
    max_inflight: usize,
    article_cache_limit_bytes: usize,
) -> DownloadPipelineLimits {
    compute_download_pipeline_limits_inner(
        effective_max_conns,
        effective_depth,
        adaptive_max_depth,
        max_inflight,
        article_cache_limit_bytes,
    )
}

#[cfg_attr(test, allow(dead_code))]
fn compute_download_pipeline_limits_inner(
    effective_max_conns: usize,
    effective_depth: usize,
    adaptive_max_depth: usize,
    max_inflight: usize,
    article_cache_limit_bytes: usize,
) -> DownloadPipelineLimits {
    if max_inflight <= 1 {
        return DownloadPipelineLimits {
            work_cap: 4,
            result_cap: 4,
            inflight_byte_budget: INFLIGHT_BYTE_BUDGET,
            ready_queue_cap: 8,
        };
    }
    let max_depth = adaptive_max_depth.max(effective_depth).max(1);
    let work_cap = effective_max_conns
        .saturating_mul(max_depth)
        .min(max_inflight)
        .clamp(4, 1024);
    let result_cap = effective_max_conns
        .saturating_mul(effective_depth.max(4))
        .min(max_inflight)
        .clamp(4, 256);
    let ready_queue_cap = work_cap.saturating_mul(2).clamp(8, 2048);
    let inflight_byte_budget =
        article_cache_limit_bytes.clamp(INFLIGHT_BYTE_BUDGET, MAX_INFLIGHT_BYTE_BUDGET);
    DownloadPipelineLimits {
        work_cap,
        result_cap,
        inflight_byte_budget,
        ready_queue_cap,
    }
}

/// Leading bytes of a completed on-disk data file, read off the async worker so phase start never
/// blocks a Tokio thread on per-file disk I/O or MD5 hashing.
struct DiskPrefixProbe {
    file_len: u64,
    starts_with_par2_magic: bool,
    is_rar_volume: bool,
    /// MD5 of the first 16,384 bytes when the file is at least that long.
    digest_16k: Option<[u8; 16]>,
    /// Entire file contents when it is shorter than 16,384 bytes.
    short_prefix: Vec<u8>,
}

impl NzbEngine {
    async fn register_existing_par2_in_dir_async(
        nzo_id: &str,
        work_dir: PathBuf,
        intact_downloaded_paths: HashSet<PathBuf>,
        streaming_par2: &mut StreamingPar2Verifier,
    ) {
        let span = tracing::error_span!("checkpoint", nzo_id = %nzo_id);
        let loaded = tokio::task::spawn_blocking(move || {
            let _enter = span.enter();
            let Ok(entries) = std::fs::read_dir(&work_dir) else {
                return None;
            };
            let mut par2_paths = Vec::new();
            for entry in entries.flatten() {
                let p = entry.path();
                let is_par2 = p.is_file()
                    && if intact_downloaded_paths.contains(&p) {
                        crate::postproc::is_primary_par2_file_path(&p)
                    } else {
                        crate::postproc::is_par2_file_path(&p)
                    };
                if is_par2 {
                    par2_paths.push(p);
                }
            }
            if par2_paths.is_empty() {
                return None;
            }
            let par2_files = par2_paths.len();
            par2_paths.sort();
            load_par2_metadata_files(&par2_paths)
                .ok()
                .map(|sets| (par2_files, sets))
        })
        .await
        .ok()
        .flatten();

        if let Some((par2_files, sets)) = loaded {
            for set in sets.values() {
                streaming_par2.register_set(set);
            }
            if !sets.is_empty() {
                tracing::debug!(
                    component = "checkpoint",
                    nzo_id = %nzo_id,
                    par2_files,
                    par2_sets = sets.len(),
                    "Registered existing on-disk PAR2 metadata sets"
                );
            }
        }
    }

    /// Blocking: read up to 16 KiB from `fpath` and hash it. Returns `None` if the file is unreadable.
    fn probe_disk_prefix(fpath: &Path) -> Option<DiskPrefixProbe> {
        let mut f = std::fs::File::open(fpath).ok()?;
        let file_len = f.metadata().ok()?.len();
        let to_read = file_len.min(16384) as usize;
        let mut buf = vec![0u8; to_read];
        if to_read > 0 {
            std::io::Read::read_exact(&mut f, &mut buf).ok()?;
        }
        let starts_with_par2_magic = buf.len() >= 8 && &buf[..8] == b"PAR2\0PKT";
        let is_rar_volume = check_rar_volume(fpath, Some(&buf));
        let digest_16k = StreamingPar2Verifier::compute_prefix_16k_md5(&buf);
        if digest_16k.is_some() {
            buf = Vec::new();
        }
        Some(DiskPrefixProbe {
            file_len,
            starts_with_par2_magic,
            is_rar_volume,
            digest_16k,
            short_prefix: buf,
        })
    }

    /// Resolve the PAR2 descriptor of a completed on-disk file from a [`probe_disk_prefix`] result,
    /// binding obfuscated names by `hash_16k` (or the exact short-file MD5 and length) only when
    /// `probe.file_len` matches the PAR2 descriptor length.
    fn resolve_par2_spec_from_probe(
        streaming_par2: &mut StreamingPar2Verifier,
        filename: &str,
        probe: Option<&DiskPrefixProbe>,
    ) -> Option<Arc<Par2FileSpec>> {
        if let Some(spec) = streaming_par2.file_spec(filename) {
            return Some(spec);
        }
        let probe = probe?;
        if probe.starts_with_par2_magic || !streaming_par2.has_registered_specs() {
            return None;
        }
        match probe.digest_16k {
            Some(digest) => streaming_par2.try_bind_by_digest_16k_with_size_hint(
                filename,
                digest,
                Some(probe.file_len),
                Some(probe.file_len),
            ),
            None => streaming_par2.try_bind_by_prefix_with_size_hint(
                filename,
                &probe.short_prefix,
                Some(probe.file_len),
                Some(probe.file_len),
                Some(probe.file_len),
            ),
        }
    }

    pub(super) async fn prepare_download_phase<'a>(
        &'a self,
        job: &mut JobRecord,
        cfg: &Config,
        dl_start: Instant,
    ) -> Result<DownloadPrepOutcome<'a>> {
        self.await_direct_unpack_worker_exit(&job.nzo_id).await;
        std::fs::create_dir_all(&job.work_dir)?;
        if self.active_streams.lock().is_empty() {
            self.pool.reset_pipeline_telemetry();
        }
        self.pool.allow_backup_auth_probe_for_new_job();
        let cooldown_warnings_at_start = self.pool.active_backup_auth_cooldown_warnings();

        let _ = self
            .store
            .reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let all_files = self.store.get_job_files(&job.nzo_id)?;
        let available_par2_slices_est = NzbEngine::estimate_available_par2_slices(&all_files);
        // The streaming verifier blocks data admission until all queued PAR2 files finish.
        // Keep the index and any explicitly requested recovery volumes ahead of data.
        let paused_files = self.store.rpc_paused_files(&job.nzo_id)?;
        let mut ordered_files: Vec<JobFileRecord> = all_files
            .iter()
            .filter(|f| {
                !f.deleted
                    && !paused_files.contains(&f.file_index)
                    && (cfg.enable_all_par || !cfg.enable_par_cleanup || !f.is_par2_recovery)
            })
            .cloned()
            .collect();
        if ordered_files.is_empty() && !paused_files.is_empty() {
            self.pause_for_held_files(&job.nzo_id)?;
            return Ok(DownloadPrepOutcome::Early(
                DownloadPhaseOutcome::PausedByUser,
            ));
        }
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
            return Ok(DownloadPrepOutcome::Early(DownloadPhaseOutcome::Failed(
                "Job contains no downloadable files (missing or empty NZB)".into(),
            )));
        }
        ordered_files.sort_by_key(|f| (!f.is_par2, f.is_par2_recovery));
        // NZBs often list volumes alphabetically (`.r00`..`.r99`, `.rar`, `.s00`, ...). Download
        // and DirectUnpack feed in this order, so keep each named RAR set in volume order.
        nzbrush_core::archive::sort_rar_volumes_within_sets(&mut ordered_files, |f| {
            (!f.is_par2).then_some(f.filename.as_str())
        });

        let (mut streaming_par2, from_in_memory_cache) =
            match self.clean_par2_cache.lock().remove(&job.nzo_id) {
                Some(sv) if cfg.par2_streaming_verify => (sv, true),
                _ => (StreamingPar2Verifier::default(), false),
            };
        streaming_par2.register_job_filenames(
            all_files
                .iter()
                .filter(|f| !f.deleted)
                .map(|f| f.filename.as_str()),
        );
        let (mut persisted_clean_files, persisted_clean_crc_flags, persisted_par2_json) = self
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
        let mut prior_du_stats = DirectUnpackStats::default();
        let mut du_resumed_from_pause = false;
        let direct_unpacker: Option<DirectUnpacker> = if cfg.direct_unpack
            && cfg.enable_unrar
            && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32()
        {
            let name_pw = crate::postproc::unpack_filename_password(job);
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
            let nzb_meta_pws = crate::postproc::load_job_nzb_meta_passwords(&self.store, job);
            let mut candidates = resolve_password_candidates(
                job.password.as_deref(),
                name_pw.as_deref(),
                nzb_meta_pws.first().map(String::as_str),
                idx_pw.as_deref(),
                cfg.password_file.as_deref(),
            );
            if nzb_meta_pws.len() > 1 {
                crate::postproc::append_extra_nzb_meta_passwords(
                    &mut candidates,
                    &nzb_meta_pws[1..],
                );
            }
            let du_unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
            let reusable_du = cached_du.and_then(|mut st| {
                let prior_volumes_intact = st.next_du_order <= ordered_files.len()
                    && ordered_files
                        .iter()
                        .take(st.next_du_order)
                        .all(|f| f.completed && job.work_dir.join(&f.filename).is_file());
                if st.flat_unpack == cfg.flat_unpack
                    && st.unpacker.preserves_mtime() != cfg.ignore_unrar_dates
                    && st.unpack_dir == du_unpack_dir
                    && prior_volumes_intact
                    && st.unpacker.prepare_for_resume(
                        &du_unpack_dir,
                        cfg.flat_unpack,
                        candidates.clone(),
                    )
                {
                    Some(st)
                } else {
                    st.unpacker.detach_unpack_dir();
                    drop(st);
                    None
                }
            });
            if let Some(st) = reusable_du {
                next_du_order = st.next_du_order;
                completed_for_du = st.completed_for_du;
                prior_du_stats = st.stats;
                du_resumed_from_pause = st.unpacker.is_started();
                Some(st.unpacker)
            } else {
                if du_unpack_dir.exists() {
                    if let Err(e) = std::fs::remove_dir_all(&du_unpack_dir) {
                        let warn_msg = sanitize_error_paths_for_config(
                            &format!("Failed to clear stale Direct Unpack staging directory: {e}"),
                            cfg,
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
                Some(
                    DirectUnpacker::with_passwords(du_unpack_dir, cfg.flat_unpack, candidates)
                        .preserving_mtime(!cfg.ignore_unrar_dates),
                )
            }
        } else {
            if let Some(mut st) = cached_du {
                st.unpacker.detach_unpack_dir();
                drop(st);
            }
            None
        };
        let du_total_vols = single_rar_set_volume_count(
            all_files
                .iter()
                .filter(|f| !f.deleted && !f.is_par2 && !f.is_par2_recovery)
                .map(|f| f.filename.as_str()),
        );
        let resumed_first_vol = du_resumed_from_pause.then(|| {
            ordered_files
                .iter()
                .find(|f| !f.is_par2)
                .map(|f| f.filename.as_str())
                .unwrap_or("unknown")
        });
        let (mut du_session, du_progress) = DirectUnpackSession::spawn(
            &job.nzo_id,
            direct_unpacker,
            du_total_vols,
            resumed_first_vol,
            next_du_order,
            completed_for_du,
            prior_du_stats,
            &self.direct_unpack_progress,
        );
        du_session.schedule_on(cfg);
        #[cfg(test)]
        du_session.install_engine_test_hooks(
            &job.nzo_id,
            self.direct_unpack_before_volume_hook.lock().clone(),
            self.direct_unpack_after_volume_hook.lock().clone(),
            Arc::clone(&self.direct_unpack_fed_log),
        );

        // Always register any `.par2` metadata packets already present in `work_dir` once off-thread
        // (skipping `RecvSlic` bodies via `seek`) before inspecting or admitting data files.
        let intact_existing_paths = crate::postproc::collect_intact_prefix_paths_for_files(
            &self.store,
            &job.nzo_id,
            &job.work_dir,
            &ordered_files,
            false,
        );
        NzbEngine::register_existing_par2_in_dir_async(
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
            let du_final = match du_session
                .finish_and_commit_interruptible(
                    &self.local_unpack_ids,
                    &job.nzo_id,
                    &self.shutdown_notify,
                    &self.drain_interrupt_notify,
                    || DirectUnpackDrainPoll::Continue,
                )
                .await
            {
                DirectUnpackDrainOutcome::Committed(st) => *st,
                _ => unreachable!("uninterruptible poll always returns Committed"),
            };
            let (du_log_summary, _) = du_final.format_summary(true);
            let skipped_perf = DownloadPipelineTelemetry::default().build_perf_snapshot(
                dl_start,
                Instant::now(),
                &du_final,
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
            return Ok(DownloadPrepOutcome::Early(
                DownloadPhaseOutcome::ReadyForPostProc {
                    streaming_par2: Box::new(StreamingPar2Verifier::default()),
                    direct_unpack_report: du_final.report.map(Box::new),
                    segments_missing: 0,
                    bytes_tried: job.bytes_downloaded.max(job.bytes_total),
                    dl_perf: Box::new(skipped_perf),
                },
            ));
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
        // 16 KiB read and hashed for `hash_16k` binding; also pre-probe RAR magic off-thread for
        // any resumed completed files still awaiting DirectUnpack dispatch so Tokio never blocks.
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
                            NzbEngine::probe_disk_prefix(&p).map(|probe| (order_idx, probe))
                        })
                        .collect()
                })
                .await
                .unwrap_or_default();
            }
        }
        let mut resumed_rar_hints: HashMap<usize, bool> = HashMap::new();
        if let Some(du_start_order) = du_session.prepare_resume_scan() {
            let rar_targets: Vec<(usize, PathBuf)> = ordered_files
                .iter()
                .enumerate()
                .filter(|(order_idx, f)| {
                    *order_idx >= du_start_order
                        && f.completed
                        && !f.is_par2
                        && !disk_prefix_probes.contains_key(order_idx)
                })
                .map(|(order_idx, f)| (order_idx, job.work_dir.join(&f.filename)))
                .collect();
            if !rar_targets.is_empty() {
                resumed_rar_hints = tokio::task::spawn_blocking(move || {
                    rar_targets
                        .into_iter()
                        .map(|(order_idx, p)| (order_idx, check_rar_volume(&p, None)))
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
        let segments_missing: u64 = 0;
        let mut file_total_segs: HashMap<usize, (String, u64)> =
            HashMap::with_capacity(files_total);
        let file_missing_segs: BTreeMap<usize, (String, u64, u64)> = BTreeMap::new();
        let per_server: BTreeMap<String, ServerDownloadStats> = BTreeMap::new();
        let mut pending_files: VecDeque<(usize, JobFileRecord)> = VecDeque::new();
        let mut completed_recovery_candidates: Vec<PathBuf> = Vec::new();
        let seg_summaries = self.store.get_job_file_segment_summaries(&job.nzo_id)?;
        let mut meta_updates: Vec<(usize, Option<u64>, Option<u32>, bool)> = Vec::new();
        for (order_idx, mut file) in ordered_files.into_iter().enumerate() {
            let fpath = job.work_dir.join(&file.filename);
            if file.completed && fpath.is_file() {
                let auth_spec = if !file.is_par2 {
                    NzbEngine::resolve_par2_spec_from_probe(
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
                let disk_len = std::fs::metadata(&fpath).ok().map(|m| m.len());
                let on_disk_ok = disk_len
                    .map(|len| expected_sz.map(|sz| len == sz).unwrap_or(len > 0))
                    .unwrap_or(false);
                if on_disk_ok {
                    if may_hide_obfuscated_recovery(&file) {
                        completed_recovery_candidates.push(fpath.clone());
                    }
                    if let Some(ref spec) = auth_spec {
                        if file.actual_total_size != Some(spec.length) {
                            file.actual_total_size = Some(spec.length);
                            meta_updates.push((
                                file.file_index,
                                Some(spec.length),
                                file.declared_crc32,
                                true,
                            ));
                        }
                    }
                    if !file.is_par2 && !from_in_memory_cache {
                        let clean_match = persisted_clean_files
                            .remove(&file.file_index)
                            .is_some_and(|rec| {
                                rec.completed && disk_signature_matches(&fpath, &rec)
                            });
                        if clean_match {
                            streaming_par2.record_file_disk_signature(&file.filename, &fpath);
                        } else {
                            streaming_par2.clear_file_state(&file.filename);
                        }
                    }
                    let file_seg_count = seg_summaries
                        .get(&file.file_index)
                        .copied()
                        .unwrap_or_default()
                        .total_count as u64;
                    segments_total = segments_total.saturating_add(file_seg_count);
                    segments_ok = segments_ok.saturating_add(file_seg_count);
                    file_total_segs
                        .insert(file.file_index, (file.filename.clone(), file_seg_count));
                    files_resumed += 1;
                    if order_idx >= next_du_order {
                        let rar_hint = if file.is_par2 {
                            Some(false)
                        } else {
                            disk_prefix_probes
                                .get(&order_idx)
                                .map(|p| p.is_rar_volume)
                                .or_else(|| resumed_rar_hints.get(&order_idx).copied())
                        };
                        du_session.record_volume(
                            order_idx,
                            &file.filename,
                            DirectUnpackVolume::Completed {
                                path: fpath,
                                known_bytes: disk_len,
                                is_rar_hint: rar_hint,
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
                    meta_updates.push((
                        file.file_index,
                        file.actual_total_size,
                        file.declared_crc32,
                        false,
                    ));
                }
            }
            let sum = seg_summaries
                .get(&file.file_index)
                .copied()
                .unwrap_or_default();
            let total = sum.total_count as u64;
            let verified = sum.verified_count as u64;
            segments_total = segments_total.saturating_add(total);
            segments_ok = segments_ok.saturating_add(verified);
            segments_pending = segments_pending.saturating_add(total.saturating_sub(verified));
            file_total_segs.insert(file.file_index, (file.filename.clone(), total));
            pending_files.push_back((order_idx, file));
        }
        let meta_db_started = Instant::now();
        self.store
            .update_job_files_meta_batch(&job.nzo_id, &meta_updates)?;
        let meta_db_elapsed = if meta_updates.is_empty() {
            Duration::ZERO
        } else {
            meta_db_started.elapsed()
        };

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
            direct_unpack = du_session.is_enabled(),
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
        let adaptive_max_depth = if max_inflight <= 1 {
            1
        } else {
            cfg.servers
                .iter()
                .filter(|s| s.enabled)
                .map(|s| {
                    let s = cfg.runtime_server(s.clone());
                    let server_base = s.articles_per_request.unwrap_or(effective_depth).max(1);
                    if s.adaptive_pipeline {
                        nzbrush_nntp::pool::AdaptivePipelineController::new(
                            server_base,
                            true,
                            s.max_pipeline_depth,
                        )
                        .max_depth()
                    } else {
                        server_base
                    }
                })
                .max()
                .unwrap_or(effective_depth)
                .max(effective_depth)
        };
        let pipeline_limits = compute_download_pipeline_limits_inner(
            effective_max_conns,
            effective_depth,
            adaptive_max_depth,
            max_inflight,
            cfg.article_cache_limit_bytes,
        );
        let wire_max_inflight = max_inflight;
        let wire_byte_ceiling = if max_inflight <= 1 {
            pipeline_limits
                .inflight_byte_budget
                .max(nzbrush_nntp::protocol::MAX_BODY_BYTES)
        } else {
            pipeline_limits
                .inflight_byte_budget
                .saturating_mul(2)
                .max(wire_max_inflight.saturating_mul(768 * 1024))
                .clamp(nzbrush_nntp::protocol::MAX_BODY_BYTES, 512 * 1024 * 1024)
        };
        let mut telemetry = DownloadPipelineTelemetry::new(
            effective_max_conns,
            effective_depth,
            wire_max_inflight,
            pipeline_limits,
        );
        if !meta_db_elapsed.is_zero() {
            telemetry.record(TelemetryEvent::DbFlush(meta_db_elapsed));
        }

        if pending_files.is_empty() {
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
                        } else if self.should_pause_download(job) {
                            DirectUnpackDrainPoll::Pause
                        } else {
                            DirectUnpackDrainPoll::Continue
                        }
                    },
                )
                .await;
            match drain_outcome {
                DirectUnpackDrainOutcome::Cancelled => {
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    return Ok(DownloadPrepOutcome::Early(DownloadPhaseOutcome::Cancelled));
                }
                DirectUnpackDrainOutcome::PausedByShutdown => {
                    let mut empty_active = HashMap::new();
                    let mut empty_deferred = Vec::new();
                    self.persist_clean_restart_checkpoint(
                        job,
                        cfg,
                        &mut empty_active,
                        &mut empty_deferred,
                        persisted_clean_files,
                        persisted_clean_crc_flags,
                        &mut streaming_par2,
                    );
                    self.store.update_job_progress(job)?;
                    return Ok(DownloadPrepOutcome::Early(
                        DownloadPhaseOutcome::PausedByShutdown,
                    ));
                }
                DirectUnpackDrainOutcome::PausedByUser(paused) => {
                    let mut unpacker = paused.unpacker;
                    self.clean_par2_cache
                        .lock()
                        .insert(job.nzo_id.clone(), streaming_par2);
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
                    return Ok(DownloadPrepOutcome::Early(
                        DownloadPhaseOutcome::PausedByUser,
                    ));
                }
                DirectUnpackDrainOutcome::Committed(du_final) => {
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.finalize_download_summary_and_stage(
                        job,
                        cfg,
                        dl_start,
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
                        true,
                        &telemetry,
                    );
                    let db_t = Instant::now();
                    self.store.update_job_progress(job)?;
                    telemetry.record(TelemetryEvent::DbFlush(db_t.elapsed()));
                    let dl_perf =
                        telemetry.build_perf_snapshot(dl_start, Instant::now(), &du_final);
                    return Ok(DownloadPrepOutcome::Early(
                        DownloadPhaseOutcome::ReadyForPostProc {
                            streaming_par2: Box::new(streaming_par2),
                            direct_unpack_report: du_final.report.map(Box::new),
                            segments_missing,
                            bytes_tried: job.bytes_downloaded,
                            dl_perf: Box::new(dl_perf),
                        },
                    ));
                }
            }
        }
        Ok(DownloadPrepOutcome::Ready(Box::new(PreparedDownload {
            cooldown_warnings_at_start,
            all_files,
            available_par2_slices_est,
            streaming_par2,
            persisted_clean_files,
            persisted_clean_crc_flags,
            job_file_crc_flags,
            du_session,
            _du_progress: du_progress,
            segments_total,
            segments_ok,
            segments_missing,
            file_total_segs,
            file_missing_segs,
            per_server,
            pending_files,
            completed_recovery_candidates,
            max_inflight,
            effective_max_conns,
            effective_depth,
            wire_max_inflight,
            wire_byte_ceiling,
            pipeline_limits,
            telemetry,
        })))
    }

    async fn apply_and_truncate_authoritative_size(
        disk_coord: &mut super::disk_write_coord::DiskWriteCoordinator,
        telemetry: &mut DownloadPipelineTelemetry,
        assembler: &mut FileAssembler,
        file_index: usize,
        fpath: &Path,
        auth_len: u64,
    ) -> Result<nzbrush_core::storage::AuthoritativeSizeReport> {
        let rep = assembler.apply_authoritative_size_in_memory(auth_len);
        if fpath.is_file() {
            disk_coord
                .run_file_op(
                    DiskFileOp::Truncate {
                        file_index,
                        path: fpath.to_path_buf(),
                        authoritative_len: auth_len,
                        prealloc_target: assembler.preallocation_target(),
                    },
                    None,
                    None,
                    telemetry,
                )
                .await?;
        }
        Ok(rep)
    }

    pub(super) async fn acquire_handle_permit_interruptible(
        &self,
        job: &JobRecord,
    ) -> Result<std::result::Result<tokio::sync::OwnedSemaphorePermit, DownloadPhaseOutcome>> {
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let acquire_fut = self.open_handles_sem.clone().acquire_owned();
        tokio::pin!(acquire_fut);
        loop {
            let interrupt_fut = self.drain_interrupt_notify.notified();
            tokio::pin!(interrupt_fut);
            interrupt_fut.as_mut().enable();
            let shutdown_fut = self.shutdown_notify.notified();
            tokio::pin!(shutdown_fut);
            shutdown_fut.as_mut().enable();

            if self.is_job_cancelled(&job.nzo_id) {
                return Ok(Err(DownloadPhaseOutcome::Cancelled));
            }
            if self.is_shutdown_requested() {
                return Ok(Err(DownloadPhaseOutcome::PausedByShutdown));
            }
            if self.should_pause_download(job) {
                return Ok(Err(DownloadPhaseOutcome::PausedByUser));
            }

            tokio::select! {
                biased;
                res = &mut acquire_fut => {
                    return match res {
                        Ok(permit) => Ok(Ok(permit)),
                        Err(_) => Err(NzbError::Storage("Open file handle limiter closed".into())),
                    };
                }
                _ = shutdown_fut => {}
                _ = interrupt_fut => {}
                _ = tick.tick() => {}
            }
        }
    }

    /// Registers one pending segment in the dispatch slab and appends its fetch item to
    /// `ready_to_send`. Shared by normal file admission and the small-file look-ahead so both
    /// build identical work items.
    pub(super) fn queue_segment_work(
        dispatch_meta: &mut super::SegmentDispatchSlab,
        ready_to_send: &mut VecDeque<(DynamicWorkItem, usize)>,
        file: &JobFileRecord,
        group_arc: Option<&Arc<str>>,
        seg: JobSegmentRecord,
    ) {
        let group = file.groups.first();
        let expected_bytes =
            seg.declared_bytes
                .min(nzbrush_nntp::protocol::MAX_BODY_BYTES as u64) as usize;
        let budget_bytes = expected_bytes.clamp(64 * 1024, 4 * 1024 * 1024);
        let bid = format!(
            "<{}>",
            seg.message_id.trim_matches(|c| c == '<' || c == '>')
        );
        let work_id = dispatch_meta.insert(SegmentDispatchMeta {
            post_date: file.article_date(),
            file_index: file.file_index,
            seg_number: seg.seg_number,
            message_id: seg.message_id,
            declared_bytes: seg.declared_bytes,
            attempts: seg.attempts,
            group: group_arc.cloned(),
            budget_bytes,
            excluded_servers: Vec::new(),
            last_corrupt_err: None,
            is_retry: false,
            awaiting_decode: false,
            first_dispatched_at: None,
        });
        ready_to_send.push_back((
            DynamicWorkItem {
                item: FetchWorkItem {
                    id: work_id,
                    message_id: bid,
                    expected_bytes,
                },
                group: group.cloned(),
                excluded_servers: Vec::new(),
            },
            budget_bytes,
        ));
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn admit_next_pending_file(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        order_idx: usize,
        mut file: JobFileRecord,
        handle_permit: tokio::sync::OwnedSemaphorePermit,
        db_batch_size: usize,
        pending_files_empty: bool,
        par2_pending_files: &mut usize,
        streaming_par2: &mut StreamingPar2Verifier,
        persisted_clean_files: &mut HashMap<usize, CleanRestartFileRecord>,
        persisted_clean_crc_flags: &mut HashMap<usize, (bool, bool)>,
        job_file_crc_flags: &HashMap<usize, (bool, bool)>,
        active_files: &mut HashMap<usize, ActiveFileState>,
        pending_finalizations: &mut HashMap<u64, PendingFinalizingFile>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        du_session: &mut DirectUnpackSession,
        missing_data_segments: &mut usize,
        has_confirmed_recovery: &mut bool,
        uninspected_recovery_candidates: &mut HashSet<usize>,
        dedup_sibling_indices: &HashSet<usize>,
        ignorable_aux_indices: &HashSet<usize>,
        segments_ok: &mut u64,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
        telemetry: &mut DownloadPipelineTelemetry,
        disk_coord: &mut super::disk_write_coord::DiskWriteCoordinator,
        db_writer: &mut DownloadDbWriter,
        dispatch_meta: &mut super::SegmentDispatchSlab,
        ready_to_send: &mut VecDeque<(DynamicWorkItem, usize)>,
        prefetched: Option<(&[u32], usize)>,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let fpath = job.work_dir.join(&file.filename);
        let make_assembler = || {
            FileAssembler::new(
                fpath.clone(),
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
                self.limiter.metrics.clone(),
            )
            .with_declared_wire_bytes(file.declared_bytes)
            .with_fault_probe(self.faults.storage_fault_probe())
        };
        let mut assembler = make_assembler();

        // Guard against edge-case migrated/resumed rows marked Verified without offset/len
        let mut raw_segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
        let mut untracked_bytes = 0u64;
        let untracked_verified: Vec<(u32, SegmentState, u32)> = raw_segments
            .iter()
            .filter(|s| {
                s.state == SegmentState::Verified && (s.offset.is_none() || s.decoded_len.is_none())
            })
            .map(|s| {
                if let Some(dl) = s.decoded_len {
                    untracked_bytes = untracked_bytes.saturating_add(dl);
                }
                (s.seg_number, SegmentState::Pending, s.attempts)
            })
            .collect();
        if !untracked_verified.is_empty() {
            db_writer.barrier(telemetry).await?;
            *segments_ok = segments_ok.saturating_sub(untracked_verified.len() as u64);
            self.store.mark_segments_state_batch(
                &job.nzo_id,
                file.file_index,
                &untracked_verified,
            )?;
            for s in &mut raw_segments {
                if s.state == SegmentState::Verified
                    && (s.offset.is_none() || s.decoded_len.is_none())
                {
                    s.state = SegmentState::Pending;
                    s.offset = None;
                    s.decoded_len = None;
                    s.crc32 = None;
                }
            }
            if untracked_bytes > 0 {
                job.bytes_downloaded = job.bytes_downloaded.saturating_sub(untracked_bytes);
                self.store.update_job_progress(job)?;
            }
        }

        let mut matched_par2_spec = if !file.is_par2 {
            streaming_par2.file_spec(&file.filename)
        } else {
            None
        };

        // Restore cleanly paused files with zero disk re-reads, or reconcile off-thread
        // on crash recovery / restart / external file modification.
        let persisted_verified: Vec<nzbrush_core::storage::VerifiedSegmentRecord> = raw_segments
            .iter()
            .filter(|s| s.state == SegmentState::Verified)
            .filter_map(|s| {
                Some(nzbrush_core::storage::VerifiedSegmentRecord {
                    seg_number: s.seg_number,
                    offset: s.offset?,
                    len: s.decoded_len?,
                    crc32: s.crc32?,
                })
            })
            .collect();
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
                let try_restore_clean_segments = |asm: &mut FileAssembler,
                                                  ranges: &[(u64, u64)],
                                                  total_size: Option<u64>,
                                                  declared_crc32: Option<u32>,
                                                  unverified: bool,
                                                  conflicted: bool|
                 -> bool {
                    let skipped = asm.restore_verified_segments(persisted_verified.clone());
                    if skipped.is_empty() && asm.overlap_conflict().is_none() {
                        asm.mark_preexisting_ranges(ranges);
                        asm.set_expected_meta(
                            total_size.or(file.actual_total_size),
                            declared_crc32.or(file.declared_crc32),
                        );
                        asm.restore_crc_flags(
                            unverified || db_unverified,
                            conflicted || db_conflicted,
                        );
                        true
                    } else {
                        *asm = make_assembler();
                        false
                    }
                };
                if let Some(mut cached) = cached_resume {
                    let meta_matches = persisted_verified.len() == cached.verified_segment_count
                        && cached_resume_matches_disk(&fpath, &cached);
                    if meta_matches {
                        if cached.direct_write == cfg.direct_write
                            && cached.cache_limit_bytes == cfg.article_cache_limit_bytes
                        {
                            if let Some(cached_asm) = cached.assembler.take() {
                                assembler = cached_asm;
                                assembler.restore_crc_flags(
                                    cached.has_unverified_part_crc || db_unverified,
                                    cached.declared_file_crc_conflicted || db_conflicted,
                                );
                                restored_clean = true;
                                resume_mode = "clean_memory_cache";
                            }
                        }
                        if !restored_clean
                            && try_restore_clean_segments(
                                &mut assembler,
                                &cached.ranges,
                                cached.total_size,
                                cached.declared_crc32,
                                cached.has_unverified_part_crc,
                                cached.declared_file_crc_conflicted,
                            )
                        {
                            restored_clean = true;
                            resume_mode = "clean_memory_cache";
                        }
                    }
                } else if let Some(rec) = persisted_clean {
                    if !rec.completed
                        && persisted_verified.len() == rec.verified_segment_count
                        && disk_signature_matches(&fpath, &rec)
                        && try_restore_clean_segments(
                            &mut assembler,
                            &rec.ranges,
                            rec.total_size,
                            rec.declared_crc32,
                            clean_unverified,
                            clean_conflicted,
                        )
                    {
                        restored_clean = true;
                        resume_mode = "clean_restart_checkpoint";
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
                let (reconciled_assembler, rep) = tokio::task::spawn_blocking(move || {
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
                    NzbError::Storage(format!("Disk reconcile worker panicked: {je}"))
                })??;
                assembler = reconciled_assembler;
                verified_segment_count = rep.kept_segments.len();
                if rep.kept_segments.is_empty() && (db_unverified || db_conflicted) {
                    let _ = self
                        .store
                        .reset_job_file_crc_flags(&job.nzo_id, file.file_index);
                }
                invalidated_segs.extend(rep.invalidated_segments);
                invalidated_bytes = invalidated_bytes.saturating_add(rep.invalidated_bytes);
                if cfg.par2_streaming_verify
                    && !cfg.par2_full_md5_verify
                    && !rep.par2_fragments.is_empty()
                {
                    streaming_par2.record_slice_crc_fragments(&file.filename, &rep.par2_fragments);
                }
            }

            // If filename was obfuscated, try binding PAR2 identity from CRC-verified prefix `[0..16384)`.
            if matched_par2_spec.is_none() && !file.is_par2 {
                matched_par2_spec = NzbEngine::resolve_par2_spec_for_assembler(
                    streaming_par2,
                    &file.filename,
                    &mut assembler,
                    file.declared_bytes,
                    raw_segments.len() as u64,
                    None,
                );
            }

            if let Some(ref spec) = matched_par2_spec {
                let was_auth = assembler.authoritative_size() == Some(spec.length);
                let resize_rep = Self::apply_and_truncate_authoritative_size(
                    disk_coord,
                    telemetry,
                    &mut assembler,
                    file.file_index,
                    &fpath,
                    spec.length,
                )
                .await?;
                if !resize_rep.evicted_segments.is_empty() {
                    invalidated_segs.extend(resize_rep.evicted_segments.iter().copied());
                    invalidated_bytes = invalidated_bytes.saturating_add(resize_rep.evicted_bytes);
                    if cfg.par2_streaming_verify {
                        streaming_par2.clear_file_state(&file.filename);
                    }
                }
                verified_segment_count = assembler.verified_segment_count();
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
                    NzbEngine::backfill_par2_for_assembler_async(
                        &job.nzo_id,
                        &assembler,
                        &fpath,
                        spec,
                        &file.filename,
                        streaming_par2,
                        cfg.par2_full_md5_verify,
                        &self.limiter.metrics,
                    )
                    .await?;
                }
            }

            if !invalidated_segs.is_empty() || invalidated_bytes > 0 {
                db_writer.barrier(telemetry).await?;
            }
            if !invalidated_segs.is_empty() {
                invalidated_segs.sort_unstable();
                invalidated_segs.dedup();
                *segments_ok = segments_ok.saturating_sub(invalidated_segs.len() as u64);
                let reset_batch: Vec<(u32, SegmentState, u32)> = invalidated_segs
                    .iter()
                    .copied()
                    .map(|bad_seg| (bad_seg, SegmentState::Pending, 0))
                    .collect();
                self.store
                    .mark_segments_state_batch(&job.nzo_id, file.file_index, &reset_batch)?;
                for s in &mut raw_segments {
                    if invalidated_segs.binary_search(&s.seg_number).is_ok() {
                        s.state = SegmentState::Pending;
                        s.attempts = 0;
                        s.offset = None;
                        s.decoded_len = None;
                        s.crc32 = None;
                    }
                }
            }
            if invalidated_bytes > 0 {
                job.bytes_downloaded = job.bytes_downloaded.saturating_sub(invalidated_bytes);
                self.store.update_job_progress(job)?;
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
                let _ = Self::apply_and_truncate_authoritative_size(
                    disk_coord,
                    telemetry,
                    &mut assembler,
                    file.file_index,
                    &fpath,
                    spec.length,
                )
                .await?;
            }
            if file.actual_total_size != Some(spec.length) {
                file.actual_total_size = Some(spec.length);
                db_writer
                    .enqueue_flush(
                        OwnedDownloadDbFlush {
                            nzo_id: job.nzo_id.clone(),
                            files: vec![OwnedFileDbFlush {
                                file_index: file.file_index,
                                update_meta: true,
                                actual_total_size: Some(spec.length),
                                declared_crc32: assembler
                                    .declared_file_crc32()
                                    .or(file.declared_crc32),
                                completed: false,
                                ..Default::default()
                            }],
                            job_progress: None,
                            server_stats: Vec::new(),
                        },
                        telemetry,
                    )
                    .await?;
            }
        }

        let total_segments = raw_segments.len() as u64;
        let pending: Vec<JobSegmentRecord> = raw_segments
            .into_iter()
            .filter(|s| s.state != SegmentState::Verified)
            .collect();

        if pending.is_empty() {
            let last_has_unverified_part_crc = assembler.has_unverified_part_crc();
            let last_declared_file_crc_conflicted = assembler.declared_file_crc_conflicted();
            let af = ActiveFileState {
                order_idx,
                last_total_size: assembler.total_size().or(file.actual_total_size),
                last_declared_crc32: assembler.declared_file_crc32().or(file.declared_crc32),
                last_has_unverified_part_crc,
                last_declared_file_crc_conflicted,
                file,
                fpath,
                assembler,
                _handle_permit: handle_permit,
                remaining_segments: 0,
                undispatched_segments: 0,
                pending_retry_segments: 0,
                deferred_segments: 0,
                verified_segment_count,
                total_segments,
                pending_db_verified: Vec::new(),
                pending_dup_verified: Vec::new(),
                pending_db_states: Vec::new(),
                pending_delta_bytes: 0,
                accepted_unflushed_bytes: 0,
                awaiting_finalize_op: None,
                file_meta_dirty: false,
                cached_prefix_16k_md5: None,
                last_bind_attempt_key: None,
                detected_par2_payload: false,
                counted_missing_data_segs: 0,
                overlap_reject_count: 0,
            };
            let has_more_files = !pending_files_empty
                || !active_files.is_empty()
                || !pending_finalizations.is_empty();
            if af.file.is_par2 {
                *par2_pending_files = par2_pending_files.saturating_sub(1);
            }
            if !NzbEngine::verified_non_par2_in_memory(&af) && !pending_finalizations.is_empty() {
                if let Some(fail_out) = NzbEngine::drain_pending_finalizations(
                    job,
                    cfg,
                    active_files,
                    pending_finalizations,
                    persisted_clean_files,
                    persisted_clean_crc_flags,
                    deferred_tentative,
                    streaming_par2,
                    du_session,
                    disk_coord,
                    db_writer,
                    telemetry,
                    missing_data_segments,
                    &self.limiter.metrics,
                    has_confirmed_recovery,
                    uninspected_recovery_candidates,
                    segments_missing,
                    file_missing_segs,
                    file_total_segs,
                )
                .await?
                {
                    return Ok(Some(fail_out));
                }
            }
            let extra_unflushed_ram: u64 = pending_finalizations
                .values()
                .map(|pf| pf.af.accepted_unflushed_bytes)
                .sum();
            let af_idx = af.file.file_index;
            let af_name = af.file.filename.clone();
            let af_is_par2 = af.file.is_par2;
            let af_verified = af.verified_segment_count;
            let af_size = af.assembler.total_size().or(af.last_total_size);
            let af_crc = af
                .assembler
                .declared_file_crc32()
                .or(af.last_declared_crc32);
            let missing_before = *missing_data_segments;
            let finalize_started = Instant::now();
            let fin_res = NzbEngine::finalize_or_defer_active_file(
                job,
                cfg,
                af,
                None,
                extra_unflushed_ram,
                active_files,
                persisted_clean_files,
                persisted_clean_crc_flags,
                deferred_tentative,
                streaming_par2,
                du_session,
                disk_coord,
                db_writer,
                telemetry,
                missing_data_segments,
                &self.limiter.metrics,
                has_confirmed_recovery,
                uninspected_recovery_candidates,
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
                *missing_data_segments,
                segments_missing,
                file_missing_segs,
                file_total_segs,
            );
            return Ok(fin_res);
        }

        let group = file.groups.first();
        let group_arc: Option<Arc<str>> = group.map(|g| Arc::from(g.as_str()));
        let remaining_segments = pending.len();
        // Segments already queued or in flight through the small-file look-ahead keep their
        // existing work ids; only the rest are queued here.
        let (prefetched_segs, prefetched_unsent): (&[u32], usize) = prefetched.unwrap_or((&[], 0));
        let mut newly_queued = 0usize;
        for seg in pending {
            if prefetched_segs.contains(&seg.seg_number) {
                continue;
            }
            Self::queue_segment_work(dispatch_meta, ready_to_send, &file, group_arc.as_ref(), seg);
            newly_queued += 1;
        }

        let file_index = file.file_index;
        let last_total_size = assembler.total_size().or(file.actual_total_size);
        let last_declared_crc32 = assembler.declared_file_crc32().or(file.declared_crc32);
        let last_has_unverified_part_crc = assembler.has_unverified_part_crc();
        let last_declared_file_crc_conflicted = assembler.declared_file_crc_conflicted();
        active_files.insert(
            file_index,
            ActiveFileState {
                order_idx,
                file,
                fpath,
                assembler,
                _handle_permit: handle_permit,
                remaining_segments,
                undispatched_segments: newly_queued + prefetched_unsent,
                pending_retry_segments: 0,
                deferred_segments: 0,
                verified_segment_count,
                total_segments,
                pending_db_verified: Vec::with_capacity(db_batch_size),
                pending_dup_verified: Vec::new(),
                pending_db_states: Vec::new(),
                pending_delta_bytes: 0,
                accepted_unflushed_bytes: 0,
                awaiting_finalize_op: None,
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
        Ok(None)
    }
}
