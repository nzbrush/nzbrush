use super::super::*;
use super::{redact_braced_passwords, sanitize_log_filename};
use crate::indexer::{
    search_with_progress, test_indexer_detailed_scheduled_with_check, IndexerQuotaCheckFactory,
    IndexerQuotaSkipped, IndexerSearchQuery, IndexerSearchQuotaDecision, IndexerTestResult,
};
use crate::origin_rate_limit::OriginKey;
use crate::rss::{fetch_rss_feed_detailed_scheduled_tracked, ParsedRssEntry};
use crate::watch::{WatchActiveClaimGuard, WatchClaimedRetry};
use nzbrush_core::config::DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS;
use nzbrush_core::state::IndexerApiQuotaReservation;
use std::time::SystemTime;

// The worker may start the first NZB before the next URL is fetched. Order each
// group's slots before ingest without moving unrelated entries or tied scores.
fn rank_rss_candidates<T>(items: &mut [T], rank: impl Fn(&T) -> (Option<String>, i32)) {
    let mut groups: HashMap<String, Vec<(usize, i32)>> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        if let (Some(key), score) = rank(item) {
            groups.entry(key).or_default().push((i, score));
        }
    }
    let mut destination: Vec<usize> = (0..items.len()).collect();
    for slots in groups.values_mut().filter(|slots| slots.len() > 1) {
        let positions: Vec<_> = slots.iter().map(|&(i, _)| i).collect();
        slots.sort_by_key(|&(_, score)| std::cmp::Reverse(score));
        for (&(source, _), target) in slots.iter().zip(positions) {
            destination[source] = target;
        }
    }
    for i in 0..items.len() {
        while destination[i] != i {
            let j = destination[i];
            items.swap(i, j);
            destination.swap(i, j);
        }
    }
}

pub(super) fn is_permanent_watch_ingest_error(err: &NzbError) -> bool {
    match err {
        NzbError::Parse(_)
        | NzbError::Archive(_)
        | NzbError::Config(_)
        | NzbError::SecurityBoundary(_) => true,
        NzbError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
        ),
        _ => false,
    }
}

enum WatchIngestTarget {
    Claimed {
        claim_path: PathBuf,
        original_path: PathBuf,
        filename: String,
        subdir_category: Option<String>,
        is_retry_claim: bool,
    },
    InPlace {
        path: PathBuf,
        filename: String,
        subdir_category: Option<String>,
        pre_read_meta: Option<(u64, Option<SystemTime>)>,
    },
}

impl WatchIngestTarget {
    fn build_claim_path(original_path: &Path, filename: &str) -> PathBuf {
        let suffix = if filename.len() <= 180 {
            filename.to_string()
        } else {
            let lower = filename.to_ascii_lowercase();
            let ext_len = [
                ".nzb.gzip",
                ".nzb.gz",
                ".nzb.bz2",
                ".nzb",
                ".zip",
                ".rar",
                ".7z",
                ".gzip",
                ".gz",
                ".bz2",
            ]
            .iter()
            .find(|ext| lower.ends_with(*ext))
            .map(|ext| ext.len())
            .unwrap_or(0);
            let stem_end = filename.len().saturating_sub(ext_len);
            let ext = &filename[stem_end..];
            let max_stem_bytes = 180usize.saturating_sub(ext.len());
            let mut cut = max_stem_bytes.min(stem_end);
            while cut > 0 && !filename.is_char_boundary(cut) {
                cut -= 1;
            }
            let stem = &filename[..cut];
            if stem.is_empty() {
                format!("nzb{ext}")
            } else {
                format!("{stem}{ext}")
            }
        };
        let claim_name = format!(
            ".nzbrush_claim_{}_{}",
            uuid::Uuid::new_v4().simple(),
            suffix
        );
        original_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(claim_name)
    }
}

impl NzbEngine {
    // =========================================================================
    // Watch Folder, RSS, Indexers, Schedules
    // =========================================================================

    /// Scan configured `watch_dir` once (manual or periodic trigger).
    pub async fn scan_watch_dir(
        &self,
        require_two_pass_stability: bool,
    ) -> Result<WatchScanReport> {
        let _watch_scan_guard = self.watch_scan_lock.lock().await;
        let mut report = WatchScanReport::default();
        if self.is_scan_paused() {
            return Ok(report);
        }
        let (directory, stable) = {
            let cfg = self.config.lock();
            (
                cfg.watch_dir.clone(),
                std::time::Duration::from_secs(cfg.watch_stable_secs.min(86400)),
            )
        };
        let Some(watch_dir) = directory else {
            return Ok(report);
        };
        if watch_dir.is_dir() {
            self.watch_scanner
                .ensure_hydrated(&watch_dir, || self.store.list_watch_file_states());
        }
        let (candidates, skipped) =
            self.watch_scanner
                .discover_stable(&watch_dir, require_two_pass_stability, stable)?;
        for pruned in self.watch_scanner.take_pruned_paths() {
            let _ = self
                .store
                .delete_watch_file_state(&pruned.to_string_lossy());
        }
        for relocated in self.watch_scanner.take_relocated_records() {
            let _ = self.store.upsert_watch_file_state(&relocated);
        }
        report.skipped_in_progress = skipped;
        let claimed_retries: Vec<(WatchClaimedRetry, WatchActiveClaimGuard<'_>)> = self
            .watch_scanner
            .take_claimed_retries()
            .into_iter()
            .map(|retry| {
                let guard =
                    WatchActiveClaimGuard::new(&self.watch_scanner, retry.claim_path.clone());
                (retry, guard)
            })
            .collect();
        if candidates.is_empty() && claimed_retries.is_empty() {
            if !report.skipped_in_progress.is_empty() {
                tracing::debug!(
                    component = "watch",
                    skipped_in_progress = report.skipped_in_progress.len(),
                    "Watch scan deferred in-progress files"
                );
            }
            return Ok(report);
        }

        for (retry, _active_guard) in claimed_retries {
            if !retry.claim_path.exists() {
                self.watch_scanner
                    .clear_partial_container_progress(&retry.claim_path);
                let _ = self
                    .store
                    .delete_watch_file_state(&retry.claim_path.to_string_lossy());
                continue;
            }
            self.process_watch_target(
                WatchIngestTarget::Claimed {
                    claim_path: retry.claim_path,
                    original_path: retry.original_path,
                    filename: retry.filename,
                    subdir_category: retry.subdir_category,
                    is_retry_claim: true,
                },
                &mut report,
            )
            .await;
        }

        for cand in candidates {
            let claim_path = WatchIngestTarget::build_claim_path(&cand.path, &cand.filename);
            let mut active_guard = Some(WatchActiveClaimGuard::new(
                &self.watch_scanner,
                claim_path.clone(),
            ));
            let target = match std::fs::rename(&cand.path, &claim_path) {
                Ok(()) => WatchIngestTarget::Claimed {
                    claim_path,
                    original_path: cand.path,
                    filename: cand.filename,
                    subdir_category: cand.subdir_category,
                    is_retry_claim: false,
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.watch_scanner.clear_candidate(&cand.path);
                    let _ = self
                        .store
                        .delete_watch_file_state(&cand.path.to_string_lossy());
                    continue;
                }
                Err(e) => {
                    active_guard = None;
                    tracing::debug!(
                        component = "watch",
                        file = %sanitize_log_filename(&cand.filename),
                        error = %sanitize_log_filename(&e.to_string()),
                        "Atomic claim rename unavailable; falling back to in-place watch ingest"
                    );
                    let pre_read_meta = WatchScanner::file_meta_sig(&cand.path);
                    WatchIngestTarget::InPlace {
                        path: cand.path,
                        filename: cand.filename,
                        subdir_category: cand.subdir_category,
                        pre_read_meta,
                    }
                }
            };
            self.process_watch_target(target, &mut report).await;
            drop(active_guard);
        }

        Ok(report)
    }

    async fn process_watch_target(&self, target: WatchIngestTarget, report: &mut WatchScanReport) {
        let (read_path, original_path, filename, subdir_category, pre_read_meta, claimed_info) =
            match target {
                WatchIngestTarget::Claimed {
                    claim_path,
                    original_path,
                    filename,
                    subdir_category,
                    is_retry_claim,
                } => {
                    let meta = WatchScanner::file_meta_sig(&claim_path);
                    (
                        claim_path.clone(),
                        original_path,
                        filename,
                        subdir_category,
                        meta,
                        Some((claim_path, is_retry_claim)),
                    )
                }
                WatchIngestTarget::InPlace {
                    path,
                    filename,
                    subdir_category,
                    pre_read_meta,
                } => (
                    path.clone(),
                    path,
                    filename,
                    subdir_category,
                    pre_read_meta,
                    None,
                ),
            };

        let safe_cand_filename = sanitize_log_filename(&filename);
        let progress_key = match &claimed_info {
            Some((claim_path, true)) => claim_path.as_path(),
            _ => original_path.as_path(),
        };
        let partial = self
            .watch_scanner
            .get_partial_container_progress(progress_key, pre_read_meta);
        for pruned in self.watch_scanner.take_pruned_paths() {
            let _ = self
                .store
                .delete_watch_file_state(&pruned.to_string_lossy());
        }
        if let Some((claim_path, false)) = &claimed_info {
            if !partial.completed_indices.is_empty() || partial.had_enqueued {
                if let Some(rec) = self.watch_scanner.record_partial_container_progress(
                    claim_path,
                    pre_read_meta,
                    partial.completed_indices.clone(),
                    partial.had_enqueued,
                ) {
                    let _ = self.store.upsert_watch_file_state(&rec);
                }
                self.watch_scanner
                    .clear_partial_container_progress(&original_path);
                let _ = self
                    .store
                    .delete_watch_file_state(&original_path.to_string_lossy());
            }
        }

        let raw = match std::fs::read(&read_path) {
            Ok(b) => b,
            Err(e) => {
                match &claimed_info {
                    Some((claim_path, is_retry_claim)) => {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            self.watch_scanner
                                .clear_partial_container_progress(claim_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&claim_path.to_string_lossy());
                            if !*is_retry_claim {
                                self.watch_scanner.clear_candidate(&original_path);
                                let _ = self
                                    .store
                                    .delete_watch_file_state(&original_path.to_string_lossy());
                            }
                            return;
                        }
                        if !*is_retry_claim {
                            self.watch_scanner.clear_candidate(&original_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&original_path.to_string_lossy());
                        }
                        if crate::watch::WatchScanner::restore_claim_if_unoccupied(
                            claim_path,
                            &original_path,
                        ) {
                            self.watch_scanner
                                .clear_partial_container_progress(claim_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&claim_path.to_string_lossy());
                            if let Some(rec) = self.watch_scanner.record_partial_container_progress(
                                &original_path,
                                pre_read_meta,
                                partial.completed_indices,
                                partial.had_enqueued,
                            ) {
                                let _ = self.store.upsert_watch_file_state(&rec);
                            }
                        } else {
                            if !*is_retry_claim {
                                if let Some(rec) =
                                    self.watch_scanner.record_partial_container_progress(
                                        claim_path,
                                        pre_read_meta,
                                        partial.completed_indices,
                                        partial.had_enqueued,
                                    )
                                {
                                    let _ = self.store.upsert_watch_file_state(&rec);
                                }
                            }
                            self.watch_scanner.record_claimed_retry(WatchClaimedRetry {
                                claim_path: claim_path.clone(),
                                original_path: original_path.clone(),
                                filename: filename.clone(),
                                subdir_category: subdir_category.clone(),
                            });
                        }
                    }
                    None => {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            self.watch_scanner.clear_candidate(&original_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&original_path.to_string_lossy());
                        } else {
                            self.watch_scanner
                                .clear_candidate_keep_partial(&original_path);
                        }
                    }
                }
                tracing::warn!(
                    component = "watch",
                    file = %safe_cand_filename,
                    error = %sanitize_log_filename(&e.to_string()),
                    "Failed reading watch folder file"
                );
                report.failed_files.push((original_path, e.to_string()));
                return;
            }
        };

        let opts = AddJobOptions {
            watch_subdir_cat: subdir_category.clone(),
            source_kind: "watch".into(),
            source_origin: original_path.to_string_lossy().into_owned(),
            original_filename: Some(filename.clone()),
            ..Default::default()
        };

        let progress_persist_path = read_path.clone();
        let initial_had_enqueued = partial.had_enqueued;
        match self
            .add_nzb_bytes_for_watch(
                &filename,
                &raw,
                opts,
                &partial.completed_indices,
                |completed_indices, batch_had_enqueued| {
                    if let Some(rec) = self.watch_scanner.record_partial_container_progress(
                        &progress_persist_path,
                        pre_read_meta,
                        completed_indices.clone(),
                        initial_had_enqueued || batch_had_enqueued,
                    ) {
                        let _ = self.store.upsert_watch_file_state(&rec);
                    }
                },
            )
            .await
        {
            Ok(out) if !out.transient_errors.is_empty() => {
                let had_enqueued = partial.had_enqueued || !out.enqueued_ids.is_empty();
                let combined_err = out
                    .transient_errors
                    .iter()
                    .map(|(entry, err)| {
                        if out.transient_errors.len() == 1 && entry == &filename {
                            err.to_string()
                        } else {
                            format!("{entry}: {err}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                tracing::warn!(
                    component = "watch",
                    file = %safe_cand_filename,
                    enqueued_partial = out.enqueued_ids.len(),
                    transient_failures = out.transient_errors.len(),
                    error = %sanitize_log_filename(&combined_err),
                    "Watch folder ingest encountered transient error; retaining file for retry"
                );
                report.enqueued_jobs.extend(out.enqueued_ids);
                report
                    .failed_files
                    .push((original_path.clone(), combined_err));

                match claimed_info {
                    Some((claim_path, is_retry_claim)) => {
                        self.watch_scanner
                            .clear_partial_container_progress(&claim_path);
                        let _ = self
                            .store
                            .delete_watch_file_state(&claim_path.to_string_lossy());
                        if !is_retry_claim {
                            self.watch_scanner.clear_candidate(&original_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&original_path.to_string_lossy());
                        }
                        if crate::watch::WatchScanner::restore_claim_if_unoccupied(
                            &claim_path,
                            &original_path,
                        ) {
                            if let Some(rec) = self.watch_scanner.record_partial_container_progress(
                                &original_path,
                                pre_read_meta,
                                out.completed_entry_indices,
                                had_enqueued,
                            ) {
                                let _ = self.store.upsert_watch_file_state(&rec);
                            }
                        } else {
                            if let Some(rec) = self.watch_scanner.record_partial_container_progress(
                                &claim_path,
                                pre_read_meta,
                                out.completed_entry_indices,
                                had_enqueued,
                            ) {
                                let _ = self.store.upsert_watch_file_state(&rec);
                            }
                            self.watch_scanner.record_claimed_retry(WatchClaimedRetry {
                                claim_path,
                                original_path,
                                filename,
                                subdir_category,
                            });
                        }
                    }
                    None => {
                        self.watch_scanner.clear_candidate(&original_path);
                        let _ = self
                            .store
                            .delete_watch_file_state(&original_path.to_string_lossy());
                        if let Some(rec) = self.watch_scanner.record_partial_container_progress(
                            &original_path,
                            pre_read_meta,
                            out.completed_entry_indices,
                            had_enqueued,
                        ) {
                            let _ = self.store.upsert_watch_file_state(&rec);
                        }
                    }
                }
            }
            Ok(out) if !out.enqueued_ids.is_empty() || partial.had_enqueued => {
                let single_nzo_id = if out.enqueued_ids.len() == 1 {
                    out.enqueued_ids[0].as_str()
                } else {
                    ""
                };
                let removed = match claimed_info {
                    Some((claim_path, is_retry_claim)) => {
                        self.watch_scanner
                            .clear_partial_container_progress(&claim_path);
                        let _ = self
                            .store
                            .delete_watch_file_state(&claim_path.to_string_lossy());
                        if !is_retry_claim {
                            self.watch_scanner.clear_candidate(&original_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&original_path.to_string_lossy());
                        }
                        match std::fs::remove_file(&claim_path) {
                            Ok(()) => true,
                            Err(rm_err) => {
                                if rm_err.kind() != std::io::ErrorKind::NotFound {
                                    if let Some(rec) = self
                                        .watch_scanner
                                        .record_ingested(&claim_path, pre_read_meta)
                                    {
                                        let _ = self.store.upsert_watch_file_state(&rec);
                                    }
                                }
                                tracing::warn!(
                                    component = "watch",
                                    file = %safe_cand_filename,
                                    claim_path = %claim_path.display(),
                                    error = %sanitize_log_filename(&rm_err.to_string()),
                                    "Ingested claimed watch file could not be removed; marked for cleanup-only recovery"
                                );
                                false
                            }
                        }
                    }
                    None => {
                        let unchanged = pre_read_meta.is_some()
                            && WatchScanner::file_meta_sig(&original_path) == pre_read_meta;
                        if unchanged {
                            match std::fs::remove_file(&original_path) {
                                Ok(()) => {
                                    self.watch_scanner.clear_candidate(&original_path);
                                    let _ = self
                                        .store
                                        .delete_watch_file_state(&original_path.to_string_lossy());
                                    true
                                }
                                Err(rm_err) => {
                                    if let Some(rec) = self
                                        .watch_scanner
                                        .record_ingested(&original_path, pre_read_meta)
                                    {
                                        let _ = self.store.upsert_watch_file_state(&rec);
                                    }
                                    tracing::warn!(
                                        component = "watch",
                                        file = %safe_cand_filename,
                                        error = %sanitize_log_filename(&rm_err.to_string()),
                                        "Ingested watch file could not be removed; skipping until modified"
                                    );
                                    false
                                }
                            }
                        } else {
                            self.watch_scanner.clear_candidate(&original_path);
                            let _ = self
                                .store
                                .delete_watch_file_state(&original_path.to_string_lossy());
                            tracing::info!(
                                component = "watch",
                                file = %safe_cand_filename,
                                "Watch file changed during in-place ingest; leaving newer file on disk"
                            );
                            false
                        }
                    }
                };
                tracing::info!(
                    component = "watch",
                    nzo_id = single_nzo_id,
                    file = %safe_cand_filename,
                    subdir_cat = subdir_category.as_deref().unwrap_or("-"),
                    enqueued = out.enqueued_ids.len(),
                    nzo_ids = ?out.enqueued_ids,
                    removed,
                    "Ingested NZB from watch folder"
                );
                report.enqueued_jobs.extend(out.enqueued_ids);
                if removed {
                    report.removed_files.push(original_path);
                }
            }
            Ok(out) => {
                let reason = out
                    .last_rejection
                    .or_else(|| out.permanent_errors.into_iter().next().map(|(_, err)| err))
                    .unwrap_or_else(|| "Rejected".into());
                match claimed_info {
                    Some((claim_path, is_retry_claim)) => {
                        self.watch_scanner
                            .clear_partial_container_progress(&claim_path);
                        let _ = self
                            .store
                            .delete_watch_file_state(&claim_path.to_string_lossy());
                        if crate::watch::WatchScanner::restore_claim_if_unoccupied(
                            &claim_path,
                            &original_path,
                        ) {
                            if let Some(rec) = self.watch_scanner.record_rejected(&original_path) {
                                let _ = self.store.upsert_watch_file_state(&rec);
                            }
                        } else {
                            let _ = std::fs::remove_file(&claim_path);
                            if !is_retry_claim {
                                self.watch_scanner.clear_candidate(&original_path);
                                let _ = self
                                    .store
                                    .delete_watch_file_state(&original_path.to_string_lossy());
                            }
                        }
                    }
                    None => {
                        if let Some(rec) = self.watch_scanner.record_rejected(&original_path) {
                            let _ = self.store.upsert_watch_file_state(&rec);
                        }
                    }
                }
                tracing::warn!(
                    component = "watch",
                    file = %safe_cand_filename,
                    subdir_cat = subdir_category.as_deref().unwrap_or("-"),
                    reason = %sanitize_log_filename(&reason),
                    "Watch folder NZB rejected"
                );
                report.failed_files.push((original_path, reason));
            }
            Err(e) => {
                let permanent = is_permanent_watch_ingest_error(&e);
                match claimed_info {
                    Some((claim_path, is_retry_claim)) => {
                        self.watch_scanner
                            .clear_partial_container_progress(&claim_path);
                        let _ = self
                            .store
                            .delete_watch_file_state(&claim_path.to_string_lossy());
                        if permanent {
                            if crate::watch::WatchScanner::restore_claim_if_unoccupied(
                                &claim_path,
                                &original_path,
                            ) {
                                if let Some(rec) =
                                    self.watch_scanner.record_rejected(&original_path)
                                {
                                    let _ = self.store.upsert_watch_file_state(&rec);
                                }
                            } else {
                                let _ = std::fs::remove_file(&claim_path);
                                if !is_retry_claim {
                                    self.watch_scanner.clear_candidate(&original_path);
                                    let _ = self
                                        .store
                                        .delete_watch_file_state(&original_path.to_string_lossy());
                                }
                            }
                        } else {
                            if !is_retry_claim {
                                self.watch_scanner.clear_candidate(&original_path);
                                let _ = self
                                    .store
                                    .delete_watch_file_state(&original_path.to_string_lossy());
                            }
                            if crate::watch::WatchScanner::restore_claim_if_unoccupied(
                                &claim_path,
                                &original_path,
                            ) {
                                if let Some(rec) =
                                    self.watch_scanner.record_partial_container_progress(
                                        &original_path,
                                        pre_read_meta,
                                        partial.completed_indices,
                                        partial.had_enqueued,
                                    )
                                {
                                    let _ = self.store.upsert_watch_file_state(&rec);
                                }
                            } else {
                                if let Some(rec) =
                                    self.watch_scanner.record_partial_container_progress(
                                        &claim_path,
                                        pre_read_meta,
                                        partial.completed_indices,
                                        partial.had_enqueued,
                                    )
                                {
                                    let _ = self.store.upsert_watch_file_state(&rec);
                                }
                                self.watch_scanner.record_claimed_retry(WatchClaimedRetry {
                                    claim_path,
                                    original_path: original_path.clone(),
                                    filename,
                                    subdir_category,
                                });
                            }
                        }
                    }
                    None => {
                        if permanent {
                            if let Some(rec) = self.watch_scanner.record_rejected(&original_path) {
                                let _ = self.store.upsert_watch_file_state(&rec);
                            }
                        } else {
                            self.watch_scanner
                                .clear_candidate_keep_partial(&original_path);
                        }
                    }
                }
                tracing::warn!(
                    component = "watch",
                    file = %safe_cand_filename,
                    error = %sanitize_log_filename(&e.to_string()),
                    "Failed ingesting watch folder file"
                );
                report.failed_files.push((original_path, e.to_string()));
            }
        }
    }

    /// Poll all enabled RSS feeds with per-feed and per-URL failure isolation.
    pub async fn poll_rss(&self, force_download_initial: bool) -> Result<RssPollReport> {
        let cfg = self.config_snapshot();
        let enabled: Vec<RssFeedConfig> = cfg
            .rss_feeds
            .iter()
            .filter(|f| f.enabled)
            .cloned()
            .collect();
        self.poll_rss_feeds_list(&cfg, &enabled, force_download_initial)
            .await
    }

    pub(in crate::engine) async fn fetch_rss_feed_with_quota(
        &self,
        cfg: &Config,
        feed: &RssFeedConfig,
        fail_fast_on_cooldown: bool,
        use_saved_auth_scope: bool,
    ) -> (Vec<ParsedRssEntry>, Vec<(String, String)>) {
        struct RssQuotaAbortGuard {
            store: Arc<StateStore>,
            row_ids: Vec<i64>,
            dispatched: Arc<AtomicBool>,
        }

        impl Drop for RssQuotaAbortGuard {
            fn drop(&mut self) {
                if !self.dispatched.load(Ordering::SeqCst) {
                    for &row_id in &self.row_ids {
                        let _ = self.store.release_indexer_api_call(row_id);
                    }
                }
            }
        }

        let uris = feed.effective_uris();
        if uris.is_empty() {
            return fetch_rss_feed_detailed_scheduled(
                cfg,
                feed,
                Some(self.http_scheduler.as_ref()),
                Some(&self.shutdown_notify),
                fail_fast_on_cooldown,
                use_saved_auth_scope,
            )
            .await;
        }

        let mut combined_entries = Vec::new();
        let mut combined_errors = Vec::new();
        let mut seen_keys = HashSet::new();

        for uri in uris {
            let matching_indexers: Vec<&IndexerConfig> = OriginKey::from_url_str(&uri)
                .map(|uri_origin| {
                    cfg.indexers
                        .iter()
                        .filter(|idx| {
                            !idx.id.is_empty()
                                && idx.api_limit_count.is_some()
                                && OriginKey::from_url_str(&idx.url).as_ref() == Some(&uri_origin)
                        })
                        .collect()
                })
                .unwrap_or_default();

            let mut reserved_row_ids = Vec::with_capacity(matching_indexers.len());
            let mut quota_exceeded_msg: Option<String> = None;
            let now_secs = Timestamp::now().as_second();

            for idx in matching_indexers {
                let window_hours = idx
                    .api_limit_window_hours
                    .unwrap_or(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS);
                match self.store.try_reserve_indexer_api_call(
                    &idx.id,
                    idx.api_limit_count,
                    window_hours,
                    "rss",
                    now_secs,
                ) {
                    Ok(IndexerApiQuotaReservation::Exceeded {
                        used,
                        limit,
                        window_hours,
                        retry_after_secs,
                    }) => {
                        for row_id in reserved_row_ids.drain(..) {
                            let _ = self.store.release_indexer_api_call(row_id);
                        }
                        quota_exceeded_msg = Some(format!(
                            "Skipped RSS fetch: indexer '{}' API limit reached ({used}/{limit} in {window_hours}h; retry after {retry_after_secs}s)",
                            idx.name
                        ));
                        break;
                    }
                    Ok(IndexerApiQuotaReservation::Allowed { row_id, .. }) => {
                        reserved_row_ids.push(row_id);
                    }
                    Err(e) => {
                        tracing::warn!(
                            component = "rss",
                            feed = %feed.name,
                            indexer = %idx.name,
                            error = %e,
                            "Failed to reserve indexer API quota for RSS fetch; proceeding without quota guard"
                        );
                    }
                }
            }

            if let Some(msg) = quota_exceeded_msg {
                combined_errors.push((redact_url_secrets(&uri), msg));
                continue;
            }

            let dispatched = Arc::new(AtomicBool::new(false));
            let _quota_guard = (!reserved_row_ids.is_empty()).then(|| RssQuotaAbortGuard {
                store: Arc::clone(&self.store),
                row_ids: reserved_row_ids,
                dispatched: Arc::clone(&dispatched),
            });

            let mut single_feed = feed.clone();
            single_feed.uri = uri;
            single_feed.uris.clear();
            let (uri_entries, uri_errors) = fetch_rss_feed_detailed_scheduled_tracked(
                cfg,
                &single_feed,
                Some(self.http_scheduler.as_ref()),
                Some(&self.shutdown_notify),
                fail_fast_on_cooldown,
                use_saved_auth_scope,
                _quota_guard.as_ref().map(|_| Arc::clone(&dispatched)),
            )
            .await;

            for entry in uri_entries {
                let key = if !entry.guid.is_empty() {
                    entry.guid.clone()
                } else {
                    entry.url.clone()
                };
                if seen_keys.insert(key) {
                    combined_entries.push(entry);
                }
            }
            combined_errors.extend(uri_errors);
        }

        (combined_entries, combined_errors)
    }

    pub(in crate::engine) async fn poll_rss_feeds_list(
        &self,
        cfg: &Config,
        feeds: &[RssFeedConfig],
        force_download_initial: bool,
    ) -> Result<RssPollReport> {
        let mut report = RssPollReport::default();
        if feeds.is_empty() {
            return Ok(report);
        }
        let _rss_guard = super::url_fetch::ActiveUrlFetchGuard::enter_guarded(
            &self.restore_gate,
            &self.active_url_fetch_ids,
            format!("rss-poll-{}", uuid::Uuid::new_v4().simple()),
        );
        let now = Timestamp::now().as_second();
        let base_secrets = collect_config_secrets(cfg);

        for feed in feeds {
            report.feeds_polled += 1;
            let mut secrets = base_secrets.clone();
            for u in feed.effective_uris() {
                secrets.extend(collect_url_secret_values(&u));
            }
            secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            secrets.dedup();

            let (entries, url_errors) = self.fetch_rss_feed_with_quota(cfg, feed, true, true).await;
            let mut scrubbed_errors: Vec<(String, String)> = Vec::with_capacity(url_errors.len());
            for (bad_url, err_msg) in &url_errors {
                let safe_bad_url = scrub_secrets_in_text(&redact_url_secrets(bad_url), &secrets);
                let safe_err = scrub_secrets_in_text(&sanitize_log_filename(err_msg), &secrets);
                tracing::warn!(
                    component = "rss",
                    feed = %feed.name,
                    url = %redact_braced_passwords(&safe_bad_url),
                    error = %safe_err,
                    "RSS feed URL fetch failed"
                );
                report.warnings.push(format!(
                    "RSS feed '{}' URL '{}' failed: {safe_err}",
                    feed.name, safe_bad_url
                ));
                scrubbed_errors.push((safe_bad_url, safe_err));
            }
            if entries.is_empty() && !scrubbed_errors.is_empty() {
                let joined = scrubbed_errors
                    .into_iter()
                    .map(|(_, e)| e)
                    .collect::<Vec<_>>()
                    .join("; ");
                report.feeds_failed.push((feed.name.clone(), joined));
                continue;
            }

            let existing = self.store.list_rss_items(&feed.name)?;
            let already_initialized =
                self.store.is_rss_feed_initialized(&feed.name)? || !existing.is_empty();
            let is_first_poll = !already_initialized;
            let existing_guids: HashSet<String> = existing.iter().map(|i| i.guid.clone()).collect();
            let existing_urls: HashSet<String> = existing
                .iter()
                .filter_map(|i| {
                    if let Some(ref sec_ref) = i.url_secret_ref {
                        if let Ok(Some(raw)) = self.secret_store.get_secret(sec_ref) {
                            return Some(raw);
                        }
                    }
                    if !i.url.contains(SECRET_MASK) {
                        Some(i.url.clone())
                    } else {
                        None
                    }
                })
                .collect();
            let existing_refs_by_guid: HashMap<String, String> = existing
                .iter()
                .filter_map(|i| {
                    i.url_secret_ref
                        .as_ref()
                        .map(|r| (i.guid.clone(), r.clone()))
                })
                .collect();
            let total_entries = entries.len();
            let mut seeded_count = 0usize;
            let mut feed_enqueued = 0usize;
            let mut feed_rejected = 0usize;

            let persist_secret_url = |entry_url: &str, guid_key: &str| -> Result<Option<String>> {
                if !external_url_requires_secret_store(entry_url) {
                    return Ok(None);
                }
                if let Some(prev_ref) = existing_refs_by_guid.get(guid_key) {
                    if self
                        .secret_store
                        .get_secret(prev_ref)
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(entry_url)
                    {
                        return Ok(Some(prev_ref.clone()));
                    }
                }
                Ok(Some(self.secret_store.put_secret(entry_url)?))
            };

            let mut accepted = Vec::new();
            for mut entry in entries {
                report.items_seen += 1;
                let mut item_secrets = secrets.clone();
                item_secrets.extend(collect_url_secret_values(&entry.url));
                item_secrets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
                item_secrets.dedup();

                let safe_url =
                    scrub_secrets_in_text(&redact_external_download_url(&entry.url), &item_secrets);
                let safe_guid = {
                    let trimmed = entry.guid.trim();
                    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                        scrub_secrets_in_text(&redact_external_download_url(trimmed), &item_secrets)
                    } else {
                        sanitize_upstream_field(&entry.guid, &item_secrets)
                    }
                };
                let safe_title = sanitize_upstream_field(&entry.title, &item_secrets);
                let safe_category = sanitize_upstream_field(&entry.category, &item_secrets);

                let already_seen = existing_guids.contains(&safe_guid)
                    || (!safe_url.contains(SECRET_MASK) && existing_urls.contains(&safe_url))
                    || existing_guids.contains(&entry.guid)
                    || existing_urls.contains(&entry.url);

                if already_seen && !feed.allow_duplicates {
                    continue;
                }

                let filter_fields = crate::rss::cache_filter_fields(&entry, &item_secrets);
                // First-poll safety: seed items as "seen" without auto-downloading all history,
                // unless this is a cart feed or force_download_initial is set.
                if is_first_poll && feed.skip_first_poll() && !force_download_initial {
                    let url_secret_ref = persist_secret_url(&entry.url, &safe_guid)?;
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: safe_guid,
                        title: safe_title,
                        url: safe_url,
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: safe_category,
                        status: "seen".into(),
                        nzo_id: None,
                        filter_fields,
                        url_secret_ref,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    seeded_count += 1;
                    continue;
                }

                let eval = if feed.is_cart && feed.filters.is_empty() {
                    crate::rss::RssEvalOutcome {
                        selection: Default::default(),
                        dupe_mode: None,
                        score_rule: None,
                        accepted: true,
                        matched_rule_index: None,
                        category: None,
                        pp: None,
                        script: None,
                        priority: None,
                        warnings: Vec::new(),
                    }
                } else {
                    entry.title = safe_title.clone();
                    entry.category = safe_category.clone();
                    crate::rss::evaluate_feed(&entry, feed, now)
                };
                report.warnings.extend(
                    eval.warnings
                        .iter()
                        .map(|w| scrub_secrets_in_text(w, &item_secrets)),
                );

                if !eval.accepted {
                    report.items_rejected += 1;
                    feed_rejected += 1;
                    tracing::debug!(
                        component = "rss",
                        feed = %feed.name,
                        title = %sanitize_log_filename(&safe_title),
                        matched_rule = ?eval.matched_rule_index,
                        "RSS item rejected by filter rules"
                    );
                    let url_secret_ref = persist_secret_url(&entry.url, &safe_guid)?;
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: safe_guid,
                        title: safe_title,
                        url: safe_url,
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: safe_category,
                        status: "rejected".into(),
                        nzo_id: None,
                        filter_fields,
                        url_secret_ref,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    continue;
                }

                let (dupe_key, dupe_score) =
                    eval.selection.candidate(feed, &safe_title, eval.score_rule);
                let opts = AddJobOptions {
                    dupe_mode: eval.dupe_mode.unwrap_or_default(),
                    dupe_key,
                    dupe_score,
                    name: Some(safe_title.clone()),
                    rss_rule_cat: eval.category.clone(),
                    rss_feed_cat: feed.category.clone(),
                    rss_category_source: feed.category_source,
                    rss_entry_cat: (!safe_category.trim().is_empty())
                        .then(|| safe_category.clone()),
                    pp: eval.pp.or(feed.pp),
                    script: eval.script.clone().or_else(|| feed.script.clone()),
                    priority: eval.priority.or(feed.priority),
                    source_kind: "rss".into(),
                    source_origin: safe_url.clone(),
                    ..Default::default()
                };

                accepted.push((
                    filter_fields,
                    entry,
                    item_secrets,
                    safe_url,
                    safe_guid,
                    safe_category,
                    safe_title,
                    eval,
                    opts,
                ));
            }
            if accepted.len() > 1 {
                rank_rss_candidates(&mut accepted, |(.., opts)| {
                    (opts.dupe_key.clone(), opts.dupe_score)
                });
            }
            for (
                filter_fields,
                entry,
                item_secrets,
                safe_url,
                safe_guid,
                safe_category,
                safe_title,
                eval,
                opts,
            ) in accepted
            {
                match self.add_nzb_url(&entry.url, opts).await {
                    Ok(add_out) if add_out.accepted => {
                        feed_enqueued += 1;
                        let first_id = add_out.nzo_ids.first().cloned();
                        tracing::info!(
                            component = "rss",
                            nzo_id = first_id.as_deref().unwrap_or(""),
                            feed = %feed.name,
                            title = %sanitize_log_filename(&safe_title),
                            matched_rule = ?eval.matched_rule_index,
                            rule_cat = eval.category.as_deref().unwrap_or("-"),
                            is_cart = feed.is_cart,
                            "Enqueued RSS item"
                        );
                        if let Some(ref id) = first_id {
                            report.items_enqueued.push((
                                feed.name.clone(),
                                safe_title.clone(),
                                id.clone(),
                            ));
                        }
                        if !feed.is_cart {
                            let url_secret_ref = persist_secret_url(&entry.url, &safe_guid)?;
                            let rec = RssItemRecord {
                                feed_name: feed.name.clone(),
                                guid: safe_guid,
                                title: safe_title,
                                url: safe_url,
                                pub_date: entry.pub_date,
                                size_bytes: entry.size_bytes,
                                category: safe_category,
                                status: "downloaded".into(),
                                nzo_id: first_id,
                                filter_fields,
                                url_secret_ref,
                            };
                            self.store.upsert_rss_item(&rec)?;
                        }
                    }
                    Ok(add_out) => {
                        report.items_rejected += 1;
                        feed_rejected += 1;
                        tracing::warn!(
                            component = "rss",
                            feed = %feed.name,
                            title = %sanitize_log_filename(&safe_title),
                            reason = %scrub_secrets_in_text(
                                &sanitize_log_filename(
                                    add_out.rejected_reason.as_deref().unwrap_or("rejected")
                                ),
                                &item_secrets,
                            ),
                            "RSS item rejected during NZB ingest"
                        );
                        if !feed.is_cart
                            && add_out
                                .rejected_reason
                                .as_deref()
                                .is_some_and(|r| r.starts_with("Duplicate ignored:"))
                        {
                            let url_secret_ref = persist_secret_url(&entry.url, &safe_guid)?;
                            let rec = RssItemRecord {
                                feed_name: feed.name.clone(),
                                guid: safe_guid,
                                title: safe_title,
                                url: safe_url,
                                pub_date: entry.pub_date,
                                size_bytes: entry.size_bytes,
                                category: safe_category,
                                status: "seen".into(),
                                nzo_id: None,
                                filter_fields,
                                url_secret_ref,
                            };
                            self.store.upsert_rss_item(&rec)?;
                        }
                    }
                    Err(e) => {
                        let safe_err = scrub_secrets_in_text(
                            &sanitize_log_filename(&e.to_string()),
                            &item_secrets,
                        );
                        tracing::warn!(
                            component = "rss",
                            feed = %feed.name,
                            title = %sanitize_log_filename(&safe_title),
                            url = %redact_braced_passwords(&safe_url),
                            error = %safe_err,
                            "RSS item NZB fetch failed"
                        );
                        report.warnings.push(format!(
                            "RSS item '{}' fetch failed: {safe_err}",
                            safe_title
                        ));
                    }
                }
            }

            if seeded_count > 0 {
                tracing::info!(
                    component = "rss",
                    feed = %feed.name,
                    seeded = seeded_count,
                    "Seeded initial RSS feed items as seen"
                );
            } else if feed_enqueued == 0 && scrubbed_errors.is_empty() {
                tracing::trace!(
                    component = "rss",
                    feed = %feed.name,
                    entries = total_entries,
                    rejected = feed_rejected,
                    "RSS feed poll completed with no new downloads"
                );
            }

            if feed.is_cart {
                if let Ok(items) = self.store.list_rss_items(&feed.name) {
                    for it in items {
                        if let Some(ref sec_ref) = it.url_secret_ref {
                            let _ = self.secret_store.remove_secret(sec_ref);
                        }
                    }
                }
                self.store.clear_rss_items(&feed.name)?;
            } else {
                self.store.mark_rss_feed_initialized(&feed.name, now)?;
            }
        }

        Ok(report)
    }

    /// Re-evaluate stored RSS items for a feed after its filter rules changed.
    pub async fn reevaluate_rss_feed(&self, feed_name: &str) -> Result<Vec<String>> {
        let cfg = self.config_snapshot();
        let Some(feed) = cfg.rss_feeds.iter().find(|f| f.name == feed_name).cloned() else {
            return Ok(Vec::new());
        };
        let _rss_guard = super::url_fetch::ActiveUrlFetchGuard::enter_guarded(
            &self.restore_gate,
            &self.active_url_fetch_ids,
            format!("rss-recheck-{}", uuid::Uuid::new_v4().simple()),
        );
        let mut matched = reevaluate_stored_feed_items(&self.store, &feed)?;
        if matched.len() > 1 {
            rank_rss_candidates(&mut matched, |(item, eval)| {
                eval.selection
                    .candidate(&feed, &item.title, eval.score_rule)
            });
        }
        let mut added = Vec::new();
        for (mut item, eval) in matched {
            let fetch_url = if let Some(ref sec_ref) = item.url_secret_ref {
                match self.secret_store.get_secret(sec_ref)? {
                    Some(raw) if !raw.trim().is_empty() => raw,
                    _ => {
                        tracing::warn!(
                            component = "rss",
                            feed = %feed_name,
                            title = %sanitize_log_filename(&item.title),
                            "Skipping stored RSS item re-evaluation: saved secret URL reference is unavailable"
                        );
                        continue;
                    }
                }
            } else if item.url.contains(SECRET_MASK) || is_secret_ref(&item.url) {
                tracing::warn!(
                    component = "rss",
                    feed = %feed_name,
                    title = %sanitize_log_filename(&item.title),
                    "Skipping stored RSS item re-evaluation: URL is redacted without a local secret reference"
                );
                continue;
            } else {
                item.url.clone()
            };
            let (dupe_key, dupe_score) =
                eval.selection
                    .candidate(&feed, &item.title, eval.score_rule);
            let opts = AddJobOptions {
                dupe_mode: eval.dupe_mode.unwrap_or_default(),
                dupe_key,
                dupe_score,
                name: Some(item.title.clone()),
                rss_rule_cat: eval.category.clone(),
                rss_feed_cat: feed.category.clone(),
                rss_category_source: feed.category_source,
                rss_entry_cat: (!item.category.trim().is_empty()).then(|| item.category.clone()),
                pp: eval.pp.or(feed.pp),
                script: eval.script.clone().or_else(|| feed.script.clone()),
                priority: eval.priority.or(feed.priority),
                source_kind: "rss".into(),
                source_origin: redact_external_download_url(&fetch_url),
                ..Default::default()
            };
            if let Ok(out) = self.add_nzb_url(&fetch_url, opts).await {
                if let Some(id) = out.nzo_ids.first().cloned() {
                    item.status = "downloaded".into();
                    item.nzo_id = Some(id.clone());
                    self.store.upsert_rss_item(&item)?;
                    added.push(id);
                }
            }
        }
        if !added.is_empty() {
            tracing::info!(
                component = "rss",
                feed = %feed_name,
                enqueued = added.len(),
                nzo_ids = ?added,
                "Re-evaluated stored RSS feed items and enqueued matches"
            );
        } else {
            tracing::debug!(
                component = "rss",
                feed = %feed_name,
                "Re-evaluated stored RSS feed items with no new downloads"
            );
        }
        Ok(added)
    }

    /// Search configured Newznab indexers.
    pub async fn search_indexers(
        &self,
        query: &str,
        category: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> IndexerSearchResponse {
        let structured = IndexerSearchQuery::simple(query, category);
        self.search_indexers_query(&structured, offset, limit).await
    }

    /// Search configured Newznab indexers using a validated structured [`IndexerSearchQuery`].
    pub async fn search_indexers_query(
        &self,
        query: &IndexerSearchQuery,
        offset: usize,
        limit: usize,
    ) -> IndexerSearchResponse {
        let cfg = self.config_snapshot();
        self.search_indexers_observed(&cfg, query, offset, limit, &mut |_| {})
            .await
    }

    pub async fn search_indexers_observed(
        &self,
        cfg: &Config,
        query: &IndexerSearchQuery,
        offset: usize,
        limit: usize,
        observe: &mut crate::indexer::SearchObserver<'_>,
    ) -> IndexerSearchResponse {
        let live_config = Arc::clone(&self.config);
        let shutdown_flag = Arc::clone(&self.shutdown_requested);
        let check_factory: IndexerPreSendCheckFactory = Arc::new(move |pre_idx: &IndexerConfig| {
            let live_cfg = Arc::clone(&live_config);
            let shutdown = Arc::clone(&shutdown_flag);
            let expected_id = pre_idx.id.clone();
            let expected_name = pre_idx.name.clone();
            let expected_url = pre_idx.url.clone();
            let expected_key = pre_idx.api_key.clone();
            let expected_ver = pre_idx.credential_version;
            Some(Arc::new(move || {
                if shutdown.load(Ordering::SeqCst) {
                    return Err("Search cancelled".to_string());
                }
                let cfg_guard = live_cfg.lock();
                if !cfg_guard.search_enabled {
                    return Err(crate::fetch_source::MANAGED_INDEXER_CHANGED_MSG.to_string());
                }
                let live_idx = if !expected_id.is_empty() {
                    cfg_guard
                        .indexers
                        .iter()
                        .find(|i| !i.id.is_empty() && i.id == expected_id)
                } else {
                    cfg_guard
                        .indexers
                        .iter()
                        .find(|i| i.name.eq_ignore_ascii_case(&expected_name))
                };
                match live_idx {
                    Some(cur)
                        if cur.enabled
                            && cur.credential_version == expected_ver
                            && cur.url == expected_url
                            && cur.api_key == expected_key =>
                    {
                        Ok(())
                    }
                    _ => Err(crate::fetch_source::MANAGED_INDEXER_CHANGED_MSG.to_string()),
                }
            }))
        });
        let store = Arc::clone(&self.store);
        let quota_factory: IndexerQuotaCheckFactory = Arc::new(move |idx: &IndexerConfig| {
            if idx.id.is_empty() {
                return IndexerSearchQuotaDecision::Proceed { on_abort: None };
            }
            let window_hours = idx
                .api_limit_window_hours
                .unwrap_or(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS);
            let now_secs = Timestamp::now().as_second();
            match store.try_reserve_indexer_api_call(
                &idx.id,
                idx.api_limit_count,
                window_hours,
                "search",
                now_secs,
            ) {
                Ok(IndexerApiQuotaReservation::Exceeded {
                    used,
                    limit,
                    window_hours,
                    retry_after_secs,
                }) => IndexerSearchQuotaDecision::Skipped(IndexerQuotaSkipped {
                    indexer: idx.name.clone(),
                    used,
                    limit,
                    window_hours,
                    retry_after_secs,
                }),
                Ok(IndexerApiQuotaReservation::Allowed { row_id, .. }) => {
                    let store_abort = Arc::clone(&store);
                    IndexerSearchQuotaDecision::Proceed {
                        on_abort: Some(Box::new(move || {
                            let _ = store_abort.release_indexer_api_call(row_id);
                        })),
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        component = "indexer",
                        indexer = %idx.name,
                        error = %e,
                        "Failed to reserve indexer API quota; proceeding without quota guard"
                    );
                    IndexerSearchQuotaDecision::Proceed { on_abort: None }
                }
            }
        });
        search_with_progress(
            cfg,
            query,
            offset,
            limit,
            Some(&self.http_scheduler),
            Some(&self.shutdown_notify),
            DEFAULT_SEARCH_BUDGET,
            Some(check_factory),
            Some(quota_factory),
            observe,
        )
        .await
    }

    /// Probe a single enabled saved indexer's Newznab `t=caps` capabilities through the shared
    /// per-origin HTTP scheduler with a live [`PreSendCheck`], without consuming search quota.
    pub async fn probe_indexer_caps(
        &self,
        idx: &IndexerConfig,
    ) -> std::result::Result<IndexerTestResult, String> {
        let cfg = self.config_snapshot();
        if !cfg.search_enabled {
            return Err("Global indexer search is disabled".to_string());
        }
        let live_cfg = Arc::clone(&self.config);
        let shutdown = Arc::clone(&self.shutdown_requested);
        let expected_id = idx.id.clone();
        let expected_name = idx.name.clone();
        let expected_url = idx.url.clone();
        let expected_key = idx.api_key.clone();
        let expected_ver = idx.credential_version;
        let expected_rev = idx.revision;
        let pre_send_check: crate::http_redirect::PreSendCheck = Arc::new(move || {
            if shutdown.load(Ordering::SeqCst) {
                return Err("Caps probe cancelled".to_string());
            }
            let cfg_guard = live_cfg.lock();
            if !cfg_guard.search_enabled {
                return Err(crate::fetch_source::MANAGED_INDEXER_CHANGED_MSG.to_string());
            }
            let live_idx = if !expected_id.is_empty() {
                cfg_guard
                    .indexers
                    .iter()
                    .find(|i| !i.id.is_empty() && i.id == expected_id)
            } else {
                cfg_guard
                    .indexers
                    .iter()
                    .find(|i| i.name.eq_ignore_ascii_case(&expected_name))
            };
            match live_idx {
                Some(cur)
                    if cur.enabled
                        && cur.credential_version == expected_ver
                        && cur.revision == expected_rev
                        && cur.url == expected_url
                        && cur.api_key == expected_key =>
                {
                    Ok(())
                }
                _ => Err(crate::fetch_source::MANAGED_INDEXER_CHANGED_MSG.to_string()),
            }
        });
        test_indexer_detailed_scheduled_with_check(
            &cfg,
            idx,
            Some(self.http_scheduler.as_ref()),
            Some(&self.shutdown_notify),
            Some(pre_send_check),
        )
        .await
    }

    /// Execute any schedule rules due at `now`.
    pub async fn run_schedules_at(self: &Arc<Self>, now: Timestamp) -> Result<usize> {
        let items = self.config.lock().schedules.clone();
        let due = due_schedules_at(&items, now);
        // On the first tick after restart, do not replay this minute over a later user action.
        let newer_pause = self.preserve_paused_state.load(Ordering::Acquire)
            && due.iter().any(|item| {
                matches!(
                    item.action,
                    ScheduleAction::PauseDownload | ScheduleAction::ResumeDownload
                )
            })
            && self
                .store
                .get_state_meta_i64("queue_pause_changed_at")?
                .is_some_and(|ts| ts > 0 && ts.div_euclid(60) == now.as_second().div_euclid(60));
        let due: Vec<_> = due
            .into_iter()
            .filter(|item| {
                !newer_pause
                    || !matches!(
                        item.action,
                        ScheduleAction::PauseDownload | ScheduleAction::ResumeDownload
                    )
            })
            .collect();
        let count = due.len();
        for item in due {
            tracing::info!(
                component = "schedule",
                schedule_id = %item.id,
                action = ?item.action,
                "Executing due schedule action"
            );
            match &item.action {
                ScheduleAction::PauseDownload => {
                    self.pause_global(Some(format!("Schedule {}", item.id)))
                        .await;
                }
                ScheduleAction::ResumeDownload => self.resume_global().await,
                ScheduleAction::ScanWatchDir => {
                    if let Err(e) = self.scan_watch_dir(false).await {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled watch directory scan failed"
                        );
                    }
                }
                ScheduleAction::ReadRss => {
                    if let Err(e) = self.poll_rss(false).await {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled RSS poll failed"
                        );
                    }
                }
                ScheduleAction::Backup => {
                    let cfg_snap = self.config_snapshot();
                    let bpath = cfg_snap
                        .admin_dir
                        .join(format!("backup_{}.db", now.as_second()));
                    let secrets = collect_config_secrets(&cfg_snap);
                    match self.store.backup_to_with_secrets(&bpath, &secrets) {
                        Ok(()) => {
                            tracing::info!(
                                component = "schedule",
                                schedule_id = %item.id,
                                backup_path = %bpath.display(),
                                "Scheduled state backup completed"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                component = "schedule",
                                schedule_id = %item.id,
                                backup_path = %bpath.display(),
                                error = %e,
                                "Scheduled state backup failed"
                            );
                        }
                    }
                }
                ScheduleAction::PurgeHistory => {
                    if let Err(e) = self.purge_history() {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled history purge failed"
                        );
                    }
                }
                ScheduleAction::Process { program } => {
                    let cfg = self.config_snapshot();
                    let mut running = self.scheduled_programs.lock();
                    running.retain(|_, task| !task.is_finished());
                    if running.contains_key(&item.id) || self.is_shutdown_requested() {
                        continue;
                    }
                    let engine = Arc::clone(self);
                    let program = program.clone();
                    let id = item.id.clone();
                    let task = tokio::spawn(async move {
                        let result = tokio::select! {
                            biased;
                            _ = engine.wait_for_shutdown() => return,
                            result = crate::scripts::run_scheduled_program(&cfg, &program, &id) => result,
                        };
                        match result {
                            Ok(0) => {
                                engine.record_log(1, "schedule", "Scheduled program completed")
                            }
                            Ok(code) => engine.record_log(
                                0,
                                "schedule",
                                &format!("Scheduled program exited with code {code}"),
                            ),
                            Err(_) => engine.record_log(
                                0,
                                "schedule",
                                "Scheduled program failed to run or timed out",
                            ),
                        }
                    });
                    running.insert(item.id.clone(), task.abort_handle());
                }
                ScheduleAction::ResetQuota => {
                    self.reset_quota();
                }
                other => self.apply_sync_schedule_action(other),
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::is_permanent_watch_ingest_error;
    use nzbrush_core::error::NzbError;
    use std::io::{Error as IoError, ErrorKind};

    #[test]
    fn permanent_vs_transient_watch_ingest_error_classification() {
        for perm in [
            NzbError::Parse("bad xml".into()),
            NzbError::Archive("corrupt zip".into()),
            NzbError::Config("script_dir is not configured".into()),
            NzbError::SecurityBoundary("invalid script name".into()),
            NzbError::Io(IoError::new(ErrorKind::InvalidData, "bad stream")),
            NzbError::Io(IoError::new(ErrorKind::InvalidInput, "corrupt deflate")),
        ] {
            assert!(
                is_permanent_watch_ingest_error(&perm),
                "expected permanent rejection for {perm:?}"
            );
        }

        for transient in [
            NzbError::Io(IoError::new(ErrorKind::PermissionDenied, "locked")),
            NzbError::Io(IoError::new(ErrorKind::StorageFull, "enospc")),
            NzbError::Io(IoError::new(ErrorKind::NotFound, "enoent")),
            NzbError::Io(IoError::new(ErrorKind::Interrupted, "eintr")),
            NzbError::Io(IoError::new(ErrorKind::WouldBlock, "eagain")),
            NzbError::Io(IoError::new(ErrorKind::TimedOut, "etimedout")),
            NzbError::Database("busy".into()),
            NzbError::Cancelled,
            NzbError::DiskFull("full".into()),
        ] {
            assert!(
                !is_permanent_watch_ingest_error(&transient),
                "expected transient retry for {transient:?}"
            );
        }
    }

    #[test]
    fn build_claim_path_truncates_long_utf8_names_preserving_watch_extension() {
        let long_utf8 = format!("{}.nzb.gz", "あ".repeat(90));
        let claim = super::WatchIngestTarget::build_claim_path(
            std::path::Path::new("/tmp/watch/x.nzb.gz"),
            &long_utf8,
        );
        let fname = claim.file_name().unwrap().to_str().unwrap();
        assert!(fname.starts_with(".nzbrush_claim_"));
        assert!(fname.ends_with(".nzb.gz"), "fname={fname}");
        assert!(fname.len() <= 255, "fname len={}", fname.len());

        let long_bz2 = format!("{}.NZB.BZ2", "a".repeat(220));
        let claim2 = super::WatchIngestTarget::build_claim_path(
            std::path::Path::new("/tmp/watch/y.NZB.BZ2"),
            &long_bz2,
        );
        let fname2 = claim2.file_name().unwrap().to_str().unwrap();
        assert!(fname2.ends_with(".NZB.BZ2"), "fname2={fname2}");
        assert!(fname2.len() <= 255, "fname2 len={}", fname2.len());
    }
}

#[test]
fn rss_candidates_rank_stably_in_place_before_fetching_any_urls() {
    let mut items = [
        ('a', 0, 1),
        ('b', 1, 2),
        ('a', 1, 3),
        ('-', 99, 4),
        ('b', 2, 5),
        ('a', 1, 6),
    ];
    rank_rss_candidates(&mut items, |&(k, score, _)| {
        ((k != '-').then(|| k.to_string()), score)
    });
    assert_eq!(items.map(|(_, _, id)| id), [3, 5, 6, 4, 2, 1]);
}

impl NzbEngine {
    pub async fn lookup_release(
        &self,
        idx: &IndexerConfig,
        kind: crate::indexer::metadata::ReleaseLookup,
        id: &str,
    ) -> std::result::Result<Vec<(String, String)>, crate::indexer::metadata::LookupError> {
        use crate::indexer::metadata::{self, LookupError};
        let cfg = self.config_snapshot();
        let live = Arc::clone(&self.config);
        let shutdown = Arc::clone(&self.shutdown_requested);
        let expected = idx.clone();
        let check: crate::http_redirect::PreSendCheck = Arc::new(move || {
            let cfg = live.lock();
            if !shutdown.load(Ordering::SeqCst)
                && cfg.search_enabled
                && expected.enabled
                && cfg.indexers.contains(&expected)
            {
                Ok(())
            } else {
                Err(crate::fetch_source::MANAGED_INDEXER_CHANGED_MSG.into())
            }
        });
        check().map_err(|_| LookupError::Changed)?;
        let store = Arc::clone(&self.store);
        let reservation = store
            .try_reserve_indexer_api_call(
                &idx.id,
                idx.api_limit_count,
                idx.api_limit_window_hours
                    .unwrap_or(DEFAULT_INDEXER_API_LIMIT_WINDOW_HOURS),
                kind.operation(),
                Timestamp::now().as_second(),
            )
            .map_err(|_| LookupError::Unavailable)?;
        let IndexerApiQuotaReservation::Allowed { row_id, .. } = reservation else {
            return Err(LookupError::Quota);
        };
        let req = metadata::MetadataRequest {
            cfg: &cfg,
            idx,
            scheduler: &self.http_scheduler,
            cancel: &self.shutdown_notify,
            check,
            on_abort: Box::new(move || {
                let _ = store.release_indexer_api_call(row_id);
            }),
        };
        metadata::lookup(req, kind, id).await
    }
}
