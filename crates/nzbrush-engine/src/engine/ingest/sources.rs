use super::super::*;
use super::{redact_braced_passwords, sanitize_log_filename};

fn is_permanent_watch_ingest_error(err: &NzbError) -> bool {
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

impl NzbEngine {
    // =========================================================================
    // Watch Folder, RSS, Indexers, Schedules
    // =========================================================================

    /// Scan configured `watch_dir` once (manual or periodic trigger).
    pub async fn scan_watch_dir(
        &self,
        require_two_pass_stability: bool,
    ) -> Result<WatchScanReport> {
        let mut report = WatchScanReport::default();
        let Some(watch_dir) = self.config.lock().watch_dir.clone() else {
            return Ok(report);
        };
        let (candidates, skipped) = self
            .watch_scanner
            .discover_candidates(&watch_dir, require_two_pass_stability)?;
        report.skipped_in_progress = skipped;
        if candidates.is_empty() {
            if !report.skipped_in_progress.is_empty() {
                tracing::debug!(
                    component = "watch",
                    skipped_in_progress = report.skipped_in_progress.len(),
                    "Watch scan deferred in-progress files"
                );
            }
            return Ok(report);
        }

        for cand in candidates {
            let safe_cand_filename = sanitize_log_filename(&cand.filename);
            let raw = match std::fs::read(&cand.path) {
                Ok(b) => b,
                Err(e) => {
                    self.watch_scanner.clear_candidate(&cand.path);
                    tracing::warn!(
                        component = "watch",
                        file = %safe_cand_filename,
                        error = %sanitize_log_filename(&e.to_string()),
                        "Failed reading watch folder file"
                    );
                    report.failed_files.push((cand.path, e.to_string()));
                    continue;
                }
            };
            let opts = AddJobOptions {
                watch_subdir_cat: cand.subdir_category.clone(),
                source_kind: "watch".into(),
                source_origin: cand.path.to_string_lossy().into_owned(),
                original_filename: Some(cand.filename.clone()),
                ..Default::default()
            };
            match self.add_nzb_bytes(&cand.filename, &raw, opts).await {
                Ok(out) if out.accepted => {
                    self.watch_scanner.clear_candidate(&cand.path);
                    let single_nzo_id = if out.nzo_ids.len() == 1 {
                        out.nzo_ids[0].as_str()
                    } else {
                        ""
                    };
                    let removed = std::fs::remove_file(&cand.path).is_ok();
                    tracing::info!(
                        component = "watch",
                        nzo_id = single_nzo_id,
                        file = %safe_cand_filename,
                        subdir_cat = cand.subdir_category.as_deref().unwrap_or("-"),
                        enqueued = out.nzo_ids.len(),
                        nzo_ids = ?out.nzo_ids,
                        removed,
                        "Ingested NZB from watch folder"
                    );
                    report.enqueued_jobs.extend(out.nzo_ids);
                    if removed {
                        report.removed_files.push(cand.path);
                    }
                }
                Ok(out) => {
                    self.watch_scanner.record_rejected(&cand.path);
                    let reason = out.rejected_reason.unwrap_or_else(|| "Rejected".into());
                    tracing::warn!(
                        component = "watch",
                        file = %safe_cand_filename,
                        subdir_cat = cand.subdir_category.as_deref().unwrap_or("-"),
                        reason = %sanitize_log_filename(&reason),
                        "Watch folder NZB rejected"
                    );
                    report.failed_files.push((cand.path, reason));
                }
                Err(e) => {
                    if is_permanent_watch_ingest_error(&e) {
                        self.watch_scanner.record_rejected(&cand.path);
                    } else {
                        self.watch_scanner.clear_candidate(&cand.path);
                    }
                    tracing::warn!(
                        component = "watch",
                        file = %safe_cand_filename,
                        error = %sanitize_log_filename(&e.to_string()),
                        "Failed ingesting watch folder file"
                    );
                    report.failed_files.push((cand.path, e.to_string()));
                }
            }
        }

        Ok(report)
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

    pub(in crate::engine) async fn poll_rss_feeds_list(
        &self,
        cfg: &Config,
        feeds: &[RssFeedConfig],
        force_download_initial: bool,
    ) -> Result<RssPollReport> {
        let mut report = RssPollReport::default();
        let now = Timestamp::now().as_second();

        for feed in feeds {
            report.feeds_polled += 1;
            let (entries, url_errors) = fetch_rss_feed_detailed(cfg, feed).await;
            for (bad_url, err_msg) in &url_errors {
                let safe_bad_url = redact_braced_passwords(&redact_url_secrets(bad_url));
                let safe_err = sanitize_log_filename(err_msg);
                tracing::warn!(
                    component = "rss",
                    feed = %feed.name,
                    url = %safe_bad_url,
                    error = %safe_err,
                    "RSS feed URL fetch failed"
                );
                report.warnings.push(format!(
                    "RSS feed '{}' URL '{}' failed: {err_msg}",
                    feed.name, bad_url
                ));
            }
            if entries.is_empty() && !url_errors.is_empty() {
                let joined = url_errors
                    .into_iter()
                    .map(|(_, e)| e)
                    .collect::<Vec<_>>()
                    .join("; ");
                report.feeds_failed.push((feed.name.clone(), joined));
                continue;
            }

            let existing = self.store.list_rss_items(&feed.name)?;
            let is_first_poll = existing.is_empty();
            let existing_guids: HashSet<String> = existing.iter().map(|i| i.guid.clone()).collect();
            let existing_urls: HashSet<String> = existing.iter().map(|i| i.url.clone()).collect();
            let total_entries = entries.len();
            let mut seeded_count = 0usize;
            let mut feed_enqueued = 0usize;
            let mut feed_rejected = 0usize;

            for entry in entries {
                report.items_seen += 1;
                let already_seen =
                    existing_guids.contains(&entry.guid) || existing_urls.contains(&entry.url);

                if already_seen && !feed.allow_duplicates {
                    continue;
                }

                // First-poll safety: seed items as "seen" without auto-downloading all history,
                // unless this is a cart feed or force_download_initial is set.
                if is_first_poll && !feed.is_cart && !force_download_initial {
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: entry.guid.clone(),
                        title: entry.title.clone(),
                        url: entry.url.clone(),
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: entry.category.clone(),
                        status: "seen".into(),
                        nzo_id: None,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    seeded_count += 1;
                    continue;
                }

                let eval = if feed.is_cart && feed.filters.is_empty() {
                    crate::rss::RssEvalOutcome {
                        accepted: true,
                        matched_rule_index: None,
                        category: None,
                        pp: None,
                        script: None,
                        priority: None,
                        warnings: Vec::new(),
                    }
                } else {
                    evaluate_rss_rules(&entry, &feed.filters, now)
                };
                report.warnings.extend(eval.warnings.clone());

                if !eval.accepted {
                    report.items_rejected += 1;
                    feed_rejected += 1;
                    tracing::debug!(
                        component = "rss",
                        feed = %feed.name,
                        title = %sanitize_log_filename(&entry.title),
                        matched_rule = ?eval.matched_rule_index,
                        "RSS item rejected by filter rules"
                    );
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: entry.guid.clone(),
                        title: entry.title.clone(),
                        url: entry.url.clone(),
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: entry.category.clone(),
                        status: "rejected".into(),
                        nzo_id: None,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    continue;
                }

                let opts = AddJobOptions {
                    name: Some(entry.title.clone()),
                    rss_rule_cat: eval.category.clone(),
                    rss_feed_cat: feed.category.clone(),
                    rss_entry_cat: (!entry.category.trim().is_empty())
                        .then(|| entry.category.clone()),
                    pp: eval.pp.or(feed.pp),
                    script: eval.script.clone().or_else(|| feed.script.clone()),
                    priority: eval.priority.or(feed.priority),
                    source_kind: "rss".into(),
                    source_origin: redact_url_secrets(&entry.url),
                    ..Default::default()
                };

                match self.add_nzb_url(&entry.url, opts).await {
                    Ok(add_out) if add_out.accepted => {
                        feed_enqueued += 1;
                        let first_id = add_out.nzo_ids.first().cloned();
                        tracing::info!(
                            component = "rss",
                            nzo_id = first_id.as_deref().unwrap_or(""),
                            feed = %feed.name,
                            title = %sanitize_log_filename(&entry.title),
                            matched_rule = ?eval.matched_rule_index,
                            rule_cat = eval.category.as_deref().unwrap_or("-"),
                            is_cart = feed.is_cart,
                            "Enqueued RSS item"
                        );
                        if let Some(ref id) = first_id {
                            report.items_enqueued.push((
                                feed.name.clone(),
                                entry.title.clone(),
                                id.clone(),
                            ));
                        }
                        if !feed.is_cart {
                            let rec = RssItemRecord {
                                feed_name: feed.name.clone(),
                                guid: entry.guid.clone(),
                                title: entry.title.clone(),
                                url: entry.url.clone(),
                                pub_date: entry.pub_date,
                                size_bytes: entry.size_bytes,
                                category: entry.category.clone(),
                                status: "downloaded".into(),
                                nzo_id: first_id,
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
                            title = %sanitize_log_filename(&entry.title),
                            reason = %sanitize_log_filename(
                                add_out.rejected_reason.as_deref().unwrap_or("rejected")
                            ),
                            "RSS item rejected during NZB ingest"
                        );
                        if !feed.is_cart
                            && add_out
                                .rejected_reason
                                .as_deref()
                                .is_some_and(|r| r.starts_with("Duplicate ignored:"))
                        {
                            let rec = RssItemRecord {
                                feed_name: feed.name.clone(),
                                guid: entry.guid.clone(),
                                title: entry.title.clone(),
                                url: entry.url.clone(),
                                pub_date: entry.pub_date,
                                size_bytes: entry.size_bytes,
                                category: entry.category.clone(),
                                status: "seen".into(),
                                nzo_id: None,
                            };
                            self.store.upsert_rss_item(&rec)?;
                        }
                    }
                    Err(e) => {
                        let safe_err = sanitize_log_filename(&e.to_string());
                        tracing::warn!(
                            component = "rss",
                            feed = %feed.name,
                            title = %sanitize_log_filename(&entry.title),
                            url = %redact_braced_passwords(&redact_url_secrets(&entry.url)),
                            error = %safe_err,
                            "RSS item NZB fetch failed"
                        );
                        report
                            .warnings
                            .push(format!("RSS item '{}' fetch failed: {e}", entry.title));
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
            } else if feed_enqueued == 0 && url_errors.is_empty() {
                tracing::trace!(
                    component = "rss",
                    feed = %feed.name,
                    entries = total_entries,
                    rejected = feed_rejected,
                    "RSS feed poll completed with no new downloads"
                );
            }

            if feed.is_cart {
                self.store.clear_rss_items(&feed.name)?;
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
        let matched = reevaluate_stored_feed_items(&self.store, &feed)?;
        let mut added = Vec::new();
        for (mut item, eval) in matched {
            let opts = AddJobOptions {
                name: Some(item.title.clone()),
                rss_rule_cat: eval.category.clone(),
                rss_feed_cat: feed.category.clone(),
                rss_entry_cat: (!item.category.trim().is_empty()).then(|| item.category.clone()),
                pp: eval.pp.or(feed.pp),
                script: eval.script.clone().or_else(|| feed.script.clone()),
                priority: eval.priority.or(feed.priority),
                source_kind: "rss".into(),
                source_origin: redact_url_secrets(&item.url),
                ..Default::default()
            };
            if let Ok(out) = self.add_nzb_url(&item.url, opts).await {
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
        let cfg = self.config_snapshot();
        search_indexers(&cfg, query, category, offset, limit).await
    }

    /// Execute any schedule rules due at `now`.
    pub async fn run_schedules_at(&self, now: Timestamp) -> Result<usize> {
        let items = self.config.lock().schedules.clone();
        let due = due_schedules_at(&items, now);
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
                    let bpath = self
                        .config
                        .lock()
                        .admin_dir
                        .join(format!("backup_{}.db", now.as_second()));
                    match self.store.backup_to(&bpath) {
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
                    if let Err(e) = self.store.purge_history() {
                        tracing::warn!(
                            component = "schedule",
                            schedule_id = %item.id,
                            error = %e,
                            "Scheduled history purge failed"
                        );
                    }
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
}
