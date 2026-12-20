use super::{
    safe_nntp_err, ArticleProviderContext, BatchFetchOutcome, DynamicWorkItem, FetchStreamOptions,
    FetchWorkItem, ProviderPool, ProviderRuntime, ProviderWaitScope, RequiredServerFailure,
    StatCheckResult, StreamControl, TemporaryProviderUnavailable,
};
use crate::protocol::{NntpError, NntpResult};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::mpsc;

enum StatErrorAction {
    Continue,
    AbortTemporary(NntpError),
    AbortRequired(RequiredServerFailure),
    AbortRequiredDeferred(TemporaryProviderUnavailable),
}

impl ProviderPool {
    #[allow(clippy::too_many_arguments)]
    fn classify_stat_provider_error(
        &self,
        provider: &ProviderRuntime,
        post_date: Option<i64>,
        is_required: bool,
        apply_limit_backoff: bool,
        err: NntpError,
        last_limit_err: &mut Option<NntpError>,
        last_primary_auth_err: &mut Option<NntpError>,
        last_transport_err: &mut Option<NntpError>,
    ) -> StatErrorAction {
        let srv_name = provider.name();
        if err.is_temporary_provider_backoff() {
            if apply_limit_backoff {
                self.apply_connection_limit_backoff(provider, &err);
            }
            if is_required {
                let tu = if let Some(snap) =
                    provider.active_limit_backoff_snapshot(std::time::Instant::now())
                {
                    TemporaryProviderUnavailable {
                        server_name: srv_name.clone(),
                        reason: snap.reason,
                        retry_after_secs: self.pause_secs_for_cooldown(snap.remaining),
                        manual_resume_required: snap.round > super::MAX_AUTO_RETRY_LIMIT_ROUNDS,
                        scope: ProviderWaitScope::GlobalQueue,
                        wave_id: snap.wave_id,
                        from_active_backoff: false,
                        success_epoch_at_failure: snap.success_epoch,
                        single_retry_only: false,
                    }
                } else {
                    let base = *self.connection_limit_backoff_base.lock();
                    TemporaryProviderUnavailable {
                        server_name: srv_name.clone(),
                        reason: err.to_string(),
                        retry_after_secs: self.pause_secs_for_cooldown(base),
                        manual_resume_required: false,
                        scope: ProviderWaitScope::GlobalQueue,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure: provider.success_epoch(),
                        single_retry_only: false,
                    }
                };
                tracing::debug!(
                    component = "nntp",
                    server = %srv_name,
                    backoff_secs = tu.retry_after_secs,
                    manual_resume_required = tu.manual_resume_required,
                    reason = %safe_nntp_err(&err),
                    "Required server returned temporary backoff error during STAT pre-check; deferring"
                );
                return StatErrorAction::AbortRequiredDeferred(tu);
            }
            *last_limit_err = Some(err);
            return StatErrorAction::Continue;
        }
        if matches!(err, NntpError::AuthFailed(_)) {
            let is_global_backup = self.is_backup_priority_provider(provider);
            let is_date_backup = self.is_backup_priority_provider_for_date(provider, post_date);
            self.record_auth_failure(provider, &err, !is_required && is_global_backup);
            if is_required {
                tracing::warn!(
                    component = "nntp",
                    server = %srv_name,
                    reason = %safe_nntp_err(&err),
                    "Required server failed authentication during STAT pre-check"
                );
                return StatErrorAction::AbortRequired(RequiredServerFailure {
                    server_name: srv_name,
                    reason: err.to_string(),
                });
            }
            if !is_date_backup && last_primary_auth_err.is_none() {
                *last_primary_auth_err = Some(err);
            }
            return StatErrorAction::Continue;
        }
        if matches!(err, NntpError::QuotaExceeded(_)) {
            provider.on_quota_exceeded(err.to_string());
            if is_required {
                tracing::warn!(
                    component = "nntp",
                    server = %srv_name,
                    reason = %safe_nntp_err(&err),
                    "Required server exceeded quota during STAT pre-check"
                );
                return StatErrorAction::AbortRequired(RequiredServerFailure {
                    server_name: srv_name,
                    reason: err.to_string(),
                });
            }
            *last_transport_err = Some(err);
            return StatErrorAction::Continue;
        }
        if is_required {
            tracing::debug!(
                component = "nntp",
                server = %srv_name,
                reason = %safe_nntp_err(&err),
                "Required server encountered transient error during STAT pre-check; deferring"
            );
            return StatErrorAction::AbortTemporary(err);
        }
        *last_transport_err = Some(err);
        StatErrorAction::Continue
    }

    /// Check article availability using `STAT` across priority groups (pre-check), distinguishing
    /// `required` server failures from recoverable non-required provider errors and genuine `430`.
    pub async fn stat_article_checked(
        &self,
        bracketed_id: &str,
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> StatCheckResult {
        let empty_excluded = HashSet::new();
        if let Some(rf) = self.required_provider_unavailable(post_date, &empty_excluded) {
            tracing::warn!(
                component = "nntp",
                server = %rf.server_name,
                reason = %rf.reason,
                "STAT pre-check blocked: required server already unavailable"
            );
            return StatCheckResult::RequiredFailure(rf);
        }

        // If an enabled retention-matching `required` server is currently in active
        // connection-limit backoff, defer immediately without querying backup/fill servers.
        if let Some(tu) = self.required_provider_in_backoff(post_date, &empty_excluded) {
            tracing::debug!(
                component = "nntp",
                server = %tu.server_name,
                backoff_secs = tu.retry_after_secs,
                manual_resume_required = tu.manual_resume_required,
                reason = %tu.reason,
                "STAT pre-check deferred: required server in active backoff"
            );
            return StatCheckResult::RequiredDeferred(tu);
        }

        let groups = self.priority_groups(post_date);
        if groups.is_empty() {
            if let Some(tu) =
                self.temporary_unavailable_from_backoff(post_date, &empty_excluded, None, true)
            {
                tracing::warn!(
                    component = "nntp",
                    server = %tu.server_name,
                    backoff_secs = tu.retry_after_secs,
                    scope = ?tu.scope,
                    manual_resume_required = tu.manual_resume_required,
                    reason = %tu.reason,
                    "STAT pre-check blocked: all eligible providers in active backoff"
                );
                return StatCheckResult::TemporaryError(NntpError::ConnectionLimit(tu.reason));
            }
            if let Some(af) =
                self.auth_failure_from_disabled_providers(post_date, &empty_excluded, None)
            {
                tracing::warn!(
                    component = "nntp",
                    server = %af.server_name,
                    reason = %af.reason,
                    "STAT pre-check blocked: all eligible providers auth-locked"
                );
                return StatCheckResult::TemporaryError(NntpError::AuthFailed(af.reason));
            }
            return StatCheckResult::NotFound;
        }
        let mut last_limit_err: Option<NntpError> = None;
        let mut last_primary_auth_err: Option<NntpError> = None;
        let mut last_transport_err: Option<NntpError> = None;
        let article_ctx = ArticleProviderContext {
            post_date,
            excluded_servers: Arc::new(empty_excluded),
        };
        let mut missing_groups = HashSet::new();
        for prio_group in groups {
            for provider in prio_group {
                let inventory = provider.server_group();
                if missing_groups.contains(&inventory) {
                    continue;
                }
                let (is_required, send_group) = {
                    let c = provider.config_snapshot();
                    (c.required, c.send_group)
                };
                let _hp = provider.enter_high_priority();
                let permit = provider.acquire_permit().await;
                drop(_hp);
                let Some(permit) = permit else {
                    return StatCheckResult::TemporaryError(NntpError::ConnectionClosed);
                };
                let mut conn = match self.checkout_conn(&provider, &article_ctx).await {
                    Ok(c) => c,
                    Err(e) => {
                        let action = self.classify_stat_provider_error(
                            &provider,
                            post_date,
                            is_required,
                            false,
                            e,
                            &mut last_limit_err,
                            &mut last_primary_auth_err,
                            &mut last_transport_err,
                        );
                        provider.release_permit(permit);
                        match action {
                            StatErrorAction::AbortRequired(rf) => {
                                return StatCheckResult::RequiredFailure(rf);
                            }
                            StatErrorAction::AbortRequiredDeferred(tu) => {
                                return StatCheckResult::RequiredDeferred(tu);
                            }
                            StatErrorAction::AbortTemporary(err) => {
                                return StatCheckResult::TemporaryError(err);
                            }
                            StatErrorAction::Continue => continue,
                        }
                    }
                };
                if let Some(g) = group {
                    if send_group {
                        if let Err(e) = conn.ensure_group(g).await {
                            if !e.is_no_such_group() {
                                let action = self.classify_stat_provider_error(
                                    &provider,
                                    post_date,
                                    is_required,
                                    true,
                                    e,
                                    &mut last_limit_err,
                                    &mut last_primary_auth_err,
                                    &mut last_transport_err,
                                );
                                drop(conn);
                                provider.record_conn_closed();
                                provider.release_permit(permit);
                                match action {
                                    StatErrorAction::AbortRequired(rf) => {
                                        return StatCheckResult::RequiredFailure(rf);
                                    }
                                    StatErrorAction::AbortRequiredDeferred(tu) => {
                                        return StatCheckResult::RequiredDeferred(tu);
                                    }
                                    StatErrorAction::AbortTemporary(err) => {
                                        return StatCheckResult::TemporaryError(err);
                                    }
                                    StatErrorAction::Continue => continue,
                                }
                            }
                        }
                    }
                }
                let res = conn.stat_article(bracketed_id).await;
                match res {
                    Ok(true) => {
                        provider.on_command_success();
                        self.checkin_conn(&provider, conn);
                        provider.release_permit(permit);
                        return StatCheckResult::Found;
                    }
                    Ok(false) => {
                        if inventory != 0 {
                            missing_groups.insert(inventory);
                        }
                        provider.on_command_success();
                        self.checkin_conn(&provider, conn);
                        provider.release_permit(permit);
                    }
                    Err(e) => {
                        let action = self.classify_stat_provider_error(
                            &provider,
                            post_date,
                            is_required,
                            true,
                            e,
                            &mut last_limit_err,
                            &mut last_primary_auth_err,
                            &mut last_transport_err,
                        );
                        drop(conn);
                        provider.record_conn_closed();
                        provider.release_permit(permit);
                        match action {
                            StatErrorAction::AbortRequired(rf) => {
                                return StatCheckResult::RequiredFailure(rf);
                            }
                            StatErrorAction::AbortRequiredDeferred(tu) => {
                                return StatCheckResult::RequiredDeferred(tu);
                            }
                            StatErrorAction::AbortTemporary(err) => {
                                return StatCheckResult::TemporaryError(err);
                            }
                            StatErrorAction::Continue => {}
                        }
                    }
                }
            }
        }
        if let Some(err) = last_limit_err {
            return StatCheckResult::TemporaryError(err);
        }
        // A backup miss cannot confirm absence on an inaccessible top-eligible tier.
        if let Some(err) = last_primary_auth_err {
            return StatCheckResult::TemporaryError(err);
        }
        // Earlier calls may already have backed off or auth-locked the top retention-eligible tier
        // out of `priority_groups(post_date)`. Check relative to `post_date` retention.
        if let Some(priority) =
            self.min_enabled_priority_for_date(post_date, &article_ctx.excluded_servers)
        {
            let include_optional =
                !self.has_non_optional_enabled_for_date(post_date, &article_ctx.excluded_servers);
            if let Some(tu) = self.temporary_unavailable_from_backoff(
                post_date,
                &article_ctx.excluded_servers,
                Some(priority),
                include_optional,
            ) {
                return StatCheckResult::TemporaryError(NntpError::ConnectionLimit(tu.reason));
            }
            if let Some(af) = self.auth_failure_from_disabled_providers(
                post_date,
                &article_ctx.excluded_servers,
                Some(priority),
            ) {
                return StatCheckResult::TemporaryError(NntpError::AuthFailed(af.reason));
            }
        }
        if let Some(err) = last_transport_err {
            return StatCheckResult::TemporaryError(err);
        }
        StatCheckResult::NotFound
    }

    /// Check article availability using `STAT` across priority groups (pre-check).
    pub async fn stat_article(
        &self,
        bracketed_id: &str,
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> NntpResult<bool> {
        match self
            .stat_article_checked(bracketed_id, group, post_date)
            .await
        {
            StatCheckResult::Found => Ok(true),
            StatCheckResult::NotFound => Ok(false),
            StatCheckResult::RequiredFailure(rf) => Err(NntpError::ConnectFailed(format!(
                "Required server '{}' failed: {}",
                rf.server_name, rf.reason
            ))),
            StatCheckResult::RequiredDeferred(tu) => Err(NntpError::ConnectionLimit(tu.reason)),
            StatCheckResult::TemporaryError(e) => Err(e),
        }
    }

    /// Fetch a batch of articles using priority-group failover and per-connection pipelining
    ///.
    ///
    /// - Articles in a batch are first tried on priority group 0 (trying all servers in group 0
    ///   before moving to priority group 1!).
    /// - If a connection drops mid-pipeline, only unconfirmed/incomplete articles are
    ///   retried on a fresh connection up to `max_art_tries`.
    /// - If a `Required` server fails to connect/auth/quota/timeout, stops immediately and reports
    ///   `required_failure` without querying lower-priority fill servers.
    pub async fn fetch_batch(
        &self,
        bracketed_ids: &[String],
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> BatchFetchOutcome {
        let none = HashSet::new();
        self.fetch_batch_excluding(bracketed_ids, group, post_date, &none)
            .await
    }

    /// Fetch a batch of articles across available providers, skipping any server names in
    /// `excluded_servers` (used to fail over corrupt-CRC/bad-yEnc articles to backup providers).
    pub async fn fetch_batch_excluding(
        &self,
        bracketed_ids: &[String],
        group: Option<&str>,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> BatchFetchOutcome {
        let n = bracketed_ids.len();
        if n == 0 {
            return BatchFetchOutcome {
                results: Vec::new(),
                required_failure: None,
                temporary_unavailable: None,
                auth_failure: None,
                provider_warnings: Vec::new(),
                quota_alerts: Vec::new(),
            };
        }

        let (work_tx, work_rx) = mpsc::channel(n);
        for (id, message_id) in bracketed_ids.iter().enumerate() {
            let _ = work_tx.try_send(DynamicWorkItem {
                item: FetchWorkItem {
                    id,
                    message_id: message_id.clone(),
                    expected_bytes: 0,
                },
                group: None,
                excluded_servers: Vec::new(),
            });
        }
        drop(work_tx);

        let (result_tx, mut result_rx) = mpsc::channel(n);
        let options = FetchStreamOptions {
            group: group.map(str::to_owned),
            post_date,
            excluded_servers: excluded_servers.clone(),
            max_connections: 1,
            decode_yenc: false,
            high_priority: true,
            decode_budget: None,
            max_inflight_hint: None,
        };
        let control = StreamControl::new();
        let shared_pool = self.shallow_clone_for_batch();
        struct BatchSyncGuard<'a> {
            origin_bytes: &'a std::sync::atomic::AtomicU64,
            origin_retries: &'a std::sync::atomic::AtomicU64,
            shared_bytes: &'a std::sync::atomic::AtomicU64,
            shared_retries: &'a std::sync::atomic::AtomicU64,
            control: StreamControl,
        }
        impl Drop for BatchSyncGuard<'_> {
            fn drop(&mut self) {
                self.control.request_abort();
                let bytes = self.shared_bytes.swap(0, Ordering::Relaxed);
                if bytes > 0 {
                    self.origin_bytes.fetch_add(bytes, Ordering::Relaxed);
                }
                let retries = self.shared_retries.swap(0, Ordering::Relaxed);
                if retries > 0 {
                    self.origin_retries.fetch_add(retries, Ordering::Relaxed);
                }
            }
        }
        let sync_guard = BatchSyncGuard {
            origin_bytes: &self.total_bytes_downloaded,
            origin_retries: &self.total_retries,
            shared_bytes: &shared_pool.total_bytes_downloaded,
            shared_retries: &shared_pool.total_retries,
            control: control.clone(),
        };

        let summary = shared_pool
            .fetch_dynamic_inner(work_rx, options, result_tx, control, move |w| {
                (w, post_date, None)
            })
            .await;
        drop(sync_guard);

        type SlotResult = Option<NntpResult<(String, Vec<u8>)>>;
        let mut slots: Vec<SlotResult> = (0..n).map(|_| None).collect();
        while let Ok(res) = result_rx.try_recv() {
            if res.id < n {
                slots[res.id] = Some(match res.outcome {
                    Ok(body) => Ok((res.provider_id, body)),
                    Err(NntpError::ProviderDeferred(reason)) => {
                        Err(NntpError::ConnectionLimit(reason))
                    }
                    Err(e) => Err(e),
                });
            }
        }

        let fallback_err = || {
            if let Some(ref rf) = summary.required_failure {
                NntpError::ConnectFailed(rf.reason.clone())
            } else if let Some(ref tu) = summary.temporary_unavailable {
                NntpError::ConnectionLimit(tu.reason.clone())
            } else if let Some(ref af) = summary.auth_failure {
                NntpError::AuthFailed(af.reason.clone())
            } else {
                NntpError::ArticleNotFound
            }
        };

        let results = slots
            .into_iter()
            .map(|slot| slot.unwrap_or_else(|| Err(fallback_err())))
            .collect();

        BatchFetchOutcome {
            results,
            required_failure: summary.required_failure,
            temporary_unavailable: summary.temporary_unavailable,
            auth_failure: summary.auth_failure,
            provider_warnings: summary.provider_warnings,
            quota_alerts: summary.quota_alerts,
        }
    }

    /// Return the total number of configured connections across currently available,
    /// non-excluded providers for the given `post_date`.
    pub fn total_available_connections(
        &self,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> usize {
        self.priority_groups(post_date)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                let c = p.config_snapshot();
                if excluded_servers.contains(&c.name) {
                    None
                } else {
                    Some(c.connections.max(1))
                }
            })
            .sum()
    }
}
