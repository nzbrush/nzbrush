use super::{
    safe_nntp_err, ArticleProviderContext, BatchFetchOutcome, ProviderAuthFailure, ProviderPool,
    ProviderRuntime, ProviderWaitScope, RequiredServerFailure, StatCheckResult,
    TemporaryProviderDecision, TemporaryProviderUnavailable, TRANSIENT_RETRY_BACKOFF,
};
use crate::protocol::{NntpError, NntpResult};
use jiff::Timestamp;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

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
        for prio_group in groups {
            for provider in prio_group {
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
                        drop(permit);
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
                                drop(permit);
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
                        drop(permit);
                        return StatCheckResult::Found;
                    }
                    Ok(false) => {
                        provider.on_command_success();
                        self.checkin_conn(&provider, conn);
                        drop(permit);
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
                        drop(permit);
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
        match self.stat_article_checked(bracketed_id, group, post_date).await {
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
        type SlotResult = Option<NntpResult<(String, Vec<u8>)>>;
        let mut results: Vec<SlotResult> = (0..n).map(|_| None).collect();
        let mut required_failure: Option<RequiredServerFailure> = None;
        let mut temporary_unavailable: Option<TemporaryProviderUnavailable> = None;
        let mut auth_failure: Option<ProviderAuthFailure> = None;
        let mut provider_warnings: Vec<String> = Vec::new();
        let mut saw_healthy_430: Vec<bool> = vec![false; n];
        let mut quota_alerts: Vec<String> = Vec::new();
        let max_tries = self.max_art_tries.load(Ordering::Relaxed).max(1);

        if let Some(rf) = self.required_provider_unavailable(post_date, excluded_servers) {
            tracing::warn!(
                component = "nntp",
                server = %rf.server_name,
                reason = %rf.reason,
                "Batch fetch blocked: required server already unavailable"
            );
            return BatchFetchOutcome {
                results: (0..n)
                    .map(|_| Err(NntpError::ConnectFailed(rf.reason.clone())))
                    .collect(),
                required_failure: Some(rf),
                temporary_unavailable: None,
                auth_failure: None,
                provider_warnings,
                quota_alerts,
            };
        }

        if let Some(tu) = self.required_provider_in_backoff(post_date, excluded_servers) {
            tracing::warn!(
                component = "nntp",
                server = %tu.server_name,
                backoff_secs = tu.retry_after_secs,
                scope = ?tu.scope,
                manual_resume_required = tu.manual_resume_required,
                reason = %tu.reason,
                "Batch fetch deferred: required server in active backoff"
            );
            return BatchFetchOutcome {
                results: (0..n)
                    .map(|_| Err(NntpError::ConnectionLimit(tu.reason.clone())))
                    .collect(),
                required_failure: None,
                temporary_unavailable: Some(tu),
                auth_failure: None,
                provider_warnings,
                quota_alerts,
            };
        }

        let prio_groups: Vec<Vec<Arc<ProviderRuntime>>> = self
            .priority_groups(post_date)
            .into_iter()
            .map(|grp| {
                grp.into_iter()
                    .filter(|p| !excluded_servers.contains(&p.name()))
                    .collect::<Vec<_>>()
            })
            .filter(|grp| !grp.is_empty())
            .collect();
        if prio_groups.is_empty() {
            if let Some(tu) =
                self.temporary_unavailable_from_backoff(post_date, excluded_servers, None, true)
            {
                tracing::warn!(
                    component = "nntp",
                    server = %tu.server_name,
                    backoff_secs = tu.retry_after_secs,
                    scope = ?tu.scope,
                    manual_resume_required = tu.manual_resume_required,
                    reason = %tu.reason,
                    "Batch fetch deferred: all eligible providers in active backoff"
                );
                return BatchFetchOutcome {
                    results: (0..n)
                        .map(|_| Err(NntpError::ConnectionLimit(tu.reason.clone())))
                        .collect(),
                    required_failure: None,
                    temporary_unavailable: Some(tu),
                    auth_failure: None,
                    provider_warnings,
                    quota_alerts,
                };
            }
            if let Some(af) =
                self.auth_failure_from_disabled_providers(post_date, excluded_servers, None)
            {
                tracing::warn!(
                    component = "nntp",
                    server = %af.server_name,
                    reason = %af.reason,
                    "Batch fetch blocked: all eligible providers auth-locked"
                );
                return BatchFetchOutcome {
                    results: (0..n)
                        .map(|_| Err(NntpError::AuthFailed(af.reason.clone())))
                        .collect(),
                    required_failure: None,
                    temporary_unavailable: None,
                    auth_failure: Some(af),
                    provider_warnings,
                    quota_alerts,
                };
            }
            tracing::warn!(
                component = "nntp",
                articles = n,
                "Batch fetch failed: no enabled/available NNTP servers"
            );
            return BatchFetchOutcome {
                results: (0..n)
                    .map(|_| {
                        Err(NntpError::ConnectFailed(
                            "No enabled/available NNTP servers".into(),
                        ))
                    })
                    .collect(),
                required_failure: None,
                temporary_unavailable: None,
                auth_failure: None,
                provider_warnings,
                quota_alerts,
            };
        }

        let first_live_prio = prio_groups[0]
            .iter()
            .map(|p| p.config_snapshot().priority)
            .min()
            .unwrap_or(0);
        let skipped_limit_tu =
            self.temporary_unavailable_from_backoff(post_date, excluded_servers, None, false);
        let skipped_primary_auth = self.auth_failure_from_disabled_providers(
            post_date,
            excluded_servers,
            Some(first_live_prio),
        );
        let mut limit_hit_by_slot: Vec<Option<TemporaryProviderUnavailable>> =
            vec![skipped_limit_tu; n];
        let mut auth_hit_by_slot: Vec<Option<ProviderAuthFailure>> = vec![skipped_primary_auth; n];

        let total_providers: usize = prio_groups.iter().map(|g| g.len()).sum();
        let mut seen_providers = 0usize;
        let article_ctx = ArticleProviderContext {
            post_date,
            excluded_servers: Arc::new(excluded_servers.clone()),
        };

        'group_loop: for (g_idx, prio_group) in prio_groups.into_iter().enumerate() {
            for provider in prio_group {
                seen_providers += 1;
                let has_more_providers = seen_providers < total_providers;
                let pending_indices: Vec<usize> = (0..n)
                    .filter(|&i| !matches!(results[i], Some(Ok(_))))
                    .collect();
                if pending_indices.is_empty() {
                    break 'group_loop;
                }

                let (srv_name, is_required, is_optional, send_group) = {
                    let c = provider.config_snapshot();
                    (c.name.clone(), c.required, c.optional, c.send_group)
                };
                if g_idx > 0 || seen_providers > 1 {
                    tracing::debug!(
                        component = "nntp",
                        server = %srv_name,
                        tier = g_idx,
                        pending_articles = pending_indices.len(),
                        "Batch fetch failing over to backup/next provider"
                    );
                }

                let depth = self.pipeline_depth_for(&provider);
                let mut cursor = 0usize;
                let mut switch_to_next_provider = false;

                while cursor < pending_indices.len() && !switch_to_next_provider {
                    let end = (cursor + depth).min(pending_indices.len());
                    let mut slice_indices: Vec<usize> = pending_indices[cursor..end].to_vec();
                    let mut attempt = 0usize;

                    while !slice_indices.is_empty() && attempt < max_tries {
                        attempt += 1;
                        if attempt > 1 {
                            self.total_retries.fetch_add(1, Ordering::Relaxed);
                        }

                        let _hp = provider.enter_high_priority();
                        let permit = provider.acquire_permit().await;
                        drop(_hp);
                        let permit = match permit.ok_or(()) {
                            Ok(p) => p,
                            Err(_) => break,
                        };

                        let mut conn = match self.checkout_conn(&provider, &article_ctx).await {
                            Ok(c) => c,
                            Err(e) => {
                                drop(permit);
                                if e.is_temporary_provider_backoff() {
                                    let had_earlier_eligible =
                                        slice_indices.iter().any(|&i| saw_healthy_430[i]);
                                    match self.decide_temporary_provider_failure(
                                        &provider,
                                        is_required,
                                        is_optional,
                                        has_more_providers,
                                        had_earlier_eligible,
                                        post_date,
                                        excluded_servers,
                                    ) {
                                        TemporaryProviderDecision::SkipOptional => {
                                            let warn_msg =
                                                self.apply_optional_temporary_skip(&provider, &e);
                                            if !provider_warnings.contains(&warn_msg) {
                                                provider_warnings.push(warn_msg);
                                            }
                                            switch_to_next_provider = true;
                                            break;
                                        }
                                        TemporaryProviderDecision::FailoverCarryingLimit {
                                            scope,
                                        } => {
                                            let success_epoch_at_failure = provider.success_epoch();
                                            let cooldown =
                                                self.apply_connection_limit_backoff(&provider, &e);
                                            let retry_after_secs =
                                                self.pause_secs_for_cooldown(cooldown);
                                            tracing::warn!(
                                                component = "nntp",
                                                server = %srv_name,
                                                backoff_secs = retry_after_secs,
                                                scope = ?scope,
                                                manual_resume_required = false,
                                                reason = %safe_nntp_err(&e),
                                                "Batch provider hit temporary limit; failing over to backup"
                                            );
                                            let fail_tu = TemporaryProviderUnavailable {
                                                server_name: srv_name.clone(),
                                                reason: e.to_string(),
                                                retry_after_secs,
                                                manual_resume_required: false,
                                                scope,
                                                wave_id: 0,
                                                from_active_backoff: false,
                                                success_epoch_at_failure,
                                                single_retry_only: false,
                                            };
                                            for &idx in &pending_indices[cursor..] {
                                                if limit_hit_by_slot[idx].is_none() {
                                                    limit_hit_by_slot[idx] = Some(fail_tu.clone());
                                                }
                                            }
                                            switch_to_next_provider = true;
                                            break;
                                        }
                                        TemporaryProviderDecision::WaitProvider { scope } => {
                                            let success_epoch_at_failure = provider.success_epoch();
                                            let cooldown =
                                                self.apply_connection_limit_backoff(&provider, &e);
                                            if scope == ProviderWaitScope::GlobalQueue
                                                && attempt < max_tries
                                            {
                                                continue;
                                            }
                                            let (secs, manual, wave_id) = self
                                                .next_escalated_pause_for_provider(
                                                    &provider, cooldown, scope,
                                                );
                                            let tu = TemporaryProviderUnavailable {
                                                server_name: srv_name.clone(),
                                                reason: e.to_string(),
                                                retry_after_secs: secs,
                                                manual_resume_required: manual,
                                                scope,
                                                wave_id,
                                                from_active_backoff: false,
                                                success_epoch_at_failure,
                                                single_retry_only: false,
                                            };
                                            for &idx in &pending_indices[cursor..] {
                                                results[idx] = Some(Err(e.clone()));
                                                if limit_hit_by_slot[idx].is_none() {
                                                    limit_hit_by_slot[idx] = Some(tu.clone());
                                                }
                                            }
                                            temporary_unavailable = Some(tu);
                                            break 'group_loop;
                                        }
                                    }
                                }
                                if e.is_transient_reconnectable() && attempt < max_tries {
                                    tracing::debug!(
                                        component = "nntp",
                                        server = %srv_name,
                                        attempt,
                                        max_tries,
                                        reason = %safe_nntp_err(&e),
                                        "Batch connect transient error; reconnecting"
                                    );
                                    tokio::time::sleep(TRANSIENT_RETRY_BACKOFF).await;
                                    continue;
                                }
                                self.record_provider_error(
                                    &provider,
                                    &e,
                                    is_optional,
                                    g_idx,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    tracing::warn!(
                                        component = "nntp",
                                        server = %srv_name,
                                        reason = %safe_nntp_err(&e),
                                        "Required server failed during batch checkout"
                                    );
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: e.to_string(),
                                    });
                                    break 'group_loop;
                                }
                                if matches!(e, NntpError::AuthFailed(_)) {
                                    let warn_msg = format!(
                                        "Provider '{}' authentication failed: {}",
                                        srv_name, e
                                    );
                                    if !provider_warnings.contains(&warn_msg) {
                                        provider_warnings.push(warn_msg);
                                    }
                                    if !is_optional {
                                        let af = ProviderAuthFailure {
                                            server_name: srv_name.clone(),
                                            reason: e.to_string(),
                                        };
                                        for &idx in &pending_indices[cursor..] {
                                            if (g_idx == 0 || !saw_healthy_430[idx])
                                                && auth_hit_by_slot[idx].is_none()
                                            {
                                                auth_hit_by_slot[idx] = Some(af.clone());
                                            }
                                        }
                                    }
                                    switch_to_next_provider = true;
                                    break;
                                }
                                // Move to next server for connection/quota/TLS failures
                                if matches!(
                                    e,
                                    NntpError::QuotaExceeded(_)
                                        | NntpError::Tls(_)
                                        | NntpError::ConnectFailed(_)
                                        | NntpError::Proxy(_)
                                ) {
                                    switch_to_next_provider = true;
                                    break;
                                }
                                continue;
                            }
                        };

                        if send_group {
                            if let Some(g) = group {
                                if let Err(e) = conn.ensure_group(g).await {
                                    if !e.is_no_such_group() {
                                        drop(conn);
                                        provider.record_conn_closed();
                                        drop(permit);
                                        if e.is_temporary_provider_backoff() {
                                            let had_earlier_eligible =
                                                slice_indices.iter().any(|&i| saw_healthy_430[i]);
                                            match self.decide_temporary_provider_failure(
                                                &provider,
                                                is_required,
                                                is_optional,
                                                has_more_providers,
                                                had_earlier_eligible,
                                                post_date,
                                                excluded_servers,
                                            ) {
                                                TemporaryProviderDecision::SkipOptional => {
                                                    let warn_msg = self
                                                        .apply_optional_temporary_skip(
                                                            &provider, &e,
                                                        );
                                                    if !provider_warnings.contains(&warn_msg) {
                                                        provider_warnings.push(warn_msg);
                                                    }
                                                    switch_to_next_provider = true;
                                                    break;
                                                }
                                                TemporaryProviderDecision::FailoverCarryingLimit {
                                                    scope,
                                                } => {
                                                    let success_epoch_at_failure =
                                                        provider.success_epoch();
                                                    let cooldown = self
                                                        .apply_connection_limit_backoff(
                                                            &provider, &e,
                                                        );
                                                    let retry_after_secs =
                                                        self.pause_secs_for_cooldown(cooldown);
                                                    let fail_tu = TemporaryProviderUnavailable {
                                                        server_name: srv_name.clone(),
                                                        reason: e.to_string(),
                                                        retry_after_secs,
                                                        manual_resume_required: false,
                                                        scope,
                                                        wave_id: 0,
                                                        from_active_backoff: false,
                                                        success_epoch_at_failure,
                                                        single_retry_only: false,
                                                    };
                                                    for &idx in &pending_indices[cursor..] {
                                                        if !matches!(results[idx], Some(Ok(_)))
                                                            && limit_hit_by_slot[idx].is_none()
                                                        {
                                                            limit_hit_by_slot[idx] =
                                                                Some(fail_tu.clone());
                                                        }
                                                    }
                                                    switch_to_next_provider = true;
                                                    break;
                                                }
                                                TemporaryProviderDecision::WaitProvider {
                                                    scope,
                                                } => {
                                                    let success_epoch_at_failure =
                                                        provider.success_epoch();
                                                    let cooldown = self
                                                        .apply_connection_limit_backoff(
                                                            &provider, &e,
                                                        );
                                                    if scope == ProviderWaitScope::GlobalQueue
                                                        && attempt < max_tries
                                                    {
                                                        continue;
                                                    }
                                                    let (secs, manual, wave_id) = self
                                                        .next_escalated_pause_for_provider(
                                                            &provider, cooldown, scope,
                                                        );
                                                    let tu = TemporaryProviderUnavailable {
                                                        server_name: srv_name.clone(),
                                                        reason: e.to_string(),
                                                        retry_after_secs: secs,
                                                        manual_resume_required: manual,
                                                        scope,
                                                        wave_id,
                                                        from_active_backoff: false,
                                                        success_epoch_at_failure,
                                                        single_retry_only: false,
                                                    };
                                                    for &idx in &pending_indices[cursor..] {
                                                        if !matches!(results[idx], Some(Ok(_))) {
                                                            results[idx] = Some(Err(e.clone()));
                                                            if limit_hit_by_slot[idx].is_none() {
                                                                limit_hit_by_slot[idx] =
                                                                    Some(tu.clone());
                                                            }
                                                        }
                                                    }
                                                    temporary_unavailable = Some(tu);
                                                    break 'group_loop;
                                                }
                                            }
                                        }
                                        if e.is_transient_reconnectable() && attempt < max_tries {
                                            tokio::time::sleep(TRANSIENT_RETRY_BACKOFF).await;
                                            continue;
                                        }
                                        self.record_provider_error(
                                            &provider,
                                            &e,
                                            is_optional,
                                            g_idx,
                                            &mut quota_alerts,
                                        );
                                        for &idx in &pending_indices[cursor..] {
                                            if !matches!(results[idx], Some(Ok(_)))
                                                && !saw_healthy_430[idx]
                                            {
                                                results[idx] = Some(Err(e.clone()));
                                            }
                                        }
                                        if is_required {
                                            required_failure = Some(RequiredServerFailure {
                                                server_name: srv_name.clone(),
                                                reason: e.to_string(),
                                            });
                                            break 'group_loop;
                                        }
                                        if matches!(e, NntpError::AuthFailed(_)) {
                                            let warn_msg = format!(
                                                "Provider '{}' authentication failed: {}",
                                                srv_name, e
                                            );
                                            if !provider_warnings.contains(&warn_msg) {
                                                provider_warnings.push(warn_msg);
                                            }
                                            if !is_optional {
                                                let af = ProviderAuthFailure {
                                                    server_name: srv_name.clone(),
                                                    reason: e.to_string(),
                                                };
                                                for &idx in &pending_indices[cursor..] {
                                                    if !matches!(results[idx], Some(Ok(_)))
                                                        && (g_idx == 0 || !saw_healthy_430[idx])
                                                        && auth_hit_by_slot[idx].is_none()
                                                    {
                                                        auth_hit_by_slot[idx] = Some(af.clone());
                                                    }
                                                }
                                            }
                                        }
                                        switch_to_next_provider = true;
                                        break;
                                    }
                                }
                            }
                        }

                        let batch_ids: Vec<String> = slice_indices
                            .iter()
                            .map(|&i| bracketed_ids[i].clone())
                            .collect();

                        let (batch_res, healthy) = conn.fetch_bodies_pipelined(&batch_ids).await;
                        if healthy {
                            self.checkin_conn(&provider, conn);
                        } else {
                            provider.record_conn_closed();
                        }
                        drop(permit);

                        let mut next_retry_indices = Vec::new();
                        let mut fatal_server_err: Option<NntpError> = None;
                        let mut saw_protocol_break = false;

                        for (slot_idx, res) in slice_indices.iter().copied().zip(batch_res) {
                            provider.on_article_tried();
                            match res {
                                Ok(body) => {
                                    let blen = body.len() as u64;
                                    provider.on_article_success(blen, Timestamp::now());
                                    self.total_bytes_downloaded
                                        .fetch_add(blen, Ordering::Relaxed);
                                    self.speed_meter.lock().record(blen);
                                    self.limiter.consume(blen).await;
                                    results[slot_idx] = Ok((srv_name.clone(), body)).into();
                                }
                                Err(NntpError::ArticleNotFound) => {
                                    // 430: definite miss on this server, do NOT retry on same server
                                    provider.on_article_not_found();
                                    saw_healthy_430[slot_idx] = true;
                                    tracing::trace!(
                                        component = "nntp",
                                        server = %srv_name,
                                        message_id = %bracketed_ids[slot_idx],
                                        "Article not found (430) in batch"
                                    );
                                    results[slot_idx] = Some(Err(NntpError::ArticleNotFound));
                                }
                                Err(e) => {
                                    tracing::trace!(
                                        component = "nntp",
                                        server = %srv_name,
                                        message_id = %bracketed_ids[slot_idx],
                                        attempt,
                                        max_tries,
                                        reason = %safe_nntp_err(&e),
                                        "Article fetch error in batch"
                                    );
                                    if e.is_temporary_provider_backoff() {
                                        results[slot_idx] = Some(Err(e.clone()));
                                        next_retry_indices.push(slot_idx);
                                        if fatal_server_err.is_none() {
                                            fatal_server_err = Some(e);
                                        }
                                    } else {
                                        if matches!(e, NntpError::Protocol(_)) {
                                            saw_protocol_break = true;
                                        }
                                        provider.on_article_failed();
                                        results[slot_idx] = Some(Err(e.clone()));
                                        if e.is_transient_reconnectable() {
                                            // Transient disconnect, timeout, 503, or transient 502 ->
                                            // drop connection and retry unconfirmed slots on a fresh connection.
                                            next_retry_indices.push(slot_idx);
                                            if fatal_server_err.is_none() {
                                                fatal_server_err = Some(e);
                                            }
                                        } else if matches!(
                                            e,
                                            NntpError::QuotaExceeded(_) | NntpError::AuthFailed(_)
                                        ) {
                                            fatal_server_err = Some(e);
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(ref ferr) = fatal_server_err {
                            if ferr.is_temporary_provider_backoff() {
                                let had_earlier_eligible =
                                    slice_indices.iter().any(|&i| saw_healthy_430[i]);
                                match self.decide_temporary_provider_failure(
                                    &provider,
                                    is_required,
                                    is_optional,
                                    has_more_providers,
                                    had_earlier_eligible,
                                    post_date,
                                    excluded_servers,
                                ) {
                                    TemporaryProviderDecision::SkipOptional => {
                                        let warn_msg =
                                            self.apply_optional_temporary_skip(&provider, ferr);
                                        if !provider_warnings.contains(&warn_msg) {
                                            provider_warnings.push(warn_msg);
                                        }
                                        switch_to_next_provider = true;
                                        break;
                                    }
                                    TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                                        let success_epoch_at_failure = provider.success_epoch();
                                        let cooldown =
                                            self.apply_connection_limit_backoff(&provider, ferr);
                                        let retry_after_secs =
                                            self.pause_secs_for_cooldown(cooldown);
                                        tracing::warn!(
                                            component = "nntp",
                                            server = %srv_name,
                                            backoff_secs = retry_after_secs,
                                            scope = ?scope,
                                            manual_resume_required = false,
                                            reason = %safe_nntp_err(ferr),
                                            "Batch fetch hit temporary limit; failing over to backup"
                                        );
                                        let fail_tu = TemporaryProviderUnavailable {
                                            server_name: srv_name.clone(),
                                            reason: ferr.to_string(),
                                            retry_after_secs,
                                            manual_resume_required: false,
                                            scope,
                                            wave_id: 0,
                                            from_active_backoff: false,
                                            success_epoch_at_failure,
                                            single_retry_only: false,
                                        };
                                        for &idx in &pending_indices[cursor..] {
                                            if !matches!(results[idx], Some(Ok(_)))
                                                && limit_hit_by_slot[idx].is_none()
                                            {
                                                limit_hit_by_slot[idx] = Some(fail_tu.clone());
                                            }
                                        }
                                        switch_to_next_provider = true;
                                        break;
                                    }
                                    TemporaryProviderDecision::WaitProvider { scope } => {
                                        let success_epoch_at_failure = provider.success_epoch();
                                        let cooldown =
                                            self.apply_connection_limit_backoff(&provider, ferr);
                                        if scope == ProviderWaitScope::JobOnly
                                            || attempt >= max_tries
                                        {
                                            let (secs, manual, wave_id) = self
                                                .next_escalated_pause_for_provider(
                                                    &provider, cooldown, scope,
                                                );
                                            let tu = TemporaryProviderUnavailable {
                                                server_name: srv_name.clone(),
                                                reason: ferr.to_string(),
                                                retry_after_secs: secs,
                                                manual_resume_required: manual,
                                                scope,
                                                wave_id,
                                                from_active_backoff: false,
                                                success_epoch_at_failure,
                                                single_retry_only: false,
                                            };
                                            for &idx in &pending_indices[cursor..] {
                                                if !matches!(results[idx], Some(Ok(_)))
                                                    && limit_hit_by_slot[idx].is_none()
                                                {
                                                    limit_hit_by_slot[idx] = Some(tu.clone());
                                                }
                                            }
                                            temporary_unavailable = Some(tu);
                                            break 'group_loop;
                                        }
                                    }
                                }
                            } else if matches!(
                                ferr,
                                NntpError::QuotaExceeded(_) | NntpError::AuthFailed(_)
                            ) {
                                self.record_provider_error(
                                    &provider,
                                    ferr,
                                    is_optional,
                                    g_idx,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    tracing::warn!(
                                        component = "nntp",
                                        server = %srv_name,
                                        reason = %safe_nntp_err(ferr),
                                        "Required server failed during batch fetch"
                                    );
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: ferr.to_string(),
                                    });
                                    break 'group_loop;
                                }
                                if matches!(ferr, NntpError::AuthFailed(_)) {
                                    let warn_msg = format!(
                                        "Provider '{}' authentication failed: {}",
                                        srv_name, ferr
                                    );
                                    if !provider_warnings.contains(&warn_msg) {
                                        provider_warnings.push(warn_msg);
                                    }
                                    if !is_optional {
                                        let af = ProviderAuthFailure {
                                            server_name: srv_name.clone(),
                                            reason: ferr.to_string(),
                                        };
                                        for &idx in &pending_indices[cursor..] {
                                            if !matches!(results[idx], Some(Ok(_)))
                                                && (g_idx == 0 || !saw_healthy_430[idx])
                                                && auth_hit_by_slot[idx].is_none()
                                            {
                                                auth_hit_by_slot[idx] = Some(af.clone());
                                            }
                                        }
                                    }
                                }
                                switch_to_next_provider = true;
                                break;
                            } else if attempt >= max_tries {
                                // If all retry attempts exhausted on a Required server for transient failure
                                self.record_provider_error(
                                    &provider,
                                    ferr,
                                    is_optional,
                                    g_idx,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    tracing::warn!(
                                        component = "nntp",
                                        server = %srv_name,
                                        attempt,
                                        max_tries,
                                        reason = %safe_nntp_err(ferr),
                                        "Required server exhausted retries during batch fetch"
                                    );
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: ferr.to_string(),
                                    });
                                    break 'group_loop;
                                }
                            } else if !next_retry_indices.is_empty() {
                                tracing::debug!(
                                    component = "nntp",
                                    server = %srv_name,
                                    attempt,
                                    max_tries,
                                    retry_articles = next_retry_indices.len(),
                                    reason = %safe_nntp_err(ferr),
                                    "Batch connection dropped; reconnecting for retry"
                                );
                                if matches!(ferr, NntpError::ServiceUnavailable(_)) {
                                    tokio::time::sleep(TRANSIENT_RETRY_BACKOFF).await;
                                }
                            }
                        }

                        // Innocent unread trailing items behind a mid-pipeline `Protocol` break
                        // were aborted before receiving a reply; do not burn their retry budget.
                        if saw_protocol_break
                            && !next_retry_indices.is_empty()
                            && next_retry_indices.len() < slice_indices.len()
                        {
                            attempt = attempt.saturating_sub(1);
                        }
                        slice_indices = next_retry_indices;
                    }

                    cursor = end;
                }
            }
        }

        let mut final_results = Vec::with_capacity(n);
        for (idx, opt) in results.into_iter().enumerate() {
            match opt {
                Some(Ok(v)) => final_results.push(Ok(v)),
                other => {
                    if let Some(tu) = limit_hit_by_slot[idx].take() {
                        let tu = self.escalate_carried_limit_unavailable(tu);
                        if temporary_unavailable.is_none() {
                            temporary_unavailable = Some(tu.clone());
                        }
                        final_results.push(Err(NntpError::ConnectionLimit(tu.reason)));
                    } else if let Some(af) = auth_hit_by_slot[idx].take() {
                        if auth_failure.is_none() {
                            auth_failure = Some(af.clone());
                        }
                        final_results.push(Err(NntpError::AuthFailed(af.reason)));
                    } else if saw_healthy_430[idx] {
                        final_results.push(Err(NntpError::ArticleNotFound));
                    } else {
                        final_results.push(other.unwrap_or(Err(NntpError::ArticleNotFound)));
                    }
                }
            }
        }

        BatchFetchOutcome {
            results: final_results,
            required_failure,
            temporary_unavailable,
            auth_failure,
            provider_warnings,
            quota_alerts,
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
