use super::{
    safe_nntp_err, ArticleProviderContext, FetchStreamOptions, FetchStreamSummary, FetchWorkItem,
    FetchWorkResult, ProviderAuthFailure, ProviderPool, ProviderRuntime, ProviderWaitScope,
    RequiredServerFailure, TemporaryProviderDecision, TemporaryProviderUnavailable,
    TRANSIENT_RETRY_BACKOFF,
};
use crate::client::NntpConnection;
use crate::protocol::NntpError;
use jiff::Timestamp;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};

impl ProviderPool {
    /// Fetch a stream of articles using true per-connection sliding-window pipelining across
    /// priority-grouped providers.
    ///
    /// - Spawns up to each provider's configured `connections` workers concurrently within each
    ///   priority group so every connection stays continuously saturated up to its `pipeline_depth`.
    /// - Immediately emits each completed `FetchWorkResult` on `result_tx` as soon as its `222`
    ///   body finishes, then immediately tops up that connection's in-flight pipeline before
    ///   reading the next reply.
    /// - On transient errors (`503`, transient `502`, `ConnectionClosed`, `Timeout`), drops the
    ///   broken connection, re-queues the failed article and all unconfirmed in-flight articles
    ///   from that connection up to `max_art_tries` on a fresh connection, and fails over to
    ///   remaining providers in the same or lower priority groups if retries are exhausted (or on `430`).
    /// - Checks `cancel` before sending any new `BODY` command; when `cancel` becomes `true`,
    ///   stops issuing new commands immediately and returns unfetched items in
    ///   [`FetchStreamSummary::cancelled_items`].
    pub async fn fetch_stream(
        self: &Arc<Self>,
        items: Vec<FetchWorkItem>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        cancel: Arc<AtomicBool>,
    ) -> FetchStreamSummary {
        let mut summary = FetchStreamSummary::default();
        if items.is_empty() {
            return summary;
        }
        if cancel.load(Ordering::Acquire) {
            summary.cancelled_items = items;
            return summary;
        }

        let prio_groups: Vec<Vec<Arc<ProviderRuntime>>> = self
            .priority_groups(options.post_date)
            .into_iter()
            .map(|grp| {
                grp.into_iter()
                    .filter(|p| !options.excluded_servers.contains(&p.name()))
                    .collect::<Vec<_>>()
            })
            .filter(|grp| !grp.is_empty())
            .collect();

        if prio_groups.is_empty() {
            if let Some(tu) = self.temporary_unavailable_from_backoff(
                options.post_date,
                &options.excluded_servers,
                None,
                true,
            ) {
                tracing::warn!(
                    component = "nntp",
                    server = %tu.server_name,
                    backoff_secs = tu.retry_after_secs,
                    scope = ?tu.scope,
                    manual_resume_required = tu.manual_resume_required,
                    reason = %tu.reason,
                    "Stream fetch deferred: all eligible providers in active backoff"
                );
                summary.temporary_unavailable = Some(tu);
                summary.cancelled_items = items;
                return summary;
            }
            if let Some(af) = self.auth_failure_from_disabled_providers(
                options.post_date,
                &options.excluded_servers,
                None,
            ) {
                tracing::warn!(
                    component = "nntp",
                    server = %af.server_name,
                    reason = %af.reason,
                    "Stream fetch blocked: all eligible providers auth-locked"
                );
                summary.auth_failure = Some(af.clone());
                let err = NntpError::AuthFailed(af.reason);
                for item in items {
                    let _ = result_tx
                        .send(FetchWorkResult {
                            id: item.id,
                            message_id: item.message_id,
                            provider_id: af.server_name.clone(),
                            outcome: Err(err.clone()),
                            decoded: None,
                            wire_bytes: 0,
                            tried_providers: Vec::new(),
                        })
                        .await;
                }
                return summary;
            }
            tracing::warn!(
                component = "nntp",
                articles = items.len(),
                "Stream fetch failed: no enabled/available NNTP servers"
            );
            let err = NntpError::ConnectFailed("No enabled/available NNTP servers".into());
            for item in items {
                let _ = result_tx
                    .send(FetchWorkResult {
                        id: item.id,
                        message_id: item.message_id,
                        provider_id: String::new(),
                        outcome: Err(err.clone()),
                        decoded: None,
                        wire_bytes: 0,
                        tried_providers: Vec::new(),
                    })
                    .await;
            }
            return summary;
        }

        let first_live_prio = prio_groups[0]
            .iter()
            .map(|p| p.config_snapshot().priority)
            .min()
            .unwrap_or(0);
        let skipped_limit_tu = self.temporary_unavailable_from_backoff(
            options.post_date,
            &options.excluded_servers,
            None,
            false,
        );
        let skipped_primary_auth = self.auth_failure_from_disabled_providers(
            options.post_date,
            &options.excluded_servers,
            Some(first_live_prio),
        );

        let max_tries = self.max_art_tries.load(Ordering::Relaxed).max(1);
        let internal_stop = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        // Single lightweight watcher converts external `AtomicBool` cancellation into a `Notify`
        // wakeup for any connection currently blocked on a slow or held socket.
        let watcher_cancel = cancel.clone();
        let watcher_internal = internal_stop.clone();
        let watcher_notify = stop_notify.clone();
        let watcher = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if is_stopped(&watcher_cancel, &watcher_internal) {
                    watcher_notify.notify_waiters();
                    break;
                }
            }
        });

        // Track remaining items across priority groups along with their last observed error
        // and whether an earlier provider hit a temporary connection/IP limit.
        struct PendingStreamItem {
            item: FetchWorkItem,
            last_error: Option<(String, NntpError)>,
            connection_limit_hit: Option<TemporaryProviderUnavailable>,
            primary_auth_hit: Option<ProviderAuthFailure>,
            saw_healthy_430: bool,
        }
        let mut remaining: Vec<PendingStreamItem> = items
            .into_iter()
            .map(|item| PendingStreamItem {
                item,
                last_error: None,
                connection_limit_hit: skipped_limit_tu.clone(),
                primary_auth_hit: skipped_primary_auth.clone(),
                saw_healthy_430: false,
            })
            .collect();

        let num_groups = prio_groups.len();
        let article_ctx = ArticleProviderContext {
            post_date: options.post_date,
            excluded_servers: Arc::new(options.excluded_servers.clone()),
        };
        for (g_idx, prio_group) in prio_groups.into_iter().enumerate() {
            let has_next_group = g_idx + 1 < num_groups;
            if remaining.is_empty() || is_stopped(&cancel, &internal_stop) {
                break;
            }
            if g_idx > 0 {
                let tier_servers: Vec<String> = prio_group.iter().map(|p| p.name()).collect();
                tracing::debug!(
                    component = "nntp",
                    tier = g_idx,
                    servers = %tier_servers.join(","),
                    articles = remaining.len(),
                    "Stream failing over remaining articles to backup priority tier"
                );
            }

            let num_providers = prio_group.len();
            let queue: VecDeque<QueuedItem> = remaining
                .drain(..)
                .map(|p| QueuedItem {
                    item: p.item,
                    attempts_by_provider: vec![0; num_providers],
                    done_providers: vec![false; num_providers],
                    last_error: p.last_error,
                    connection_limit_hit: p.connection_limit_hit,
                    primary_auth_hit: p.primary_auth_hit,
                    saw_healthy_430: p.saw_healthy_430,
                })
                .collect();

            let work_count = queue.len();
            let caps: Vec<usize> = prio_group
                .iter()
                .map(|p| {
                    let base = p.config_snapshot().connections.max(1);
                    if work_count > 0 {
                        base.min(work_count).max(1)
                    } else {
                        base
                    }
                })
                .collect();
            let conns_per_provider =
                super::dynamic_stream::allocate_group_workers(&caps, options.max_connections);
            let shared = Arc::new(Mutex::new(GroupQueueState {
                queue,
                in_flight_total: 0,
                alive_providers: conns_per_provider.iter().map(|&c| c > 0).collect(),
                live_workers_by_provider: conns_per_provider.clone(),
                fallthrough: Vec::new(),
                cancelled_out: Vec::new(),
                required_failure: None,
                temporary_unavailable: None,
                group_limit_hit: None,
                auth_failure: None,
                provider_warnings: Vec::new(),
                quota_alerts: Vec::new(),
            }));
            let work_notify = Arc::new(Notify::new());

            let mut handles = Vec::new();
            for (p_idx, provider) in prio_group.into_iter().enumerate() {
                let conns = conns_per_provider[p_idx];

                for _ in 0..conns {
                    let pool = Arc::clone(self);
                    let provider = Arc::clone(&provider);
                    let shared = Arc::clone(&shared);
                    let work_notify = Arc::clone(&work_notify);
                    let result_tx = result_tx.clone();
                    let cancel = Arc::clone(&cancel);
                    let internal_stop = Arc::clone(&internal_stop);
                    let stop_notify = Arc::clone(&stop_notify);
                    let group = options.group.clone();
                    let article_ctx = article_ctx.clone();
                    handles.push(tokio::spawn(async move {
                        pool.run_stream_worker(
                            provider,
                            g_idx,
                            p_idx,
                            has_next_group,
                            max_tries,
                            group,
                            article_ctx,
                            shared,
                            work_notify,
                            result_tx,
                            cancel,
                            internal_stop,
                            stop_notify,
                        )
                        .await;
                    }));
                }
            }

            for h in handles {
                let _ = h.await;
            }

            let mut st = shared.lock();
            for qa in st.quota_alerts.drain(..) {
                if !summary.quota_alerts.contains(&qa) {
                    summary.quota_alerts.push(qa);
                }
            }
            for w in st.provider_warnings.drain(..) {
                if !summary.provider_warnings.contains(&w) {
                    summary.provider_warnings.push(w);
                }
            }
            if let Some(rf) = st.required_failure.take() {
                summary.required_failure = Some(rf);
                internal_stop.store(true, Ordering::Release);
            }
            if let Some(tu) = st.temporary_unavailable.take() {
                if summary.temporary_unavailable.is_none() {
                    summary.temporary_unavailable = Some(tu);
                }
                internal_stop.store(true, Ordering::Release);
            }
            if let Some(af) = st.auth_failure.take() {
                if summary.auth_failure.is_none() {
                    summary.auth_failure = Some(af);
                }
                internal_stop.store(true, Ordering::Release);
            }

            if is_stopped(&cancel, &internal_stop) {
                summary.cancelled_items.append(&mut st.cancelled_out);
                summary
                    .cancelled_items
                    .extend(st.queue.drain(..).map(|q| q.item));
                summary
                    .cancelled_items
                    .extend(st.fallthrough.drain(..).map(|q| q.item));
                break;
            }

            // All workers for this priority tier have exited; mark every provider dead and sweep
            // any straggler items left in `st.queue` into `st.fallthrough` so none are silently
            // dropped before failing over to backup priority tiers.
            st.alive_providers.fill(false);
            let group_limit = st
                .group_limit_hit
                .clone()
                .or_else(|| st.temporary_unavailable.clone());
            st.sweep_orphaned_items_with_limit(group_limit.as_ref(), None);

            remaining = st
                .fallthrough
                .drain(..)
                .map(|q| PendingStreamItem {
                    item: q.item,
                    last_error: q.last_error,
                    connection_limit_hit: q.connection_limit_hit,
                    primary_auth_hit: q.primary_auth_hit,
                    saw_healthy_430: q.saw_healthy_430,
                })
                .collect();
        }

        watcher.abort();

        if is_stopped(&cancel, &internal_stop) {
            summary
                .cancelled_items
                .extend(remaining.into_iter().map(|p| p.item));
            return summary;
        }

        // If any remaining item was skipped by an earlier provider due to temporary connection/IP
        // limits, keep all remaining items retryable rather than falsely reporting 430 missing.
        if let Some(tu) = remaining
            .iter()
            .find_map(|p| p.connection_limit_hit.clone())
        {
            summary.temporary_unavailable = Some(self.escalate_carried_limit_unavailable(tu));
            summary
                .cancelled_items
                .extend(remaining.into_iter().map(|p| p.item));
            return summary;
        }

        if let Some(af) = remaining.iter().find_map(|p| p.primary_auth_hit.clone()) {
            summary.auth_failure = Some(af);
        }

        // Any items that failed across every available priority group emit their final error.
        for pending in remaining {
            let (provider_id, err) = if let Some(af) = pending.primary_auth_hit {
                (af.server_name, NntpError::AuthFailed(af.reason))
            } else if pending.saw_healthy_430 {
                let last_430_srv = pending
                    .last_error
                    .and_then(|(s, e)| matches!(e, NntpError::ArticleNotFound).then_some(s))
                    .unwrap_or_default();
                (last_430_srv, NntpError::ArticleNotFound)
            } else {
                pending
                    .last_error
                    .unwrap_or_else(|| (String::new(), NntpError::ArticleNotFound))
            };
            let tried_providers = if provider_id.is_empty() {
                Vec::new()
            } else {
                vec![provider_id.clone()]
            };
            let _ = result_tx
                .send(FetchWorkResult {
                    id: pending.item.id,
                    message_id: pending.item.message_id,
                    provider_id,
                    outcome: Err(err),
                    decoded: None,
                    wire_bytes: 0,
                    tried_providers,
                })
                .await;
        }

        summary
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_stream_worker(
        &self,
        provider: Arc<ProviderRuntime>,
        g_idx: usize,
        p_idx: usize,
        has_next_group: bool,
        max_tries: usize,
        group: Option<String>,
        article_ctx: ArticleProviderContext,
        shared: Arc<Mutex<GroupQueueState>>,
        work_notify: Arc<Notify>,
        result_tx: mpsc::Sender<FetchWorkResult>,
        cancel: Arc<AtomicBool>,
        internal_stop: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
    ) {
        struct StreamLiveWorkerGuard<'a> {
            shared: &'a Mutex<GroupQueueState>,
            work_notify: &'a Notify,
            p_idx: usize,
            active: bool,
        }
        impl Drop for StreamLiveWorkerGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let should_notify = {
                        let mut st = self.shared.lock();
                        st.live_workers_by_provider[self.p_idx] =
                            st.live_workers_by_provider[self.p_idx].saturating_sub(1);
                        let provider_exhausted = st.live_workers_by_provider[self.p_idx] == 0;
                        if provider_exhausted {
                            st.alive_providers[self.p_idx] = false;
                        }
                        provider_exhausted || st.in_flight_total == 0
                    };
                    if should_notify {
                        self.work_notify.notify_waiters();
                    }
                }
            }
        }
        let mut live_guard = StreamLiveWorkerGuard {
            shared: &shared,
            work_notify: &work_notify,
            p_idx,
            active: true,
        };

        let permit = tokio::select! {
            biased;
            _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => return,
            p = provider.acquire_permit() => match p {
                Some(permit) => permit,
                None => return,
            }
        };

        let (srv_name, is_required, is_optional, send_group) = {
            let c = provider.config_snapshot();
            (c.name.clone(), c.required, c.optional, c.send_group)
        };
        let initial_depth = self.pipeline_depth_for(&provider).max(1);

        let mut conn: Option<NntpConnection> = None;
        let mut local_in_flight: VecDeque<QueuedItem> = VecDeque::with_capacity(initial_depth);
        let mut sent_times: VecDeque<std::time::Instant> = VecDeque::with_capacity(initial_depth);
        let mut to_send: Vec<QueuedItem> = Vec::with_capacity(initial_depth);

        loop {
            if is_stopped(&cancel, &internal_stop) {
                break;
            }
            let depth = self.pipeline_depth_for(&provider).max(1);

            // Step 1: Fill the sliding window up to `depth`.
            while local_in_flight.len() + to_send.len() < depth {
                if is_stopped(&cancel, &internal_stop) {
                    break;
                }
                if local_in_flight.is_empty() && to_send.is_empty() {
                    match pop_or_wait_work(
                        &shared,
                        p_idx,
                        &work_notify,
                        &cancel,
                        &internal_stop,
                        &stop_notify,
                    )
                    .await
                    {
                        Some(mut q) => {
                            q.attempts_by_provider[p_idx] += 1;
                            if q.attempts_by_provider[p_idx] > 1 {
                                self.total_retries.fetch_add(1, Ordering::Relaxed);
                                tracing::trace!(
                                    component = "nntp",
                                    server = %srv_name,
                                    message_id = %q.item.message_id,
                                    attempt = q.attempts_by_provider[p_idx],
                                    max_tries,
                                    "Retrying article in stream"
                                );
                            }
                            to_send.push(q);
                        }
                        None => break,
                    }
                } else {
                    match try_pop_work(&shared, p_idx) {
                        Some(mut q) => {
                            q.attempts_by_provider[p_idx] += 1;
                            if q.attempts_by_provider[p_idx] > 1 {
                                self.total_retries.fetch_add(1, Ordering::Relaxed);
                                tracing::trace!(
                                    component = "nntp",
                                    server = %srv_name,
                                    message_id = %q.item.message_id,
                                    attempt = q.attempts_by_provider[p_idx],
                                    max_tries,
                                    "Retrying article in stream"
                                );
                            }
                            to_send.push(q);
                        }
                        None => break,
                    }
                }
            }

            if local_in_flight.is_empty() && to_send.is_empty() {
                break;
            }

            // Step 2: Connect lazily if needed and flush all newly queued commands in one write.
            if !to_send.is_empty() {
                if is_stopped(&cancel, &internal_stop) {
                    break;
                }
                if conn.is_none() {
                    let connect_res = tokio::select! {
                        biased;
                        _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => None,
                        res = self.checkout_conn(&provider, &article_ctx) => Some(res),
                    };
                    match connect_res {
                        None => break,
                        Some(Ok(mut c)) => {
                            let mut group_err = None;
                            if send_group {
                                if let Some(ref g) = group {
                                    if let Err(e) = c.ensure_group(g).await {
                                        if !e.is_no_such_group() {
                                            group_err = Some(e);
                                        }
                                    }
                                }
                            }
                            if let Some(e) = group_err {
                                sent_times.clear();
                                provider.record_conn_closed();
                                provider.record_pipeline_backoff();
                                let need_backoff = e.is_transient_reconnectable();
                                let should_exit = self.handle_stream_conn_error(
                                    &shared,
                                    &provider,
                                    &article_ctx,
                                    g_idx,
                                    p_idx,
                                    has_next_group,
                                    &srv_name,
                                    is_required,
                                    is_optional,
                                    max_tries,
                                    false,
                                    e,
                                    None,
                                    &mut local_in_flight,
                                    &mut to_send,
                                    &work_notify,
                                    &internal_stop,
                                    &stop_notify,
                                );
                                if should_exit {
                                    break;
                                }
                                if need_backoff {
                                    tokio::select! {
                                        _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                                        _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                    }
                                }
                                continue;
                            }
                            conn = Some(c);
                        }
                        Some(Err(e)) => {
                            sent_times.clear();
                            if !e.is_no_such_group() {
                                provider.record_pipeline_backoff();
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            let was_limit = e.is_connection_limit();
                            let should_exit = self.handle_stream_conn_error(
                                &shared,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
                                has_next_group,
                                &srv_name,
                                is_required,
                                is_optional,
                                max_tries,
                                true,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &work_notify,
                                &internal_stop,
                                &stop_notify,
                            );
                            if should_exit {
                                if was_limit {
                                    live_guard.active = false;
                                }
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }

                if let Some(ref mut c) = conn {
                    c.clear_queued_commands();
                    for q in &to_send {
                        c.queue_body_command(&q.item.message_id);
                    }
                    let flush_res = tokio::select! {
                        biased;
                        _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => None,
                        res = c.flush_commands() => Some(res),
                    };
                    match flush_res {
                        None => {
                            conn = None;
                            sent_times.clear();
                            provider.record_conn_closed();
                            break;
                        }
                        Some(Ok(())) => {
                            let flushed_at = std::time::Instant::now();
                            for _ in 0..to_send.len() {
                                sent_times.push_back(flushed_at);
                            }
                            local_in_flight.extend(to_send.drain(..));
                        }
                        Some(Err(e)) => {
                            conn = None;
                            sent_times.clear();
                            provider.record_conn_closed();
                            provider.record_pipeline_backoff();
                            let need_backoff = e.is_transient_reconnectable();
                            let should_exit = self.handle_stream_conn_error(
                                &shared,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
                                has_next_group,
                                &srv_name,
                                is_required,
                                is_optional,
                                max_tries,
                                false,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &work_notify,
                                &internal_stop,
                                &stop_notify,
                            );
                            if should_exit {
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }
            }

            if local_in_flight.is_empty() {
                continue;
            }

            // Step 3: Read ONE reply from the head of the in-flight pipeline, emit immediately,
            // then loop right back to Step 1 to top up the sliding window!
            let expected_bytes = local_in_flight.front().unwrap().item.expected_bytes;
            let c = conn
                .as_mut()
                .expect("connection must be active while commands are in flight");
            let read_res = tokio::select! {
                biased;
                _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => None,
                res = c.read_body_response(expected_bytes) => Some(res),
            };

            let Some((outcome, wire_bytes, healthy)) = read_res else {
                // Interrupted mid-read by cancellation: drop connection so stream cannot desync.
                conn = None;
                provider.record_conn_closed();
                break;
            };

            let mut current = local_in_flight.pop_front().unwrap();
            let cmd_elapsed = sent_times
                .pop_front()
                .map(|t| t.elapsed())
                .unwrap_or_default();
            provider.on_article_tried();

            match outcome {
                Ok(body) => {
                    let blen = body.len() as u64;
                    provider.on_article_success(blen, Timestamp::now());
                    self.total_bytes_downloaded
                        .fetch_add(blen, Ordering::Relaxed);
                    self.speed_meter.lock().record(blen);
                    self.limiter.consume(blen).await;

                    let queue_has_backlog = {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if st.in_flight_total == 0 {
                            work_notify.notify_waiters();
                        }
                        !self.is_downstream_backpressured()
                            && st.queue.iter().any(|q| !q.done_providers[p_idx])
                    };
                    provider.record_pipeline_batch_success(
                        1,
                        wire_bytes.max(blen),
                        cmd_elapsed,
                        queue_has_backlog,
                    );

                    let work_res = FetchWorkResult {
                        id: current.item.id,
                        message_id: current.item.message_id,
                        provider_id: srv_name.clone(),
                        outcome: Ok(body),
                        decoded: None,
                        wire_bytes,
                        tried_providers: vec![srv_name.clone()],
                    };
                    match result_tx.try_send(work_res) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(work_res)) => {
                            let sent = tokio::select! {
                                biased;
                                _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => false,
                                r = result_tx.send(work_res) => r.is_ok(),
                            };
                            if !sent {
                                internal_stop.store(true, Ordering::Release);
                                stop_notify.notify_waiters();
                                break;
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            internal_stop.store(true, Ordering::Release);
                            stop_notify.notify_waiters();
                            break;
                        }
                    }
                }
                Err(NntpError::ArticleNotFound) => {
                    provider.on_article_not_found();
                    tracing::trace!(
                        component = "nntp",
                        server = %srv_name,
                        message_id = %current.item.message_id,
                        "Article not found (430)"
                    );
                    let mut st = shared.lock();
                    current.done_providers[p_idx] = true;
                    current.saw_healthy_430 = true;
                    current.last_error = Some((srv_name.clone(), NntpError::ArticleNotFound));
                    st.in_flight_total = st.in_flight_total.saturating_sub(1);
                    st.route_after_provider_done(current);
                    work_notify.notify_waiters();
                }
                Err(e) if healthy => {
                    // Non-fatal protocol error (e.g., 451): keep connection alive, do not retry on this provider.
                    provider.on_article_failed();
                    provider.record_pipeline_backoff();
                    tracing::trace!(
                        component = "nntp",
                        server = %srv_name,
                        message_id = %current.item.message_id,
                        reason = %safe_nntp_err(&e),
                        "Non-fatal article error"
                    );
                    let mut st = shared.lock();
                    current.done_providers[p_idx] = true;
                    current.last_error = Some((srv_name.clone(), e));
                    st.in_flight_total = st.in_flight_total.saturating_sub(1);
                    st.route_after_provider_done(current);
                    work_notify.notify_waiters();
                }
                Err(e) => {
                    // Connection-breaking error (`503`, transient `502`, `ConnectionLimit`,
                    // `ConnectionClosed`, `Timeout`, `QuotaExceeded`, `AuthFailed`): drop connection!
                    conn = None;
                    sent_times.clear();
                    provider.record_conn_closed();
                    provider.record_pipeline_backoff();
                    if !e.is_temporary_provider_backoff() {
                        provider.on_article_failed();
                    }
                    let need_backoff = matches!(e, NntpError::ServiceUnavailable(_));
                    let should_exit = self.handle_stream_conn_error(
                        &shared,
                        &provider,
                        &article_ctx,
                        g_idx,
                        p_idx,
                        has_next_group,
                        &srv_name,
                        is_required,
                        is_optional,
                        max_tries,
                        false,
                        e,
                        Some(current),
                        &mut local_in_flight,
                        &mut to_send,
                        &work_notify,
                        &internal_stop,
                        &stop_notify,
                    );
                    if should_exit {
                        break;
                    }
                    if need_backoff {
                        tokio::select! {
                            _ = wait_stopped(&cancel, &internal_stop, &stop_notify) => break,
                            _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                        }
                    }
                }
            }
        }

        // Worker cleanup: return unconfirmed items as cancelled and preserve healthy idle connections.
        if !local_in_flight.is_empty() || !to_send.is_empty() {
            let mut st = shared.lock();
            let count = local_in_flight.len() + to_send.len();
            st.in_flight_total = st.in_flight_total.saturating_sub(count);
            for q in local_in_flight.drain(..) {
                st.cancelled_out.push(q.item);
            }
            for q in to_send.drain(..) {
                st.cancelled_out.push(q.item);
            }
            work_notify.notify_waiters();
            if conn.is_some() {
                // Commands were still in flight on this connection; do not reuse.
                conn = None;
                provider.record_conn_closed();
            }
        }

        if let Some(c) = conn {
            self.checkin_conn(&provider, c);
        }
        drop(permit);
    }

    /// Handle a connection-level error in `run_stream_worker`.
    /// Returns `true` if this worker should exit permanently (fatal provider error or required failure).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_stream_conn_error(
        &self,
        shared: &Mutex<GroupQueueState>,
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
        g_idx: usize,
        p_idx: usize,
        has_next_group: bool,
        srv_name: &str,
        is_required: bool,
        is_optional: bool,
        max_tries: usize,
        is_connect_phase: bool,
        err: NntpError,
        failing_head: Option<QueuedItem>,
        local_in_flight: &mut VecDeque<QueuedItem>,
        to_send: &mut Vec<QueuedItem>,
        work_notify: &Notify,
        internal_stop: &AtomicBool,
        stop_notify: &Notify,
    ) -> bool {
        let had_failing_head = failing_head.is_some();
        let mut head = failing_head;
        if head.is_none() {
            head = local_in_flight.pop_front();
        }
        if head.is_none() && !to_send.is_empty() {
            head = Some(to_send.remove(0));
        }

        let mut collateral: Vec<QueuedItem> =
            Vec::with_capacity(local_in_flight.len() + to_send.len());
        collateral.extend(local_in_flight.drain(..));
        collateral.append(to_send);

        let total_accounted = usize::from(head.is_some()) + collateral.len();
        let mut st = shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(total_accounted);

        if err.is_temporary_provider_backoff() {
            // If this provider is already dead during connect/auth phase on a ConnectionLimit,
            // exit cleanly without falling through into FailoverCarryingLimit (which would trigger
            // a spurious backoff and connection_limit_hit). Decrement `live_workers_by_provider`
            // because the caller clears `live_guard.active` for `was_limit && should_exit`.
            if err.is_connection_limit() && is_connect_phase && !st.alive_providers[p_idx] {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                for mut item in collateral.into_iter().rev() {
                    item.attempts_by_provider[p_idx] =
                        item.attempts_by_provider[p_idx].saturating_sub(1);
                    st.requeue_or_fallthrough(item);
                }
                if let Some(mut h) = head {
                    h.attempts_by_provider[p_idx] = h.attempts_by_provider[p_idx].saturating_sub(1);
                    st.requeue_or_fallthrough(h);
                }
                work_notify.notify_waiters();
                return true;
            }

            if err.is_connection_limit()
                && is_connect_phase
                && st.alive_providers[p_idx]
                && st.live_workers_by_provider[p_idx] > 1
                && provider.has_active_or_connecting()
            {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                tracing::debug!(
                    component = "nntp",
                    server = %srv_name,
                    live_workers = st.live_workers_by_provider[p_idx],
                    reason = %safe_nntp_err(&err),
                    "Dropping excess stream worker after connection limit"
                );
                for mut item in collateral.into_iter().rev() {
                    item.attempts_by_provider[p_idx] =
                        item.attempts_by_provider[p_idx].saturating_sub(1);
                    st.requeue_or_fallthrough(item);
                }
                if let Some(mut h) = head {
                    h.attempts_by_provider[p_idx] = h.attempts_by_provider[p_idx].saturating_sub(1);
                    st.requeue_or_fallthrough(h);
                }
                work_notify.notify_waiters();
                return true;
            }

            let has_failover =
                !is_required && (st.has_other_alive_provider(p_idx) || has_next_group);
            let had_earlier_eligible = head.as_ref().is_some_and(|h| h.saw_healthy_430);
            match self.decide_temporary_provider_failure(
                provider,
                is_required,
                is_optional,
                has_failover,
                had_earlier_eligible,
                article_ctx.post_date,
                &article_ctx.excluded_servers,
            ) {
                TemporaryProviderDecision::SkipOptional => {
                    let warn_msg = self.apply_optional_temporary_skip(provider, &err);
                    if !st.provider_warnings.contains(&warn_msg) {
                        st.provider_warnings.push(warn_msg);
                    }
                    st.alive_providers[p_idx] = false;
                    let apply_skip = |mut item: QueuedItem| -> QueuedItem {
                        item.done_providers[p_idx] = true;
                        item
                    };
                    if let Some(h) = head {
                        st.route_after_provider_done(apply_skip(h));
                    }
                    for item in collateral {
                        st.route_after_provider_done(apply_skip(item));
                    }
                    st.sweep_orphaned_items_with_limit(None, None);
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                    let was_alive = st.alive_providers[p_idx];
                    let success_epoch_at_failure = provider.success_epoch();
                    let cooldown = self.apply_connection_limit_backoff(provider, &err);
                    let retry_after_secs = self.pause_secs_for_cooldown(cooldown);
                    if was_alive {
                        tracing::warn!(
                            component = "nntp",
                            server = %srv_name,
                            backoff_secs = retry_after_secs,
                            scope = ?scope,
                            manual_resume_required = false,
                            reason = %safe_nntp_err(&err),
                            "Stream provider hit temporary limit; failing over to backup"
                        );
                    }
                    let fail_tu = TemporaryProviderUnavailable {
                        server_name: srv_name.to_string(),
                        reason: err.to_string(),
                        retry_after_secs,
                        manual_resume_required: false,
                        scope,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    };
                    st.alive_providers[p_idx] = false;
                    if st.group_limit_hit.is_none() {
                        st.group_limit_hit = Some(fail_tu.clone());
                    }
                    if let Some(mut h) = head {
                        h.done_providers[p_idx] = true;
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu.clone());
                        }
                        h.last_error = Some((srv_name.to_string(), err.clone()));
                        st.route_after_provider_done(h);
                    }
                    for mut item in collateral {
                        item.done_providers[p_idx] = true;
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        item.last_error = Some((srv_name.to_string(), err.clone()));
                        st.route_after_provider_done(item);
                    }
                    st.sweep_orphaned_items_with_limit(Some(&fail_tu), None);
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::WaitProvider { scope } => {
                    let success_epoch_at_failure = provider.success_epoch();
                    let cooldown = self.apply_connection_limit_backoff(provider, &err);
                    let fail_tu = TemporaryProviderUnavailable {
                        server_name: srv_name.to_string(),
                        reason: err.to_string(),
                        retry_after_secs: self.pause_secs_for_cooldown(cooldown),
                        manual_resume_required: false,
                        scope,
                        wave_id: 0,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    };
                    for mut item in collateral.into_iter().rev() {
                        item.attempts_by_provider[p_idx] =
                            item.attempts_by_provider[p_idx].saturating_sub(1);
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        st.queue.push_front(item);
                    }
                    if let Some(mut h) = head {
                        if scope == ProviderWaitScope::JobOnly
                            || h.attempts_by_provider[p_idx] >= max_tries
                        {
                            let (secs, manual, wave_id) =
                                self.next_escalated_pause_for_provider(provider, cooldown, scope);
                            let escalated_tu = TemporaryProviderUnavailable {
                                server_name: srv_name.to_string(),
                                reason: err.to_string(),
                                retry_after_secs: secs,
                                manual_resume_required: manual,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            };
                            if st.temporary_unavailable.is_none() {
                                st.temporary_unavailable = Some(escalated_tu.clone());
                            }
                            if st.group_limit_hit.is_none() {
                                st.group_limit_hit = Some(escalated_tu);
                            }
                            st.cancelled_out.push(h.item);
                            while let Some(q) = st.queue.pop_front() {
                                st.cancelled_out.push(q.item);
                            }
                            internal_stop.store(true, Ordering::Release);
                            stop_notify.notify_waiters();
                            work_notify.notify_waiters();
                            return true;
                        }
                        if st.group_limit_hit.is_none() {
                            st.group_limit_hit = Some(fail_tu.clone());
                        }
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu);
                        }
                        h.last_error = Some((srv_name.to_string(), err));
                        st.queue.push_front(h);
                    } else if st.group_limit_hit.is_none() {
                        st.group_limit_hit = Some(fail_tu);
                    }
                    work_notify.notify_waiters();
                    return false;
                }
            }
        }

        if err.is_transient_reconnectable() {
            // Restore attempt counters on innocent collateral pipeline items and push them
            // right behind `head` at the front of the queue so they are retried promptly.
            let collateral_len = collateral.len();
            for mut item in collateral.into_iter().rev() {
                item.attempts_by_provider[p_idx] =
                    item.attempts_by_provider[p_idx].saturating_sub(1);
                st.requeue_or_fallthrough(item);
            }

            let mut should_exit = !st.alive_providers[p_idx];
            let mut requeued_head = false;
            if let Some(mut h) = head {
                if h.attempts_by_provider[p_idx] >= max_tries {
                    h.done_providers[p_idx] = true;
                    h.last_error = Some((srv_name.to_string(), err.clone()));
                    st.route_after_provider_done(h);
                    self.record_provider_error(
                        provider,
                        &err,
                        is_optional,
                        g_idx,
                        &mut st.quota_alerts,
                    );
                    if is_required {
                        tracing::warn!(
                            component = "nntp",
                            server = %srv_name,
                            max_tries,
                            reason = %safe_nntp_err(&err),
                            "Required server exhausted transient retries in stream"
                        );
                        st.required_failure = Some(RequiredServerFailure {
                            server_name: srv_name.to_string(),
                            reason: err.to_string(),
                        });
                        internal_stop.store(true, Ordering::Release);
                        stop_notify.notify_waiters();
                        should_exit = true;
                    }
                } else {
                    requeued_head = true;
                    h.last_error = Some((srv_name.to_string(), err.clone()));
                    st.requeue_or_fallthrough(h);
                }
            }
            if !should_exit {
                tracing::debug!(
                    component = "nntp",
                    server = %srv_name,
                    requeued = collateral_len + usize::from(requeued_head),
                    reason = %safe_nntp_err(&err),
                    "Stream connection error; reconnecting"
                );
            }
            work_notify.notify_waiters();
            return should_exit;
        }

        // Mid-pipeline `BODY` protocol error (e.g. `451`, unexpected `220`, malformed/overlong line):
        // the dirty connection was already closed by caller, so requeue innocent collateral items
        // for a fresh connection without retrying the failing head item on this provider.
        if matches!(err, NntpError::Protocol(_)) && !is_connect_phase && had_failing_head {
            for mut item in collateral.into_iter().rev() {
                item.attempts_by_provider[p_idx] =
                    item.attempts_by_provider[p_idx].saturating_sub(1);
                st.requeue_or_fallthrough(item);
            }
            if let Some(mut h) = head {
                h.done_providers[p_idx] = true;
                h.last_error = Some((srv_name.to_string(), err));
                st.route_after_provider_done(h);
            }
            let should_exit = !st.alive_providers[p_idx];
            work_notify.notify_waiters();
            return should_exit;
        }

        // Fatal provider-level error (AuthFailed, QuotaExceeded, Tls, ConnectFailed, Proxy):
        self.record_provider_error(provider, &err, is_optional, g_idx, &mut st.quota_alerts);
        if is_required {
            tracing::warn!(
                component = "nntp",
                server = %srv_name,
                reason = %safe_nntp_err(&err),
                "Required server failed in stream"
            );
            st.required_failure = Some(RequiredServerFailure {
                server_name: srv_name.to_string(),
                reason: err.to_string(),
            });
            if let Some(h) = head {
                st.cancelled_out.push(h.item);
            }
            for item in collateral {
                st.cancelled_out.push(item.item);
            }
            internal_stop.store(true, Ordering::Release);
            stop_notify.notify_waiters();
            work_notify.notify_waiters();
            return true;
        }

        let is_auth_err = matches!(err, NntpError::AuthFailed(_));
        let auth_hit = if is_auth_err {
            let warn_msg = format!("Provider '{}' authentication failed: {}", srv_name, err);
            if !st.provider_warnings.contains(&warn_msg) {
                st.provider_warnings.push(warn_msg);
            }
            if !is_optional {
                Some(ProviderAuthFailure {
                    server_name: srv_name.to_string(),
                    reason: err.to_string(),
                })
            } else {
                None
            }
        } else {
            None
        };

        let was_alive = st.alive_providers[p_idx];
        st.alive_providers[p_idx] = false;
        if was_alive {
            tracing::warn!(
                component = "nntp",
                server = %srv_name,
                tier = g_idx,
                optional = is_optional,
                reason = %safe_nntp_err(&err),
                "Stream provider deactivated after error; failing over"
            );
        }
        let apply_err = |mut item: QueuedItem| -> QueuedItem {
            item.done_providers[p_idx] = true;
            if is_auth_err {
                if let Some(ref af) = auth_hit {
                    if (g_idx == 0 || !item.saw_healthy_430) && item.primary_auth_hit.is_none() {
                        item.primary_auth_hit = Some(af.clone());
                    }
                }
                if !item.saw_healthy_430 && !is_optional {
                    item.last_error = Some((srv_name.to_string(), err.clone()));
                }
            } else {
                item.last_error = Some((srv_name.to_string(), err.clone()));
            }
            item
        };
        if let Some(h) = head {
            st.route_after_provider_done(apply_err(h));
        }
        for item in collateral {
            st.route_after_provider_done(apply_err(item));
        }
        st.sweep_orphaned_items_with_limit(None, if g_idx == 0 { auth_hit.as_ref() } else { None });
        work_notify.notify_waiters();
        true
    }
}

pub(super) struct QueuedItem {
    pub(super) item: FetchWorkItem,
    pub(super) attempts_by_provider: Vec<usize>,
    pub(super) done_providers: Vec<bool>,
    pub(super) last_error: Option<(String, NntpError)>,
    pub(super) connection_limit_hit: Option<TemporaryProviderUnavailable>,
    pub(super) primary_auth_hit: Option<ProviderAuthFailure>,
    pub(super) saw_healthy_430: bool,
}

pub(super) struct GroupQueueState {
    pub(super) queue: VecDeque<QueuedItem>,
    pub(super) in_flight_total: usize,
    pub(super) alive_providers: Vec<bool>,
    pub(super) live_workers_by_provider: Vec<usize>,
    pub(super) fallthrough: Vec<QueuedItem>,
    pub(super) cancelled_out: Vec<FetchWorkItem>,
    pub(super) required_failure: Option<RequiredServerFailure>,
    pub(super) temporary_unavailable: Option<TemporaryProviderUnavailable>,
    pub(super) group_limit_hit: Option<TemporaryProviderUnavailable>,
    pub(super) auth_failure: Option<ProviderAuthFailure>,
    pub(super) provider_warnings: Vec<String>,
    pub(super) quota_alerts: Vec<String>,
}

impl GroupQueueState {
    fn has_other_alive_provider(&self, p_idx: usize) -> bool {
        self.alive_providers
            .iter()
            .enumerate()
            .any(|(i, &alive)| i != p_idx && alive)
    }

    fn has_untried_alive_provider(&self, item: &QueuedItem) -> bool {
        self.alive_providers
            .iter()
            .zip(item.done_providers.iter())
            .any(|(&alive, &done)| alive && !done)
    }

    fn route_after_provider_done(&mut self, item: QueuedItem) {
        if self.has_untried_alive_provider(&item) {
            self.queue.push_back(item);
        } else {
            self.fallthrough.push(item);
        }
    }

    pub(super) fn requeue_or_fallthrough(&mut self, mut item: QueuedItem) {
        if self.has_untried_alive_provider(&item) {
            self.queue.push_front(item);
        } else {
            if item.connection_limit_hit.is_none() {
                if let Some(tu) = self
                    .group_limit_hit
                    .as_ref()
                    .or(self.temporary_unavailable.as_ref())
                {
                    item.connection_limit_hit = Some(tu.clone());
                }
            }
            self.route_after_provider_done(item);
        }
    }

    fn sweep_orphaned_items_with_limit(
        &mut self,
        limit_hit: Option<&TemporaryProviderUnavailable>,
        auth_hit: Option<&ProviderAuthFailure>,
    ) {
        let mut keep = VecDeque::with_capacity(self.queue.len());
        while let Some(mut item) = self.queue.pop_front() {
            if self.has_untried_alive_provider(&item) {
                keep.push_back(item);
            } else {
                if item.connection_limit_hit.is_none() {
                    if let Some(tu) = limit_hit {
                        item.connection_limit_hit = Some(tu.clone());
                    }
                }
                if !item.saw_healthy_430 && item.primary_auth_hit.is_none() {
                    if let Some(af) = auth_hit {
                        item.primary_auth_hit = Some(af.clone());
                    }
                }
                self.fallthrough.push(item);
            }
        }
        self.queue = keep;
    }

    fn pop_for_provider(&mut self, p_idx: usize) -> Option<QueuedItem> {
        if !self.alive_providers[p_idx]
            || self.required_failure.is_some()
            || self.temporary_unavailable.is_some()
            || self.auth_failure.is_some()
        {
            return None;
        }
        if let Some(pos) = self.queue.iter().position(|q| !q.done_providers[p_idx]) {
            let item = self.queue.remove(pos)?;
            self.in_flight_total += 1;
            Some(item)
        } else {
            None
        }
    }
}

#[inline]
fn is_stopped(cancel: &AtomicBool, internal_stop: &AtomicBool) -> bool {
    cancel.load(Ordering::Acquire) || internal_stop.load(Ordering::Acquire)
}

async fn wait_stopped(cancel: &AtomicBool, internal_stop: &AtomicBool, stop_notify: &Notify) {
    loop {
        let notified = stop_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_stopped(cancel, internal_stop) {
            return;
        }
        notified.await;
    }
}

fn try_pop_work(shared: &Mutex<GroupQueueState>, p_idx: usize) -> Option<QueuedItem> {
    shared.lock().pop_for_provider(p_idx)
}

async fn pop_or_wait_work(
    shared: &Mutex<GroupQueueState>,
    p_idx: usize,
    work_notify: &Notify,
    cancel: &AtomicBool,
    internal_stop: &AtomicBool,
    stop_notify: &Notify,
) -> Option<QueuedItem> {
    loop {
        let notified = work_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        {
            let mut st = shared.lock();
            if is_stopped(cancel, internal_stop)
                || st.required_failure.is_some()
                || st.temporary_unavailable.is_some()
                || !st.alive_providers[p_idx]
            {
                return None;
            }
            if let Some(item) = st.pop_for_provider(p_idx) {
                return Some(item);
            }
            if st.in_flight_total == 0 {
                return None;
            }
        }

        tokio::select! {
            biased;
            _ = wait_stopped(cancel, internal_stop, stop_notify) => return None,
            _ = notified => {}
        }
    }
}
