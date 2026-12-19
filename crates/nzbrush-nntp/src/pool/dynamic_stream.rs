use super::adaptive_depth::StreamPipelineTelemetry;
use super::dynamic_queue::{
    flush_group_stragglers, DynamicGroupState, DynamicQueuedItem, NextDynamicGroup,
};
use super::slots::DynamicGroupNotify;
use super::{
    ArticleProviderContext, DynamicWorkItem, FetchStreamOptions, FetchStreamSummary, FetchWorkItem,
    FetchWorkResult, ProviderPool, ProviderRuntime, ProviderWaitScope, StreamControl,
};
use crate::protocol::NntpError;
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};

type OrderedArticle = (
    DynamicWorkItem,
    Option<i64>,
    Option<super::OrderedArticleHint>,
);

impl ProviderPool {
    /// Fetch a stream of articles using per-connection sliding-window pipelining across
    /// priority-grouped providers.
    ///
    /// Checks `cancel` before sending any new `BODY` command; when `cancel` becomes `true`,
    /// aborts active work immediately and returns unfetched items in
    /// [`FetchStreamSummary::cancelled_items`].
    pub async fn fetch_stream(
        self: &Arc<Self>,
        items: Vec<FetchWorkItem>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        cancel: Arc<AtomicBool>,
    ) -> FetchStreamSummary {
        if items.is_empty() {
            return FetchStreamSummary::default();
        }
        if cancel.load(Ordering::Acquire) {
            return FetchStreamSummary {
                cancelled_items: items,
                ..Default::default()
            };
        }

        let (work_tx, work_rx) = mpsc::channel(items.len());
        for item in items {
            let _ = work_tx.try_send(DynamicWorkItem {
                item,
                group: None,
                excluded_servers: Vec::new(),
            });
        }
        drop(work_tx);

        let control = StreamControl::new();
        let watcher = tokio::spawn({
            let cancel = Arc::clone(&cancel);
            let control = control.clone();
            async move {
                let mut interval = tokio::time::interval(Duration::from_millis(2));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    if cancel.load(Ordering::Acquire) {
                        control.request_abort();
                        break;
                    }
                }
            }
        });
        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _watcher_guard = AbortOnDrop(watcher);

        let default_date = options.post_date;
        let auth_err_tx = result_tx.clone();
        let mut summary = self
            .fetch_dynamic_inner(work_rx, options, result_tx, control, move |w| {
                (w, default_date, None)
            })
            .await;

        if !cancel.load(Ordering::Acquire)
            && summary.required_failure.is_none()
            && summary.temporary_unavailable.is_none()
        {
            if let Some(ref af) = summary.auth_failure {
                let err = NntpError::AuthFailed(af.reason.clone());
                for item in std::mem::take(&mut summary.cancelled_items) {
                    let _ = auth_err_tx
                        .send(FetchWorkResult {
                            id: item.id,
                            message_id: item.message_id,
                            provider_id: af.server_name.clone(),
                            outcome: Err(err.clone()),
                            decoded: None,
                            wire_bytes: 0,
                            tried_providers: vec![af.server_name.clone()],
                            memory_permit: None,
                        })
                        .await;
                }
            }
        }

        summary
    }
    /// Dynamically stream articles from `work_rx` across priority-grouped providers using
    /// per-connection sliding-window pipelining and fine-grained [`StreamControl`].
    ///
    /// Unlike [`Self::fetch_stream`], this API supports job-level multi-file streaming:
    /// - New articles can be fed continuously across file boundaries without draining connections.
    /// - Failed articles (e.g., `430`) fail over immediately to lower-priority fill groups
    ///   without waiting for the entire stream to drain.
    /// - When `control.request_stop_sending()` is triggered, workers IMMEDIATELY stop dequeuing
    ///   or writing any new `BODY` commands while cleanly draining replies for commands already
    ///   in flight on each socket so zero articles are lost or re-requested on resume.
    pub async fn fetch_stream_dynamic(
        self: &Arc<Self>,
        work_rx: mpsc::Receiver<DynamicWorkItem>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
    ) -> FetchStreamSummary {
        let default_date = options.post_date;
        self.fetch_dynamic_inner(work_rx, options, result_tx, control, move |w| {
            (w, default_date, None)
        })
        .await
    }

    /// Share connections across files of different ages. The stream date selects the
    /// union of eligible providers; each article then carries its own retention cutoff.
    pub async fn fetch_stream_by_file(
        self: &Arc<Self>,
        work_rx: mpsc::Receiver<(DynamicWorkItem, Option<i64>)>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
    ) -> FetchStreamSummary {
        self.fetch_dynamic_inner(work_rx, options, result_tx, control, |(w, date)| {
            (w, date, None)
        })
        .await
    }

    /// Like fetch_stream_by_file, with an optional ordered consumer for retry scheduling.
    pub async fn fetch_stream_ordered(
        self: &Arc<Self>,
        work_rx: mpsc::Receiver<OrderedArticle>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
    ) -> FetchStreamSummary {
        self.fetch_dynamic_inner(work_rx, options, result_tx, control, std::convert::identity)
            .await
    }

    pub(super) async fn fetch_dynamic_inner<W, F>(
        self: &Arc<Self>,
        mut work_rx: mpsc::Receiver<W>,
        options: FetchStreamOptions,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
        split: F,
    ) -> FetchStreamSummary
    where
        W: Send + 'static,
        F: Fn(W) -> OrderedArticle + Send + 'static,
    {
        let mut summary = FetchStreamSummary::default();
        if control.is_stop_sending() {
            while let Ok(w) = work_rx.try_recv() {
                let (w, _, _) = split(w);
                summary.cancelled_items.push(w.item);
            }
            return summary;
        }

        if let Some(rf) =
            self.required_provider_unavailable(options.post_date, &options.excluded_servers)
        {
            tracing::warn!(
                component = "nntp",
                server = %rf.server_name,
                reason = %rf.reason,
                "Dynamic stream blocked: required server already unavailable"
            );
            summary.required_failure = Some(rf);
            while let Ok(w) = work_rx.try_recv() {
                let (w, _, _) = split(w);
                summary.cancelled_items.push(w.item);
            }
            return summary;
        }

        if let Some(tu) =
            self.required_provider_in_backoff(options.post_date, &options.excluded_servers)
        {
            tracing::warn!(
                component = "nntp",
                server = %tu.server_name,
                backoff_secs = tu.retry_after_secs,
                scope = ?tu.scope,
                manual_resume_required = tu.manual_resume_required,
                reason = %tu.reason,
                "Dynamic stream deferred: required server in active backoff"
            );
            summary.temporary_unavailable = Some(tu);
            while let Ok(w) = work_rx.try_recv() {
                let (w, _, _) = split(w);
                summary.cancelled_items.push(w.item);
            }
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
                    "Dynamic stream deferred: all eligible providers in active backoff"
                );
                summary.temporary_unavailable = Some(tu);
                while let Ok(w) = work_rx.try_recv() {
                    let (w, _, _) = split(w);
                    summary.cancelled_items.push(w.item);
                }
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
                    "Dynamic stream blocked: all eligible providers auth-locked"
                );
                summary.auth_failure = Some(af);
                while let Ok(w) = work_rx.try_recv() {
                    let (w, _, _) = split(w);
                    summary.cancelled_items.push(w.item);
                }
                return summary;
            }
            tracing::warn!(
                component = "nntp",
                "Dynamic stream failed: no enabled/available NNTP servers"
            );
            let err = NntpError::ConnectFailed("No enabled/available NNTP servers".into());
            while let Some(w) = work_rx.recv().await {
                let (w, _, _) = split(w);
                if control.is_stop_sending() {
                    summary.cancelled_items.push(w.item);
                    continue;
                }
                let _ = result_tx
                    .send(FetchWorkResult {
                        id: w.item.id,
                        message_id: w.item.message_id,
                        provider_id: String::new(),
                        outcome: Err(err.clone()),
                        decoded: None,
                        wire_bytes: 0,
                        tried_providers: w.excluded_servers,
                        memory_permit: None,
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
        let control = control.with_stream_stop_scope();
        let feeder_done = Arc::new(AtomicBool::new(false));
        let num_groups = prio_groups.len();
        let group_sizes: Vec<usize> = prio_groups.iter().map(|g| g.len()).collect();
        let group_priorities: Vec<u8> = prio_groups
            .iter()
            .map(|g| {
                g.iter()
                    .map(|p| p.config_snapshot().priority)
                    .min()
                    .unwrap_or(0)
            })
            .collect();
        let group_provider_names: Vec<Vec<String>> = prio_groups
            .iter()
            .map(|g| g.iter().map(|p| p.name()).collect())
            .collect();

        let group_states: Vec<Arc<Mutex<DynamicGroupState>>> = group_sizes
            .iter()
            .zip(group_provider_names)
            .enumerate()
            .map(|(g_idx, (&n_prov, provider_names))| {
                Arc::new(Mutex::new(DynamicGroupState {
                    queue: VecDeque::new(),
                    in_flight_total: 0,
                    idle_waiters: 0,
                    permit_waiters: 0,
                    idle_waiters_by_provider: vec![0; n_prov],
                    permit_idle_waiters_by_provider: vec![0; n_prov],
                    tier_activated: g_idx == 0,
                    input_closed: false,
                    provider_names,
                    alive_providers: vec![true; n_prov],
                    live_workers_by_provider: vec![0; n_prov],
                    excess_parked_by_provider: vec![0; n_prov],
                    ramp_permit_tokens: vec![0; n_prov],
                    ramp_success_counter: vec![0; n_prov],
                    ramp_success_threshold: vec![32; n_prov],
                    quality: vec![Default::default(); n_prov],
                    cancelled_out: Vec::new(),
                    required_failure: None,
                    temporary_unavailable: None,
                    auth_failure: None,
                    group_limit_hit: None,
                    group_auth_hit: None,
                    provider_warnings: Vec::new(),
                    quota_alerts: Vec::new(),
                }))
            })
            .collect();
        let group_notifies: Vec<Arc<DynamicGroupNotify>> = (0..num_groups)
            .map(|_| Arc::new(DynamicGroupNotify::new()))
            .collect();

        // Feeder routes dynamically pushed items directly to the first group that still has at
        // least one alive non-excluded provider, carrying any limit/auth provenance from dead
        // earlier groups.
        let feeder_handle = tokio::spawn({
            let feeder_pool = Arc::clone(self);
            let all_states = group_states.clone();
            let all_notifies = group_notifies.clone();
            let all_sizes = group_sizes.clone();
            let all_priorities = group_priorities;
            let default_group = options.group.clone();
            let stream_post_date = options.post_date;
            let stream_excluded = Arc::new(options.excluded_servers.clone());
            let feeder_result_tx = result_tx.clone();
            let control = control.clone();
            let feeder_done = Arc::clone(&feeder_done);
            let retention: Vec<_> = self
                .providers
                .lock()
                .iter()
                .map(|p| p.config_snapshot())
                .filter(|cfg| cfg.enabled && cfg.retention_days > 0)
                .map(|cfg| (cfg.name, cfg.retention_days))
                .collect();
            let init_limit_hit = skipped_limit_tu;
            let init_auth_hit = skipped_primary_auth;
            async move {
                const FEEDER_BATCH_CAP: usize = 32;

                #[derive(Clone, Copy, Default)]
                struct GroupBatchWake {
                    pushed: usize,
                    force_broadcast: bool,
                    idle_waiters: usize,
                    has_permit_waiters: bool,
                }

                let flush_batch_wakes = |wakes: &mut [GroupBatchWake]| {
                    for (g, wake) in wakes.iter_mut().enumerate() {
                        if wake.pushed == 0 {
                            continue;
                        }
                        if wake.force_broadcast {
                            all_notifies[g].notify_waiters();
                        } else {
                            let count = wake.pushed.min(wake.idle_waiters);
                            for _ in 0..count {
                                all_notifies[g].notify_work_one();
                            }
                            if wake.has_permit_waiters {
                                all_notifies[g].notify_lifecycle_waiters();
                            }
                        }
                        *wake = GroupBatchWake::default();
                    }
                };

                let mut recv_buf: Vec<W> = Vec::with_capacity(FEEDER_BATCH_CAP);
                let mut pending_intake: VecDeque<OrderedArticle> =
                    VecDeque::with_capacity(FEEDER_BATCH_CAP);
                let mut batch_wakes = vec![GroupBatchWake::default(); all_states.len()];

                'feeder: loop {
                    recv_buf.clear();
                    let got = tokio::select! {
                        biased;
                        _ = control.wait_stream_stop_sending() => 0,
                        n = work_rx.recv_many(&mut recv_buf, FEEDER_BATCH_CAP) => n,
                    };
                    if got == 0 {
                        break;
                    }
                    for raw in recv_buf.drain(..) {
                        pending_intake.push_back(split(raw));
                    }
                    if control.is_stream_stop_sending() {
                        break;
                    }

                    let has_clean_items = pending_intake
                        .iter()
                        .any(|(w, d, _)| *d == stream_post_date && w.excluded_servers.is_empty());
                    let (common_rf, common_tu) = if has_clean_items {
                        let rf = feeder_pool
                            .required_provider_unavailable(stream_post_date, &stream_excluded);
                        let tu = if rf.is_none() {
                            feeder_pool
                                .required_provider_in_backoff(stream_post_date, &stream_excluded)
                        } else {
                            None
                        };
                        (rf, tu)
                    } else {
                        (None, None)
                    };

                    // Fast-path bulk push for leading clean items (`date == stream_post_date` and
                    // `excluded_servers.is_empty()`) under a single group mutex hold.
                    if common_rf.is_none()
                        && common_tu.is_none()
                        && pending_intake.front().is_some_and(|(w, d, _)| {
                            *d == stream_post_date && w.excluded_servers.is_empty()
                        })
                    {
                        let mut carried_limit = init_limit_hit.clone();
                        let mut carried_auth = init_auth_hit.clone();
                        for g in 0..all_states.len() {
                            let mut st = all_states[g].lock();
                            if st.alive_providers.iter().any(|&alive| alive) {
                                let alive_count = st.alive_providers.iter().filter(|&&a| a).count();
                                let any_parked =
                                    st.excess_parked_by_provider.iter().any(|&p| p > 0);
                                if !(st.tier_activated && alive_count == 1 && !any_parked) {
                                    batch_wakes[g].force_broadcast = true;
                                }
                                let g_size = all_sizes[g];
                                while !control.is_stream_stop_sending() {
                                    let is_clean =
                                        pending_intake.front().is_some_and(|(w, d, _)| {
                                            *d == stream_post_date && w.excluded_servers.is_empty()
                                        });
                                    if !is_clean {
                                        break;
                                    }
                                    let (w, _, order_hint) = pending_intake.pop_front().unwrap();
                                    st.queue.push_back(DynamicQueuedItem {
                                        order_hint,
                                        item: w.item,
                                        group: w.group.or_else(|| default_group.clone()),
                                        post_date: stream_post_date,
                                        retention_excluded: Vec::new(),
                                        attempts_by_provider: vec![0; g_size],
                                        done_providers: vec![false; g_size],
                                        tried_providers: Vec::new(),
                                        last_error: None,
                                        corrupt_payload_err: None,
                                        connection_limit_hit: carried_limit.clone(),
                                        primary_auth_hit: carried_auth.clone(),
                                        saw_healthy_430: false,
                                        from_corrupt_failover: false,
                                        retry_guard: None,
                                    });
                                    batch_wakes[g].pushed += 1;
                                }
                                batch_wakes[g].idle_waiters = st.idle_waiters;
                                batch_wakes[g].has_permit_waiters |= st.permit_waiters > 0;
                                break;
                            }
                            if carried_limit.is_none() {
                                carried_limit = st
                                    .group_limit_hit
                                    .as_ref()
                                    .or(st.temporary_unavailable.as_ref())
                                    .cloned();
                            }
                            if carried_auth.is_none() {
                                carried_auth = st
                                    .group_auth_hit
                                    .as_ref()
                                    .or(st.auth_failure.as_ref())
                                    .cloned();
                            }
                        }
                    }

                    while let Some((w, date, order_hint)) = pending_intake.pop_front() {
                        if control.is_stream_stop_sending() {
                            flush_batch_wakes(&mut batch_wakes);
                            all_states[0].lock().cancelled_out.push(w.item);
                            break 'feeder;
                        }
                        let is_corrupt_failover = !w.excluded_servers.is_empty();
                        let mut custom_excluded: Option<HashSet<String>> = None;
                        if is_corrupt_failover {
                            let mut set = stream_excluded.as_ref().clone();
                            set.extend(w.excluded_servers.iter().cloned());
                            custom_excluded = Some(set);
                        }
                        let corrupt_excluded: &HashSet<String> =
                            custom_excluded.as_ref().unwrap_or(&stream_excluded);

                        // Keep corrupt-payload exclusions separate from per-file retention exclusions,
                        // and fall back if a bogus old `<file date="...">` (e.g. 946684800) would
                        // otherwise exclude every enabled configured server.
                        let (effective_date, retention_excluded) = if date != stream_post_date {
                            if feeder_pool.is_bogus_unmatched_post_date(
                                date,
                                &stream_excluded,
                                corrupt_excluded,
                            ) {
                                (stream_post_date, Vec::new())
                            } else {
                                let mut ret_ex = Vec::new();
                                for (name, days) in &retention {
                                    if !ProviderRuntime::retention_matches(*days, date) {
                                        ret_ex.push(name.clone());
                                    }
                                }
                                (date, ret_ex)
                            }
                        } else {
                            (stream_post_date, Vec::new())
                        };

                        let is_common_case =
                            effective_date == stream_post_date && !is_corrupt_failover;
                        let rf_hit = if is_common_case {
                            common_rf.clone()
                        } else {
                            feeder_pool
                                .required_provider_unavailable(effective_date, corrupt_excluded)
                        };
                        if let Some(rf) = rf_hit {
                            flush_batch_wakes(&mut batch_wakes);
                            tracing::warn!(
                                component = "nntp",
                                server = %rf.server_name,
                                reason = %rf.reason,
                                "Dynamic stream stopped: required server unavailable for item"
                            );
                            let mut st = all_states[0].lock();
                            if st.required_failure.is_none() {
                                st.required_failure = Some(rf);
                            }
                            st.cancelled_out.push(w.item);
                            control.request_tail_stop();
                            break 'feeder;
                        }

                        let tu_hit = if is_common_case {
                            common_tu.clone()
                        } else {
                            feeder_pool
                                .required_provider_in_backoff(effective_date, corrupt_excluded)
                        };
                        if let Some(tu) = tu_hit {
                            flush_batch_wakes(&mut batch_wakes);
                            tracing::warn!(
                                component = "nntp",
                                server = %tu.server_name,
                                backoff_secs = tu.retry_after_secs,
                                scope = ?tu.scope,
                                manual_resume_required = tu.manual_resume_required,
                                reason = %tu.reason,
                                "Dynamic stream deferred: required server in active backoff for item"
                            );
                            let mut st = all_states[0].lock();
                            if st.temporary_unavailable.is_none() {
                                st.temporary_unavailable = Some(tu);
                            }
                            st.cancelled_out.push(w.item);
                            control.request_tail_stop();
                            break 'feeder;
                        }

                        let (mut carried_limit, mut carried_auth) = if is_common_case {
                            (init_limit_hit.clone(), init_auth_hit.clone())
                        } else {
                            let mut first_eligible_live_prio = None;
                            for (g, st_arc) in all_states.iter().enumerate() {
                                let st = st_arc.lock();
                                let has_live_eligible =
                                    st.provider_names.iter().zip(st.alive_providers.iter()).any(
                                        |(name, &alive)| {
                                            alive
                                                && !w.excluded_servers.iter().any(|ex| ex == name)
                                                && !retention_excluded.iter().any(|r| r == name)
                                        },
                                    );
                                if has_live_eligible {
                                    first_eligible_live_prio = Some(all_priorities[g]);
                                    break;
                                }
                            }
                            let include_optional = !feeder_pool.has_non_optional_enabled_for_date(
                                effective_date,
                                corrupt_excluded,
                            );
                            let limit = feeder_pool.temporary_unavailable_from_backoff(
                                effective_date,
                                corrupt_excluded,
                                None,
                                include_optional,
                            );
                            let auth = if is_corrupt_failover {
                                None
                            } else {
                                feeder_pool.auth_failure_from_disabled_providers(
                                    effective_date,
                                    corrupt_excluded,
                                    first_eligible_live_prio,
                                )
                            };
                            (limit, auth)
                        };

                        let has_per_item_exclusion =
                            is_corrupt_failover || !retention_excluded.is_empty();
                        let mut pending = Some(w);
                        for g in 0..all_states.len() {
                            let mut st = all_states[g].lock();
                            let corrupt_ex = &pending.as_ref().unwrap().excluded_servers;
                            let done_providers: Vec<bool> = st
                                .provider_names
                                .iter()
                                .map(|name| {
                                    corrupt_ex.iter().any(|ex| ex == name)
                                        || retention_excluded.iter().any(|r| r == name)
                                })
                                .collect();
                            if st
                                .alive_providers
                                .iter()
                                .zip(done_providers.iter())
                                .any(|(&alive, &done)| alive && !done)
                            {
                                let alive_count = st.alive_providers.iter().filter(|&&a| a).count();
                                let any_parked =
                                    st.excess_parked_by_provider.iter().any(|&p| p > 0);
                                let single_clean = st.tier_activated
                                    && alive_count == 1
                                    && !any_parked
                                    && !has_per_item_exclusion;
                                if !single_clean {
                                    batch_wakes[g].force_broadcast = true;
                                }
                                let w = pending.take().unwrap();
                                let q = DynamicQueuedItem {
                                    order_hint,
                                    item: w.item,
                                    group: w.group.or_else(|| default_group.clone()),
                                    post_date: effective_date,
                                    retention_excluded: retention_excluded.clone(),
                                    attempts_by_provider: vec![0; all_sizes[g]],
                                    done_providers,
                                    tried_providers: w.excluded_servers,
                                    last_error: None,
                                    corrupt_payload_err: None,
                                    connection_limit_hit: carried_limit.take(),
                                    primary_auth_hit: carried_auth.take(),
                                    saw_healthy_430: false,
                                    from_corrupt_failover: is_corrupt_failover,
                                    retry_guard: None,
                                };
                                if is_corrupt_failover {
                                    st.enqueue_retry(q);
                                } else {
                                    st.queue.push_back(q);
                                }
                                batch_wakes[g].pushed += 1;
                                batch_wakes[g].idle_waiters = st.idle_waiters;
                                batch_wakes[g].has_permit_waiters |= st.permit_waiters > 0;
                                break;
                            }
                            if done_providers.iter().any(|&done| !done) {
                                if carried_limit.is_none() {
                                    carried_limit = st
                                        .group_limit_hit
                                        .as_ref()
                                        .or(st.temporary_unavailable.as_ref())
                                        .filter(|tu| {
                                            !corrupt_ex.iter().any(|ex| ex == &tu.server_name)
                                                && !retention_excluded
                                                    .iter()
                                                    .any(|r| r == &tu.server_name)
                                        })
                                        .cloned();
                                }
                                if !is_corrupt_failover && carried_auth.is_none() {
                                    carried_auth = st
                                        .group_auth_hit
                                        .as_ref()
                                        .or(st.auth_failure.as_ref())
                                        .filter(|af| {
                                            !corrupt_ex.iter().any(|ex| ex == &af.server_name)
                                                && !retention_excluded
                                                    .iter()
                                                    .any(|r| r == &af.server_name)
                                        })
                                        .cloned();
                                }
                            }
                        }
                        if let Some(w) = pending {
                            flush_batch_wakes(&mut batch_wakes);
                            if let Some(tu) = carried_limit {
                                let tu = feeder_pool.escalate_carried_limit_unavailable(tu);
                                if tu.scope == ProviderWaitScope::JobOnly && has_per_item_exclusion
                                {
                                    {
                                        let mut st = all_states[0].lock();
                                        if st.temporary_unavailable.is_none() {
                                            st.temporary_unavailable = Some(tu.clone());
                                        }
                                    }
                                    let work_res = FetchWorkResult {
                                        id: w.item.id,
                                        message_id: w.item.message_id,
                                        provider_id: tu.server_name,
                                        outcome: Err(NntpError::ProviderDeferred(tu.reason)),
                                        decoded: None,
                                        wire_bytes: 0,
                                        tried_providers: w.excluded_servers,
                                        memory_permit: None,
                                    };
                                    let sent = tokio::select! {
                                        biased;
                                        _ = control.wait_stream_abort_reads() => false,
                                        r = feeder_result_tx.send(work_res) => r.is_ok(),
                                    };
                                    if !sent {
                                        control.request_tail_stop();
                                        break 'feeder;
                                    }
                                    continue;
                                }
                                tracing::warn!(
                                    component = "nntp",
                                    server = %tu.server_name,
                                    backoff_secs = tu.retry_after_secs,
                                    scope = ?tu.scope,
                                    manual_resume_required = tu.manual_resume_required,
                                    reason = %tu.reason,
                                    "Dynamic stream stopped: eligible providers exhausted with active limit backoff"
                                );
                                let mut st = all_states[0].lock();
                                if st.temporary_unavailable.is_none() {
                                    st.temporary_unavailable = Some(tu);
                                }
                                st.cancelled_out.push(w.item);
                                control.request_tail_stop();
                                break 'feeder;
                            }
                            if let Some(af) = carried_auth {
                                tracing::warn!(
                                    component = "nntp",
                                    server = %af.server_name,
                                    reason = %af.reason,
                                    "Dynamic stream stopped: eligible providers exhausted with auth failure"
                                );
                                let mut st = all_states[0].lock();
                                if st.auth_failure.is_none() {
                                    st.auth_failure = Some(af);
                                }
                                st.cancelled_out.push(w.item);
                                control.request_tail_stop();
                                break 'feeder;
                            }
                            if has_per_item_exclusion {
                                // A file outside every retention window (with no auth/limit block)
                                // or exhausting corrupt-failover alternatives must not stop unrelated
                                // files in the same stream.
                                let work_res = FetchWorkResult {
                                    id: w.item.id,
                                    message_id: w.item.message_id,
                                    provider_id: String::new(),
                                    outcome: Err(NntpError::ArticleNotFound),
                                    decoded: None,
                                    wire_bytes: 0,
                                    tried_providers: w.excluded_servers,
                                    memory_permit: None,
                                };
                                let sent = tokio::select! {
                                    biased;
                                    _ = control.wait_stream_abort_reads() => false,
                                    r = feeder_result_tx.send(work_res) => r.is_ok(),
                                };
                                if !sent {
                                    control.request_tail_stop();
                                    break 'feeder;
                                }
                                continue;
                            }
                            tracing::debug!(
                                component = "nntp",
                                "Dynamic stream exhausted all alive providers across priority tiers"
                            );
                            let mut st = all_states[0].lock();
                            st.cancelled_out.push(w.item);
                            control.request_tail_stop();
                            break 'feeder;
                        }
                    }

                    flush_batch_wakes(&mut batch_wakes);
                }
                flush_batch_wakes(&mut batch_wakes);
                {
                    let mut st = all_states[0].lock();
                    while let Some((w, _, _)) = pending_intake.pop_front() {
                        st.cancelled_out.push(w.item);
                    }
                    while let Ok(w) = work_rx.try_recv() {
                        let (w, _, _) = split(w);
                        st.cancelled_out.push(w.item);
                    }
                    st.input_closed = true;
                }
                feeder_done.store(true, Ordering::Release);
                for n in &all_notifies {
                    n.notify_waiters();
                }
            }
        });

        let stream_telemetry = Arc::new(StreamPipelineTelemetry::new(
            self.backpressure_monotonic_active_us(),
            &control,
        ));
        let mut group_handles = Vec::with_capacity(num_groups);
        let group_done_flags: Vec<Arc<AtomicBool>> = (0..num_groups)
            .map(|_| Arc::new(AtomicBool::new(false)))
            .collect();
        let group_done_notifies: Vec<Arc<Notify>> =
            (0..num_groups).map(|_| Arc::new(Notify::new())).collect();
        let article_ctx = ArticleProviderContext {
            post_date: options.post_date,
            excluded_servers: Arc::new(options.excluded_servers.clone()),
        };
        for (g_idx, prio_group) in prio_groups.into_iter().enumerate() {
            let pool = Arc::clone(self);
            let shared = Arc::clone(&group_states[g_idx]);
            let work_notify = Arc::clone(&group_notifies[g_idx]);
            let article_ctx = article_ctx.clone();
            let downstream_groups: Arc<[NextDynamicGroup]> = ((g_idx + 1)..num_groups)
                .map(|k| {
                    (
                        Arc::clone(&group_states[k]),
                        Arc::clone(&group_notifies[k]),
                        group_sizes[k],
                    )
                })
                .collect::<Vec<_>>()
                .into();
            let prev_done = if g_idx > 0 {
                Some((
                    Arc::clone(&group_done_flags[g_idx - 1]),
                    Arc::clone(&group_done_notifies[g_idx - 1]),
                ))
            } else {
                None
            };
            let my_done_flag = Arc::clone(&group_done_flags[g_idx]);
            let my_done_notify = Arc::clone(&group_done_notifies[g_idx]);
            let result_tx = result_tx.clone();
            let control = control.clone();
            let feeder_done = Arc::clone(&feeder_done);
            let max_connections = options.max_connections;
            let decode_yenc_inline = options.decode_yenc;
            let high_priority = options.high_priority;
            let decode_budget = options.decode_budget.clone();
            let max_inflight_hint = options.max_inflight_hint;
            let stream_telemetry = Arc::clone(&stream_telemetry);
            let tier_servers: String = prio_group
                .iter()
                .map(|p| p.name())
                .collect::<Vec<_>>()
                .join(",");

            group_handles.push(tokio::spawn(async move {
                // For fill groups (g_idx > 0), wait lazily until at least one item actually
                // fails over (or is routed directly after earlier groups die) before spawning workers.
                if g_idx > 0 {
                    loop {
                        let notified = work_notify.lifecycle_notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        {
                            let mut st = shared.lock();
                            if !st.queue.is_empty() {
                                st.tier_activated = true;
                                tracing::debug!(
                                    component = "nntp",
                                    tier = g_idx,
                                    servers = %tier_servers,
                                    queued_articles = st.queue.len(),
                                    "Activating backup priority tier for failover articles"
                                );
                                break;
                            }
                            if (st.input_closed && feeder_done.load(Ordering::Acquire))
                                || control.is_stream_stop_sending()
                            {
                                if let Some((ref next_st, ref next_notify, _)) =
                                    downstream_groups.first()
                                {
                                    next_st.lock().input_closed = true;
                                    my_done_flag.store(true, Ordering::Release);
                                    next_notify.notify_waiters();
                                } else {
                                    my_done_flag.store(true, Ordering::Release);
                                }
                                my_done_notify.notify_waiters();
                                return;
                            }
                        }
                        tokio::select! {
                            biased;
                            _ = control.wait_stream_stop_sending() => {
                                if let Some((ref next_st, ref next_notify, _)) =
                                    downstream_groups.first()
                                {
                                    next_st.lock().input_closed = true;
                                    my_done_flag.store(true, Ordering::Release);
                                    next_notify.notify_waiters();
                                } else {
                                    my_done_flag.store(true, Ordering::Release);
                                }
                                my_done_notify.notify_waiters();
                                return;
                            }
                            _ = notified => {}
                        }
                    }
                }

                struct BudgetReset(Vec<Arc<ProviderRuntime>>);
                impl Drop for BudgetReset {
                    fn drop(&mut self) {
                        for p in &self.0 { p.reset_connection_budget(); }
                    }
                }
                let _reset = BudgetReset(prio_group.clone());
                if high_priority {
                    for p in &prio_group { p.reset_connection_budget(); }
                }
                let caps: Vec<usize> = prio_group
                    .iter()
                    .map(|p| p.config_snapshot().connections.max(1))
                    .collect();
                let conns_per_provider = allocate_group_workers(&caps, max_connections);
                // `allocate_group_workers` guarantees >= 1 worker per provider in every non-empty
                // tier; retain the `conns == 0` guard below as defense in depth against future
                // allocator changes (marking dead providers and flushing any stragglers).
                debug_assert!(
                    !conns_per_provider.contains(&0),
                    "allocate_group_workers must allocate at least 1 worker per provider in non-empty tiers"
                );
                let any_zero_workers = {
                    let mut st = shared.lock();
                    st.live_workers_by_provider = conns_per_provider.clone();
                    let mut zeroed = false;
                    for (p_idx, &conns) in conns_per_provider.iter().enumerate() {
                        if conns == 0 {
                            st.alive_providers[p_idx] = false;
                            zeroed = true;
                        }
                    }
                    zeroed
                };
                let esc = |tu| pool.escalate_carried_limit_unavailable(tu);
                if any_zero_workers {
                    flush_group_stragglers(
                        Some(&esc),
                        &shared,
                        &downstream_groups,
                        &result_tx,
                        &control,
                        false,
                    )
                    .await;
                }

                let mut worker_handles = Vec::new();
                let tier_connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                for (p_idx, provider) in prio_group.into_iter().enumerate() {
                    let conns = conns_per_provider[p_idx];

                    for _ in 0..conns {
                        let pool = Arc::clone(&pool);
                        let provider = Arc::clone(&provider);
                        let shared = Arc::clone(&shared);
                        let work_notify = Arc::clone(&work_notify);
                        let downstream_groups = Arc::clone(&downstream_groups);
                        let result_tx = result_tx.clone();
                        let control = control.clone();
                        let feeder_done = Arc::clone(&feeder_done);
                        let article_ctx = article_ctx.clone();
                        let decode_budget = decode_budget.clone();
                        let stream_telemetry = Arc::clone(&stream_telemetry);
                        let tier_connections = Arc::clone(&tier_connections);
                        worker_handles.push(tokio::spawn(async move {
                            pool.run_dynamic_stream_worker_with_budget(
                                provider,
                                g_idx,
                                p_idx,
                                max_tries,
                                article_ctx,
                                shared,
                                work_notify,
                                downstream_groups,
                                result_tx,
                                control,
                                feeder_done,
                                decode_yenc_inline,
                                high_priority,
                                decode_budget,
                                max_inflight_hint,
                                Some(stream_telemetry),
                                tier_connections,
                            )
                            .await;
                        }));
                    }
                }

                for h in worker_handles {
                    let _ = h.await;
                }

                // Immediately mark all providers in this group dead and flush any stragglers
                // to downstream tiers (or terminal errors) BEFORE waiting on upstream groups
                // or feeder closure so open-input streams never strand items or deadlock.
                flush_group_stragglers(
                    Some(&esc),
                    &shared,
                    &downstream_groups,
                    &result_tx,
                    &control,
                    true,
                )
                .await;

                // Wait until all upstream groups (and the feeder) have finished before closing
                // downstream groups' input so an early-dying middle tier never cuts off later
                // failovers routed directly past it to a healthy lower tier.
                if let Some((ref prev_flag, ref prev_notify)) = prev_done {
                    loop {
                        let notified = prev_notify.notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if prev_flag.load(Ordering::Acquire)
                            || control.is_stream_stop_sending()
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = control.wait_stream_stop_sending() => break,
                            _ = notified => {}
                        }
                    }
                } else {
                    loop {
                        let notified = work_notify.lifecycle_notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if feeder_done.load(Ordering::Acquire)
                            || control.is_stream_stop_sending()
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = control.wait_stream_stop_sending() => break,
                            _ = notified => {}
                        }
                    }
                }

                // Defense-in-depth second sweep for any straggler items that raced into this
                // group's queue before all providers were marked dead, before signalling
                // downstream input closure.
                flush_group_stragglers(
                    Some(&esc),
                    &shared,
                    &downstream_groups,
                    &result_tx,
                    &control,
                    true,
                )
                .await;

                if let Some((ref next_st, ref next_notify, _)) = downstream_groups.first() {
                    next_st.lock().input_closed = true;
                    my_done_flag.store(true, Ordering::Release);
                    next_notify.notify_waiters();
                } else {
                    my_done_flag.store(true, Ordering::Release);
                }
                my_done_notify.notify_waiters();
            }));
        }

        let _ = feeder_handle.await;
        for h in group_handles {
            let _ = h.await;
        }

        for g_state in group_states {
            let mut st = g_state.lock();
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
            if summary.required_failure.is_none() {
                summary.required_failure = st.required_failure.take();
            }
            if summary.temporary_unavailable.is_none() {
                summary.temporary_unavailable = st.temporary_unavailable.take();
            }
            if summary.auth_failure.is_none() {
                summary.auth_failure = st.auth_failure.take();
            }
            summary.cancelled_items.append(&mut st.cancelled_out);
            summary
                .cancelled_items
                .extend(st.queue.drain(..).map(|q| q.item));
        }

        summary.pipeline_telemetry = stream_telemetry.snapshot_with_phases(
            self.backpressure_monotonic_active_us(),
            control.starvation_snapshot_us(),
        );
        summary
    }
}

/// Distribute a group's worker budget across same-priority providers.
///
/// When `max_connections == 0`, each provider receives its normalized cap (`cap.max(1)`).
/// When `max_connections > 0`, every provider in the tier is guaranteed at least 1 worker
/// (workers acquire permits and open sockets lazily on work, so small inflight limits do not
/// open extra sockets while preventing same-tier failover starvation), and any remaining
/// budget above `caps.len()` is distributed fairly round-robin up to each provider's cap.
pub(super) fn allocate_group_workers(caps: &[usize], max_connections: usize) -> Vec<usize> {
    if caps.is_empty() {
        return Vec::new();
    }
    let normalized: Vec<usize> = caps.iter().map(|&c| c.max(1)).collect();
    if max_connections == 0 {
        return normalized;
    }
    let mut conns = vec![1usize; normalized.len()];
    let mut remaining = max_connections.saturating_sub(normalized.len());
    while remaining > 0 {
        let mut progressed = false;
        for (c, &cap) in conns.iter_mut().zip(normalized.iter()) {
            if remaining == 0 {
                break;
            }
            if *c < cap {
                *c += 1;
                remaining -= 1;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    conns
}
