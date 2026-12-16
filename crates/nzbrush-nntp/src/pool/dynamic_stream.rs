use super::adaptive_depth::StreamPipelineTelemetry;
use super::slots::DynamicGroupNotify;
use super::{
    ArticleProviderContext, DynamicWorkItem, FetchStreamOptions, FetchStreamSummary, FetchWorkItem,
    FetchWorkResult, ProviderAuthFailure, ProviderPool, ProviderRuntime, ProviderWaitScope,
    RequiredServerFailure, StreamControl, TemporaryProviderUnavailable,
};
use crate::protocol::NntpError;
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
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
        let internal_stop = control.tail_stop.clone().unwrap_or_default();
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
            let internal_stop = Arc::clone(&internal_stop);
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
                        _ = wait_dynamic_stop_sending(&control, &internal_stop) => 0,
                        n = work_rx.recv_many(&mut recv_buf, FEEDER_BATCH_CAP) => n,
                    };
                    if got == 0 {
                        break;
                    }
                    for raw in recv_buf.drain(..) {
                        pending_intake.push_back(split(raw));
                    }
                    if is_dynamic_stop_sending(&control, &internal_stop) {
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
                                while !is_dynamic_stop_sending(&control, &internal_stop) {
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
                        if is_dynamic_stop_sending(&control, &internal_stop) {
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
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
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
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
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
                                        _ = wait_dynamic_abort_reads(&control, &internal_stop) => false,
                                        r = feeder_result_tx.send(work_res) => r.is_ok(),
                                    };
                                    if !sent {
                                        internal_stop.store(true, Ordering::SeqCst);
                                        control.notify.notify_waiters();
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
                                internal_stop.store(true, Ordering::SeqCst);
                                control.notify.notify_waiters();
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
                                internal_stop.store(true, Ordering::SeqCst);
                                control.notify.notify_waiters();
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
                                    _ = wait_dynamic_abort_reads(&control, &internal_stop) => false,
                                    r = feeder_result_tx.send(work_res) => r.is_ok(),
                                };
                                if !sent {
                                    internal_stop.store(true, Ordering::SeqCst);
                                    control.notify.notify_waiters();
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
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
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
            let internal_stop = Arc::clone(&internal_stop);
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
                                || is_dynamic_stop_sending(&control, &internal_stop)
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
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => {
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
                        &internal_stop,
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
                        let internal_stop = Arc::clone(&internal_stop);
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
                                internal_stop,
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
                    &internal_stop,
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
                            || is_dynamic_stop_sending(&control, &internal_stop)
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                            _ = notified => {}
                        }
                    }
                } else {
                    loop {
                        let notified = work_notify.lifecycle_notified();
                        tokio::pin!(notified);
                        notified.as_mut().enable();
                        if feeder_done.load(Ordering::Acquire)
                            || is_dynamic_stop_sending(&control, &internal_stop)
                        {
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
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
                    &internal_stop,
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

pub(super) type NextDynamicGroup = (
    Arc<Mutex<DynamicGroupState>>,
    Arc<DynamicGroupNotify>,
    usize,
);
pub(super) type TerminalErrorEntry = (FetchWorkItem, Option<(String, NntpError)>, Vec<String>);

pub(super) struct DynamicQueuedItem {
    pub(super) order_hint: Option<super::OrderedArticleHint>,
    pub(super) item: FetchWorkItem,
    pub(super) group: Option<String>,
    pub(super) post_date: Option<i64>,
    pub(super) retention_excluded: Vec<String>,
    pub(super) attempts_by_provider: Vec<usize>,
    pub(super) done_providers: Vec<bool>,
    pub(super) tried_providers: Vec<String>,
    pub(super) last_error: Option<(String, NntpError)>,
    pub(super) corrupt_payload_err: Option<(String, String)>,
    pub(super) connection_limit_hit: Option<TemporaryProviderUnavailable>,
    pub(super) primary_auth_hit: Option<ProviderAuthFailure>,
    pub(super) saw_healthy_430: bool,
    pub(super) from_corrupt_failover: bool,
    pub(super) retry_guard: Option<super::RetryingWorkGuard>,
}

impl DynamicQueuedItem {
    #[inline]
    pub(super) fn mark_retrying(&mut self, control: &StreamControl) {
        if self.retry_guard.is_none() {
            self.retry_guard = Some(control.enter_retrying_work(self.item.id));
        }
    }
    #[inline]
    pub(super) fn has_healthy_response(&self) -> bool {
        self.saw_healthy_430 || self.corrupt_payload_err.is_some() || self.from_corrupt_failover
    }

    #[inline]
    pub(super) fn is_provider_excluded(&self, name: &str) -> bool {
        self.tried_providers.iter().any(|t| t == name)
            || self.retention_excluded.iter().any(|r| r == name)
    }

    pub(super) fn push_tried_provider(&mut self, srv_name: &str) {
        if !self.tried_providers.iter().any(|s| s == srv_name) {
            self.tried_providers.push(srv_name.to_string());
        }
    }
}

pub(super) struct DynamicGroupState {
    pub(super) queue: VecDeque<DynamicQueuedItem>,
    pub(super) in_flight_total: usize,
    pub(super) idle_waiters: usize,
    pub(super) permit_waiters: usize,
    pub(super) idle_waiters_by_provider: Vec<usize>,
    pub(super) permit_idle_waiters_by_provider: Vec<usize>,
    pub(super) tier_activated: bool,
    pub(super) input_closed: bool,
    pub(super) provider_names: Vec<String>,
    pub(super) alive_providers: Vec<bool>,
    pub(super) live_workers_by_provider: Vec<usize>,
    pub(super) excess_parked_by_provider: Vec<usize>,
    pub(super) ramp_permit_tokens: Vec<usize>,
    pub(super) ramp_success_counter: Vec<usize>,
    pub(super) ramp_success_threshold: Vec<usize>,
    pub(super) cancelled_out: Vec<FetchWorkItem>,
    pub(super) required_failure: Option<RequiredServerFailure>,
    pub(super) temporary_unavailable: Option<TemporaryProviderUnavailable>,
    pub(super) auth_failure: Option<ProviderAuthFailure>,
    pub(super) group_limit_hit: Option<TemporaryProviderUnavailable>,
    pub(super) group_auth_hit: Option<ProviderAuthFailure>,
    pub(super) provider_warnings: Vec<String>,
    pub(super) quota_alerts: Vec<String>,
}

impl DynamicGroupState {
    /// Keep the FIFO head ahead of any new retry so ordinary work always
    /// advances. Never change provider eligibility, group rules or socket order.
    fn enqueue_retry(&mut self, item: DynamicQueuedItem) {
        if let Some(hint) = &item.order_hint {
            if self.queue.len() > 1 && hint.cursor.next_needed.load(Ordering::Relaxed) == hint.order
            {
                hint.cursor.promoted.fetch_add(1, Ordering::Relaxed);
                self.queue.insert(1, item);
                return;
            }
        }
        self.queue.push_back(item);
    }

    pub(super) fn has_other_alive_provider(&self, p_idx: usize) -> bool {
        self.alive_providers
            .iter()
            .enumerate()
            .any(|(i, &alive)| i != p_idx && alive)
    }

    pub(super) fn has_untried_alive_provider(&self, item: &DynamicQueuedItem) -> bool {
        self.alive_providers
            .iter()
            .zip(item.done_providers.iter())
            .any(|(&alive, &done)| alive && !done)
    }

    pub(super) fn has_blocking_temporary_unavailable(&self) -> bool {
        self.temporary_unavailable
            .as_ref()
            .is_some_and(|tu| tu.scope != ProviderWaitScope::JobOnly)
    }

    pub(super) fn pop_for_provider(
        &mut self,
        p_idx: usize,
        required_group: Option<&str>,
    ) -> Option<DynamicQueuedItem> {
        if !self.alive_providers[p_idx]
            || self.required_failure.is_some()
            || self.has_blocking_temporary_unavailable()
            || self.auth_failure.is_some()
        {
            return None;
        }
        if let Some(pos) = self.queue.iter().position(|q| {
            !q.done_providers[p_idx]
                && required_group
                    .map(|rg| q.group.as_deref() == Some(rg))
                    .unwrap_or(true)
        }) {
            let item = self.queue.remove(pos)?;
            self.in_flight_total += 1;
            Some(item)
        } else {
            None
        }
    }

    #[inline]
    pub(super) fn has_eligible_for_provider(
        &self,
        p_idx: usize,
        required_group: Option<&str>,
    ) -> bool {
        if !self.alive_providers[p_idx]
            || self.required_failure.is_some()
            || self.has_blocking_temporary_unavailable()
            || self.auth_failure.is_some()
        {
            return false;
        }
        self.queue.iter().any(|q| {
            !q.done_providers[p_idx]
                && required_group
                    .map(|rg| q.group.as_deref() == Some(rg))
                    .unwrap_or(true)
        })
    }

    #[inline]
    fn should_broadcast_fair_wake(&self) -> bool {
        self.provider_names.len() > 1 || self.excess_parked_by_provider.iter().any(|&p| p > 0)
    }

    /// Pop an eligible item for `p_idx`, yielding to idle waiters of the same provider when
    /// this worker already holds at least one in-flight or queued item.
    #[cfg(test)]
    pub(super) fn pop_for_provider_fair(
        &mut self,
        p_idx: usize,
        required_group: Option<&str>,
        already_busy: bool,
    ) -> (Option<DynamicQueuedItem>, FairShareWake) {
        self.pop_for_provider_fair_with_capacity(p_idx, required_group, already_busy, true)
    }

    /// Pop an eligible item for `p_idx`, yielding only to idle waiters of the same provider that
    /// can actually execute work right now (waiters already holding a permit, or any idle waiter
    /// while the provider still has idle permit capacity).
    pub(super) fn pop_for_provider_fair_with_capacity(
        &mut self,
        p_idx: usize,
        required_group: Option<&str>,
        already_busy: bool,
        has_idle_capacity: bool,
    ) -> (Option<DynamicQueuedItem>, FairShareWake) {
        let has_ready_waiter = self.permit_idle_waiters_by_provider[p_idx] > 0
            || (has_idle_capacity && self.idle_waiters_by_provider[p_idx] > 0);
        if already_busy && has_ready_waiter {
            if self.has_eligible_for_provider(p_idx, required_group) {
                let wake = if self.should_broadcast_fair_wake()
                    || (!has_idle_capacity
                        && self.idle_waiters_by_provider[p_idx]
                            > self.permit_idle_waiters_by_provider[p_idx])
                {
                    FairShareWake::All
                } else {
                    FairShareWake::One
                };
                return (None, wake);
            }
            return (None, FairShareWake::None);
        }
        (
            self.pop_for_provider(p_idx, required_group),
            FairShareWake::None,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FairShareWake {
    None,
    One,
    All,
}

impl FairShareWake {
    #[inline]
    pub(super) fn notify(self, work_notify: &DynamicGroupNotify) {
        match self {
            Self::None => {}
            Self::One => work_notify.notify_work_one(),
            Self::All => work_notify.notify_waiters(),
        }
    }
}

#[inline]
pub(super) fn is_dynamic_stop_sending(control: &StreamControl, internal_stop: &AtomicBool) -> bool {
    control.is_stop_sending() || internal_stop.load(Ordering::SeqCst)
}

#[inline]
pub(super) fn is_dynamic_abort_reads(control: &StreamControl, internal_stop: &AtomicBool) -> bool {
    control.is_abort_reads() || internal_stop.load(Ordering::SeqCst)
}

pub(super) async fn wait_dynamic_stop_sending(control: &StreamControl, internal_stop: &AtomicBool) {
    loop {
        let notified = control.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_dynamic_stop_sending(control, internal_stop) {
            return;
        }
        notified.await;
    }
}

pub(super) async fn wait_dynamic_abort_reads(control: &StreamControl, internal_stop: &AtomicBool) {
    loop {
        let notified = control.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if is_dynamic_abort_reads(control, internal_stop) {
            return;
        }
        notified.await;
    }
}

pub(super) fn try_pop_dynamic_work(
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    required_group: Option<&str>,
    work_notify: &DynamicGroupNotify,
    has_idle_capacity: bool,
) -> Option<DynamicQueuedItem> {
    let (item, wake) = shared.lock().pop_for_provider_fair_with_capacity(
        p_idx,
        required_group,
        true,
        has_idle_capacity,
    );
    wake.notify(work_notify);
    item
}

pub(super) enum DynamicPermitAcquire {
    Acquired(tokio::sync::OwnedSemaphorePermit),
    Preempted,
    Retry,
    Stopped,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn wait_for_permit_or_stream_done(
    provider: &ProviderRuntime,
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    work_notify: &DynamicGroupNotify,
    control: &StreamControl,
    internal_stop: &AtomicBool,
    feeder_done: &AtomicBool,
    high_priority: bool,
) -> DynamicPermitAcquire {
    struct PermitWaiterGuard<'a>(&'a Mutex<DynamicGroupState>);
    impl Drop for PermitWaiterGuard<'_> {
        fn drop(&mut self) {
            let mut st = self.0.lock();
            st.permit_waiters = st.permit_waiters.saturating_sub(1);
        }
    }
    shared.lock().permit_waiters += 1;
    let _permit_waiter_guard = PermitWaiterGuard(shared);

    let mut hp_guard = None;
    loop {
        let notified = work_notify.lifecycle_notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let (should_exit, has_eligible_work) = {
            let st = shared.lock();
            let exit = is_dynamic_stop_sending(control, internal_stop)
                || st.required_failure.is_some()
                || st.has_blocking_temporary_unavailable()
                || st.auth_failure.is_some()
                || !st.alive_providers[p_idx]
                || (st.input_closed
                    && feeder_done.load(Ordering::Acquire)
                    && st.in_flight_total == 0
                    && !st.has_eligible_for_provider(p_idx, None));
            let eligible = !exit && st.has_eligible_for_provider(p_idx, None);
            (exit, eligible)
        };
        if should_exit {
            return DynamicPermitAcquire::Stopped;
        }

        if !high_priority && provider.has_high_priority_waiters() {
            tokio::select! {
                biased;
                _ = wait_dynamic_stop_sending(control, internal_stop) => {
                    return DynamicPermitAcquire::Stopped;
                }
                _ = provider.wait_high_priority_done() => {}
                _ = notified => {}
            }
            continue;
        }

        if !has_eligible_work {
            hp_guard = None;
            if provider.has_idle_capacity() {
                return DynamicPermitAcquire::Retry;
            }
            tokio::select! {
                biased;
                _ = wait_dynamic_stop_sending(control, internal_stop) => {
                    return DynamicPermitAcquire::Stopped;
                }
                _ = notified => {}
                _ = provider.wait_permit_available() => {
                    return DynamicPermitAcquire::Retry;
                }
            }
            continue;
        }

        if let Some(p) = provider.try_acquire_permit() {
            drop(hp_guard);
            return DynamicPermitAcquire::Acquired(p);
        }

        if high_priority {
            if hp_guard.is_none() {
                hp_guard = Some(provider.enter_high_priority());
            }
            tokio::select! {
                biased;
                _ = wait_dynamic_stop_sending(control, internal_stop) => {
                    return DynamicPermitAcquire::Stopped;
                }
                p = provider.acquire_permit() => {
                    drop(hp_guard);
                    return match p {
                        Some(p) => DynamicPermitAcquire::Acquired(p),
                        None => DynamicPermitAcquire::Stopped,
                    };
                }
                _ = notified => {}
            }
        } else {
            tokio::select! {
                biased;
                _ = wait_dynamic_stop_sending(control, internal_stop) => {
                    return DynamicPermitAcquire::Stopped;
                }
                _ = provider.wait_high_priority_start() => {
                    return DynamicPermitAcquire::Preempted;
                }
                p = provider.acquire_permit() => {
                    return match p {
                        Some(p) => DynamicPermitAcquire::Acquired(p),
                        None => DynamicPermitAcquire::Stopped,
                    };
                }
                _ = notified => {}
            }
        }
    }
}

pub(super) type LimitEscalator<'a> =
    Option<&'a (dyn Fn(TemporaryProviderUnavailable) -> TemporaryProviderUnavailable + Sync)>;

/// Re-enqueue `item` at the front of this group's queue only if an untried alive provider
/// still exists in this group; otherwise inherit any applicable group-level limit/auth
/// provenance and immediately route via `route_dynamic_after_provider_done`.
pub(super) fn requeue_or_route_dynamic_item(
    escalate_limit: LimitEscalator<'_>,
    st: &mut DynamicGroupState,
    mut item: DynamicQueuedItem,
    downstream_groups: &[NextDynamicGroup],
    control: &StreamControl,
    internal_stop: &AtomicBool,
    terminal_errors: &mut Vec<TerminalErrorEntry>,
) {
    if st.has_untried_alive_provider(&item) {
        if item.last_error.is_some()
            || !item.tried_providers.is_empty()
            || item.attempts_by_provider.iter().any(|&a| a > 0)
        {
            item.mark_retrying(control);
        }
        st.queue.push_front(item);
        return;
    }
    let group_limit = st
        .group_limit_hit
        .clone()
        .or_else(|| st.temporary_unavailable.clone());
    let group_auth = st
        .group_auth_hit
        .clone()
        .or_else(|| st.auth_failure.clone());
    if item.connection_limit_hit.is_none() {
        item.connection_limit_hit = group_limit
            .as_ref()
            .filter(|tu| !item.is_provider_excluded(&tu.server_name))
            .cloned();
    }
    if !item.has_healthy_response() && item.primary_auth_hit.is_none() {
        item.primary_auth_hit = group_auth
            .as_ref()
            .filter(|af| !item.is_provider_excluded(&af.server_name))
            .cloned();
    }
    // Mark all providers in this dead group done WITHOUT adding untried dead providers to
    // `tried_providers` (untried providers aren't falsely marked as tried).
    item.done_providers.fill(true);
    route_dynamic_after_provider_done(
        escalate_limit,
        st,
        item,
        downstream_groups,
        control,
        internal_stop,
        terminal_errors,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn requeue_dynamic_unsent(
    escalate_limit: LimitEscalator<'_>,
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    to_send: &mut Vec<DynamicQueuedItem>,
    work_notify: &DynamicGroupNotify,
    downstream_groups: &[NextDynamicGroup],
    control: &StreamControl,
    internal_stop: &AtomicBool,
    terminal_errors: &mut Vec<TerminalErrorEntry>,
) {
    if to_send.is_empty() {
        return;
    }
    let mut st = shared.lock();
    st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
    for mut q in to_send.drain(..).rev() {
        q.attempts_by_provider[p_idx] = q.attempts_by_provider[p_idx].saturating_sub(1);
        requeue_or_route_dynamic_item(
            escalate_limit,
            &mut st,
            q,
            downstream_groups,
            control,
            internal_stop,
            terminal_errors,
        );
    }
    work_notify.notify_waiters();
}

pub(super) async fn flush_group_stragglers(
    escalate_limit: LimitEscalator<'_>,
    shared: &Mutex<DynamicGroupState>,
    downstream_groups: &[NextDynamicGroup],
    result_tx: &mpsc::Sender<FetchWorkResult>,
    control: &StreamControl,
    internal_stop: &AtomicBool,
    mark_all_dead: bool,
) {
    let mut straggler_errors = Vec::new();
    {
        let mut st = shared.lock();
        if mark_all_dead {
            st.alive_providers.fill(false);
        }
        if is_dynamic_stop_sending(control, internal_stop) {
            return;
        }
        let queued: Vec<DynamicQueuedItem> = st.queue.drain(..).collect();
        for item in queued {
            if is_dynamic_stop_sending(control, internal_stop) {
                st.queue.push_back(item);
                continue;
            }
            requeue_or_route_dynamic_item(
                escalate_limit,
                &mut st,
                item,
                downstream_groups,
                control,
                internal_stop,
                &mut straggler_errors,
            );
        }
    }
    if !straggler_errors.is_empty() {
        let _ =
            emit_terminal_errors(&mut straggler_errors, result_tx, control, internal_stop).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pop_or_wait_dynamic_work(
    provider: &ProviderRuntime,
    has_open_conn: bool,
    holds_permit: bool,
    stream_telemetry: Option<&StreamPipelineTelemetry>,
    shared: &Mutex<DynamicGroupState>,
    p_idx: usize,
    work_notify: &DynamicGroupNotify,
    control: &StreamControl,
    internal_stop: &AtomicBool,
    feeder_done: &AtomicBool,
) -> Option<DynamicQueuedItem> {
    struct IdleWaiterGuard<'a> {
        shared: &'a Mutex<DynamicGroupState>,
        p_idx: usize,
        holds_permit: bool,
    }
    impl Drop for IdleWaiterGuard<'_> {
        fn drop(&mut self) {
            let mut st = self.shared.lock();
            st.idle_waiters = st.idle_waiters.saturating_sub(1);
            st.idle_waiters_by_provider[self.p_idx] =
                st.idle_waiters_by_provider[self.p_idx].saturating_sub(1);
            if self.holds_permit {
                st.permit_idle_waiters_by_provider[self.p_idx] =
                    st.permit_idle_waiters_by_provider[self.p_idx].saturating_sub(1);
            }
        }
    }

    struct StarvedWaitGuard<'a> {
        provider: &'a ProviderRuntime,
        stream_telemetry: Option<&'a StreamPipelineTelemetry>,
        control: &'a StreamControl,
        started: Instant,
    }
    impl<'a> StarvedWaitGuard<'a> {
        fn enter(
            provider: &'a ProviderRuntime,
            stream_telemetry: Option<&'a StreamPipelineTelemetry>,
            control: &'a StreamControl,
        ) -> Self {
            control.on_starved_enter();
            Self {
                provider,
                stream_telemetry,
                control,
                started: Instant::now(),
            }
        }
    }
    impl Drop for StarvedWaitGuard<'_> {
        fn drop(&mut self) {
            self.control.on_starved_leave();
            let waited_us = self.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
            self.provider.add_worker_starved_wait_us(waited_us);
            if let Some(tel) = self.stream_telemetry {
                tel.add_worker_starved_wait_us(waited_us);
            }
        }
    }

    loop {
        let notified = work_notify.work_notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let track_starved = {
            let mut st = shared.lock();
            if is_dynamic_stop_sending(control, internal_stop)
                || st.required_failure.is_some()
                || st.has_blocking_temporary_unavailable()
                || st.auth_failure.is_some()
                || !st.alive_providers[p_idx]
            {
                return None;
            }
            if let Some(item) = st.pop_for_provider(p_idx, None) {
                return Some(item);
            }
            if st.input_closed && feeder_done.load(Ordering::Acquire) && st.in_flight_total == 0 {
                return None;
            }
            st.idle_waiters += 1;
            st.idle_waiters_by_provider[p_idx] += 1;
            if holds_permit {
                st.permit_idle_waiters_by_provider[p_idx] += 1;
            }
            has_open_conn && !st.input_closed && !feeder_done.load(Ordering::Acquire)
        };
        let _waiter_guard = IdleWaiterGuard {
            shared,
            p_idx,
            holds_permit,
        };
        let _starved_guard =
            track_starved.then(|| StarvedWaitGuard::enter(provider, stream_telemetry, control));

        let stopped = tokio::select! {
            biased;
            _ = wait_dynamic_stop_sending(control, internal_stop) => true,
            _ = notified => false,
        };
        drop(_starved_guard);
        if stopped {
            return None;
        }
    }
}

pub(super) fn route_dynamic_after_provider_done(
    escalate_limit: LimitEscalator<'_>,
    st: &mut DynamicGroupState,
    mut item: DynamicQueuedItem,
    downstream_groups: &[NextDynamicGroup],
    control: &StreamControl,
    internal_stop: &AtomicBool,
    terminal_errors: &mut Vec<TerminalErrorEntry>,
) {
    if st.has_untried_alive_provider(&item) {
        item.mark_retrying(control);
        st.enqueue_retry(item);
        return;
    }

    let had_healthy_response = item.has_healthy_response();
    let mut carried_limit = item.connection_limit_hit.clone();
    let mut carried_auth = item.primary_auth_hit.clone();
    for (next_st, next_notify, next_len) in downstream_groups {
        let mut nst = next_st.lock();
        let done_providers: Vec<bool> = nst
            .provider_names
            .iter()
            .map(|name| item.is_provider_excluded(name))
            .collect();
        if nst
            .alive_providers
            .iter()
            .zip(done_providers.iter())
            .any(|(&alive, &done)| alive && !done)
        {
            item.mark_retrying(control);
            let forwarded = DynamicQueuedItem {
                order_hint: item.order_hint,
                item: item.item,
                group: item.group,
                post_date: item.post_date,
                retention_excluded: item.retention_excluded,
                attempts_by_provider: vec![0; *next_len],
                done_providers,
                tried_providers: item.tried_providers,
                last_error: item.last_error,
                corrupt_payload_err: item.corrupt_payload_err,
                connection_limit_hit: carried_limit,
                primary_auth_hit: carried_auth,
                saw_healthy_430: item.saw_healthy_430,
                from_corrupt_failover: item.from_corrupt_failover,
                retry_guard: item.retry_guard,
            };
            nst.enqueue_retry(forwarded);
            drop(nst);
            next_notify.notify_waiters();
            return;
        }
        if done_providers.iter().any(|&done| !done) {
            if carried_limit.is_none() {
                carried_limit = nst
                    .group_limit_hit
                    .as_ref()
                    .or(nst.temporary_unavailable.as_ref())
                    .filter(|tu| !item.is_provider_excluded(&tu.server_name))
                    .cloned();
            }
            if !had_healthy_response && carried_auth.is_none() {
                carried_auth = nst
                    .group_auth_hit
                    .as_ref()
                    .or(nst.auth_failure.as_ref())
                    .filter(|af| !item.is_provider_excluded(&af.server_name))
                    .cloned();
            }
        }
    }

    if let Some(mut tu) = carried_limit {
        if let Some(esc) = escalate_limit {
            tu = esc(tu);
        }
        // An earlier or intermediate provider was skipped due to temporary concurrent limits
        // or auth-backend outage and no alive fallback could supply the article: keep this
        // segment retryable instead of emitting a terminal ArticleNotFound.
        if st.temporary_unavailable.is_none() {
            st.temporary_unavailable = Some(tu.clone());
        }
        if tu.scope == ProviderWaitScope::JobOnly {
            terminal_errors.push((
                item.item,
                Some((tu.server_name, NntpError::ProviderDeferred(tu.reason))),
                item.tried_providers,
            ));
        } else {
            st.cancelled_out.push(item.item);
            internal_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
        }
    } else if let Some(af) = carried_auth {
        // A primary/sole non-optional provider failed authentication and fallback servers could
        // not supply the article: keep segments retryable and surface the real credential error.
        if st.auth_failure.is_none() {
            st.auth_failure = Some(af);
        }
        st.cancelled_out.push(item.item);
        internal_stop.store(true, Ordering::SeqCst);
        control.notify.notify_waiters();
    } else if let Some((bad_srv, reason)) = item.corrupt_payload_err {
        terminal_errors.push((
            item.item,
            Some((bad_srv, NntpError::CorruptPayload(reason))),
            item.tried_providers,
        ));
    } else if item.saw_healthy_430 {
        let last_430_srv = item
            .last_error
            .and_then(|(s, e)| matches!(e, NntpError::ArticleNotFound).then_some(s))
            .unwrap_or_default();
        terminal_errors.push((
            item.item,
            Some((last_430_srv, NntpError::ArticleNotFound)),
            item.tried_providers,
        ));
    } else {
        terminal_errors.push((item.item, item.last_error, item.tried_providers));
    }
}

pub(super) async fn emit_terminal_errors(
    terminal_errors: &mut Vec<TerminalErrorEntry>,
    result_tx: &mpsc::Sender<FetchWorkResult>,
    control: &StreamControl,
    internal_stop: &AtomicBool,
) -> bool {
    for (item, last_err, tried_providers) in terminal_errors.drain(..) {
        let (provider_id, err) =
            last_err.unwrap_or_else(|| (String::new(), NntpError::ArticleNotFound));
        let work_res = FetchWorkResult {
            id: item.id,
            message_id: item.message_id,
            provider_id,
            outcome: Err(err),
            decoded: None,
            wire_bytes: 0,
            tried_providers,
            memory_permit: None,
        };
        let sent = tokio::select! {
            biased;
            _ = wait_dynamic_abort_reads(control, internal_stop) => false,
            r = result_tx.send(work_res) => r.is_ok(),
        };
        if !sent {
            internal_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
            return false;
        }
    }
    true
}

#[cfg(test)]
#[test]
fn ordered_retry_follows_live_cursor_without_displacing_fifo_head() {
    use super::tests::{make_test_group_state, make_test_queued_item};
    let mut group = make_test_group_state(&["p"], &[true], &[1]);
    let cursor = Arc::new(super::OrderedConsumer::default());
    cursor.advance_to(2);
    let article = |id| {
        let mut q = make_test_queued_item(id, "test", 1);
        q.order_hint = Some(super::OrderedArticleHint {
            order: id,
            cursor: cursor.clone(),
        });
        q
    };
    group.queue.extend([article(5), article(6), article(7)]);
    group.enqueue_retry(article(3));
    group.enqueue_retry(article(2));
    assert_eq!(group.pop_for_provider(0, None).unwrap().item.id, 5);
    assert_eq!(group.pop_for_provider(0, None).unwrap().item.id, 2);
    cursor.advance_to(4);
    group.enqueue_retry(article(4));
    group.enqueue_retry(article(1));
    assert_eq!(cursor.promoted_retries(), 2);
    assert_eq!(
        group.queue.iter().map(|q| q.item.id).collect::<Vec<_>>(),
        [6, 4, 7, 3, 1]
    );
}
