mod connection_depth;

use super::adaptive_depth::StreamPipelineTelemetry;
use super::dynamic_error::{ConnRecovery, DynamicWorkerCtx};
use super::dynamic_queue::{
    pop_or_wait_dynamic_work, try_pop_dynamic_work, wait_for_permit_or_stream_done,
    DynamicGroupState, DynamicPermitAcquire, DynamicQueuedItem, FairShareWake, NextDynamicGroup,
    TerminalErrorEntry,
};
use super::slots::DynamicGroupNotify;
use super::{
    safe_nntp_err, ArticleProviderContext, AsyncDecodeBudget, FetchWorkResult, ProviderPool,
    ProviderRuntime, StreamControl,
};
use crate::client::NntpConnection;
use crate::protocol::NntpError;
use jiff::Timestamp;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// RAII wrapper keeping `ProviderRuntime` and per-stream time-weighted active worker connection
/// gauges exact across normal checkins, reconnect drops, high-priority yields, and cancellations.
struct TrackedWorkerConn<'a> {
    conn: Option<NntpConnection>,
    tier_connections: &'a AtomicUsize,
    provider: &'a ProviderRuntime,
    stream_telemetry: Option<&'a StreamPipelineTelemetry>,
}

impl<'a> TrackedWorkerConn<'a> {
    fn new(
        conn: NntpConnection,
        tier_connections: &'a AtomicUsize,
        provider: &'a ProviderRuntime,
        stream_telemetry: Option<&'a StreamPipelineTelemetry>,
    ) -> Self {
        tier_connections.fetch_add(1, Ordering::Relaxed);
        provider.on_worker_conn_active();
        if let Some(tel) = stream_telemetry {
            tel.on_worker_conn_active();
        }
        Self {
            conn: Some(conn),
            tier_connections,
            provider,
            stream_telemetry,
        }
    }

    fn into_inner(mut self) -> NntpConnection {
        self.conn.take().expect("tracked worker conn already taken")
    }
}

impl Deref for TrackedWorkerConn<'_> {
    type Target = NntpConnection;

    fn deref(&self) -> &Self::Target {
        self.conn
            .as_ref()
            .expect("tracked worker conn already taken")
    }
}

impl DerefMut for TrackedWorkerConn<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn
            .as_mut()
            .expect("tracked worker conn already taken")
    }
}

impl Drop for TrackedWorkerConn<'_> {
    fn drop(&mut self) {
        self.tier_connections.fetch_sub(1, Ordering::Relaxed);
        self.provider.on_worker_conn_inactive();
        if let Some(tel) = self.stream_telemetry {
            tel.on_worker_conn_inactive();
        }
    }
}

/// RAII wrapper ensuring permits released by workers always pay down `shrink_debt` or wake
/// permit-availability waiters even on early exit or task cancellation.
struct WorkerPermit<'a> {
    inner: Option<tokio::sync::OwnedSemaphorePermit>,
    drain: Option<super::slots::DrainClaim>,
    provider: &'a ProviderRuntime,
}

impl<'a> WorkerPermit<'a> {
    fn new(provider: &'a ProviderRuntime) -> Self {
        Self {
            inner: None,
            drain: None,
            provider,
        }
    }

    #[inline]
    fn is_some(&self) -> bool {
        self.inner.is_some()
    }

    #[inline]
    fn is_none(&self) -> bool {
        self.inner.is_none()
    }

    #[inline]
    fn draining(&mut self) -> bool {
        if self.inner.is_none() || !self.provider.has_shrink_debt() {
            self.drain = None;
        } else if self.drain.is_none() {
            self.drain = self.provider.claim_drain();
        }
        self.drain.is_some()
    }

    fn set(&mut self, permit: tokio::sync::OwnedSemaphorePermit) {
        self.drain = None;
        if let Some(old) = self.inner.replace(permit) {
            self.provider.release_permit(old);
        }
    }

    #[inline]
    fn release(&mut self) {
        if let Some(p) = self.inner.take() {
            self.provider.release_permit(p);
            self.drain = None;
        }
    }

    /// Retire our held permit if `shrink_debt > 0`, returning `true` iff the permit was retired.
    fn retire_if_shrunk(&mut self) -> bool {
        if let Some(p) = self.inner.take() {
            self.inner = self.provider.retire_permit_if_shrunk(p);
            self.drain = None;
            return self.inner.is_none();
        }
        false
    }
}

impl Drop for WorkerPermit<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

impl ProviderPool {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_dynamic_stream_worker(
        &self,
        provider: Arc<ProviderRuntime>,
        g_idx: usize,
        p_idx: usize,
        max_tries: usize,
        article_ctx: ArticleProviderContext,
        shared: Arc<Mutex<DynamicGroupState>>,
        work_notify: Arc<DynamicGroupNotify>,
        downstream_groups: Arc<[NextDynamicGroup]>,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
        feeder_done: Arc<AtomicBool>,
        decode_yenc_inline: bool,
        high_priority: bool,
    ) {
        self.run_dynamic_stream_worker_with_budget(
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
            None,
            None,
            None,
            Arc::default(),
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_dynamic_stream_worker_with_budget(
        &self,
        provider: Arc<ProviderRuntime>,
        g_idx: usize,
        p_idx: usize,
        max_tries: usize,
        article_ctx: ArticleProviderContext,
        shared: Arc<Mutex<DynamicGroupState>>,
        work_notify: Arc<DynamicGroupNotify>,
        downstream_groups: Arc<[NextDynamicGroup]>,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
        feeder_done: Arc<AtomicBool>,
        decode_yenc_inline: bool,
        high_priority: bool,
        decode_budget: Option<AsyncDecodeBudget>,
        max_inflight_hint: Option<usize>,
        stream_telemetry: Option<Arc<StreamPipelineTelemetry>>,
        tier_connections: Arc<AtomicUsize>,
    ) {
        struct DynamicLiveWorkerGuard<'a> {
            shared: &'a Mutex<DynamicGroupState>,
            work_notify: &'a DynamicGroupNotify,
            p_idx: usize,
            active: bool,
        }
        impl Drop for DynamicLiveWorkerGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let should_notify = {
                        let mut st = self.shared.lock();
                        st.live_workers_by_provider[self.p_idx] =
                            st.live_workers_by_provider[self.p_idx].saturating_sub(1);
                        let provider_exhausted = st.live_workers_by_provider[self.p_idx] == 0
                            && st.excess_parked_by_provider[self.p_idx] == 0;
                        if provider_exhausted {
                            st.alive_providers[self.p_idx] = false;
                        }
                        provider_exhausted || (st.input_closed && st.in_flight_total == 0)
                    };
                    if should_notify {
                        self.work_notify.notify_waiters();
                    }
                }
            }
        }
        let mut live_guard = DynamicLiveWorkerGuard {
            shared: &shared,
            work_notify: &work_notify,
            p_idx,
            active: true,
        };

        // Snapshot group membership once per worker, outside the queue lock.
        let inventory = provider.server_group();
        let peers: Vec<String> = if inventory == 0 {
            Vec::new()
        } else {
            self.providers
                .lock()
                .iter()
                .filter(|other| !Arc::ptr_eq(other, &provider) && other.server_group() == inventory)
                .map(|other| other.name())
                .collect()
        };
        let env = DynamicWorkerCtx::new(
            &provider,
            (g_idx, p_idx, max_tries),
            &article_ctx,
            (&shared, &work_notify, &downstream_groups),
            &control,
        );
        let send_group = env.send_group();
        let hedge_eligible = g_idx == 0
            && !high_priority
            && decode_yenc_inline
            && control.is_hedge_enabled()
            && !self.is_backup_priority_provider(&provider);
        let initial_depth = provider.target_pipeline_depth().max(1);
        // A temporary feeder gap is not a tail. Use the job-wide remainder
        // and only sockets currently held by this stream in this priority tier.
        let refill_depth = |fair_cap: Option<usize>| {
            // Managed streams combine proportional local and shared pressure caps.
            let managed = decode_budget.as_ref().and_then(|b| {
                b.refill_cap(
                    provider.target_pipeline_depth(),
                    self.is_downstream_backpressured(),
                )
            });
            let depth = match managed {
                Some(cap) if provider.is_adaptive_pipeline() => provider.pipeline_depth_capped(
                    initial_depth,
                    false,
                    Some(cap.min(fair_cap.unwrap_or(cap))),
                ),
                _ => self.pipeline_depth_for_capped(&provider, fair_cap),
            }
            .max(1);
            if depth <= 1 || !provider.is_adaptive_pipeline() {
                return depth;
            }
            tail_depth(
                depth,
                control.remaining_articles.load(Ordering::Relaxed),
                tier_connections.load(Ordering::Relaxed),
            )
        };

        let mut permit = WorkerPermit::new(&provider);
        let mut conn: Option<TrackedWorkerConn<'_>> = None;
        let mut active_group: Option<String> = None;
        let mut conn_adapt = connection_depth::ConnectionDepth::default();
        let mut prev_reply_done_at: Option<Instant> = None;
        let mut local_in_flight: VecDeque<DynamicQueuedItem> =
            VecDeque::with_capacity(initial_depth);
        let mut sent_times: VecDeque<Instant> = VecDeque::with_capacity(initial_depth);
        let mut to_send: Vec<DynamicQueuedItem> = Vec::with_capacity(initial_depth);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();
        let mut was_ramp_probe = false;
        let mut pipelined_reply = false;

        let record_pop = |mut q: DynamicQueuedItem, label: &'static str| -> DynamicQueuedItem {
            q.attempts_by_provider[p_idx] += 1;
            if q.attempts_by_provider[p_idx] > 1 {
                self.total_retries.fetch_add(1, Ordering::Relaxed);
                tracing::trace!(
                    component = "nntp",
                    server = %env.srv_name(),
                    message_id = %q.item.message_id,
                    attempt = q.attempts_by_provider[p_idx],
                    max_tries,
                    "{label}"
                );
            }
            q
        };

        loop {
            if control.is_stream_abort_reads() {
                break;
            }

            // A different stream may have suspended this provider. Route any
            // outstanding work to peers through the normal failure path.
            if provider.pipeline_blocked() {
                if conn.take().is_some() {
                    provider.record_conn_closed();
                }
                self.recover_dynamic_conn_error(
                    &env,
                    false,
                    false,
                    NntpError::Protocol("Server rejected pipelining".into()),
                    None,
                    &mut local_in_flight,
                    &mut to_send,
                    &mut terminal_errors,
                    &result_tx,
                )
                .await;
                break;
            }
            // If a high-priority stream needs permits on this provider and we have no commands
            // in flight, immediately return our warm connection + permit and wait until
            // high-priority permit acquisition completes.
            if !high_priority
                && provider.has_high_priority_waiters()
                && local_in_flight.is_empty()
                && to_send.is_empty()
            {
                if let Some(c) = conn.take() {
                    self.checkin_conn(&provider, c.into_inner());
                    active_group = None;
                    prev_reply_done_at = None;
                }
                permit.release();
                if !shared.lock().alive_providers[p_idx] {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = control.wait_stream_stop_sending() => break,
                    _ = provider.wait_high_priority_done() => {}
                }
                continue;
            }

            // Invariant 2: When idle and holding a permit after a live connection shrink,
            // pay down `shrink_debt` immediately and release the excess connection.
            if local_in_flight.is_empty()
                && to_send.is_empty()
                && permit.is_some()
                && provider.has_shrink_debt()
                && permit.retire_if_shrunk()
            {
                if let Some(c) = conn.take() {
                    self.checkin_conn(&provider, c.into_inner());
                    active_group = None;
                    prev_reply_done_at = None;
                }
                continue;
            }

            // Never carry a slow link's penalty across checkout or reconnect.
            if local_in_flight.is_empty() {
                pipelined_reply = false;
            }
            if conn.is_none() || !provider.is_adaptive_pipeline() {
                conn_adapt = connection_depth::ConnectionDepth::default();
            }

            // Step 1: Fill the sliding window ONLY when `stop_sending` is NOT set and not preempted.
            let mut hedge = None;
            let mut hp_preempted = false;
            let mut shrink_triggered = false;
            if !control.is_stream_stop_sending() {
                if local_in_flight.is_empty() && to_send.is_empty() {
                    if !high_priority && provider.has_high_priority_waiters() {
                        hp_preempted = true;
                    } else if permit.is_none() && !provider.has_idle_capacity() {
                        // Invariant 1 & 3: Permit-less workers do not register as `idle_waiters`
                        // or pop work while no permit capacity is available.
                        match wait_for_permit_or_stream_done(
                            &provider,
                            &shared,
                            p_idx,
                            &work_notify,
                            &control,
                            &feeder_done,
                            high_priority,
                        )
                        .await
                        {
                            DynamicPermitAcquire::Acquired(p) => {
                                permit.set(p);
                                continue;
                            }
                            DynamicPermitAcquire::Preempted | DynamicPermitAcquire::Retry => {
                                continue;
                            }
                            DynamicPermitAcquire::Stopped => break,
                        }
                    } else {
                        let has_open_conn = conn.is_some();
                        let holds_permit = permit.is_some();
                        let first_popped = if holds_permit && !high_priority {
                            tokio::select! {
                                biased;
                                _ = provider.wait_high_priority_start() => {
                                    hp_preempted = true;
                                    #[cfg(test)]
                                    provider.notify_test_hp_preempt_fired().await;
                                    None
                                }
                                _ = provider.wait_shrink_debt() => {
                                    shrink_triggered = true;
                                    None
                                }
                                res = pop_or_wait_dynamic_work(
                                    &provider,
                                    has_open_conn,
                                    true,
                                    stream_telemetry.as_deref(),
                                    &shared,
                                    p_idx,
                                    &work_notify,
                                    &control,
                                    &feeder_done,
                                ) => res,
                                // Last in the biased select: only advertise after
                                // ordinary work, preemption and shrink all park.
                                h = control.wait_hedge(&provider, &active_group, &result_tx, {
                                    let shared = Arc::clone(&shared);
                                    move |item| shared.lock().cancelled_out.push(item)
                                }),
                                    if has_open_conn && hedge_eligible => {
                                    hedge = Some(h);
                                    None
                                }
                            }
                        } else if holds_permit {
                            tokio::select! {
                                biased;
                                _ = provider.wait_shrink_debt() => {
                                    shrink_triggered = true;
                                    None
                                }
                                res = pop_or_wait_dynamic_work(
                                    &provider,
                                    has_open_conn,
                                    true,
                                    stream_telemetry.as_deref(),
                                    &shared,
                                    p_idx,
                                    &work_notify,
                                    &control,
                                    &feeder_done,
                                ) => res,
                            }
                        } else {
                            pop_or_wait_dynamic_work(
                                &provider,
                                has_open_conn,
                                false,
                                stream_telemetry.as_deref(),
                                &shared,
                                p_idx,
                                &work_notify,
                                &control,
                                &feeder_done,
                            )
                            .await
                        };
                        if let Some(q) = first_popped {
                            to_send.push(record_pop(q, "Retrying article in dynamic stream"));
                        }
                    }
                }

                if (!local_in_flight.is_empty() || !to_send.is_empty())
                    && !hp_preempted
                    && !shrink_triggered
                    && !permit.draining()
                    && !control.is_stream_stop_sending()
                {
                    let live = shared.lock().live_workers_by_provider[p_idx];
                    let fair_cap =
                        fair_share_depth_cap(max_inflight_hint, live, provider.max_connections());
                    let target_depth = conn_adapt.cap(refill_depth(fair_cap));
                    if let Some(ref tel) = stream_telemetry {
                        tel.record_effective_depth(target_depth);
                    }
                    while local_in_flight.len() + to_send.len() < target_depth {
                        if control.is_stream_stop_sending() || permit.draining() {
                            break;
                        }
                        if !high_priority && provider.has_high_priority_waiters() {
                            hp_preempted = true;
                            break;
                        }
                        let req_group = if send_group {
                            active_group
                                .as_deref()
                                .or_else(|| to_send.first().and_then(|q| q.group.as_deref()))
                        } else {
                            None
                        };
                        match try_pop_dynamic_work(
                            &shared,
                            p_idx,
                            req_group,
                            &work_notify,
                            provider.has_idle_capacity(),
                        ) {
                            Some(q) => {
                                to_send.push(record_pop(q, "Retrying article in dynamic stream"));
                            }
                            None => break,
                        }
                    }
                }
            }

            // If `stop_sending` flipped while popping, NEVER send `to_send`: return them immediately!
            if control.is_stream_stop_sending() && !to_send.is_empty() {
                env.cancel_unsent(&mut to_send);
            }

            if let Some(h) = &hedge {
                if control.is_stream_stop_sending()
                    || provider.has_high_priority_waiters()
                    || provider.has_shrink_debt()
                    || self.is_backup_priority_provider(&provider)
                    || !provider.is_available(h.date)
                {
                    continue;
                }
                let c = conn.as_mut().expect("hedges only use warm connections");
                c.clear_queued_commands();
                c.queue_body_command(&h.work.item.message_id);
                let sent = tokio::select! {
                    biased;
                    _ = control.wait_stream_abort_reads() => false,
                    result = c.flush_commands() => result.is_ok(),
                };
                if !sent {
                    conn = None;
                    active_group = None;
                    prev_reply_done_at = None;
                    provider.record_conn_closed();
                    continue;
                }
            } else if local_in_flight.is_empty() && to_send.is_empty() {
                if shrink_triggered && !control.is_stream_stop_sending() {
                    continue;
                }
                if !high_priority
                    && (hp_preempted || provider.has_high_priority_waiters())
                    && !control.is_stream_stop_sending()
                {
                    continue;
                }
                break;
            }

            // Step 2: Acquire permit lazily, connect lazily, and send `to_send` ONLY if not stopped.
            if !to_send.is_empty() {
                if permit.is_none() {
                    if !high_priority && provider.has_high_priority_waiters() {
                        if !self
                            .requeue_unsent_and_emit(
                                &env,
                                &mut to_send,
                                &mut terminal_errors,
                                &result_tx,
                            )
                            .await
                        {
                            break;
                        }
                        continue;
                    }
                    if let Some(p) = provider.try_acquire_permit() {
                        permit.set(p);
                    } else {
                        // Invariant 1: NEVER hold popped work while blocking on permit acquisition!
                        // Requeue immediately so permit-holding workers can drain without deadlock.
                        if !self
                            .requeue_unsent_and_emit(
                                &env,
                                &mut to_send,
                                &mut terminal_errors,
                                &result_tx,
                            )
                            .await
                        {
                            break;
                        }
                        match wait_for_permit_or_stream_done(
                            &provider,
                            &shared,
                            p_idx,
                            &work_notify,
                            &control,
                            &feeder_done,
                            high_priority,
                        )
                        .await
                        {
                            DynamicPermitAcquire::Acquired(p) => {
                                permit.set(p);
                                continue;
                            }
                            DynamicPermitAcquire::Preempted | DynamicPermitAcquire::Retry => {
                                continue;
                            }
                            DynamicPermitAcquire::Stopped => {
                                if local_in_flight.is_empty() {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                }

                if control.is_stream_stop_sending() {
                    env.cancel_unsent(&mut to_send);
                    if local_in_flight.is_empty() {
                        break;
                    }
                    continue;
                }

                if conn.is_none() {
                    let connect_res = tokio::select! {
                        biased;
                        _ = control.wait_stream_stop_sending() => None,
                        res = self.checkout_conn(&provider, &article_ctx) => Some(res),
                    };
                    match connect_res {
                        None => {
                            env.cancel_unsent(&mut to_send);
                            break;
                        }
                        Some(Ok(c)) => {
                            if was_ramp_probe {
                                shared.lock().ramp_success_threshold[p_idx] = 16;
                                was_ramp_probe = false;
                            }
                            active_group = c.current_group().map(str::to_owned);
                            prev_reply_done_at = None;
                            conn = Some(TrackedWorkerConn::new(
                                c,
                                &tier_connections,
                                &provider,
                                stream_telemetry.as_deref(),
                            ));
                        }
                        Some(Err(e)) => {
                            prev_reply_done_at = None;
                            sent_times.clear();
                            if !e.is_no_such_group() {
                                provider.record_pipeline_backoff();
                            }
                            if control.is_stream_stop_sending() {
                                break;
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            let was_limit = e.is_connection_limit();
                            match self
                                .recover_dynamic_conn_error(
                                    &env,
                                    true,
                                    need_backoff,
                                    e,
                                    None,
                                    &mut local_in_flight,
                                    &mut to_send,
                                    &mut terminal_errors,
                                    &result_tx,
                                )
                                .await
                            {
                                ConnRecovery::Retry => continue,
                                ConnRecovery::Exit {
                                    provider_stopped,
                                    emitted_ok,
                                } => {
                                    if was_limit && provider_stopped {
                                        live_guard.active = false;
                                        if emitted_ok
                                            && env
                                                .park_for_ramp_probe(
                                                    &feeder_done,
                                                    || permit.release(),
                                                    &mut was_ramp_probe,
                                                    &mut live_guard.active,
                                                )
                                                .await
                                        {
                                            continue;
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }

                // Switch newsgroup when `send_group` is enabled and no pipelined replies are pending.
                if send_group && local_in_flight.is_empty() {
                    if let Some(target_g) = to_send[0].group.clone() {
                        if active_group.as_deref() != Some(target_g.as_str()) {
                            let group_res = if let Some(ref mut c) = conn {
                                tokio::select! {
                                    biased;
                                    _ = control.wait_stream_abort_reads() => None,
                                    res = c.ensure_group(&target_g) => Some(res),
                                }
                            } else {
                                Some(Ok(()))
                            };
                            let group_err = match group_res {
                                None => {
                                    conn = None;
                                    sent_times.clear();
                                    provider.record_conn_closed();
                                    break;
                                }
                                Some(Ok(())) => {
                                    if conn.is_some() {
                                        active_group = Some(target_g);
                                    }
                                    None
                                }
                                Some(Err(e)) if e.is_no_such_group() => None,
                                Some(Err(e)) => Some(e),
                            };
                            if let Some(e) = group_err {
                                conn = None;
                                active_group = None;
                                prev_reply_done_at = None;
                                sent_times.clear();
                                provider.record_pipeline_backoff();
                                provider.record_conn_closed();
                                if control.is_stream_stop_sending() {
                                    break;
                                }
                                let need_backoff = e.is_transient_reconnectable();
                                match self
                                    .recover_dynamic_conn_error(
                                        &env,
                                        false,
                                        need_backoff,
                                        e,
                                        None,
                                        &mut local_in_flight,
                                        &mut to_send,
                                        &mut terminal_errors,
                                        &result_tx,
                                    )
                                    .await
                                {
                                    ConnRecovery::Retry => continue,
                                    ConnRecovery::Exit { .. } => break,
                                }
                            }
                        }
                    }
                }

                // Final race-free gate IMMEDIATELY before writing any `BODY` command to the wire.
                if control.is_stream_stop_sending() {
                    env.cancel_unsent(&mut to_send);
                    if local_in_flight.is_empty() {
                        break;
                    }
                    continue;
                }
                if local_in_flight.is_empty()
                    && !high_priority
                    && provider.has_high_priority_waiters()
                {
                    if !self
                        .requeue_unsent_and_emit(
                            &env,
                            &mut to_send,
                            &mut terminal_errors,
                            &result_tx,
                        )
                        .await
                    {
                        break;
                    }
                    continue;
                }

                if let Some(ref mut c) = conn {
                    c.clear_queued_commands();
                    for q in &to_send {
                        c.queue_body_command(&q.item.message_id);
                    }
                    let flush_res = tokio::select! {
                        biased;
                        _ = control.wait_stream_abort_reads() => None,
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
                            let flushed_at = Instant::now();
                            if local_in_flight.is_empty() {
                                prev_reply_done_at = None;
                            }
                            for _ in 0..to_send.len() {
                                sent_times.push_back(flushed_at);
                            }
                            local_in_flight.extend(to_send.drain(..));
                        }
                        Some(Err(e)) => {
                            conn = None;
                            active_group = None;
                            prev_reply_done_at = None;
                            sent_times.clear();
                            provider.record_pipeline_backoff();
                            provider.record_conn_closed();
                            if control.is_stream_stop_sending() {
                                break;
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            match self
                                .recover_dynamic_conn_error(
                                    &env,
                                    false,
                                    need_backoff,
                                    e,
                                    None,
                                    &mut local_in_flight,
                                    &mut to_send,
                                    &mut terminal_errors,
                                    &result_tx,
                                )
                                .await
                            {
                                ConnRecovery::Retry => continue,
                                ConnRecovery::Exit { .. } => break,
                            }
                        }
                    }
                }
            }

            if hedge.is_none() && local_in_flight.is_empty() {
                continue;
            }

            // Step 3: Read ONE reply from the head of `local_in_flight`.
            // Note: races ONLY against `abort_reads` (NOT `stop_sending`), so commands already
            // written to the socket drain cleanly on pause without losing or re-requesting articles!
            let expected_bytes = hedge.as_ref().map_or_else(
                || local_in_flight.front().unwrap().item.expected_bytes,
                |h| h.work.item.expected_bytes,
            );
            let c = conn
                .as_mut()
                .expect("connection must be active while commands are in flight");
            let hedge_start = hedge.as_ref().map(|_| c.response_bytes_received());
            let status_step = tokio::select! {
                biased;
                _ = control.wait_stream_abort_reads() => None,
                res = c.begin_body_response() => Some(res),
            };
            let Some((start_wire, status_res)) = status_step else {
                if let (Some(start), Some(tel)) = (hedge_start, stream_telemetry.as_ref()) {
                    tel.add_hedge_wire_bytes(c.response_bytes_received().saturating_sub(start));
                }

                conn = None;
                provider.record_conn_closed();
                break;
            };

            let mut permit_wait_elapsed = Duration::ZERO;
            let mut body_permit = None;
            let read_res = match status_res {
                Err(err_pair) => Some(c.finish_body_status_error(start_wire, err_pair)),
                Ok(()) => 'body_ok: {
                    let mut size_hint = expected_bytes;
                    if let Some(ref dbudget) = decode_budget {
                        let peek_res = tokio::select! {
                            biased;
                            _ = control.wait_stream_abort_reads() => None,
                            res = c.peek_yenc_payload_len_hint() => Some(res),
                        };
                        let header_len = match peek_res {
                            None => break 'body_ok None,
                            Some(Err(e)) => {
                                break 'body_ok Some(
                                    c.finish_body_status_error(start_wire, (e, false)),
                                );
                            }
                            Some(Ok(hlen)) => hlen,
                        };
                        if let Some(hlen) = header_len {
                            size_hint = hlen;
                        }
                        let reserve_bytes = compute_article_budget_reservation(
                            decode_yenc_inline,
                            header_len,
                            expected_bytes,
                            dbudget.capacity_bytes(),
                        );
                        let wait_started = Instant::now();
                        match dbudget.acquire_for_article(reserve_bytes, &control).await {
                            Some(p) => {
                                permit_wait_elapsed = wait_started.elapsed();
                                body_permit = Some(p);
                            }
                            None => {
                                break 'body_ok None;
                            }
                        }
                    }
                    if decode_yenc_inline {
                        tokio::select! {
                            biased;
                            _ = control.wait_stream_abort_reads() => None,
                            res = c.finish_yenc_body_payload(start_wire, size_hint) => {
                                let (out, wire, healthy) = res;
                                Some((
                                    out.map(|(blen, dec)| (blen as u64, Vec::new(), Some(dec))),
                                    wire,
                                    healthy,
                                ))
                            }
                        }
                    } else {
                        tokio::select! {
                            biased;
                            _ = control.wait_stream_abort_reads() => None,
                            res = c.finish_raw_body_payload(start_wire, size_hint) => {
                                let (out, wire, healthy) = res;
                                Some((out.map(|body| (body.len() as u64, body, None)), wire, healthy))
                            }
                        }
                    }
                }
            };

            if let (Some(start), Some(tel)) = (hedge_start, stream_telemetry.as_ref()) {
                tel.add_hedge_wire_bytes(c.response_bytes_received().saturating_sub(start));
            }
            let Some((outcome, wire_bytes, healthy)) = read_res else {
                drop(body_permit);
                conn = None;
                provider.record_conn_closed();
                break;
            };

            // Reuse the bounded decoder but settle the speculative request
            // locally. A copy cannot initiate retries or change stream policy.
            if let Some(mut h) = hedge {
                if !healthy {
                    conn = None;
                    active_group = None;
                    provider.record_conn_closed();
                }
                prev_reply_done_at = None;
                provider.on_article_tried();
                let (outcome, decoded) = match outcome {
                    Ok((bytes, body, decoded)) => {
                        if let Some(p) = body_permit.as_mut() {
                            p.adjust_to(
                                decoded
                                    .as_ref()
                                    .and_then(|d| d.as_ref().ok())
                                    .map_or(0, |f| f.data.len()),
                            );
                        }
                        if decoded.as_ref().is_some_and(Result::is_ok) {
                            provider.on_article_success(bytes, Timestamp::now());
                        } else {
                            provider.on_article_failed();
                            provider.record_bytes_at(bytes, Timestamp::now());
                        }
                        self.record_downloaded_bytes(bytes, &control).await;
                        (Ok(body), decoded)
                    }
                    Err(err) => {
                        // Match ordinary BODY accounting without retrying a copy.
                        match &err {
                            NntpError::ArticleNotFound => provider.on_article_not_found(),
                            e if e.is_temporary_provider_backoff() => {}
                            _ => provider.on_article_failed(),
                        }
                        (Err(err), None)
                    }
                };
                let result = FetchWorkResult {
                    id: h.work.item.id,
                    message_id: std::mem::take(&mut h.work.item.message_id),
                    provider_id: env.srv_name().to_owned(),
                    outcome,
                    decoded,
                    wire_bytes,
                    tried_providers: vec![env.srv_name().to_owned()],
                    memory_permit: body_permit,
                };
                h.finish(result);
                continue;
            }

            // The rejection may be the last response in a multi-command window.
            let overlapped = pipelined_reply || local_in_flight.len() > 1;
            pipelined_reply = local_in_flight.len() > 1;
            if overlapped
                && outcome.as_ref().is_err_and(|e| e.is_pipeline_refusal())
                && !control.is_stream_stop_sending()
                && provider.retry_pipeline_refusal(c.pool_generation())
            {
                drop(body_permit);
                conn = None;
                active_group = None;
                prev_reply_done_at = None;
                pipelined_reply = false;
                sent_times.clear();
                provider.record_conn_closed();
                provider.on_article_tried();
                provider.on_article_failed();
                // No BODY was confirmed. Restore the whole window without charging
                // the article retry budget or losing the head on a 5xx response.
                to_send.extend(local_in_flight.drain(..));
                if !self
                    .requeue_unsent_and_emit(&env, &mut to_send, &mut terminal_errors, &result_tx)
                    .await
                {
                    break;
                }
                continue;
            }
            let status_received_at = conn.as_ref().and_then(|c| c.last_status_received_at());
            let reply_done_at = Instant::now();
            let mut current = local_in_flight.pop_front().unwrap();
            let sent_at = sent_times.pop_front();
            let local_memory_waited = permit_wait_elapsed >= Duration::from_millis(1);
            if permit_wait_elapsed > Duration::ZERO {
                for t in &mut sent_times {
                    *t += permit_wait_elapsed;
                }
            }
            let transfer_start = sent_at
                .map(|sent| prev_reply_done_at.map_or(sent, |prev_done| sent.max(prev_done)));
            let cmd_elapsed = sent_at
                .map(|t| {
                    reply_done_at
                        .saturating_duration_since(t)
                        .saturating_sub(permit_wait_elapsed)
                })
                .unwrap_or_default();
            let service_elapsed = transfer_start
                .map(|start| {
                    reply_done_at
                        .saturating_duration_since(start)
                        .saturating_sub(permit_wait_elapsed)
                })
                .unwrap_or(cmd_elapsed);
            let first_byte_rtt = match (transfer_start, status_received_at) {
                (Some(baseline), Some(status_at)) => {
                    Some(status_at.saturating_duration_since(baseline))
                }
                _ => None,
            };
            if healthy {
                prev_reply_done_at = Some(reply_done_at);
            } else {
                prev_reply_done_at = None;
            }
            provider.on_article_tried();

            match outcome {
                Ok((blen, _body, Some(Err(yenc_err)))) => {
                    drop(body_permit);
                    let yenc_err_str = yenc_err.to_string();
                    provider.on_command_success();
                    provider.on_article_failed();
                    provider.record_bytes_at(blen, Timestamp::now());
                    self.record_downloaded_bytes(blen, &control).await;

                    tracing::debug!(
                        component = "nntp",
                        server = %env.srv_name(),
                        message_id = %current.item.message_id,
                        body_bytes = blen,
                        wire_bytes,
                        reason = %yenc_err_str,
                        "Inline yEnc/CRC decode failed; failing over to remaining providers"
                    );

                    if !self
                        .finish_dynamic_item_and_emit(
                            &env,
                            current,
                            &mut terminal_errors,
                            &result_tx,
                            |cur, srv_name| {
                                cur.corrupt_payload_err =
                                    Some((srv_name.to_string(), yenc_err_str.clone()));
                                cur.last_error = Some((
                                    srv_name.to_string(),
                                    NntpError::CorruptPayload(yenc_err_str),
                                ));
                            },
                        )
                        .await
                    {
                        break;
                    }
                }
                Ok((blen, body, decoded)) => {
                    let actual_resident = match &decoded {
                        Some(Ok(frame)) => frame.data.len().saturating_add(body.len()),
                        _ => body.len(),
                    };
                    if let Some(ref mut p) = body_permit {
                        p.adjust_to(actual_resident);
                    }
                    provider.on_article_success(blen, Timestamp::now());
                    self.record_downloaded_bytes(blen, &control).await;

                    let saturated;
                    let mut post_wake = FairShareWake::None;
                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if st.excess_parked_by_provider[p_idx] > 0
                            && !st.queue.is_empty()
                            && st.ramp_permit_tokens[p_idx] == 0
                        {
                            st.ramp_success_counter[p_idx] += 1;
                            if st.ramp_success_counter[p_idx] >= st.ramp_success_threshold[p_idx] {
                                st.ramp_success_counter[p_idx] = 0;
                                st.ramp_permit_tokens[p_idx] = 1;
                                post_wake = FairShareWake::All;
                            }
                        }
                        if st.quality.len() > 1
                            && !local_memory_waited
                            && !self.is_downstream_backpressured()
                        {
                            st.quality[p_idx].observe(blen, service_elapsed);
                        }
                        let queue_has_backlog = !self.is_downstream_backpressured()
                            && !local_memory_waited
                            && st.queue.iter().any(|q| !q.done_providers[p_idx]);
                        saturated = queue_has_backlog;
                        if queue_has_backlog
                            && provider.is_adaptive_pipeline()
                            && self.limiter.limit_bps() == 0
                        {
                            if let Some(peer_bps) = provider.adaptive_peer_bps_share() {
                                // Bound instantaneous rates (buffered responses)
                                // by the provider's sustained per-socket share.
                                conn_adapt.observe(
                                    wire_bytes.max(blen),
                                    service_elapsed,
                                    first_byte_rtt,
                                    peer_bps,
                                );
                            } else {
                                conn_adapt = connection_depth::ConnectionDepth::default();
                            }
                        }
                        provider.record_pipeline_command_metrics(
                            1,
                            wire_bytes.max(blen),
                            cmd_elapsed,
                            service_elapsed,
                            first_byte_rtt,
                            queue_has_backlog,
                        );
                        if let Some(ref tel) = stream_telemetry {
                            tel.record_command_latencies(cmd_elapsed, first_byte_rtt);
                        }
                        let can_topup = healthy
                            && !provider.pipeline_blocked()
                            && conn.is_some()
                            && !permit.draining()
                            && !control.is_stream_stop_sending()
                            && (high_priority || !provider.has_high_priority_waiters())
                            && (!send_group || active_group.is_some());
                        if can_topup
                            && !(st.input_closed && st.in_flight_total == 0 && st.queue.is_empty())
                        {
                            let fair_cap = fair_share_depth_cap(
                                max_inflight_hint,
                                st.live_workers_by_provider[p_idx],
                                provider.max_connections(),
                            );
                            let post_target_depth = conn_adapt.cap(refill_depth(fair_cap));
                            if let Some(ref tel) = stream_telemetry {
                                tel.record_effective_depth(post_target_depth);
                            }
                            let req_group = if send_group {
                                active_group.as_deref()
                            } else {
                                None
                            };
                            let has_idle_cap = provider.has_idle_capacity();
                            while local_in_flight.len() + to_send.len() < post_target_depth {
                                let already_busy =
                                    !local_in_flight.is_empty() || !to_send.is_empty();
                                let (next_q, wake) = st.pop_for_provider_fair_with_capacity(
                                    p_idx,
                                    req_group,
                                    already_busy,
                                    has_idle_cap,
                                );
                                if wake != FairShareWake::None && post_wake != FairShareWake::All {
                                    post_wake = wake;
                                }
                                let Some(next_q) = next_q else {
                                    break;
                                };
                                to_send.push(record_pop(
                                    next_q,
                                    "Retrying article in dynamic stream pipeline top-up",
                                ));
                            }
                        }
                        if (st.input_closed && st.in_flight_total == 0)
                            || (high_priority
                                && provider.has_high_priority_waiters()
                                && !st.has_eligible_for_provider(p_idx, None))
                        {
                            post_wake = FairShareWake::All;
                        }
                    }
                    post_wake.notify(&work_notify);
                    if !high_priority && !provider.has_high_priority_waiters() {
                        provider.observe_connections(
                            blen,
                            saturated,
                            self.limiter.limit_bps() == 0,
                        );
                    }

                    let mut topup_conn_err: Option<NntpError> = None;
                    if !to_send.is_empty() {
                        if control.is_stream_stop_sending() {
                            env.cancel_unsent(&mut to_send);
                        } else if let Some(ref mut c) = conn {
                            c.clear_queued_commands();
                            for q in &to_send {
                                c.queue_body_command(&q.item.message_id);
                            }
                            let flush_res = tokio::select! {
                                biased;
                                _ = control.wait_stream_abort_reads() => None,
                                res = c.flush_commands() => Some(res),
                            };
                            match flush_res {
                                Some(Ok(())) => {
                                    let flushed_at = Instant::now();
                                    if local_in_flight.is_empty() {
                                        prev_reply_done_at = None;
                                    }
                                    for _ in 0..to_send.len() {
                                        sent_times.push_back(flushed_at);
                                    }
                                    local_in_flight.extend(to_send.drain(..));
                                }
                                None => {
                                    conn = None;
                                    active_group = None;
                                    prev_reply_done_at = None;
                                    sent_times.clear();
                                    provider.record_conn_closed();
                                }
                                Some(Err(e)) => {
                                    conn = None;
                                    active_group = None;
                                    prev_reply_done_at = None;
                                    sent_times.clear();
                                    provider.record_pipeline_backoff();
                                    provider.record_conn_closed();
                                    topup_conn_err = Some(e);
                                }
                            }
                        }
                    }

                    drop(current.retry_guard.take());
                    current.push_tried_provider(env.srv_name());
                    let work_res = FetchWorkResult {
                        id: current.item.id,
                        message_id: current.item.message_id,
                        provider_id: env.srv_name().to_owned(),
                        outcome: Ok(body),
                        decoded,
                        wire_bytes,
                        tried_providers: current.tried_providers,
                        memory_permit: body_permit,
                    };
                    match result_tx.try_send(work_res) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(work_res)) => {
                            let sent = tokio::select! {
                                biased;
                                _ = control.wait_stream_abort_reads() => false,
                                r = result_tx.send(work_res) => r.is_ok(),
                            };
                            if !sent {
                                control.request_tail_stop();
                                break;
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            control.request_tail_stop();
                            break;
                        }
                    }

                    if let Some(e) = topup_conn_err {
                        if control.is_stream_stop_sending() {
                            break;
                        }
                        let need_backoff = e.is_transient_reconnectable();
                        if matches!(
                            self.recover_dynamic_conn_error(
                                &env,
                                false,
                                need_backoff,
                                e,
                                None,
                                &mut local_in_flight,
                                &mut to_send,
                                &mut terminal_errors,
                                &result_tx,
                            )
                            .await,
                            ConnRecovery::Exit { .. }
                        ) {
                            break;
                        }
                    }
                }
                Err(NntpError::ArticleNotFound) => {
                    drop(body_permit);
                    provider.on_article_not_found();
                    if !high_priority {
                        provider.observe_connections(0, false, self.speed_limit_bps() == 0);
                    }
                    if !local_memory_waited && !self.is_downstream_backpressured() {
                        let mut st = shared.lock();
                        if st.quality.len() > 1 {
                            st.quality[p_idx].observe(0, service_elapsed);
                        }
                    }
                    tracing::trace!(
                        component = "nntp",
                        server = %env.srv_name(),
                        message_id = %current.item.message_id,
                        "Article not found (430)"
                    );
                    if !self
                        .finish_dynamic_item_and_emit(
                            &env,
                            current,
                            &mut terminal_errors,
                            &result_tx,
                            |cur, srv_name| {
                                cur.saw_healthy_430 = true;
                                for peer in &peers {
                                    cur.push_tried_provider(peer);
                                }
                                cur.last_error =
                                    Some((srv_name.to_string(), NntpError::ArticleNotFound));
                            },
                        )
                        .await
                    {
                        break;
                    }
                }
                Err(e) if healthy => {
                    drop(body_permit);
                    provider.on_article_failed();
                    provider.record_pipeline_backoff();
                    tracing::trace!(
                        component = "nntp",
                        server = %env.srv_name(),
                        message_id = %current.item.message_id,
                        reason = %safe_nntp_err(&e),
                        "Non-fatal article error"
                    );
                    if !self
                        .finish_dynamic_item_and_emit(
                            &env,
                            current,
                            &mut terminal_errors,
                            &result_tx,
                            |cur, srv_name| {
                                cur.last_error = Some((srv_name.to_string(), e));
                            },
                        )
                        .await
                    {
                        break;
                    }
                }
                Err(e) => {
                    drop(body_permit);
                    conn = None;
                    active_group = None;
                    prev_reply_done_at = None;
                    sent_times.clear();
                    provider.record_pipeline_backoff();
                    provider.record_conn_closed();
                    if !e.is_temporary_provider_backoff() {
                        provider.on_article_failed();
                    }
                    if control.is_stream_stop_sending() {
                        env.cancel_inflight_and_unsent(
                            Some(current),
                            &mut local_in_flight,
                            &mut to_send,
                        );
                        break;
                    }
                    let need_backoff = e.is_transient_reconnectable();
                    if matches!(
                        self.recover_dynamic_conn_error(
                            &env,
                            false,
                            need_backoff,
                            e,
                            Some(current),
                            &mut local_in_flight,
                            &mut to_send,
                            &mut terminal_errors,
                            &result_tx,
                        )
                        .await,
                        ConnRecovery::Exit { .. }
                    ) {
                        break;
                    }
                }
            }
        }

        // Cleanup: return any unconfirmed items as cancelled and check in healthy idle connections.
        if !local_in_flight.is_empty() || !to_send.is_empty() {
            env.cancel_inflight_and_unsent(None, &mut local_in_flight, &mut to_send);
            if conn.is_some() {
                conn = None;
                provider.record_conn_closed();
            }
        }

        if let Some(c) = conn {
            self.checkin_conn(&provider, c.into_inner());
        }
        drop(permit);
    }

    fn record_grant(&self, bytes: u64, control: &StreamControl) {
        control.record_download(bytes);
        self.total_bytes_downloaded
            .fetch_add(bytes, Ordering::Relaxed);
        self.speed_meter.record(bytes);
    }

    async fn record_downloaded_bytes(&self, blen: u64, control: &StreamControl) {
        if self.limiter.limit_bps() == 0 || control.is_stream_stop_sending() {
            self.record_grant(blen, control);
            return;
        }
        // Count the same grants in the global and stream meters. Charging a
        // whole BODY up front makes every queued connection look like a burst.
        let mut pending = PendingBody {
            record: |n| self.record_grant(n, control),
            remaining: blen,
        };
        tokio::select! {
            biased;
            _ = control.wait_stream_stop_sending() => {}
            _ = self.limiter.consume_with(blen, |bytes| pending.grant(bytes)) => {}
        }
    }
}

struct PendingBody<F: Fn(u64)> {
    record: F,
    remaining: u64,
}

impl<F: Fn(u64)> PendingBody<F> {
    fn grant(&mut self, bytes: u64) {
        self.remaining -= bytes;
        (self.record)(bytes);
    }
}

impl<F: Fn(u64)> Drop for PendingBody<F> {
    fn drop(&mut self) {
        // The BODY was already received. A pause, tail stop or dropped
        // worker must drain immediately without losing or re-counting bytes.
        if self.remaining != 0 {
            (self.record)(self.remaining);
        }
    }
}

/// Limit new commands only. Already pipelined replies always drain in order.
#[inline]
fn tail_depth(depth: usize, remaining: u64, active: usize) -> usize {
    if active == 0 || remaining == u64::MAX {
        return depth;
    }
    let n = active as u64;
    if remaining < n.saturating_mul(2) {
        1
    } else if remaining <= n.saturating_mul(4) {
        depth.min(2)
    } else if remaining <= n.saturating_mul(8) {
        depth.min(4)
    } else {
        depth
    }
}

#[inline]
fn fair_share_depth_cap(
    max_inflight_hint: Option<usize>,
    live_workers: usize,
    max_connections: usize,
) -> Option<usize> {
    let hint = max_inflight_hint.filter(|&h| h > 0)?;
    let eff_workers = live_workers.min(max_connections.max(1)).max(1);
    Some(hint.div_ceil(eff_workers).max(1))
}

#[inline]
fn compute_article_budget_reservation(
    decode_yenc_inline: bool,
    header_len: Option<usize>,
    expected_bytes: usize,
    budget_capacity: usize,
) -> usize {
    use crate::protocol::MAX_BODY_BYTES;
    let clamped_expected = expected_bytes.min(MAX_BODY_BYTES);
    // Conservative unknown-size reservation: caps truly unknown-size concurrency to at most
    // ~4 concurrent articles (up to 8 MiB each) until `adjust_to` reconciles actual bytes.
    let unknown_fallback = (budget_capacity / 4).clamp(768 * 1024, 8 * 1024 * 1024);
    if decode_yenc_inline {
        if let Some(hlen) = header_len {
            hlen.clamp(1, MAX_BODY_BYTES)
        } else if clamped_expected > 0 {
            clamped_expected
        } else {
            unknown_fallback
        }
    } else if let Some(hlen) = header_len {
        hlen.saturating_add(hlen / 16)
            .saturating_add(512)
            .min(MAX_BODY_BYTES)
            .max(clamped_expected)
    } else if clamped_expected > 0 {
        clamped_expected
            .saturating_add(clamped_expected / 16)
            .saturating_add(512)
            .min(MAX_BODY_BYTES)
    } else {
        unknown_fallback
    }
}

#[test]
fn adaptive_tail_depth_never_raises_the_existing_cap() {
    // 32 active sockets. Unknown work and a cold start leave the cap alone.
    assert_eq!(tail_depth(8, u64::MAX, 32), 8);
    assert_eq!(tail_depth(8, 12, 0), 8);
    for (remaining, expected) in [(257, 8), (256, 4), (129, 4), (128, 2), (64, 2), (63, 1)] {
        assert_eq!(tail_depth(8, remaining, 32), expected);
        assert_eq!(tail_depth(1, remaining, 32), 1);
        assert_eq!(tail_depth(3, remaining, 32), expected.min(3));
    }
    assert_eq!(tail_depth(8, 128, 8), 8);
}

#[tokio::test(start_paused = true)]
async fn paced_body_counters_stay_in_sync_and_drain_once_on_stop() {
    let pool = ProviderPool::new(vec![], Default::default(), 2, 1, 1024, &[]);
    let stream = StreamControl::new();
    let batch = pool.shallow_clone_for_batch();
    let other = StreamControl::new();
    tokio::join!(biased;
        pool.record_downloaded_bytes(1024, &stream),
        batch.record_downloaded_bytes(2048, &other),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let partial = stream.download_counter();
            assert!((450..=530).contains(&partial));
            assert_eq!(pool.total_bytes_downloaded.load(Ordering::Relaxed), partial);
            assert_eq!(other.download_counter(), 0);
            stream.request_stop_sending();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(stream.download_counter(), 1024);
            assert!((1..2048).contains(&other.download_counter()));
            assert_eq!(
                pool.total_bytes_downloaded.load(Ordering::Relaxed),
                1024 + other.download_counter()
            );
            pool.set_speed_limit(0);
        },
    );
    assert_eq!(other.download_counter(), 2048);
    assert_eq!(pool.total_bytes_downloaded.load(Ordering::Relaxed), 3072);
}
