use super::adaptive_depth::StreamPipelineTelemetry;
use super::slots::DynamicGroupNotify;
use super::{
    FetchWorkItem, FetchWorkResult, OrderedArticleHint, ProviderAuthFailure, ProviderRuntime,
    ProviderWaitScope, RequiredServerFailure, RetryingWorkGuard, StreamControl,
    TemporaryProviderUnavailable,
};
use crate::protocol::NntpError;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;

pub(super) type NextDynamicGroup = (
    Arc<Mutex<DynamicGroupState>>,
    Arc<DynamicGroupNotify>,
    usize,
);
pub(super) type TerminalErrorEntry = (FetchWorkItem, Option<(String, NntpError)>, Vec<String>);

pub(super) struct DynamicQueuedItem {
    pub(super) order_hint: Option<OrderedArticleHint>,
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
    pub(super) retry_guard: Option<RetryingWorkGuard>,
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

/// Per-tier, per-stream EWMA. Missing articles reduce useful throughput without
/// treating 430 as a transport failure or changing retry eligibility.
#[derive(Clone, Default)]
pub(super) struct LinkQuality {
    samples: u32,
    goodput: f64,
    last: Option<Instant>,
}
impl LinkQuality {
    pub(super) fn observe(&mut self, bytes: u64, elapsed: std::time::Duration) {
        let now = Instant::now();
        if self
            .last
            .is_some_and(|t| now.duration_since(t).as_secs() >= 5)
        {
            self.samples = 0;
        }
        let rate = (bytes as f64 / elapsed.as_secs_f64().max(0.001)).min(1e9);
        self.goodput = if self.samples == 0 {
            rate
        } else {
            self.goodput * 0.875 + rate * 0.125
        };
        self.samples = self.samples.saturating_add(1);
        self.last = Some(now);
    }
    fn ready(&self) -> bool {
        self.samples >= 12 && self.last.is_some_and(|t| t.elapsed().as_secs() < 5)
    }
}

pub(super) struct DynamicGroupState {
    pub(super) quality: Vec<LinkQuality>,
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
    pub(super) fn enqueue_retry(&mut self, item: DynamicQueuedItem) {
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

    fn has_blocking_temporary_unavailable(&self) -> bool {
        self.temporary_unavailable
            .as_ref()
            .is_some_and(|tu| tu.scope != ProviderWaitScope::JobOnly)
    }

    // A slower link can still make progress. Limit speculative pipeline filling
    // only while the FIFO head is also eligible on a substantially faster peer.
    pub(super) fn peer_advantage(&self, i: usize) -> bool {
        if self.quality.len() < 2 || !self.quality[i].ready() {
            return false;
        }
        let Some(head) = self.queue.front() else {
            return false;
        };
        if head.retry_guard.is_some() || head.done_providers[i] {
            return false;
        }
        // Estimate aggregate productive capacity. This only influences
        // which body to pop, never the BDP-driven pipeline depth.
        let capacity = |k: usize| {
            let workers =
                self.live_workers_by_provider[k].saturating_sub(self.excess_parked_by_provider[k]);
            self.quality[k].goodput * workers as f64
        };
        self.quality.iter().enumerate().any(|(j, q)| {
            j != i
                && self.alive_providers[j]
                && !head.done_providers[j]
                && q.ready()
                && capacity(j) > capacity(i) * 2.0
        })
    }

    fn pop_for_provider(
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
            // Reserve large bodies for faster peers. Bound reordering and keep
            // retry, GROUP and DirectUnpack cursor barriers intact.
            let mut pick = pos;
            if pos == 0
                && self.peer_advantage(p_idx)
                && self.queue[0].order_hint.is_none()
                && self.quality[p_idx].samples & 3 != 0
            {
                let head = &self.queue[0];
                for (idx, q) in self.queue.iter().take(8).enumerate().skip(1) {
                    if q.retry_guard.is_some() || q.order_hint.is_some() || q.group != head.group {
                        break;
                    }
                    if !q.done_providers[p_idx]
                        && q.item.expected_bytes > 0
                        && q.item.expected_bytes <= head.item.expected_bytes / 2
                    {
                        pick = idx;
                        break;
                    }
                }
            }
            let item = self.queue.remove(pick)?;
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
            let exit = control.is_stream_stop_sending()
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
                _ = control.wait_stream_stop_sending() => {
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
                _ = control.wait_stream_stop_sending() => {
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
                _ = control.wait_stream_stop_sending() => {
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
                _ = control.wait_stream_stop_sending() => {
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
    mark_all_dead: bool,
) {
    let mut straggler_errors = Vec::new();
    {
        let mut st = shared.lock();
        if mark_all_dead {
            st.alive_providers.fill(false);
        }
        if control.is_stream_stop_sending() {
            return;
        }
        let queued: Vec<DynamicQueuedItem> = st.queue.drain(..).collect();
        for item in queued {
            if control.is_stream_stop_sending() {
                st.queue.push_back(item);
                continue;
            }
            requeue_or_route_dynamic_item(
                escalate_limit,
                &mut st,
                item,
                downstream_groups,
                control,
                &mut straggler_errors,
            );
        }
    }
    if !straggler_errors.is_empty() {
        let _ = emit_terminal_errors(&mut straggler_errors, result_tx, control).await;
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
            if control.is_stream_stop_sending()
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
            _ = control.wait_stream_stop_sending() => true,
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
            control.request_tail_stop();
        }
    } else if let Some(af) = carried_auth {
        // A primary/sole non-optional provider failed authentication and fallback servers could
        // not supply the article: keep segments retryable and surface the real credential error.
        if st.auth_failure.is_none() {
            st.auth_failure = Some(af);
        }
        st.cancelled_out.push(item.item);
        control.request_tail_stop();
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
            _ = control.wait_stream_abort_reads() => false,
            r = result_tx.send(work_res) => r.is_ok(),
        };
        if !sent {
            control.request_tail_stop();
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
        q.order_hint = Some(OrderedArticleHint {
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

#[test]
fn slow_link_prefers_short_work_but_respects_failover_and_cursor_order() {
    use super::tests::{make_test_group_state, make_test_queued_item};
    let mut st = make_test_group_state(&["slow", "fast"], &[true, true], &[1, 1]);
    for _ in 0..13 {
        st.quality[0].observe(1000, std::time::Duration::from_millis(8));
        st.quality[1].observe(1000, std::time::Duration::from_millis(2));
    }
    for i in 0..3 {
        let mut item = make_test_queued_item(i, "<id>", 2);
        item.item.expected_bytes = if i == 0 { 1000 } else { 250 };
        st.queue.push_back(item);
    }
    st.live_workers_by_provider = vec![30, 4];
    assert!(!st.peer_advantage(0));
    st.live_workers_by_provider = vec![1, 1];
    assert!(st.peer_advantage(0));
    assert_eq!(st.pop_for_provider(0, None).unwrap().item.id, 1);
    st.queue[0].done_providers[1] = true;
    assert!(!st.peer_advantage(0));
    assert_eq!(st.pop_for_provider(0, None).unwrap().item.id, 0);
}
