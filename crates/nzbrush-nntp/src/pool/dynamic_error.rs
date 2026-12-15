use super::dynamic_stream::{
    emit_terminal_errors, is_dynamic_stop_sending, requeue_dynamic_unsent,
    requeue_or_route_dynamic_item, route_dynamic_after_provider_done, wait_dynamic_stop_sending,
    DynamicGroupState, DynamicQueuedItem, LimitEscalator, NextDynamicGroup, TerminalErrorEntry,
};
use super::slots::DynamicGroupNotify;
use super::{
    safe_nntp_err, ArticleProviderContext, FetchWorkResult, ProviderAuthFailure, ProviderPool,
    ProviderRuntime, ProviderWaitScope, RequiredServerFailure, StreamControl,
    TemporaryProviderDecision, TemporaryProviderUnavailable, TRANSIENT_RETRY_BACKOFF,
};
use crate::protocol::NntpError;
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

pub(super) enum ConnRecovery {
    Retry,
    Exit {
        provider_stopped: bool,
        emitted_ok: bool,
    },
}

pub(super) struct DynamicWorkerCtx<'a> {
    provider: &'a ProviderRuntime,
    g_idx: usize,
    p_idx: usize,
    max_tries: usize,
    srv_name: String,
    is_required: bool,
    is_optional: bool,
    send_group: bool,
    article_ctx: &'a ArticleProviderContext,
    shared: &'a Mutex<DynamicGroupState>,
    work_notify: &'a DynamicGroupNotify,
    downstream_groups: &'a [NextDynamicGroup],
    control: &'a StreamControl,
    internal_stop: &'a AtomicBool,
}

impl<'a> DynamicWorkerCtx<'a> {
    pub(super) fn new(
        provider: &'a ProviderRuntime,
        ids: (usize, usize, usize),
        article_ctx: &'a ArticleProviderContext,
        group_io: (
            &'a Mutex<DynamicGroupState>,
            &'a DynamicGroupNotify,
            &'a [NextDynamicGroup],
        ),
        stop_io: (&'a StreamControl, &'a AtomicBool),
    ) -> Self {
        let cfg = provider.config_snapshot();
        let (g_idx, p_idx, max_tries) = ids;
        let (shared, work_notify, downstream_groups) = group_io;
        let (control, internal_stop) = stop_io;
        Self {
            provider,
            g_idx,
            p_idx,
            max_tries,
            srv_name: cfg.name,
            is_required: cfg.required,
            is_optional: cfg.optional,
            send_group: cfg.send_group,
            article_ctx,
            shared,
            work_notify,
            downstream_groups,
            control,
            internal_stop,
        }
    }

    #[inline]
    pub(super) fn srv_name(&self) -> &str {
        &self.srv_name
    }

    #[inline]
    pub(super) fn send_group(&self) -> bool {
        self.send_group
    }

    pub(super) fn cancel_unsent(&self, to_send: &mut Vec<DynamicQueuedItem>) {
        if to_send.is_empty() {
            return;
        }
        let mut st = self.shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
        for q in to_send.drain(..) {
            st.cancelled_out.push(q.item);
        }
        self.work_notify.notify_waiters();
    }

    pub(super) fn cancel_inflight_and_unsent(
        &self,
        current: Option<DynamicQueuedItem>,
        local_in_flight: &mut VecDeque<DynamicQueuedItem>,
        to_send: &mut Vec<DynamicQueuedItem>,
    ) {
        let count = usize::from(current.is_some()) + local_in_flight.len() + to_send.len();
        if count == 0 {
            return;
        }
        let mut st = self.shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(count);
        if let Some(cur) = current {
            st.cancelled_out.push(cur.item);
        }
        for q in local_in_flight.drain(..) {
            st.cancelled_out.push(q.item);
        }
        for q in to_send.drain(..) {
            st.cancelled_out.push(q.item);
        }
        self.work_notify.notify_waiters();
    }

    pub(super) async fn park_for_ramp_probe(
        &self,
        feeder_done: &AtomicBool,
        release_permit: impl FnOnce(),
        was_ramp_probe: &mut bool,
        guard_active: &mut bool,
    ) -> bool {
        let p_idx = self.p_idx;
        let should_park = {
            let mut st = self.shared.lock();
            let parked_for_ramp = st.alive_providers[p_idx]
                && st.temporary_unavailable.is_none()
                && st.required_failure.is_none()
                && st.auth_failure.is_none();
            if parked_for_ramp && *was_ramp_probe {
                st.ramp_success_threshold[p_idx] = (st.ramp_success_threshold[p_idx] * 2).min(256);
            }
            parked_for_ramp
        };
        if !should_park {
            return false;
        }
        release_permit();
        let mut woke_for_ramp = false;
        loop {
            let notified = self.work_notify.lifecycle_notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.shared.lock();
                if is_dynamic_stop_sending(self.control, self.internal_stop)
                    || !st.alive_providers[p_idx]
                    || st.required_failure.is_some()
                    || st.temporary_unavailable.is_some()
                    || st.auth_failure.is_some()
                    || (st.input_closed
                        && feeder_done.load(Ordering::Acquire)
                        && !st.queue.iter().any(|q| !q.done_providers[p_idx])
                        && st.in_flight_total == 0)
                {
                    let provider_exhausted = unpark_and_check_exhausted(&mut st, p_idx);
                    drop(st);
                    if provider_exhausted {
                        self.work_notify.notify_waiters();
                    }
                    break;
                }
                if st.ramp_permit_tokens[p_idx] > 0 && !st.queue.is_empty() {
                    st.ramp_permit_tokens[p_idx] -= 1;
                    st.excess_parked_by_provider[p_idx] =
                        st.excess_parked_by_provider[p_idx].saturating_sub(1);
                    st.live_workers_by_provider[p_idx] += 1;
                    *guard_active = true;
                    woke_for_ramp = true;
                    break;
                }
            }
            tokio::select! {
                biased;
                _ = wait_dynamic_stop_sending(self.control, self.internal_stop) => {
                    let provider_exhausted = {
                        let mut st = self.shared.lock();
                        unpark_and_check_exhausted(&mut st, p_idx)
                    };
                    if provider_exhausted {
                        self.work_notify.notify_waiters();
                    }
                    break;
                }
                _ = notified => {}
            }
        }
        if woke_for_ramp {
            tracing::debug!(
                component = "nntp",
                server = %self.srv_name,
                "Waking parked dynamic worker for connection ramp probe"
            );
            *was_ramp_probe = true;
        }
        woke_for_ramp
    }

    fn undo_and_requeue_item(
        &self,
        esc: LimitEscalator<'_>,
        st: &mut DynamicGroupState,
        mut item: DynamicQueuedItem,
        attach_limit: Option<&TemporaryProviderUnavailable>,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
    ) {
        item.attempts_by_provider[self.p_idx] =
            item.attempts_by_provider[self.p_idx].saturating_sub(1);
        if let Some(tu) = attach_limit {
            if item.connection_limit_hit.is_none() {
                item.connection_limit_hit = Some(tu.clone());
            }
        }
        requeue_or_route_dynamic_item(
            esc,
            st,
            item,
            self.downstream_groups,
            self.control,
            self.internal_stop,
            terminal_errors,
        );
    }

    fn requeue_collateral(
        &self,
        esc: LimitEscalator<'_>,
        st: &mut DynamicGroupState,
        collateral: Vec<DynamicQueuedItem>,
        attach_limit: Option<&TemporaryProviderUnavailable>,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
    ) {
        for item in collateral.into_iter().rev() {
            self.undo_and_requeue_item(esc, st, item, attach_limit, terminal_errors);
        }
    }
}

impl ProviderPool {
    pub(super) async fn requeue_unsent_and_emit(
        &self,
        ctx: &DynamicWorkerCtx<'_>,
        to_send: &mut Vec<DynamicQueuedItem>,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
        result_tx: &mpsc::Sender<FetchWorkResult>,
    ) -> bool {
        let esc = |tu| self.escalate_carried_limit_unavailable(tu);
        requeue_dynamic_unsent(
            Some(&esc),
            ctx.shared,
            ctx.p_idx,
            to_send,
            ctx.work_notify,
            ctx.downstream_groups,
            ctx.control,
            ctx.internal_stop,
            terminal_errors,
        );
        if !terminal_errors.is_empty() {
            return emit_terminal_errors(
                terminal_errors,
                result_tx,
                ctx.control,
                ctx.internal_stop,
            )
            .await;
        }
        true
    }

    pub(super) async fn finish_dynamic_item_and_emit(
        &self,
        ctx: &DynamicWorkerCtx<'_>,
        mut current: DynamicQueuedItem,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
        result_tx: &mpsc::Sender<FetchWorkResult>,
        update: impl FnOnce(&mut DynamicQueuedItem, &str),
    ) -> bool {
        {
            let mut st = ctx.shared.lock();
            st.in_flight_total = st.in_flight_total.saturating_sub(1);
            if is_dynamic_stop_sending(ctx.control, ctx.internal_stop) {
                st.cancelled_out.push(current.item);
            } else {
                current.done_providers[ctx.p_idx] = true;
                current.push_tried_provider(&ctx.srv_name);
                update(&mut current, &ctx.srv_name);
                let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                route_dynamic_after_provider_done(
                    Some(&esc),
                    &mut st,
                    current,
                    ctx.downstream_groups,
                    ctx.control,
                    ctx.internal_stop,
                    terminal_errors,
                );
            }
            ctx.work_notify.notify_waiters();
        }
        emit_terminal_errors(terminal_errors, result_tx, ctx.control, ctx.internal_stop).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn recover_dynamic_conn_error(
        &self,
        ctx: &DynamicWorkerCtx<'_>,
        is_connect_phase: bool,
        need_backoff: bool,
        err: NntpError,
        failing_head: Option<DynamicQueuedItem>,
        local_in_flight: &mut VecDeque<DynamicQueuedItem>,
        to_send: &mut Vec<DynamicQueuedItem>,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
        result_tx: &mpsc::Sender<FetchWorkResult>,
    ) -> ConnRecovery {
        let should_exit = self.handle_dynamic_conn_error(
            ctx,
            is_connect_phase,
            err,
            failing_head,
            local_in_flight,
            to_send,
            terminal_errors,
        );
        if !emit_terminal_errors(terminal_errors, result_tx, ctx.control, ctx.internal_stop).await {
            return ConnRecovery::Exit {
                provider_stopped: should_exit,
                emitted_ok: false,
            };
        }
        if should_exit {
            return ConnRecovery::Exit {
                provider_stopped: true,
                emitted_ok: true,
            };
        }
        if need_backoff {
            tokio::select! {
                biased;
                _ = wait_dynamic_stop_sending(ctx.control, ctx.internal_stop) => {
                    return ConnRecovery::Exit {
                        provider_stopped: false,
                        emitted_ok: true,
                    };
                }
                _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
            }
        }
        ConnRecovery::Retry
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_dynamic_conn_error(
        &self,
        ctx: &DynamicWorkerCtx<'_>,
        is_connect_phase: bool,
        err: NntpError,
        failing_head: Option<DynamicQueuedItem>,
        local_in_flight: &mut VecDeque<DynamicQueuedItem>,
        to_send: &mut Vec<DynamicQueuedItem>,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
    ) -> bool {
        let p_idx = ctx.p_idx;
        let g_idx = ctx.g_idx;
        let srv_name = ctx.srv_name.as_str();
        let is_required = ctx.is_required;
        let is_optional = ctx.is_optional;
        let max_tries = ctx.max_tries;

        let had_failing_head = failing_head.is_some();
        let mut head = failing_head;
        if head.is_none() {
            head = local_in_flight.pop_front();
        }
        if head.is_none() && !to_send.is_empty() {
            head = Some(to_send.remove(0));
        }

        let mut collateral: Vec<DynamicQueuedItem> =
            Vec::with_capacity(local_in_flight.len() + to_send.len());
        collateral.extend(local_in_flight.drain(..));
        collateral.append(to_send);

        let total_accounted = usize::from(head.is_some()) + collateral.len();
        let esc = |tu| self.escalate_carried_limit_unavailable(tu);
        let mut st = ctx.shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(total_accounted);

        if err.is_temporary_provider_backoff() {
            if err.is_connection_limit() && is_connect_phase && !st.alive_providers[p_idx] {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                ctx.requeue_collateral(Some(&esc), &mut st, collateral, None, terminal_errors);
                if let Some(h) = head {
                    ctx.undo_and_requeue_item(Some(&esc), &mut st, h, None, terminal_errors);
                }
                ctx.work_notify.notify_waiters();
                return true;
            }

            if err.is_connection_limit()
                && is_connect_phase
                && st.alive_providers[p_idx]
                && st.live_workers_by_provider[p_idx] > 1
                && ctx.provider.has_active_or_connecting()
            {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                st.excess_parked_by_provider[p_idx] += 1;
                tracing::debug!(
                    component = "nntp",
                    server = %srv_name,
                    live_workers = st.live_workers_by_provider[p_idx],
                    excess_parked = st.excess_parked_by_provider[p_idx],
                    reason = %safe_nntp_err(&err),
                    "Parking excess dynamic worker on connection limit"
                );
                ctx.requeue_collateral(Some(&esc), &mut st, collateral, None, terminal_errors);
                if let Some(h) = head {
                    ctx.undo_and_requeue_item(Some(&esc), &mut st, h, None, terminal_errors);
                }
                ctx.work_notify.notify_waiters();
                return true;
            }

            let has_other_group_alive =
                st.alive_providers.iter().enumerate().any(|(idx, &alive)| {
                    idx != p_idx && alive && head.as_ref().is_none_or(|h| !h.done_providers[idx])
                });
            let has_downstream_alive =
                has_alive_downstream_for_item(ctx.downstream_groups, head.as_ref());
            let has_failover = !is_required && (has_other_group_alive || has_downstream_alive);
            let item_post_date = head
                .as_ref()
                .map(|h| h.post_date)
                .unwrap_or(ctx.article_ctx.post_date);
            let had_earlier_eligible = head.as_ref().is_some_and(|h| h.saw_healthy_430);
            let mut item_excluded: HashSet<String> =
                ctx.article_ctx.excluded_servers.as_ref().clone();
            if let Some(ref h) = head {
                if !h.saw_healthy_430 {
                    item_excluded.extend(h.tried_providers.iter().cloned());
                }
            }

            match self.decide_temporary_provider_failure(
                ctx.provider,
                is_required,
                is_optional,
                has_failover,
                had_earlier_eligible,
                item_post_date,
                &item_excluded,
            ) {
                TemporaryProviderDecision::SkipOptional => {
                    let warn_msg = self.apply_optional_temporary_skip(ctx.provider, &err);
                    if !st.provider_warnings.contains(&warn_msg) {
                        st.provider_warnings.push(warn_msg);
                    }
                    st.alive_providers[p_idx] = false;
                    let mut route_skip =
                        |st: &mut DynamicGroupState, mut item: DynamicQueuedItem| {
                            item.done_providers[p_idx] = true;
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                st,
                                item,
                                ctx.downstream_groups,
                                ctx.control,
                                ctx.internal_stop,
                                terminal_errors,
                            );
                        };
                    if let Some(h) = head {
                        route_skip(&mut st, h);
                    }
                    for item in collateral {
                        route_skip(&mut st, item);
                    }
                    sweep_unservable_queue(&mut st, route_skip);
                    ctx.work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::FailoverCarryingLimit { scope } => {
                    let was_alive = st.alive_providers[p_idx];
                    let success_epoch_at_failure = ctx.provider.success_epoch();
                    let cooldown = self.apply_connection_limit_backoff(ctx.provider, &err);
                    let retry_after_secs = self.pause_secs_for_cooldown(cooldown);
                    if was_alive {
                        tracing::warn!(
                            component = "nntp",
                            server = %srv_name,
                            backoff_secs = retry_after_secs,
                            scope = ?scope,
                            manual_resume_required = false,
                            reason = %safe_nntp_err(&err),
                            "Dynamic stream provider hit temporary limit; failing over to backup"
                        );
                    }
                    let fail_tu = make_temp_unavailable(
                        srv_name,
                        err.to_string(),
                        retry_after_secs,
                        false,
                        scope,
                        0,
                        success_epoch_at_failure,
                    );
                    st.alive_providers[p_idx] = false;
                    if st.group_limit_hit.is_none() {
                        st.group_limit_hit = Some(fail_tu.clone());
                    }
                    let mut route_active =
                        |st: &mut DynamicGroupState,
                         mut item: DynamicQueuedItem,
                         record_err: bool| {
                            item.done_providers[p_idx] = true;
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(fail_tu.clone());
                            }
                            if record_err {
                                item.last_error = Some((srv_name.to_string(), err.clone()));
                            }
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                st,
                                item,
                                ctx.downstream_groups,
                                ctx.control,
                                ctx.internal_stop,
                                terminal_errors,
                            );
                        };
                    if let Some(h) = head {
                        route_active(&mut st, h, true);
                    }
                    for item in collateral {
                        route_active(&mut st, item, true);
                    }
                    sweep_unservable_queue(&mut st, |st, item| route_active(st, item, false));
                    ctx.work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::WaitProvider { scope } => {
                    let success_epoch_at_failure = ctx.provider.success_epoch();
                    if scope == ProviderWaitScope::JobOnly {
                        let already_dead = !st.alive_providers[p_idx];
                        let build_escalated = || {
                            let cooldown = self.apply_connection_limit_backoff(ctx.provider, &err);
                            let (secs, manual, wave_id) = self.next_escalated_pause_for_provider(
                                ctx.provider,
                                cooldown,
                                scope,
                            );
                            make_temp_unavailable(
                                srv_name,
                                err.to_string(),
                                secs,
                                manual,
                                scope,
                                wave_id,
                                success_epoch_at_failure,
                            )
                        };
                        let escalated_tu = if already_dead {
                            st.group_limit_hit
                                .clone()
                                .or_else(|| st.temporary_unavailable.clone())
                                .unwrap_or_else(build_escalated)
                        } else {
                            build_escalated()
                        };
                        st.alive_providers[p_idx] = false;
                        if !already_dead {
                            tracing::warn!(
                                component = "nntp",
                                server = %srv_name,
                                backoff_secs = escalated_tu.retry_after_secs,
                                scope = ?scope,
                                manual_resume_required = escalated_tu.manual_resume_required,
                                wave_id = escalated_tu.wave_id,
                                reason = %safe_nntp_err(&err),
                                "Deferring job-only segments for temporarily unavailable backup provider"
                            );
                        }
                        if st.temporary_unavailable.is_none() {
                            st.temporary_unavailable = Some(escalated_tu.clone());
                        }
                        if st.group_limit_hit.is_none() {
                            st.group_limit_hit = Some(escalated_tu.clone());
                        }
                        for mut item in collateral.into_iter().rev() {
                            item.attempts_by_provider[p_idx] =
                                item.attempts_by_provider[p_idx].saturating_sub(1);
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(escalated_tu.clone());
                            }
                            st.queue.push_front(item);
                        }
                        if let Some(mut h) = head {
                            h.done_providers[p_idx] = true;
                            if h.connection_limit_hit.is_none() {
                                h.connection_limit_hit = Some(escalated_tu.clone());
                            }
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                &mut st,
                                h,
                                ctx.downstream_groups,
                                ctx.control,
                                ctx.internal_stop,
                                terminal_errors,
                            );
                        }
                        let mut keep = VecDeque::with_capacity(st.queue.len());
                        while let Some(mut item) = st.queue.pop_front() {
                            item.done_providers[p_idx] = true;
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(escalated_tu.clone());
                            }
                            if st.has_untried_alive_provider(&item) {
                                item.mark_retrying(ctx.control);
                                keep.push_back(item);
                            } else {
                                route_dynamic_after_provider_done(
                                    Some(&esc),
                                    &mut st,
                                    item,
                                    ctx.downstream_groups,
                                    ctx.control,
                                    ctx.internal_stop,
                                    terminal_errors,
                                );
                            }
                        }
                        st.queue = keep;
                        ctx.work_notify.notify_waiters();
                        return true;
                    }

                    let cooldown = self.apply_connection_limit_backoff(ctx.provider, &err);
                    let fail_tu = make_temp_unavailable(
                        srv_name,
                        err.to_string(),
                        self.pause_secs_for_cooldown(cooldown),
                        false,
                        scope,
                        0,
                        success_epoch_at_failure,
                    );
                    ctx.requeue_collateral(
                        Some(&esc),
                        &mut st,
                        collateral,
                        Some(&fail_tu),
                        terminal_errors,
                    );
                    if let Some(mut h) = head {
                        if h.attempts_by_provider[p_idx] >= max_tries {
                            let (secs, manual, wave_id) = self.next_escalated_pause_for_provider(
                                ctx.provider,
                                cooldown,
                                scope,
                            );
                            let escalated_tu = make_temp_unavailable(
                                srv_name,
                                err.to_string(),
                                secs,
                                manual,
                                scope,
                                wave_id,
                                success_epoch_at_failure,
                            );
                            if st.temporary_unavailable.is_none() {
                                st.temporary_unavailable = Some(escalated_tu);
                            }
                            st.cancelled_out.push(h.item);
                            while let Some(q) = st.queue.pop_front() {
                                st.cancelled_out.push(q.item);
                            }
                            ctx.internal_stop.store(true, Ordering::SeqCst);
                            ctx.control.notify.notify_waiters();
                            ctx.work_notify.notify_waiters();
                            return true;
                        }
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu);
                        }
                        h.last_error = Some((srv_name.to_string(), err));
                        requeue_or_route_dynamic_item(
                            Some(&esc),
                            &mut st,
                            h,
                            ctx.downstream_groups,
                            ctx.control,
                            ctx.internal_stop,
                            terminal_errors,
                        );
                    }
                    let should_exit = !st.alive_providers[p_idx];
                    ctx.work_notify.notify_waiters();
                    return should_exit;
                }
            }
        }

        if err.is_transient_reconnectable() {
            let collateral_len = collateral.len();
            ctx.requeue_collateral(Some(&esc), &mut st, collateral, None, terminal_errors);

            let mut should_exit = !st.alive_providers[p_idx];
            let mut requeued_head = false;
            if let Some(mut h) = head {
                if h.attempts_by_provider[p_idx] >= max_tries {
                    h.done_providers[p_idx] = true;
                    h.push_tried_provider(srv_name);
                    h.last_error = Some((srv_name.to_string(), err.clone()));
                    self.record_provider_error(
                        ctx.provider,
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
                            "Required server exhausted transient retries in dynamic stream"
                        );
                        st.required_failure = Some(RequiredServerFailure {
                            server_name: srv_name.to_string(),
                            reason: err.to_string(),
                        });
                        st.cancelled_out.push(h.item);
                        ctx.internal_stop.store(true, Ordering::SeqCst);
                        ctx.control.notify.notify_waiters();
                        should_exit = true;
                    } else {
                        route_dynamic_after_provider_done(
                            Some(&esc),
                            &mut st,
                            h,
                            ctx.downstream_groups,
                            ctx.control,
                            ctx.internal_stop,
                            terminal_errors,
                        );
                    }
                } else {
                    requeued_head = true;
                    h.last_error = Some((srv_name.to_string(), err.clone()));
                    requeue_or_route_dynamic_item(
                        Some(&esc),
                        &mut st,
                        h,
                        ctx.downstream_groups,
                        ctx.control,
                        ctx.internal_stop,
                        terminal_errors,
                    );
                }
            }
            if !should_exit {
                tracing::debug!(
                    component = "nntp",
                    server = %srv_name,
                    requeued = collateral_len + usize::from(requeued_head),
                    reason = %safe_nntp_err(&err),
                    "Dynamic stream connection error; reconnecting"
                );
            }
            ctx.work_notify.notify_waiters();
            return should_exit;
        }

        if matches!(err, NntpError::Protocol(_)) && !is_connect_phase && had_failing_head {
            ctx.requeue_collateral(Some(&esc), &mut st, collateral, None, terminal_errors);
            if let Some(mut h) = head {
                h.done_providers[p_idx] = true;
                h.push_tried_provider(srv_name);
                h.last_error = Some((srv_name.to_string(), err));
                route_dynamic_after_provider_done(
                    Some(&esc),
                    &mut st,
                    h,
                    ctx.downstream_groups,
                    ctx.control,
                    ctx.internal_stop,
                    terminal_errors,
                );
            }
            let should_exit = !st.alive_providers[p_idx];
            ctx.work_notify.notify_waiters();
            return should_exit;
        }

        self.record_provider_error(ctx.provider, &err, is_optional, g_idx, &mut st.quota_alerts);
        if is_required {
            tracing::warn!(
                component = "nntp",
                server = %srv_name,
                reason = %safe_nntp_err(&err),
                "Required server failed in dynamic stream"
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
            ctx.internal_stop.store(true, Ordering::SeqCst);
            ctx.control.notify.notify_waiters();
            ctx.work_notify.notify_waiters();
            return true;
        }

        let is_auth_err = matches!(err, NntpError::AuthFailed(_));
        let is_backup_prio = self.is_backup_priority_provider(ctx.provider);
        let is_first_eligible_tier_for_items =
            g_idx == 0 || head.as_ref().is_some_and(|h| !h.has_healthy_response());
        let has_alive_downstream_for_items =
            has_alive_downstream_for_item(ctx.downstream_groups, head.as_ref());
        let transient_sole_backup_tu = if is_auth_err
            && is_backup_prio
            && !is_optional
            && is_first_eligible_tier_for_items
            && !st.has_other_alive_provider(p_idx)
            && !has_alive_downstream_for_items
            && ctx.provider.auth_fail_rounds() <= 1
        {
            let base = *self.connection_limit_backoff_base.lock();
            let mut tu = make_temp_unavailable(
                srv_name,
                err.to_string(),
                self.pause_secs_for_cooldown(base),
                false,
                ProviderWaitScope::GlobalQueue,
                0,
                ctx.provider.success_epoch(),
            );
            tu.single_retry_only = true;
            if st.group_limit_hit.is_none() {
                st.group_limit_hit = Some(tu.clone());
            }
            Some(tu)
        } else {
            None
        };
        let auth_hit = if is_auth_err {
            let warn_msg = format!("Provider '{}' authentication failed: {}", srv_name, err);
            if !st.provider_warnings.contains(&warn_msg) {
                st.provider_warnings.push(warn_msg);
            }
            if !is_optional && transient_sole_backup_tu.is_none() {
                let af = ProviderAuthFailure {
                    server_name: srv_name.to_string(),
                    reason: err.to_string(),
                };
                if st.group_auth_hit.is_none() {
                    st.group_auth_hit = Some(af.clone());
                }
                Some(af)
            } else {
                None
            }
        } else {
            None
        };

        let was_alive = st.alive_providers[p_idx];
        st.alive_providers[p_idx] = false;
        if was_alive {
            if let Some(ref tu) = transient_sole_backup_tu {
                tracing::warn!(
                    component = "nntp",
                    server = %srv_name,
                    backoff_secs = tu.retry_after_secs,
                    scope = ?tu.scope,
                    single_retry_only = true,
                    reason = %safe_nntp_err(&err),
                    "Sole backup provider auth rejected; scheduling bounded single retry"
                );
            } else {
                tracing::warn!(
                    component = "nntp",
                    server = %srv_name,
                    tier = g_idx,
                    optional = is_optional,
                    reason = %safe_nntp_err(&err),
                    "Dynamic stream provider deactivated after error; failing over"
                );
            }
        }
        let mut attach_and_route = |st: &mut DynamicGroupState, mut item: DynamicQueuedItem| {
            item.done_providers[p_idx] = true;
            item.push_tried_provider(srv_name);
            if is_auth_err {
                if let Some(ref tu) = transient_sole_backup_tu {
                    if !item.has_healthy_response() && item.connection_limit_hit.is_none() {
                        item.connection_limit_hit = Some(tu.clone());
                    }
                } else if let Some(ref af) = auth_hit {
                    if (g_idx == 0 || !item.has_healthy_response())
                        && item.primary_auth_hit.is_none()
                    {
                        item.primary_auth_hit = Some(af.clone());
                    }
                }
                if !item.has_healthy_response() && !is_optional {
                    item.last_error = Some((srv_name.to_string(), err.clone()));
                }
            } else {
                item.last_error = Some((srv_name.to_string(), err.clone()));
            }
            route_dynamic_after_provider_done(
                Some(&esc),
                st,
                item,
                ctx.downstream_groups,
                ctx.control,
                ctx.internal_stop,
                terminal_errors,
            );
        };
        if let Some(h) = head {
            attach_and_route(&mut st, h);
        }
        for item in collateral {
            attach_and_route(&mut st, item);
        }
        sweep_unservable_queue(&mut st, attach_and_route);
        ctx.work_notify.notify_waiters();
        true
    }
}

fn unpark_and_check_exhausted(st: &mut DynamicGroupState, p_idx: usize) -> bool {
    st.excess_parked_by_provider[p_idx] = st.excess_parked_by_provider[p_idx].saturating_sub(1);
    let exhausted =
        st.live_workers_by_provider[p_idx] == 0 && st.excess_parked_by_provider[p_idx] == 0;
    if exhausted {
        st.alive_providers[p_idx] = false;
    }
    exhausted
}

fn has_alive_downstream_for_item(
    downstream_groups: &[NextDynamicGroup],
    head: Option<&DynamicQueuedItem>,
) -> bool {
    downstream_groups.iter().any(|(nst, _, _)| {
        let nst = nst.lock();
        nst.alive_providers.iter().enumerate().any(|(idx, &alive)| {
            alive && head.is_none_or(|h| !h.is_provider_excluded(&nst.provider_names[idx]))
        })
    })
}

fn sweep_unservable_queue(
    st: &mut DynamicGroupState,
    mut route_fn: impl FnMut(&mut DynamicGroupState, DynamicQueuedItem),
) {
    let mut keep = VecDeque::with_capacity(st.queue.len());
    while let Some(item) = st.queue.pop_front() {
        if st.has_untried_alive_provider(&item) {
            keep.push_back(item);
        } else {
            route_fn(st, item);
        }
    }
    st.queue = keep;
}

fn make_temp_unavailable(
    srv_name: &str,
    reason: String,
    retry_after_secs: u64,
    manual_resume_required: bool,
    scope: ProviderWaitScope,
    wave_id: u64,
    success_epoch_at_failure: u64,
) -> TemporaryProviderUnavailable {
    TemporaryProviderUnavailable {
        server_name: srv_name.to_string(),
        reason,
        retry_after_secs,
        manual_resume_required,
        scope,
        wave_id,
        from_active_backoff: false,
        success_epoch_at_failure,
        single_retry_only: false,
    }
}
