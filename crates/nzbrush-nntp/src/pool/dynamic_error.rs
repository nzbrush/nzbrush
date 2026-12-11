use super::dynamic_stream::{
    requeue_or_route_dynamic_item, route_dynamic_after_provider_done, DynamicGroupState,
    DynamicQueuedItem, NextDynamicGroup, TerminalErrorEntry,
};
use super::{
    safe_nntp_err, ArticleProviderContext, ProviderAuthFailure, ProviderPool, ProviderRuntime,
    ProviderWaitScope, RequiredServerFailure, StreamControl, TemporaryProviderDecision,
    TemporaryProviderUnavailable,
};
use crate::protocol::NntpError;
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

impl ProviderPool {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_dynamic_conn_error(
        &self,
        shared: &Mutex<DynamicGroupState>,
        downstream_groups: &[NextDynamicGroup],
        provider: &ProviderRuntime,
        article_ctx: &ArticleProviderContext,
        g_idx: usize,
        p_idx: usize,
        srv_name: &str,
        is_required: bool,
        is_optional: bool,
        max_tries: usize,
        is_connect_phase: bool,
        err: NntpError,
        failing_head: Option<DynamicQueuedItem>,
        local_in_flight: &mut VecDeque<DynamicQueuedItem>,
        to_send: &mut Vec<DynamicQueuedItem>,
        work_notify: &Notify,
        control: &StreamControl,
        internal_stop: &AtomicBool,
        terminal_errors: &mut Vec<TerminalErrorEntry>,
    ) -> bool {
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
        let mut st = shared.lock();
        st.in_flight_total = st.in_flight_total.saturating_sub(total_accounted);

        if err.is_temporary_provider_backoff() {
            // If this provider is already dead during connect/auth phase on a ConnectionLimit,
            // exit cleanly without falling through into FailoverCarryingLimit (which would trigger
            // a spurious backoff and connection_limit_hit).
            if err.is_connection_limit() && is_connect_phase && !st.alive_providers[p_idx] {
                st.live_workers_by_provider[p_idx] =
                    st.live_workers_by_provider[p_idx].saturating_sub(1);
                for mut item in collateral.into_iter().rev() {
                    item.attempts_by_provider[p_idx] =
                        item.attempts_by_provider[p_idx].saturating_sub(1);
                    requeue_or_route_dynamic_item(
                        Some(&esc),
                        &mut st,
                        item,
                        downstream_groups,
                        control,
                        internal_stop,
                        terminal_errors,
                    );
                }
                if let Some(mut h) = head {
                    h.attempts_by_provider[p_idx] = h.attempts_by_provider[p_idx].saturating_sub(1);
                    requeue_or_route_dynamic_item(
                        Some(&esc),
                        &mut st,
                        h,
                        downstream_groups,
                        control,
                        internal_stop,
                        terminal_errors,
                    );
                }
                work_notify.notify_waiters();
                return true;
            }

            // If this provider already has live active connections or sibling workers still
            // running/connecting during connect/auth phase for a per-account ConnectionLimit
            // (never for TemporaryAuthUnavailable backend outages), park only this excess
            // worker without pausing or applying backoff.
            if err.is_connection_limit()
                && is_connect_phase
                && st.alive_providers[p_idx]
                && st.live_workers_by_provider[p_idx] > 1
                && provider.has_active_or_connecting()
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
                for mut item in collateral.into_iter().rev() {
                    item.attempts_by_provider[p_idx] =
                        item.attempts_by_provider[p_idx].saturating_sub(1);
                    requeue_or_route_dynamic_item(
                        Some(&esc),
                        &mut st,
                        item,
                        downstream_groups,
                        control,
                        internal_stop,
                        terminal_errors,
                    );
                }
                if let Some(mut h) = head {
                    h.attempts_by_provider[p_idx] = h.attempts_by_provider[p_idx].saturating_sub(1);
                    requeue_or_route_dynamic_item(
                        Some(&esc),
                        &mut st,
                        h,
                        downstream_groups,
                        control,
                        internal_stop,
                        terminal_errors,
                    );
                }
                work_notify.notify_waiters();
                return true;
            }

            let has_other_group_alive = st.alive_providers.iter().enumerate().any(|(idx, &alive)| {
                idx != p_idx && alive && head.as_ref().is_none_or(|h| !h.done_providers[idx])
            });
            let has_downstream_alive = downstream_groups.iter().any(|(nst, _, _)| {
                let nst = nst.lock();
                nst.alive_providers.iter().enumerate().any(|(idx, &alive)| {
                    alive
                        && head
                            .as_ref()
                            .is_none_or(|h| !h.is_provider_excluded(&nst.provider_names[idx]))
                })
            });
            let has_failover = !is_required && (has_other_group_alive || has_downstream_alive);
            let item_post_date = head
                .as_ref()
                .map(|h| h.post_date)
                .unwrap_or(article_ctx.post_date);
            let had_earlier_eligible = head.as_ref().is_some_and(|h| h.saw_healthy_430);
            let mut item_excluded: HashSet<String> = article_ctx.excluded_servers.as_ref().clone();
            if let Some(ref h) = head {
                if !h.saw_healthy_430 {
                    item_excluded.extend(h.tried_providers.iter().cloned());
                }
            }

            match self.decide_temporary_provider_failure(
                provider,
                is_required,
                is_optional,
                has_failover,
                had_earlier_eligible,
                item_post_date,
                &item_excluded,
            ) {
                TemporaryProviderDecision::SkipOptional => {
                    let warn_msg = self.apply_optional_temporary_skip(provider, &err);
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
                                downstream_groups,
                                control,
                                internal_stop,
                                terminal_errors,
                            );
                        };
                    if let Some(h) = head {
                        route_skip(&mut st, h);
                    }
                    for item in collateral {
                        route_skip(&mut st, item);
                    }
                    let mut keep = VecDeque::with_capacity(st.queue.len());
                    while let Some(item) = st.queue.pop_front() {
                        if st.has_untried_alive_provider(&item) {
                            keep.push_back(item);
                        } else {
                            route_skip(&mut st, item);
                        }
                    }
                    st.queue = keep;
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
                            "Dynamic stream provider hit temporary limit; failing over to backup"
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
                    // Do NOT push `srv_name` into `tried_providers`: it hit a temporary limit and
                    // never delivered a body, so a corrupt backup response must not blacklist it!
                    if let Some(mut h) = head {
                        h.done_providers[p_idx] = true;
                        if h.connection_limit_hit.is_none() {
                            h.connection_limit_hit = Some(fail_tu.clone());
                        }
                        h.last_error = Some((srv_name.to_string(), err.clone()));
                        route_dynamic_after_provider_done(
                            Some(&esc),
                            &mut st,
                            h,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                    for mut item in collateral {
                        item.done_providers[p_idx] = true;
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        item.last_error = Some((srv_name.to_string(), err.clone()));
                        route_dynamic_after_provider_done(
                            Some(&esc),
                            &mut st,
                            item,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                    let mut keep = VecDeque::with_capacity(st.queue.len());
                    while let Some(mut item) = st.queue.pop_front() {
                        if st.has_untried_alive_provider(&item) {
                            keep.push_back(item);
                        } else {
                            item.done_providers[p_idx] = true;
                            if item.connection_limit_hit.is_none() {
                                item.connection_limit_hit = Some(fail_tu.clone());
                            }
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                &mut st,
                                item,
                                downstream_groups,
                                control,
                                internal_stop,
                                terminal_errors,
                            );
                        }
                    }
                    st.queue = keep;
                    work_notify.notify_waiters();
                    return true;
                }
                TemporaryProviderDecision::WaitProvider { scope } => {
                    let success_epoch_at_failure = provider.success_epoch();
                    if scope == ProviderWaitScope::JobOnly {
                        // Defer only segments that require this unavailable backup provider; keep
                        // healthy higher-priority groups running so all primary segments finish in
                        // wave 1 without aborting or redownloading in-flight bodies.
                        let already_dead = !st.alive_providers[p_idx];
                        let escalated_tu = if already_dead {
                            st.group_limit_hit
                                .clone()
                                .or_else(|| st.temporary_unavailable.clone())
                                .unwrap_or_else(|| {
                                    let cooldown =
                                        self.apply_connection_limit_backoff(provider, &err);
                                    let (secs, manual, wave_id) = self
                                        .next_escalated_pause_for_provider(
                                            provider, cooldown, scope,
                                        );
                                    TemporaryProviderUnavailable {
                                        server_name: srv_name.to_string(),
                                        reason: err.to_string(),
                                        retry_after_secs: secs,
                                        manual_resume_required: manual,
                                        scope,
                                        wave_id,
                                        from_active_backoff: false,
                                        success_epoch_at_failure,
                                        single_retry_only: false,
                                    }
                                })
                        } else {
                            let cooldown = self.apply_connection_limit_backoff(provider, &err);
                            let (secs, manual, wave_id) =
                                self.next_escalated_pause_for_provider(provider, cooldown, scope);
                            TemporaryProviderUnavailable {
                                server_name: srv_name.to_string(),
                                reason: err.to_string(),
                                retry_after_secs: secs,
                                manual_resume_required: manual,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            }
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
                                downstream_groups,
                                control,
                                internal_stop,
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
                                keep.push_back(item);
                            } else {
                                route_dynamic_after_provider_done(
                                    Some(&esc),
                                    &mut st,
                                    item,
                                    downstream_groups,
                                    control,
                                    internal_stop,
                                    terminal_errors,
                                );
                            }
                        }
                        st.queue = keep;
                        work_notify.notify_waiters();
                        return true;
                    }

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
                    // Last/only (or Required) provider hit temporary limit/auth outage:
                    // retry in-stream up to `max_tries` before escalating to a global pause.
                    for mut item in collateral.into_iter().rev() {
                        item.attempts_by_provider[p_idx] =
                            item.attempts_by_provider[p_idx].saturating_sub(1);
                        if item.connection_limit_hit.is_none() {
                            item.connection_limit_hit = Some(fail_tu.clone());
                        }
                        requeue_or_route_dynamic_item(
                            Some(&esc),
                            &mut st,
                            item,
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                    if let Some(mut h) = head {
                        if h.attempts_by_provider[p_idx] >= max_tries {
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
                                st.temporary_unavailable = Some(escalated_tu);
                            }
                            st.cancelled_out.push(h.item);
                            while let Some(q) = st.queue.pop_front() {
                                st.cancelled_out.push(q.item);
                            }
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
                            work_notify.notify_waiters();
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
                            downstream_groups,
                            control,
                            internal_stop,
                            terminal_errors,
                        );
                    }
                    let should_exit = !st.alive_providers[p_idx];
                    work_notify.notify_waiters();
                    return should_exit;
                }
            }
        }

        if err.is_transient_reconnectable() {
            let collateral_len = collateral.len();
            for mut item in collateral.into_iter().rev() {
                item.attempts_by_provider[p_idx] =
                    item.attempts_by_provider[p_idx].saturating_sub(1);
                requeue_or_route_dynamic_item(
                    Some(&esc),
                    &mut st,
                    item,
                    downstream_groups,
                    control,
                    internal_stop,
                    terminal_errors,
                );
            }

            let mut should_exit = !st.alive_providers[p_idx];
            let mut requeued_head = false;
            if let Some(mut h) = head {
                if h.attempts_by_provider[p_idx] >= max_tries {
                    h.done_providers[p_idx] = true;
                    h.push_tried_provider(srv_name);
                    h.last_error = Some((srv_name.to_string(), err.clone()));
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
                            "Required server exhausted transient retries in dynamic stream"
                        );
                        st.required_failure = Some(RequiredServerFailure {
                            server_name: srv_name.to_string(),
                            reason: err.to_string(),
                        });
                        st.cancelled_out.push(h.item);
                        internal_stop.store(true, Ordering::SeqCst);
                        control.notify.notify_waiters();
                        should_exit = true;
                    } else {
                        route_dynamic_after_provider_done(
                            Some(&esc),
                            &mut st,
                            h,
                            downstream_groups,
                            control,
                            internal_stop,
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
                        downstream_groups,
                        control,
                        internal_stop,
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
                requeue_or_route_dynamic_item(
                    Some(&esc),
                    &mut st,
                    item,
                    downstream_groups,
                    control,
                    internal_stop,
                    terminal_errors,
                );
            }
            if let Some(mut h) = head {
                h.done_providers[p_idx] = true;
                h.push_tried_provider(srv_name);
                h.last_error = Some((srv_name.to_string(), err));
                route_dynamic_after_provider_done(
                    Some(&esc),
                    &mut st,
                    h,
                    downstream_groups,
                    control,
                    internal_stop,
                    terminal_errors,
                );
            }
            let should_exit = !st.alive_providers[p_idx];
            work_notify.notify_waiters();
            return should_exit;
        }

        self.record_provider_error(provider, &err, is_optional, g_idx, &mut st.quota_alerts);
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
            internal_stop.store(true, Ordering::SeqCst);
            control.notify.notify_waiters();
            work_notify.notify_waiters();
            return true;
        }

        let is_auth_err = matches!(err, NntpError::AuthFailed(_));
        let is_backup_prio = self.is_backup_priority_provider(provider);
        let is_first_eligible_tier_for_items =
            g_idx == 0 || head.as_ref().is_some_and(|h| !h.has_healthy_response());
        let has_alive_downstream_for_items = downstream_groups.iter().any(|(nst, _, _)| {
            let nst = nst.lock();
            nst.alive_providers.iter().enumerate().any(|(idx, &alive)| {
                alive
                    && head
                        .as_ref()
                        .is_none_or(|h| !h.is_provider_excluded(&nst.provider_names[idx]))
            })
        });
        let transient_sole_backup_tu = if is_auth_err
            && is_backup_prio
            && !is_optional
            && is_first_eligible_tier_for_items
            && !st.has_other_alive_provider(p_idx)
            && !has_alive_downstream_for_items
            && provider.auth_fail_rounds() <= 1
        {
            let base = *self.connection_limit_backoff_base.lock();
            let tu = TemporaryProviderUnavailable {
                server_name: srv_name.to_string(),
                reason: err.to_string(),
                retry_after_secs: self.pause_secs_for_cooldown(base),
                manual_resume_required: false,
                scope: ProviderWaitScope::GlobalQueue,
                wave_id: 0,
                from_active_backoff: false,
                success_epoch_at_failure: provider.success_epoch(),
                single_retry_only: true,
            };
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
                // Never overwrite a healthy primary's 430/corrupt response with a backup/optional server's auth failure.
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
                downstream_groups,
                control,
                internal_stop,
                terminal_errors,
            );
        };
        if let Some(h) = head {
            attach_and_route(&mut st, h);
        }
        for item in collateral {
            attach_and_route(&mut st, item);
        }
        // Sweep orphaned items in this group's queue whose remaining providers are dead.
        let mut keep = VecDeque::with_capacity(st.queue.len());
        while let Some(item) = st.queue.pop_front() {
            if st.has_untried_alive_provider(&item) {
                keep.push_back(item);
            } else {
                attach_and_route(&mut st, item);
            }
        }
        st.queue = keep;
        work_notify.notify_waiters();
        true
    }
}
