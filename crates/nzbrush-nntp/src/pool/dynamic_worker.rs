use super::dynamic_stream::{
    emit_terminal_errors, is_dynamic_abort_reads, is_dynamic_stop_sending,
    pop_or_wait_dynamic_work, requeue_dynamic_unsent, route_dynamic_after_provider_done,
    try_pop_dynamic_work, wait_dynamic_abort_reads, wait_dynamic_stop_sending, DynamicGroupState,
    DynamicPermitAcquire, DynamicQueuedItem, NextDynamicGroup, TerminalErrorEntry,
};
use super::{
    safe_nntp_err, ArticleProviderContext, FetchWorkResult, ProviderPool, ProviderRuntime,
    StreamControl, TRANSIENT_RETRY_BACKOFF,
};
use crate::client::NntpConnection;
use crate::protocol::NntpError;
use jiff::Timestamp;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, Notify};

impl ProviderPool {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_dynamic_stream_worker(
        &self,
        provider: Arc<ProviderRuntime>,
        g_idx: usize,
        p_idx: usize,
        max_tries: usize,
        article_ctx: ArticleProviderContext,
        shared: Arc<Mutex<DynamicGroupState>>,
        work_notify: Arc<Notify>,
        downstream_groups: Arc<[NextDynamicGroup]>,
        result_tx: mpsc::Sender<FetchWorkResult>,
        control: StreamControl,
        internal_stop: Arc<AtomicBool>,
        feeder_done: Arc<AtomicBool>,
        decode_yenc_inline: bool,
        high_priority: bool,
    ) {
        struct DynamicLiveWorkerGuard<'a> {
            shared: &'a Mutex<DynamicGroupState>,
            work_notify: &'a Notify,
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

        let (srv_name, is_required, is_optional, send_group) = {
            let c = provider.config_snapshot();
            (c.name.clone(), c.required, c.optional, c.send_group)
        };
        let initial_depth = self.pipeline_depth_for(&provider).max(1);

        let mut permit: Option<tokio::sync::OwnedSemaphorePermit> = None;
        let mut conn: Option<NntpConnection> = None;
        let mut active_group: Option<String> = None;
        let mut local_in_flight: VecDeque<DynamicQueuedItem> =
            VecDeque::with_capacity(initial_depth);
        let mut sent_times: VecDeque<Instant> = VecDeque::with_capacity(initial_depth);
        let mut to_send: Vec<DynamicQueuedItem> = Vec::with_capacity(initial_depth);
        let mut terminal_errors: Vec<TerminalErrorEntry> = Vec::new();
        let mut was_ramp_probe = false;

        loop {
            if is_dynamic_abort_reads(&control, &internal_stop) {
                break;
            }
            let target_depth = self.pipeline_depth_for(&provider).max(1);

            // If a high-priority stream needs permits on this provider and we have no commands
            // in flight, immediately return our warm connection + permit and wait until
            // high-priority permit acquisition completes.
            if !high_priority
                && provider.has_high_priority_waiters()
                && local_in_flight.is_empty()
                && to_send.is_empty()
            {
                if let Some(c) = conn.take() {
                    self.checkin_conn(&provider, c);
                    active_group = None;
                }
                permit = None;
                if !shared.lock().alive_providers[p_idx] {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                    _ = provider.wait_high_priority_done() => {}
                }
                continue;
            }

            // Step 1: Fill the sliding window ONLY when `stop_sending` is NOT set and not preempted.
            // If `target_depth` shrank while `local_in_flight.len() >= target_depth`, skip popping
            // new items until `local_in_flight` naturally drains below `target_depth`.
            let mut hp_preempted = false;
            if !is_dynamic_stop_sending(&control, &internal_stop) {
                while local_in_flight.len() + to_send.len() < target_depth {
                    if is_dynamic_stop_sending(&control, &internal_stop) {
                        break;
                    }
                    if !high_priority && provider.has_high_priority_waiters() {
                        hp_preempted = true;
                        break;
                    }
                    if local_in_flight.is_empty() && to_send.is_empty() {
                        let popped = if !high_priority && permit.is_some() {
                            tokio::select! {
                                biased;
                                _ = provider.wait_high_priority_start() => {
                                    hp_preempted = true;
                                    #[cfg(test)]
                                    provider.notify_test_hp_preempt_fired().await;
                                    None
                                }
                                res = pop_or_wait_dynamic_work(
                                    &shared,
                                    p_idx,
                                    &work_notify,
                                    &control,
                                    &internal_stop,
                                    &feeder_done,
                                ) => res,
                            }
                        } else {
                            pop_or_wait_dynamic_work(
                                &shared,
                                p_idx,
                                &work_notify,
                                &control,
                                &internal_stop,
                                &feeder_done,
                            )
                            .await
                        };
                        match popped {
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
                                        "Retrying article in dynamic stream"
                                    );
                                }
                                to_send.push(q);
                            }
                            None => break,
                        }
                    } else {
                        let req_group = if send_group {
                            active_group
                                .as_deref()
                                .or_else(|| to_send.first().and_then(|q| q.group.as_deref()))
                        } else {
                            None
                        };
                        match try_pop_dynamic_work(&shared, p_idx, req_group) {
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
                                        "Retrying article in dynamic stream"
                                    );
                                }
                                to_send.push(q);
                            }
                            None => break,
                        }
                    }
                }
            }

            // If `stop_sending` flipped while popping, NEVER send `to_send`: return them immediately!
            if is_dynamic_stop_sending(&control, &internal_stop) && !to_send.is_empty() {
                let mut st = shared.lock();
                st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                for q in to_send.drain(..) {
                    st.cancelled_out.push(q.item);
                }
                work_notify.notify_waiters();
            }

            if local_in_flight.is_empty() && to_send.is_empty() {
                if !high_priority
                    && (hp_preempted || provider.has_high_priority_waiters())
                    && !is_dynamic_stop_sending(&control, &internal_stop)
                {
                    continue;
                }
                break;
            }

            // Step 2: Acquire permit lazily, connect lazily, and send `to_send` ONLY if not stopped.
            if !to_send.is_empty() {
                if permit.is_none() {
                    if !high_priority {
                        if provider.has_high_priority_waiters() {
                            let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                            requeue_dynamic_unsent(
                                Some(&esc),
                                &shared,
                                p_idx,
                                &mut to_send,
                                &work_notify,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                            if !terminal_errors.is_empty()
                                && !emit_terminal_errors(
                                    &mut terminal_errors,
                                    &result_tx,
                                    &control,
                                    &internal_stop,
                                )
                                .await
                            {
                                break;
                            }
                            continue;
                        }
                        let acq = tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => DynamicPermitAcquire::Stopped,
                            _ = provider.wait_high_priority_start() => DynamicPermitAcquire::Preempted,
                            p = provider.acquire_permit() => match p {
                                Some(p) => DynamicPermitAcquire::Acquired(p),
                                None => DynamicPermitAcquire::Stopped,
                            },
                        };
                        match acq {
                            DynamicPermitAcquire::Acquired(p) => permit = Some(p),
                            DynamicPermitAcquire::Preempted => {
                                let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                                requeue_dynamic_unsent(
                                    Some(&esc),
                                    &shared,
                                    p_idx,
                                    &mut to_send,
                                    &work_notify,
                                    &downstream_groups,
                                    &control,
                                    &internal_stop,
                                    &mut terminal_errors,
                                );
                                if !terminal_errors.is_empty()
                                    && !emit_terminal_errors(
                                        &mut terminal_errors,
                                        &result_tx,
                                        &control,
                                        &internal_stop,
                                    )
                                    .await
                                {
                                    break;
                                }
                                continue;
                            }
                            DynamicPermitAcquire::Stopped => {
                                let mut st = shared.lock();
                                st.in_flight_total =
                                    st.in_flight_total.saturating_sub(to_send.len());
                                for q in to_send.drain(..) {
                                    st.cancelled_out.push(q.item);
                                }
                                work_notify.notify_waiters();
                                if local_in_flight.is_empty() {
                                    break;
                                }
                                continue;
                            }
                        }
                    } else {
                        let _hp_guard = provider.enter_high_priority();
                        let acq = tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => None,
                            p = provider.acquire_permit() => p,
                        };
                        drop(_hp_guard);
                        match acq {
                            Some(p) => permit = Some(p),
                            None => {
                                let mut st = shared.lock();
                                st.in_flight_total =
                                    st.in_flight_total.saturating_sub(to_send.len());
                                for q in to_send.drain(..) {
                                    st.cancelled_out.push(q.item);
                                }
                                work_notify.notify_waiters();
                                if local_in_flight.is_empty() {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                }

                if is_dynamic_stop_sending(&control, &internal_stop) {
                    let mut st = shared.lock();
                    st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                    for q in to_send.drain(..) {
                        st.cancelled_out.push(q.item);
                    }
                    work_notify.notify_waiters();
                    if local_in_flight.is_empty() {
                        break;
                    }
                    continue;
                }

                if conn.is_none() {
                    let connect_res = tokio::select! {
                        biased;
                        _ = wait_dynamic_stop_sending(&control, &internal_stop) => None,
                        res = self.checkout_conn(&provider, &article_ctx) => Some(res),
                    };
                    match connect_res {
                        None => {
                            let mut st = shared.lock();
                            st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                            for q in to_send.drain(..) {
                                st.cancelled_out.push(q.item);
                            }
                            work_notify.notify_waiters();
                            break;
                        }
                        Some(Ok(c)) => {
                            if was_ramp_probe {
                                shared.lock().ramp_success_threshold[p_idx] = 16;
                                was_ramp_probe = false;
                            }
                            active_group = c.current_group().map(str::to_owned);
                            conn = Some(c);
                        }
                        Some(Err(e)) => {
                            sent_times.clear();
                            if !e.is_no_such_group() {
                                provider.record_pipeline_backoff();
                            }
                            if is_dynamic_stop_sending(&control, &internal_stop) {
                                break;
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            let was_limit = e.is_connection_limit();
                            let should_exit = self.handle_dynamic_conn_error(
                                &shared,
                                &downstream_groups,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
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
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                            if !emit_terminal_errors(
                                &mut terminal_errors,
                                &result_tx,
                                &control,
                                &internal_stop,
                            )
                            .await
                            {
                                if was_limit && should_exit {
                                    live_guard.active = false;
                                }
                                break;
                            }
                            if should_exit {
                                if was_limit {
                                    live_guard.active = false;
                                    let should_park = {
                                        let mut st = shared.lock();
                                        let parked_for_ramp = st.alive_providers[p_idx]
                                            && st.temporary_unavailable.is_none()
                                            && st.required_failure.is_none()
                                            && st.auth_failure.is_none();
                                        if parked_for_ramp && was_ramp_probe {
                                            st.ramp_success_threshold[p_idx] =
                                                (st.ramp_success_threshold[p_idx] * 2).min(256);
                                        }
                                        parked_for_ramp
                                    };
                                    if should_park {
                                        permit = None;
                                        let mut woke_for_ramp = false;
                                        loop {
                                            let notified = work_notify.notified();
                                            tokio::pin!(notified);
                                            notified.as_mut().enable();
                                            {
                                                let mut st = shared.lock();
                                                if is_dynamic_stop_sending(&control, &internal_stop)
                                                    || !st.alive_providers[p_idx]
                                                    || st.required_failure.is_some()
                                                    || st.temporary_unavailable.is_some()
                                                    || st.auth_failure.is_some()
                                                    || (st.input_closed
                                                        && feeder_done.load(Ordering::Acquire)
                                                        && !st
                                                            .queue
                                                            .iter()
                                                            .any(|q| !q.done_providers[p_idx])
                                                        && st.in_flight_total == 0)
                                                {
                                                    st.excess_parked_by_provider[p_idx] = st
                                                        .excess_parked_by_provider[p_idx]
                                                        .saturating_sub(1);
                                                    let provider_exhausted = st
                                                        .live_workers_by_provider[p_idx]
                                                        == 0
                                                        && st.excess_parked_by_provider[p_idx] == 0;
                                                    if provider_exhausted {
                                                        st.alive_providers[p_idx] = false;
                                                    }
                                                    drop(st);
                                                    if provider_exhausted {
                                                        work_notify.notify_waiters();
                                                    }
                                                    break;
                                                }
                                                if st.ramp_permit_tokens[p_idx] > 0
                                                    && !st.queue.is_empty()
                                                {
                                                    st.ramp_permit_tokens[p_idx] -= 1;
                                                    st.excess_parked_by_provider[p_idx] = st
                                                        .excess_parked_by_provider[p_idx]
                                                        .saturating_sub(1);
                                                    st.live_workers_by_provider[p_idx] += 1;
                                                    live_guard.active = true;
                                                    woke_for_ramp = true;
                                                    break;
                                                }
                                            }
                                            tokio::select! {
                                                biased;
                                                _ = wait_dynamic_stop_sending(&control, &internal_stop) => {
                                                    let provider_exhausted = {
                                                        let mut st = shared.lock();
                                                        st.excess_parked_by_provider[p_idx] = st
                                                            .excess_parked_by_provider[p_idx]
                                                            .saturating_sub(1);
                                                        let exhausted = st.live_workers_by_provider
                                                            [p_idx]
                                                            == 0
                                                            && st.excess_parked_by_provider[p_idx]
                                                                == 0;
                                                        if exhausted {
                                                            st.alive_providers[p_idx] = false;
                                                        }
                                                        exhausted
                                                    };
                                                    if provider_exhausted {
                                                        work_notify.notify_waiters();
                                                    }
                                                    break;
                                                }
                                                _ = notified => {}
                                            }
                                        }
                                        if woke_for_ramp {
                                            tracing::debug!(
                                                component = "nntp",
                                                server = %srv_name,
                                                "Waking parked dynamic worker for connection ramp probe"
                                            );
                                            was_ramp_probe = true;
                                            continue;
                                        }
                                    }
                                }
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    biased;
                                    _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                    _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                }
                            }
                            continue;
                        }
                    }
                }

                // Switch newsgroup when `send_group` is enabled and no pipelined replies are pending.
                if send_group && local_in_flight.is_empty() {
                    if let Some(target_g) = to_send[0].group.clone() {
                        if active_group.as_deref() != Some(target_g.as_str()) {
                            let group_err = if let Some(ref mut c) = conn {
                                match c.ensure_group(&target_g).await {
                                    Ok(()) => {
                                        active_group = Some(target_g);
                                        None
                                    }
                                    Err(e) if e.is_no_such_group() => None,
                                    Err(e) => Some(e),
                                }
                            } else {
                                None
                            };
                            if let Some(e) = group_err {
                                conn = None;
                                active_group = None;
                                sent_times.clear();
                                provider.record_conn_closed();
                                provider.record_pipeline_backoff();
                                if is_dynamic_stop_sending(&control, &internal_stop) {
                                    break;
                                }
                                let need_backoff = e.is_transient_reconnectable();
                                let should_exit = self.handle_dynamic_conn_error(
                                    &shared,
                                    &downstream_groups,
                                    &provider,
                                    &article_ctx,
                                    g_idx,
                                    p_idx,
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
                                    &control,
                                    &internal_stop,
                                    &mut terminal_errors,
                                );
                                if !emit_terminal_errors(
                                    &mut terminal_errors,
                                    &result_tx,
                                    &control,
                                    &internal_stop,
                                )
                                .await
                                {
                                    break;
                                }
                                if should_exit {
                                    break;
                                }
                                if need_backoff {
                                    tokio::select! {
                                        biased;
                                        _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                        _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }

                // Final race-free gate IMMEDIATELY before writing any `BODY` command to the wire.
                if is_dynamic_stop_sending(&control, &internal_stop) {
                    let mut st = shared.lock();
                    st.in_flight_total = st.in_flight_total.saturating_sub(to_send.len());
                    for q in to_send.drain(..) {
                        st.cancelled_out.push(q.item);
                    }
                    work_notify.notify_waiters();
                    if local_in_flight.is_empty() {
                        break;
                    }
                    continue;
                }
                if local_in_flight.is_empty()
                    && !high_priority
                    && provider.has_high_priority_waiters()
                {
                    let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                    requeue_dynamic_unsent(
                        Some(&esc),
                        &shared,
                        p_idx,
                        &mut to_send,
                        &work_notify,
                        &downstream_groups,
                        &control,
                        &internal_stop,
                        &mut terminal_errors,
                    );
                    if !terminal_errors.is_empty()
                        && !emit_terminal_errors(
                            &mut terminal_errors,
                            &result_tx,
                            &control,
                            &internal_stop,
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
                        _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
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
                            for _ in 0..to_send.len() {
                                sent_times.push_back(flushed_at);
                            }
                            local_in_flight.extend(to_send.drain(..));
                        }
                        Some(Err(e)) => {
                            conn = None;
                            active_group = None;
                            sent_times.clear();
                            provider.record_conn_closed();
                            provider.record_pipeline_backoff();
                            if is_dynamic_stop_sending(&control, &internal_stop) {
                                break;
                            }
                            let need_backoff = e.is_transient_reconnectable();
                            let should_exit = self.handle_dynamic_conn_error(
                                &shared,
                                &downstream_groups,
                                &provider,
                                &article_ctx,
                                g_idx,
                                p_idx,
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
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                            if !emit_terminal_errors(
                                &mut terminal_errors,
                                &result_tx,
                                &control,
                                &internal_stop,
                            )
                            .await
                            {
                                break;
                            }
                            if should_exit {
                                break;
                            }
                            if need_backoff {
                                tokio::select! {
                                    biased;
                                    _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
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

            // Step 3: Read ONE reply from the head of `local_in_flight`.
            // Note: races ONLY against `abort_reads` (NOT `stop_sending`), so commands already
            // written to the socket drain cleanly on pause without losing or re-requesting articles!
            let expected_bytes = local_in_flight.front().unwrap().item.expected_bytes;
            let c = conn
                .as_mut()
                .expect("connection must be active while commands are in flight");
            let read_res = if decode_yenc_inline {
                tokio::select! {
                    biased;
                    _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
                    res = c.read_yenc_body_response(expected_bytes) => {
                        let (out, wire, healthy) = res;
                        Some((out.map(|(blen, dec)| (blen as u64, Vec::new(), Some(dec))), wire, healthy))
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
                    res = c.read_body_response(expected_bytes) => {
                        let (out, wire, healthy) = res;
                        Some((out.map(|body| (body.len() as u64, body, None)), wire, healthy))
                    }
                }
            };

            let Some((outcome, wire_bytes, healthy)) = read_res else {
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
                Ok((blen, _body, Some(Err(yenc_err)))) => {
                    let yenc_err_str = yenc_err.to_string();
                    provider.on_command_success();
                    provider.on_article_failed();
                    provider.record_bytes_at(blen, Timestamp::now());
                    self.total_bytes_downloaded
                        .fetch_add(blen, Ordering::Relaxed);
                    self.speed_meter.lock().record(blen);

                    if !is_dynamic_stop_sending(&control, &internal_stop) {
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => {}
                            _ = self.limiter.consume(blen) => {}
                        }
                    }

                    tracing::debug!(
                        component = "nntp",
                        server = %srv_name,
                        message_id = %current.item.message_id,
                        body_bytes = blen,
                        wire_bytes,
                        reason = %yenc_err_str,
                        "Inline yEnc/CRC decode failed; failing over to remaining providers"
                    );

                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            st.cancelled_out.push(current.item);
                        } else {
                            current.done_providers[p_idx] = true;
                            current.push_tried_provider(&srv_name);
                            current.corrupt_payload_err =
                                Some((srv_name.clone(), yenc_err_str.clone()));
                            current.last_error =
                                Some((srv_name.clone(), NntpError::CorruptPayload(yenc_err_str)));
                            let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                &mut st,
                                current,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                        }
                        work_notify.notify_waiters();
                    }

                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                    continue;
                }
                Ok((blen, body, decoded)) => {
                    provider.on_article_success(blen, Timestamp::now());
                    self.total_bytes_downloaded
                        .fetch_add(blen, Ordering::Relaxed);
                    self.speed_meter.lock().record(blen);

                    if !is_dynamic_stop_sending(&control, &internal_stop) {
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => {}
                            _ = self.limiter.consume(blen) => {}
                        }
                    }

                    let queue_has_backlog = {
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
                                work_notify.notify_waiters();
                            }
                        }
                        if st.input_closed && st.in_flight_total == 0 {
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
                    let post_target_depth = self.pipeline_depth_for(&provider).max(1);

                    let mut topup_conn_err: Option<NntpError> = None;
                    if decode_yenc_inline
                        && healthy
                        && !is_dynamic_stop_sending(&control, &internal_stop)
                        && (high_priority || !provider.has_high_priority_waiters())
                        && local_in_flight.len() < post_target_depth
                    {
                        let req_group = if send_group {
                            active_group.as_deref()
                        } else {
                            None
                        };
                        if !send_group || req_group.is_some() {
                            if let Some(mut next_q) =
                                try_pop_dynamic_work(&shared, p_idx, req_group)
                            {
                                if is_dynamic_stop_sending(&control, &internal_stop) {
                                    let mut st = shared.lock();
                                    st.in_flight_total = st.in_flight_total.saturating_sub(1);
                                    st.cancelled_out.push(next_q.item);
                                    work_notify.notify_waiters();
                                } else {
                                    next_q.attempts_by_provider[p_idx] += 1;
                                    if next_q.attempts_by_provider[p_idx] > 1 {
                                        self.total_retries.fetch_add(1, Ordering::Relaxed);
                                        tracing::trace!(
                                            component = "nntp",
                                            server = %srv_name,
                                            message_id = %next_q.item.message_id,
                                            attempt = next_q.attempts_by_provider[p_idx],
                                            max_tries,
                                            "Retrying article in dynamic stream pipeline top-up"
                                        );
                                    }
                                    if let Some(ref mut c) = conn {
                                        c.clear_queued_commands();
                                        c.queue_body_command(&next_q.item.message_id);
                                        let flush_res = tokio::select! {
                                            biased;
                                            _ = wait_dynamic_abort_reads(&control, &internal_stop) => None,
                                            res = c.flush_commands() => Some(res),
                                        };
                                        match flush_res {
                                            Some(Ok(())) => {
                                                sent_times.push_back(Instant::now());
                                                local_in_flight.push_back(next_q);
                                            }
                                            None => {
                                                to_send.push(next_q);
                                                conn = None;
                                                active_group = None;
                                                sent_times.clear();
                                                provider.record_conn_closed();
                                            }
                                            Some(Err(e)) => {
                                                to_send.push(next_q);
                                                conn = None;
                                                active_group = None;
                                                sent_times.clear();
                                                provider.record_conn_closed();
                                                provider.record_pipeline_backoff();
                                                topup_conn_err = Some(e);
                                            }
                                        }
                                    } else {
                                        to_send.push(next_q);
                                    }
                                }
                            }
                        }
                    }

                    let outcome = Ok(body);
                    current.push_tried_provider(&srv_name);

                    let work_res = FetchWorkResult {
                        id: current.item.id,
                        message_id: current.item.message_id,
                        provider_id: srv_name.clone(),
                        outcome,
                        decoded,
                        wire_bytes,
                        tried_providers: current.tried_providers,
                    };
                    match result_tx.try_send(work_res) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(work_res)) => {
                            let sent = tokio::select! {
                                biased;
                                _ = wait_dynamic_abort_reads(&control, &internal_stop) => false,
                                r = result_tx.send(work_res) => r.is_ok(),
                            };
                            if !sent {
                                internal_stop.store(true, Ordering::SeqCst);
                                control.notify.notify_waiters();
                                break;
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            internal_stop.store(true, Ordering::SeqCst);
                            control.notify.notify_waiters();
                            break;
                        }
                    }

                    if let Some(e) = topup_conn_err {
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            break;
                        }
                        let need_backoff = e.is_transient_reconnectable();
                        let should_exit = self.handle_dynamic_conn_error(
                            &shared,
                            &downstream_groups,
                            &provider,
                            &article_ctx,
                            g_idx,
                            p_idx,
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
                            &control,
                            &internal_stop,
                            &mut terminal_errors,
                        );
                        if !emit_terminal_errors(
                            &mut terminal_errors,
                            &result_tx,
                            &control,
                            &internal_stop,
                        )
                        .await
                        {
                            break;
                        }
                        if should_exit {
                            break;
                        }
                        if need_backoff {
                            tokio::select! {
                                biased;
                                _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                                _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                            }
                        }
                        continue;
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
                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            // Never route to a fill server while paused.
                            st.cancelled_out.push(current.item);
                        } else {
                            current.done_providers[p_idx] = true;
                            current.push_tried_provider(&srv_name);
                            current.saw_healthy_430 = true;
                            current.last_error =
                                Some((srv_name.clone(), NntpError::ArticleNotFound));
                            let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                &mut st,
                                current,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                        }
                        work_notify.notify_waiters();
                    }
                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(e) if healthy => {
                    provider.on_article_failed();
                    provider.record_pipeline_backoff();
                    tracing::trace!(
                        component = "nntp",
                        server = %srv_name,
                        message_id = %current.item.message_id,
                        reason = %safe_nntp_err(&e),
                        "Non-fatal article error"
                    );
                    {
                        let mut st = shared.lock();
                        st.in_flight_total = st.in_flight_total.saturating_sub(1);
                        if is_dynamic_stop_sending(&control, &internal_stop) {
                            st.cancelled_out.push(current.item);
                        } else {
                            current.done_providers[p_idx] = true;
                            current.push_tried_provider(&srv_name);
                            current.last_error = Some((srv_name.clone(), e));
                            let esc = |tu| self.escalate_carried_limit_unavailable(tu);
                            route_dynamic_after_provider_done(
                                Some(&esc),
                                &mut st,
                                current,
                                &downstream_groups,
                                &control,
                                &internal_stop,
                                &mut terminal_errors,
                            );
                        }
                        work_notify.notify_waiters();
                    }
                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(e) => {
                    conn = None;
                    active_group = None;
                    sent_times.clear();
                    provider.record_conn_closed();
                    provider.record_pipeline_backoff();
                    if !e.is_temporary_provider_backoff() {
                        provider.on_article_failed();
                    }
                    if is_dynamic_stop_sending(&control, &internal_stop) {
                        let mut st = shared.lock();
                        let count = 1 + local_in_flight.len() + to_send.len();
                        st.in_flight_total = st.in_flight_total.saturating_sub(count);
                        st.cancelled_out.push(current.item);
                        for q in local_in_flight.drain(..) {
                            st.cancelled_out.push(q.item);
                        }
                        for q in to_send.drain(..) {
                            st.cancelled_out.push(q.item);
                        }
                        work_notify.notify_waiters();
                        break;
                    }
                    let need_backoff = matches!(e, NntpError::ServiceUnavailable(_));
                    let should_exit = self.handle_dynamic_conn_error(
                        &shared,
                        &downstream_groups,
                        &provider,
                        &article_ctx,
                        g_idx,
                        p_idx,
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
                        &control,
                        &internal_stop,
                        &mut terminal_errors,
                    );
                    if !emit_terminal_errors(
                        &mut terminal_errors,
                        &result_tx,
                        &control,
                        &internal_stop,
                    )
                    .await
                    {
                        break;
                    }
                    if should_exit {
                        break;
                    }
                    if need_backoff {
                        tokio::select! {
                            biased;
                            _ = wait_dynamic_stop_sending(&control, &internal_stop) => break,
                            _ = tokio::time::sleep(TRANSIENT_RETRY_BACKOFF) => {}
                        }
                    }
                }
            }
        }

        // Cleanup: return any unconfirmed items as cancelled and check in healthy idle connections.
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
                conn = None;
                provider.record_conn_closed();
            }
        }

        if let Some(c) = conn {
            self.checkin_conn(&provider, c);
        }
        drop(permit);
    }
}
