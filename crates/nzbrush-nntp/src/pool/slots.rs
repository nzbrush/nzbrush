use crate::client::NntpConnection;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// Dual-channel group notification separating runnable work waiters (`work`) from
/// permit-less / ramp-parked / tier-lifecycle waiters (`lifecycle`) so `notify_work_one()`
/// can never be intercepted by a worker that lacks a connection permit.
pub(super) struct DynamicGroupNotify {
    work: Notify,
    lifecycle: Notify,
}

impl DynamicGroupNotify {
    pub(super) fn new() -> Self {
        Self {
            work: Notify::new(),
            lifecycle: Notify::new(),
        }
    }

    #[inline]
    pub(super) fn work_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.work.notified()
    }

    #[inline]
    pub(super) fn lifecycle_notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.lifecycle.notified()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.lifecycle.notified()
    }

    #[inline]
    pub(super) fn notify_work_one(&self) {
        self.work.notify_one();
    }

    #[inline]
    pub(super) fn notify_lifecycle_waiters(&self) {
        self.lifecycle.notify_waiters();
    }

    #[inline]
    pub(super) fn notify_waiters(&self) {
        self.work.notify_waiters();
        self.lifecycle.notify_waiters();
    }
}

/// RAII guard tracking an in-flight TCP/TLS connect attempt on a provider.
pub(super) struct ConnectInFlightGuard<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for ConnectInFlightGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard signaling that a high-priority stream is waiting for or holding permits on a provider.
pub(super) struct HighPriorityGuard {
    slots: Arc<ConnSlots>,
}

impl Drop for HighPriorityGuard {
    fn drop(&mut self) {
        if self
            .slots
            .high_priority_waiters
            .fetch_sub(1, Ordering::AcqRel)
            == 1
        {
            self.slots.high_priority_done.notify_waiters();
        }
    }
}

pub(super) struct DrainClaim(Arc<ConnSlots>);
impl Drop for DrainClaim {
    fn drop(&mut self) {
        self.0.scale.lock().draining -= 1;
    }
}

struct PermitScaleState {
    max_conns: usize,
    shrink_debt: usize,
    draining: usize,
}

/// Connection permit pool, idle connection queue, active/in-flight counters,
/// high-priority preemption signals, and serialized reconnect probe lock for one NNTP provider.
pub(super) struct ConnSlots {
    permits: Arc<Semaphore>,
    scale: Mutex<PermitScaleState>,
    permit_released: Notify,
    shrink_notify: Notify,
    generation: AtomicU64,
    idle_conns: Mutex<VecDeque<NntpConnection>>,
    active_conns: AtomicUsize,
    in_flight_connects: AtomicUsize,
    high_priority_waiters: AtomicUsize,
    high_priority_start: Notify,
    high_priority_done: Notify,
    limit_probe_lock: tokio::sync::Mutex<()>,
}

impl ConnSlots {
    pub(super) fn new(max_conns: usize) -> Self {
        let cap = max_conns.max(1);
        Self {
            permits: Arc::new(Semaphore::new(cap)),
            scale: Mutex::new(PermitScaleState {
                max_conns: cap,
                shrink_debt: 0,
                draining: 0,
            }),
            permit_released: Notify::new(),
            shrink_notify: Notify::new(),
            generation: AtomicU64::new(0),
            idle_conns: Mutex::new(VecDeque::new()),
            active_conns: AtomicUsize::new(0),
            in_flight_connects: AtomicUsize::new(0),
            high_priority_waiters: AtomicUsize::new(0),
            high_priority_start: Notify::new(),
            high_priority_done: Notify::new(),
            limit_probe_lock: tokio::sync::Mutex::new(()),
        }
    }

    #[inline]
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(super) fn bump_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Dynamically resize the permit pool when `cfg.connections` changes live via `upsert_server`.
    pub(super) fn set_max_conns(&self, new_max: usize) {
        let target = new_max.max(1);
        let mut st = self.scale.lock();
        if target == st.max_conns {
            return;
        }
        if target > st.max_conns {
            let delta = target - st.max_conns;
            let from_debt = delta.min(st.shrink_debt);
            st.shrink_debt -= from_debt;
            let to_add = delta - from_debt;
            st.max_conns = target;
            drop(st);
            if to_add > 0 {
                self.permits.add_permits(to_add);
            }
            self.permit_released.notify_waiters();
        } else {
            let mut to_shrink = st.max_conns - target;
            while to_shrink > 0 {
                match self.permits.try_acquire() {
                    Ok(permit) => {
                        permit.forget();
                        to_shrink -= 1;
                    }
                    Err(_) => break,
                }
            }
            st.shrink_debt += to_shrink;
            st.max_conns = target;
            let has_debt = st.shrink_debt > 0;
            drop(st);
            if has_debt {
                self.shrink_notify.notify_waiters();
            }
        }
    }

    pub(super) fn max_connections(&self) -> usize {
        self.scale.lock().max_conns
    }

    // A claim only stops refill. The actual permit stays held until all
    // outstanding replies have been consumed, even across a resize reversal.
    pub(super) fn claim_drain(self: &Arc<Self>) -> Option<DrainClaim> {
        let mut st = self.scale.lock();
        if st.draining >= st.shrink_debt {
            return None;
        }
        st.draining += 1;
        Some(DrainClaim(self.clone()))
    }

    pub(super) fn has_shrink_debt(&self) -> bool {
        self.scale.lock().shrink_debt > 0
    }

    pub(super) fn has_idle_capacity(&self) -> bool {
        let debt = self.scale.lock().shrink_debt;
        self.permits.available_permits() > debt
    }

    pub(super) fn try_acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        loop {
            let permit = self.permits.clone().try_acquire_owned().ok()?;
            let mut st = self.scale.lock();
            if st.shrink_debt > 0 {
                st.shrink_debt -= 1;
                permit.forget();
                continue;
            }
            return Some(permit);
        }
    }

    pub(super) async fn acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        loop {
            let permit = self.permits.clone().acquire_owned().await.ok()?;
            let mut st = self.scale.lock();
            if st.shrink_debt > 0 {
                st.shrink_debt -= 1;
                permit.forget();
                continue;
            }
            return Some(permit);
        }
    }

    /// If `shrink_debt > 0`, atomically retire `permit` to pay down 1 unit of debt and return
    /// `None`; otherwise return `Some(permit)` untouched.
    pub(super) fn retire_permit_if_shrunk(
        &self,
        permit: OwnedSemaphorePermit,
    ) -> Option<OwnedSemaphorePermit> {
        let mut st = self.scale.lock();
        if st.shrink_debt > 0 {
            st.shrink_debt -= 1;
            drop(st);
            permit.forget();
            return None;
        }
        Some(permit)
    }

    /// Release a permit back to the pool (paying down `shrink_debt` eagerly when shrunk) and
    /// wake any permit-capacity waiters.
    pub(super) fn release_permit(&self, permit: OwnedSemaphorePermit) {
        if let Some(permit) = self.retire_permit_if_shrunk(permit) {
            drop(permit);
            self.permit_released.notify_waiters();
        }
    }

    pub(super) async fn wait_permit_available(&self) {
        loop {
            let notified = self.permit_released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.has_idle_capacity() {
                return;
            }
            notified.await;
        }
    }

    pub(super) async fn wait_shrink_debt(&self) {
        loop {
            let notified = self.shrink_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.has_shrink_debt() {
                return;
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(super) fn semaphore_strong_count(&self) -> usize {
        Arc::strong_count(&self.permits)
    }

    pub(super) fn pop_idle(&self) -> Option<NntpConnection> {
        let cur_gen = self.generation();
        loop {
            let conn = self.idle_conns.lock().pop_front()?;
            if conn.pool_generation() == cur_gen {
                return Some(conn);
            }
            self.record_conn_closed();
        }
    }

    pub(super) fn push_idle(&self, conn: NntpConnection) {
        if conn.pool_generation() != self.generation() {
            self.record_conn_closed();
            return;
        }
        self.idle_conns.lock().push_back(conn);
    }

    /// Drain all idle connections and decrement `active_conns` accordingly.
    pub(super) fn drain_idle(&self) -> Vec<NntpConnection> {
        let mut idle = self.idle_conns.lock();
        let mut out = Vec::with_capacity(idle.len());
        while let Some(c) = idle.pop_front() {
            out.push(c);
        }
        let closed = out.len();
        if closed > 0 {
            loop {
                let cur = self.active_conns.load(Ordering::Acquire);
                if self
                    .active_conns
                    .compare_exchange_weak(
                        cur,
                        cur.saturating_sub(closed),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    break;
                }
            }
        }
        out
    }

    pub(super) fn active_count(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub(super) fn idle_count(&self) -> usize {
        self.idle_conns.lock().len()
    }

    pub(super) fn record_conn_opened(&self) {
        self.active_conns.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn record_conn_closed(&self) {
        self.active_conns.fetch_sub(1, Ordering::Relaxed);
    }

    pub(super) fn begin_connect(&self) -> ConnectInFlightGuard<'_> {
        self.in_flight_connects.fetch_add(1, Ordering::AcqRel);
        ConnectInFlightGuard {
            counter: &self.in_flight_connects,
        }
    }

    pub(super) fn has_active_or_connecting(&self) -> bool {
        self.active_conns.load(Ordering::Acquire) > 0
            || self.in_flight_connects.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub(super) fn has_high_priority_waiters(&self) -> bool {
        self.high_priority_waiters.load(Ordering::Acquire) > 0
    }

    pub(super) async fn wait_high_priority_start(&self) {
        loop {
            let notified = self.high_priority_start.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.has_high_priority_waiters() {
                return;
            }
            notified.await;
        }
    }

    pub(super) async fn wait_high_priority_done(&self) {
        loop {
            let notified = self.high_priority_done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.has_high_priority_waiters() {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn enter_high_priority(self: &Arc<Self>) -> HighPriorityGuard {
        self.high_priority_waiters.fetch_add(1, Ordering::AcqRel);
        self.high_priority_start.notify_waiters();
        HighPriorityGuard {
            slots: Arc::clone(self),
        }
    }

    pub(super) async fn with_limit_probe<F, Fut, T>(&self, f: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let _guard = self.limit_probe_lock.lock().await;
        f().await
    }
}

#[test]
fn only_excess_workers_suspend_refill() {
    let slots = Arc::new(ConnSlots::new(32));
    let permits: Vec<_> = (0..32)
        .map(|_| slots.try_acquire_permit().unwrap())
        .collect();
    slots.set_max_conns(28);
    let mut claims: Vec<_> = permits.iter().filter_map(|_| slots.claim_drain()).collect();
    assert_eq!(claims.len(), 4);
    claims.pop();
    assert!(slots.claim_drain().is_some());
    slots.set_max_conns(32);
    assert!(slots.claim_drain().is_none());
    drop(claims);
    drop(permits);
    assert_eq!(slots.permits.available_permits(), 32);
}

// Perturb-and-observe controller for busy adaptive providers. A probe must
// retain useful aggregate throughput before it can lower the steady cap.
use std::time::{Duration, Instant};

pub(super) struct ConnectionWindow {
    log: super::DecisionLog,
    ceiling: usize,
    cap: usize,
    since: Option<Instant>,
    last: Option<Instant>,
    bytes: u64,
    busy_bytes: u64,
    baseline: f64,
    windows: u8,
    probe: Option<(usize, f64)>,
    cooldown: u8,
}
impl ConnectionWindow {
    pub(super) fn new(ceiling: usize) -> Self {
        Self {
            log: Default::default(),
            ceiling,
            cap: ceiling,
            since: None,
            last: None,
            bytes: 0,
            busy_bytes: 0,
            baseline: 0.,
            windows: 0,
            probe: None,
            cooldown: 0,
        }
    }
    pub(super) fn reset(&mut self) -> usize {
        self.reset_with("budget_reset")
    }
    pub(super) fn decisions(&self) -> Vec<super::AdaptiveDecision> {
        self.log.events.iter().cloned().collect()
    }
    fn reset_with(&mut self, reason: &'static str) -> usize {
        if self.cap != self.ceiling {
            self.log
                .record("connections", reason, self.cap, self.ceiling, 0, false);
        }
        let log = std::mem::take(&mut self.log);
        *self = Self::new(self.ceiling);
        self.log = log;
        self.log.pending = false;
        self.ceiling
    }
    pub(super) fn sample(
        &mut self,
        now: Instant,
        bytes: u64,
        busy: bool,
        enabled: bool,
    ) -> Option<usize> {
        if self.ceiling < 8 {
            return None;
        }
        let old = self.cap;
        if !enabled
            || self
                .last
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
        {
            self.reset_with(if enabled { "idle" } else { "suspended" });
            return (old != self.cap).then_some(self.cap);
        }
        if busy {
            self.busy_bytes = self.busy_bytes.saturating_add(bytes);
        }
        self.last = Some(now);
        let elapsed = now.saturating_duration_since(*self.since.get_or_insert(now));
        self.bytes = self.bytes.saturating_add(bytes);
        if elapsed < Duration::from_secs(3) {
            return None;
        }
        let rate = self.bytes as f64 / elapsed.as_secs_f64();
        self.since = Some(now);
        if self.busy_bytes < self.bytes - self.bytes / 5 || self.bytes == 0 {
            self.reset_with("unsaturated");
            return (old != self.cap).then_some(self.cap);
        }
        self.busy_bytes = 0;
        self.bytes = 0;
        self.observe(rate);
        (old != self.cap).then_some(self.cap)
    }
    fn observe(&mut self, rate: f64) {
        self.log.settle(rate as u64);
        if let Some((prior, base)) = self.probe.take() {
            if rate < base * 0.97 {
                self.log.record(
                    "connections",
                    "probe_loss",
                    self.cap,
                    prior,
                    rate as u64,
                    true,
                );
                self.cap = prior;
                self.cooldown = 10;
            } else {
                self.cooldown = 3;
            }
            self.baseline = rate.max(base);
            self.windows = 0;
            return;
        }
        if self.cap < self.ceiling && rate < self.baseline * 0.88 {
            self.log.record(
                "connections",
                "throughput_drop",
                self.cap,
                self.ceiling,
                rate as u64,
                true,
            );
            self.cap = self.ceiling;
            self.cooldown = 4;
            self.windows = 0;
        } else if self.cooldown > 0 {
            self.cooldown -= 1;
            self.windows = 0;
        } else if self.baseline > 0. && (rate / self.baseline - 1.).abs() < 0.05 {
            self.windows = self.windows.saturating_add(1);
            let floor = self.ceiling - self.ceiling / 4;
            if self.windows >= 3 && self.cap > floor {
                self.probe = Some((self.cap, rate));
                let next = self.cap.saturating_sub(self.ceiling / 8).max(floor);
                self.log.record(
                    "connections",
                    "shrink_probe",
                    self.cap,
                    next,
                    rate as u64,
                    false,
                );
                self.cap = next;
            }
        } else {
            self.windows = 0;
        }
        self.baseline = rate;
    }
}

#[test]
fn probe_reverts_on_loss_and_respects_limits() {
    let mut w = ConnectionWindow::new(32);
    for _ in 0..4 {
        w.observe(100.);
    }
    assert_eq!(w.cap, 28);
    w.observe(92.);
    let decisions = w.decisions();
    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[0].reason, "shrink_probe");
    assert_eq!(decisions[0].observed_bps, Some(92));
    assert!((decisions[0].gain_pct.unwrap() + 8.).abs() < 0.001);
    assert!(decisions[1].rollback);
    assert_eq!(decisions[1].gain_pct, None);
    w.observe(100.);
    assert_eq!(w.decisions()[1].baseline_bps, Some(92));
    assert_eq!(w.decisions()[1].observed_bps, Some(100));
    assert_eq!((decisions[1].before, decisions[1].after), (28, 32));
    assert_eq!(w.cap, 32);
    for _ in 0..26 {
        w.observe(100.);
        assert!((24..=32).contains(&w.cap));
    }
    for _ in 0..100 {
        w.observe(100.);
        assert_eq!(w.cap, 24);
    }
    assert_eq!(w.reset(), 32);
    assert_eq!(w.cap, 32);
    let mut w = ConnectionWindow::new(8);
    for _ in 0..5 {
        w.observe(100.);
    }
    assert_eq!(w.cap, 7);
    assert_eq!(
        w.sample(nzbrush_test_support::epoch(), 1, false, false),
        Some(8)
    );

    assert_eq!(
        ConnectionWindow::new(4).sample(nzbrush_test_support::epoch(), 1, true, true),
        None
    );
}

#[test]
fn idle_or_starved_provider_does_not_probe() {
    let t = nzbrush_test_support::epoch();

    let mut w = ConnectionWindow::new(16);
    for i in 0..24 {
        assert_eq!(
            w.sample(t + Duration::from_secs(i), 100, i % 2 == 0, true),
            None
        );
    }
    for i in 24..44 {
        w.sample(t + Duration::from_secs(i), 100, true, true);
    }
    assert!(w.cap < 16);
    assert_eq!(
        w.sample(t + Duration::from_secs(60), 100, true, true),
        Some(16)
    );
}
