use super::*;
use nzbrush_core::config::QuotaPeriod;

// Compare real instants before deriving a civil calendar key. Jiff chooses
// the first occurrence in a fold and shifts a nonexistent time across a gap.
// Subtracting wall-clock seconds alone would reset twice in a repeated hour.
fn quota_window(cfg: &Config, now: Timestamp) -> i64 {
    let period = cfg.quota_period;
    let input = &cfg.quota_day;
    if cfg.quota_timezone == "UTC" || matches!(period, QuotaPeriod::Manual | QuotaPeriod::None) {
        return window(period, now, input);
    }
    let Ok(zone) = jiff::tz::TimeZone::get(&cfg.quota_timezone) else {
        return window(period, now, input);
    };
    let (_, offset) = period.reset_at(input).unwrap_or((1, 0));
    let date = zone.to_datetime(now).date();
    let boundary = date.at((offset / 3600) as i8, ((offset / 60) % 60) as i8, 0, 0);
    let Ok(reset) = zone.to_timestamp(boundary) else {
        return window(period, now, input);
    };
    let wall = Offset::UTC.to_timestamp(boundary).unwrap_or(now);
    let stamp = Timestamp::from_second(wall.as_second() - i64::from(now < reset)).unwrap_or(wall);
    window(period, stamp, input)
}

// Weeks begin on Monday (epoch was Thursday).
fn window(period: QuotaPeriod, now: Timestamp, input: &str) -> i64 {
    let (reset, offset) = period.reset_at(input).unwrap_or((1, 0));
    let seconds = now.as_second() - offset;
    let day = seconds.div_euclid(86400);
    match period {
        QuotaPeriod::None => 0,
        QuotaPeriod::Day => day * 4 + 1,
        QuotaPeriod::Manual => -4,
        QuotaPeriod::Week => (day + 4 - i64::from(reset)).div_euclid(7) * 4 + 2,
        QuotaPeriod::Month => {
            let date = Offset::UTC
                .to_datetime(Timestamp::from_second(seconds).unwrap_or(now))
                .date();
            let previous = i64::from(date.day() < (reset as i8).min(date.days_in_month()));
            (i64::from(date.year()) * 12 + i64::from(date.month()) - previous) * 4 + 3
        }
    }
}

#[derive(Default)]
struct Usage {
    limit: u64,
    checked_second: i64,
    key: i64,
    used: u64,
    exhausted: bool,
    notify_pending: bool,
    saved: (i64, u64, bool),
    saved_at: i64,
}

impl Usage {
    pub(super) fn load(store: &StateStore) -> Result<Self> {
        let (key, used, exhausted) = store.download_quota()?;
        Ok(Self {
            key,
            used,
            exhausted,
            notify_pending: false,
            saved: (key, used, exhausted),
            saved_at: 0,
            ..Self::default()
        })
    }

    fn snapshot(&self) -> (i64, u64, bool) {
        (self.key, self.used, self.exhausted)
    }
}

pub(super) struct Ledger {
    enabled: AtomicBool,
    usage: Mutex<Usage>,
    writer: Mutex<()>,
    background: Mutex<FlushState>,
}

#[derive(Default)]
enum FlushState {
    #[default]
    Idle,
    Running,
    Again,
}

struct QuotaTransition {
    exhausted: bool,
    used: u64,
    was_held: bool,
}

impl Ledger {
    pub(super) fn load(store: &StateStore) -> Result<Self> {
        Ok(Self {
            enabled: AtomicBool::new(false),
            usage: Mutex::new(Usage::load(store)?),
            writer: Mutex::new(()),
            background: Mutex::new(FlushState::Idle),
        })
    }

    // Read the latest snapshot *after* taking the writer lock. A queued write
    // can never undo a newer reset or restore. No usage lock during SQLite I/O.
    pub(super) fn flush(&self, store: &StateStore) -> Result<()> {
        let _writer = self.writer.lock();
        let snapshot = {
            let q = self.usage.lock();
            if q.saved == q.snapshot() {
                return Ok(());
            }
            q.snapshot()
        };
        store.save_download_quota(snapshot.0, snapshot.1, snapshot.2)?;
        self.usage.lock().saved = snapshot;
        Ok(())
    }

    pub(super) fn restore(&self, store: &StateStore, path: &Path) -> Result<()> {
        let _writer = self.writer.lock();
        let mut q = self.usage.lock();
        store.restore_from(path)?;
        *q = Usage::load(store)?;
        Ok(())
    }

    fn dirty(&self) -> bool {
        let q = self.usage.lock();
        q.saved != q.snapshot()
    }

    fn checkpoint(&self, store: &StateStore) {
        if let Err(error) = self.flush(store) {
            tracing::error!(%error, "Cannot checkpoint global download quota");
        }
    }

    // Coalesce ticks even if SQLite stays busy for several seconds.
    pub(super) fn schedule_flush(self: &Arc<Self>, store: &Arc<StateStore>) {
        if !self.dirty() {
            return;
        }
        let ledger = Arc::clone(self);
        let store = Arc::clone(store);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            ledger.checkpoint(&store);
            return;
        };
        {
            let mut state = ledger.background.lock();
            if !matches!(*state, FlushState::Idle) {
                *state = FlushState::Again;
                return;
            }
            *state = FlushState::Running;
        }
        runtime.spawn_blocking(move || loop {
            ledger.checkpoint(&store);
            let mut state = ledger.background.lock();
            if matches!(*state, FlushState::Again) {
                *state = FlushState::Running;
            } else {
                *state = FlushState::Idle;
                break;
            }
        });
    }

    pub(super) async fn flush_async(self: &Arc<Self>, store: &Arc<StateStore>) {
        if self.dirty() {
            let ledger = Arc::clone(self);
            let store = Arc::clone(store);
            if let Err(error) = tokio::task::spawn_blocking(move || ledger.checkpoint(&store)).await
            {
                tracing::error!(%error, "Quota checkpoint worker failed");
            }
        }
    }

    fn used_if_disabled(&self) -> Option<u64> {
        if self.enabled.load(Ordering::Acquire) {
            None
        } else {
            Some(self.usage.lock().used)
        }
    }

    // Disabled quotas need only an atomic read. Within a second, the calendar
    // cannot roll over and only a limit crossing needs the full transition.
    fn try_fast_charge(&self, bytes: u64, now_sec: i64) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return true;
        }
        let mut q = self.usage.lock();
        let used = q.used.saturating_add(bytes);
        if used < q.limit && q.checked_second == now_sec {
            q.used = used;
            return true;
        }
        false
    }

    fn claim_notification(&self) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return false;
        }
        std::mem::take(&mut self.usage.lock().notify_pending)
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile(
        self: &Arc<Self>,
        store: &Arc<StateStore>,
        quota_paused: &AtomicBool,
        global_paused: &AtomicBool,
        cfg: &Config,
        now: Timestamp,
        bytes: u64,
        reset: bool,
        flush: bool,
    ) -> QuotaTransition {
        let limit = cfg.download_quota_limit();
        let key = if limit == 0 {
            0
        } else {
            quota_window(cfg, now)
        };
        let resume = cfg.quota_resume;
        let mut q = self.usage.lock();
        q.limit = limit;
        q.checked_second = now.as_second();
        self.enabled.store(limit > 0, Ordering::Release);
        // Startup may be the first observation of a new period after an offline reset.
        let previous_exhausted = q.exhausted;
        let same_period = q.key.rem_euclid(4) == key.rem_euclid(4);
        let rollover = q.key != key;
        if rollover || reset {
            q.key = key;
            q.used = 0;
        }
        if limit > 0 {
            q.used = q.used.saturating_add(bytes);
        }
        let exhausted = limit > 0 && q.used >= limit;
        let used = q.used;
        let was_held = quota_paused.load(Ordering::SeqCst);
        q.exhausted = exhausted;
        if !exhausted || !was_held {
            q.notify_pending = exhausted && bytes > 0;
        }
        // A change in policy starts a fresh bucket, not an automatic calendar reset.
        if previous_exhausted
            && !exhausted
            && !resume
            && limit > 0
            && (reset || (rollover && same_period))
        {
            global_paused.store(true, Ordering::SeqCst);
        }
        quota_paused.store(exhausted, Ordering::SeqCst);
        let due =
            (flush || reset || rollover || was_held != exhausted || q.saved_at != now.as_second())
                && q.saved != q.snapshot();
        if due {
            q.saved_at = now.as_second();
        }
        drop(q);
        if due {
            if flush || reset {
                self.checkpoint(store);
            } else {
                self.schedule_flush(store);
            }
        }
        QuotaTransition {
            exhausted,
            used,
            was_held,
        }
    }
}

// Cancellation can drop the future before its normal async persistence barrier.
pub(super) struct Checkpoint {
    ledger: Arc<Ledger>,
    store: Arc<StateStore>,
    armed: bool,
}

impl Checkpoint {
    pub(super) fn arm(ledger: &Arc<Ledger>, store: &Arc<StateStore>) -> Self {
        Self {
            ledger: Arc::clone(ledger),
            store: Arc::clone(store),
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for Checkpoint {
    fn drop(&mut self) {
        if self.armed {
            self.ledger.schedule_flush(&self.store);
        }
    }
}

impl NzbEngine {
    pub(super) async fn flush_quota_async(&self) {
        self.download_quota.flush_async(&self.store).await;
    }

    pub(super) fn quota_usage(&self) -> u64 {
        if let Some(used) = self.download_quota.used_if_disabled() {
            return used;
        }
        let cfg = self.config.lock();
        self.update_quota_locked_transition(&cfg, Timestamp::now(), 0, false, false)
            .used
    }

    // Disabled quotas need only an atomic read. Within a second, the calendar
    // cannot roll over and only a limit crossing needs the full transition.
    pub(super) fn charge_quota(&self, bytes: u64) -> bool {
        if self
            .download_quota
            .try_fast_charge(bytes, Timestamp::now().as_second())
        {
            return false;
        }
        self.update_quota(Timestamp::now, bytes, false, false)
    }

    pub(super) fn claim_quota_notification(&self) -> bool {
        self.download_quota.claim_notification()
    }

    // Serialize counter changes with SQLite checkpoints, including concurrent resets.
    // Batch ordinary writes to one per second but persist holds and rollover immediately.
    pub(super) fn update_quota(
        &self,
        clock: impl FnOnce() -> Timestamp,
        bytes: u64,
        reset: bool,
        flush: bool,
    ) -> bool {
        let cfg = self.config.lock();
        self.update_quota_locked(&cfg, clock(), bytes, reset, flush)
    }

    pub(super) fn update_quota_locked(
        &self,
        cfg: &Config,
        now: Timestamp,
        bytes: u64,
        reset: bool,
        flush: bool,
    ) -> bool {
        self.update_quota_locked_transition(cfg, now, bytes, reset, flush)
            .exhausted
    }

    fn update_quota_locked_transition(
        &self,
        cfg: &Config,
        now: Timestamp,
        bytes: u64,
        reset: bool,
        flush: bool,
    ) -> QuotaTransition {
        let transition = self.download_quota.reconcile(
            &self.store,
            &self.quota_paused,
            &self.global_paused,
            cfg,
            now,
            bytes,
            reset,
            flush,
        );
        if !transition.was_held && transition.exhausted {
            self.stop_all_active_streams();
        }
        if transition.was_held && !transition.exhausted {
            let mut reason = self.last_pause_reason.lock();
            if !self.global_paused.load(Ordering::SeqCst)
                && !self.quota_paused.load(Ordering::SeqCst)
                && !self.provider_auth_paused.load(Ordering::SeqCst)
            {
                *reason = None;
            }
        }
        if transition.was_held != transition.exhausted {
            self.notify_queue();
        }
        transition
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_reset_day_and_clock() {
        let key = |p, t: &str, input| window(p, t.parse().unwrap(), input);
        for (p, input) in [
            (QuotaPeriod::Month, "31 09:10"),
            (QuotaPeriod::Week, "5 09:10"),
            (QuotaPeriod::Day, "09:10"),
        ] {
            let before = key(p, "2025-02-28T09:09:59Z", input);
            assert_ne!(before, key(p, "2025-02-28T09:10:00Z", input));
        }
        assert_eq!(
            key(QuotaPeriod::Month, "2025-02-28T09:10:00Z", "31 09:10"),
            key(QuotaPeriod::Month, "2025-03-01T00:00:00Z", "31 09:10")
        );
        assert!(QuotaPeriod::Week.reset_at("8").is_none());
        assert!(QuotaPeriod::Day.reset_at("24:00").is_none());
    }

    #[test]
    fn quota_timezone_follows_local_calendar_and_dst_once() {
        let key = |zone: &str, clock: &str, stamp: &str| {
            let mut cfg = Config::with_base_dir(std::env::temp_dir());
            cfg.quota_period = QuotaPeriod::Day;
            cfg.quota_timezone = zone.into();
            cfg.quota_day = clock.into();
            quota_window(&cfg, stamp.parse().unwrap())
        };
        let east = |s| key("Asia/Shanghai", "00:00", s);
        assert_ne!(east("2026-01-01T15:59:59Z"), east("2026-01-01T16:00:00Z"));
        let fold = |s| key("America/New_York", "01:30", s);
        assert_ne!(fold("2025-11-02T05:29:59Z"), fold("2025-11-02T05:30:00Z"));
        assert_eq!(fold("2025-11-02T05:30:00Z"), fold("2025-11-02T06:00:00Z"));
        assert_eq!(fold("2025-11-02T06:00:00Z"), fold("2025-11-02T06:30:00Z"));
        let gap = |s| key("America/New_York", "02:30", s);
        assert_ne!(gap("2025-03-09T07:29:59Z"), gap("2025-03-09T07:30:00Z"));
    }

    #[test]
    fn global_quota_calendar_boundaries() {
        let sunday = "2025-08-31T23:59:59Z".parse().unwrap();
        let monday = "2025-09-01T00:00:00Z".parse().unwrap();
        let tuesday = "2025-09-02T00:00:00Z".parse().unwrap();
        for period in [QuotaPeriod::Day, QuotaPeriod::Week, QuotaPeriod::Month] {
            assert_ne!(window(period, sunday, ""), window(period, monday, ""));
            assert_eq!(
                window(period, monday, "") == window(period, tuesday, ""),
                period != QuotaPeriod::Day
            );
        }
    }

    #[tokio::test]
    async fn global_quota_checkpoint_restart_disable_and_manual_hold() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.quota_size_bytes = 100;
        cfg.quota_resume = true;
        cfg.quota_period = QuotaPeriod::Day;
        let now = Timestamp::now();
        {
            let e = NzbEngine::new(cfg.clone()).unwrap();
            assert!(!e.update_quota(|| now, 55, false, true));
            assert!(e.update_quota(|| now, 45, false, false));
        }
        let e = NzbEngine::new(cfg).unwrap();
        assert!(e.is_global_paused());
        assert_eq!(e.diagnostics().quota_bytes_used, 100);
        e.resume_global().await;
        assert!(e.is_global_paused());
        e.pause_global(Some("manual".to_string())).await;
        e.reset_quota();
        assert!(e.is_global_paused());
        assert_eq!(e.diagnostics().quota_bytes_used, 0);
        e.resume_global().await;
        assert!(!e.is_global_paused());
        assert!(e.update_quota(|| now, 101, false, false));
        e.pause_global_for(60, None).await;
        e.clear_queue_pause().await;
        assert!(e.is_global_paused());
        assert_eq!(
            e.diagnostics().last_pause_reason.as_deref(),
            Some("Global download quota reached")
        );
        e.pause_global(Some("manual".into())).await;
        e.resume_global().await;
        assert!(e.is_quota_paused());
        assert!(!e.global_paused.load(Ordering::SeqCst));
        assert!(e.pause_until.lock().is_none());
        e.update_config(|cfg| cfg.quota_period = QuotaPeriod::None);
        assert!(!e.update_quota(|| now, 101, false, false));
        assert!(!e.is_global_paused());
        assert_eq!(e.store.download_quota().unwrap(), (0, 0, false));
    }

    #[tokio::test]
    async fn global_quota_rollover_respects_auto_resume() {
        for resume in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = Config::with_base_dir(tmp.path());
            cfg.quota_size_bytes = 100;
            cfg.quota_resume = resume;
            cfg.quota_period = QuotaPeriod::Week;
            let e = NzbEngine::new(cfg).unwrap();
            assert!(e.update_quota(
                || "2025-08-31T23:59:59Z".parse().unwrap(),
                100,
                false,
                false
            ));
            assert!(!e.update_quota(|| "2025-09-01T00:00:00Z".parse().unwrap(), 0, false, false));
            assert_eq!(e.is_global_paused(), !resume);
            e.flush_quota_async().await;
            assert_eq!(e.store.download_quota().unwrap().1, 0);
        }
    }

    #[tokio::test]
    async fn policy_changes_and_state_restore_reconcile_quota_without_scheduler() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.quota_size_bytes = 100;
        cfg.quota_period = QuotaPeriod::Day;
        cfg.quota_resume = false;
        let e = NzbEngine::new(cfg).unwrap();
        assert!(!e.update_quota(Timestamp::now, 50, false, true));
        e.update_config(|c| {
            c.quota_period = QuotaPeriod::Week;
            c.quota_size_bytes = 20;
        });
        assert_eq!(e.diagnostics().quota_bytes_used, 0);
        assert!(!e.is_global_paused());
        let backup = tmp.path().join("quota.sqlite");
        e.update_quota(Timestamp::now, 10, false, true);
        e.backup_state_db(&backup).unwrap();
        assert!(e.update_quota(Timestamp::now, 17, false, true));
        e.update_config(|c| c.quota_size_bytes = 30);
        assert!(!e.is_global_paused());
        e.update_config(|c| c.quota_size_bytes = 20);
        assert!(e.is_quota_paused());
        e.restore_state_db(&backup).unwrap();
        assert_eq!(e.diagnostics().quota_bytes_used, 10);
        assert!(!e.is_global_paused());
        assert!(e.update_quota(Timestamp::now, 11, false, true));
        e.update_config(|c| c.quota_period = QuotaPeriod::None);
        assert!(!e.is_global_paused());
        assert_eq!(e.diagnostics().quota_bytes_used, 0);
    }

    #[tokio::test]
    async fn delayed_quota_writer_neither_blocks_accounting_nor_overwrites_resets() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.quota_size_bytes = 100;
        cfg.quota_period = QuotaPeriod::Day;
        cfg.quota_resume = true;
        let e = NzbEngine::new(cfg).unwrap();
        {
            let _blocked = e.download_quota.writer.lock();
            assert!(!e.charge_quota(40));
            e.download_quota.schedule_flush(&e.store);
            assert!(e.charge_quota(60));
            assert_eq!(e.diagnostics().quota_bytes_used, 100);
            assert!(matches!(
                *e.download_quota.background.lock(),
                FlushState::Again
            ));
        }
        e.reset_quota();
        assert!(!e.charge_quota(12));
        e.flush_quota_async().await;
        assert_eq!(e.store.download_quota().unwrap().1, 12);
        e.update_config(|cfg| cfg.quota_period = QuotaPeriod::None);
        let _state = e.download_quota.usage.lock();
        let _cfg = e.config.lock();
        assert!(!e.charge_quota(100));
    }
}
