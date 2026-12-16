use super::*;
use nzbrush_core::config::QuotaPeriod;

// Use the scheduler's UTC calendar. Weeks begin on Monday (epoch was Thursday).
fn window(period: QuotaPeriod, now: Timestamp) -> i64 {
    let day = now.as_second().div_euclid(86400);
    match period {
        QuotaPeriod::None => 0,
        QuotaPeriod::Day => day * 4 + 1,
        QuotaPeriod::Week => (day + 3).div_euclid(7) * 4 + 2,
        QuotaPeriod::Month => {
            let date = Offset::UTC.to_datetime(now);
            (i64::from(date.year()) * 12 + i64::from(date.month())) * 4 + 3
        }
    }
}

#[derive(Default)]
pub(super) struct Usage {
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
        })
    }

    pub(super) fn bytes(&self) -> u64 {
        self.used
    }
}

// Flush the last partial second even on a short download, cancellation or error.
pub(super) struct Checkpoint<'a>(pub(super) &'a NzbEngine);
impl Drop for Checkpoint<'_> {
    fn drop(&mut self) {
        self.0.update_quota(Timestamp::now, 0, false, true);
    }
}

impl NzbEngine {
    pub(super) fn claim_quota_notification(&self) -> bool {
        std::mem::take(&mut self.download_quota.lock().notify_pending)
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
        let limit = cfg.download_quota_limit();
        let key = if limit == 0 {
            0
        } else {
            window(cfg.quota_period, now)
        };
        let resume = cfg.quota_resume;
        let mut q = self.download_quota.lock();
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
        let was_held = self.quota_paused.load(Ordering::SeqCst);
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
            self.global_paused.store(true, Ordering::SeqCst);
        }
        self.quota_paused.store(exhausted, Ordering::SeqCst);
        if (flush || reset || rollover || exhausted || q.saved_at != now.as_second())
            && q.saved != (key, q.used, exhausted)
        {
            match self.store.save_download_quota(key, q.used, exhausted) {
                Ok(()) => {
                    q.saved = (key, q.used, exhausted);
                    q.saved_at = now.as_second();
                }
                Err(error) => tracing::error!(%error, "Cannot checkpoint global download quota"),
            }
        }
        drop(q);
        if !was_held && exhausted {
            self.stop_all_active_streams();
        }
        if was_held && !exhausted {
            let mut reason = self.last_pause_reason.lock();
            if !self.is_global_paused() && !self.provider_auth_paused.load(Ordering::SeqCst) {
                *reason = None;
            }
        }
        if was_held != exhausted {
            self.notify_queue();
        }
        exhausted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_quota_calendar_boundaries() {
        let sunday = "2025-08-31T23:59:59Z".parse().unwrap();
        let monday = "2025-09-01T00:00:00Z".parse().unwrap();
        let tuesday = "2025-09-02T00:00:00Z".parse().unwrap();
        for period in [QuotaPeriod::Day, QuotaPeriod::Week, QuotaPeriod::Month] {
            assert_ne!(window(period, sunday), window(period, monday));
            assert_eq!(
                window(period, monday) == window(period, tuesday),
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
        e.config.lock().quota_period = QuotaPeriod::None;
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
}
