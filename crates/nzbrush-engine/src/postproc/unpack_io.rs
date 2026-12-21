//! Volume-boundary scheduling shared by downloads using the same work root.
use nzbrush_core::{
    config::Config,
    storage::{detect_storage_io_profile, ResolvedStorageProfile},
};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, LazyLock, Weak,
    },
    time::{Duration, Instant},
};

type RootGates = HashMap<(PathBuf, PathBuf), Weak<Gate>>;
static GATES: LazyLock<Mutex<RootGates>> = LazyLock::new(Default::default);

#[derive(Default)]
struct State {
    running: usize,
    direct_running: usize,
    writers: usize,
    next: u64,
    waiting: Vec<(u64, bool, bool)>,
    last_priority: bool,
}
pub(crate) struct Gate {
    limit: AtomicUsize,
    direct_limit: AtomicUsize,
    state: Mutex<State>,
    changed: Condvar,
}
pub(crate) struct Turn {
    gate: Arc<Gate>,
    direct: bool,
}
impl Drop for Turn {
    fn drop(&mut self) {
        let mut s = self.gate.state.lock();
        s.running -= 1;
        if self.direct {
            s.direct_running -= 1;
        }
        self.gate.changed.notify_all();
    }
}
struct DirectDemand<'a> {
    queued: &'a AtomicUsize,
    near_end: bool,
}

// Called only under write pressure. Queue length includes the current
// volume. Scale the writer's head start down as ready volumes accumulate,
// but retain at least one scheduler tick until the actual drain.
fn writer_head_start(
    configured: usize,
    demand: Option<&DirectDemand<'_>>,
    draining: bool,
) -> Duration {
    let regular_ms = if configured == 1 { 120 } else { 30 };
    let Some(demand) = demand else {
        return Duration::from_millis(regular_ms);
    };
    if draining {
        return Duration::ZERO;
    }
    if demand.near_end {
        return Duration::from_millis(20);
    }
    if configured == 1 {
        let ready = demand.queued.load(Ordering::Acquire).clamp(1, 6) as u64;
        return Duration::from_millis(regular_ms / ready);
    }
    Duration::from_millis(regular_ms)
}

impl Gate {
    #[cfg(test)]
    pub(super) fn requested_turns(&self) -> u64 {
        self.state.lock().next
    }

    pub(crate) fn for_config(cfg: &Config) -> Arc<Self> {
        Self::for_root(cfg, &cfg.download_dir)
    }
    fn for_root(cfg: &Config, key: &std::path::Path) -> Arc<Self> {
        let roots = (cfg.download_dir.clone(), key.to_owned());
        if let Some(g) = GATES.lock().get(&roots).and_then(Weak::upgrade) {
            return g;
        }
        let limit = Self::limit_for(cfg, key);
        let mut gates = GATES.lock();
        gates.retain(|_, v| v.strong_count() > 0);
        if let Some(g) = gates.get(&roots).and_then(Weak::upgrade) {
            return g;
        }
        let g = Arc::new(Self::new(limit));
        g.direct_limit
            .store(cfg.direct_unpack_threads, Ordering::Release);
        gates.insert(roots, Arc::downgrade(&g));
        g
    }
    fn limit_for(cfg: &Config, path: &std::path::Path) -> usize {
        let hdd = cfg.max_concurrent_unpack == 0
            && detect_storage_io_profile(path, cfg.storage_io_profile).profile
                == ResolvedStorageProfile::Hdd;
        cfg.unpack_limit(hdd)
    }
    pub(crate) fn refresh(cfg: &Config) {
        let active: Vec<_> = GATES
            .lock()
            .iter()
            .filter(|((source, _), _)| source == &cfg.download_dir)
            .filter_map(|((_, path), g)| Some((path.clone(), g.upgrade()?)))
            .collect();
        for (path, g) in active {
            g.limit
                .store(Self::limit_for(cfg, &path), Ordering::Release);
            g.direct_limit
                .store(cfg.direct_unpack_threads, Ordering::Release);
            g.changed.notify_all();
        }
    }

    fn new(limit: usize) -> Self {
        Self {
            limit: AtomicUsize::new(limit),
            direct_limit: AtomicUsize::new(0),
            state: Mutex::default(),
            changed: Condvar::new(),
        }
    }
    pub(crate) fn writer_pressure(&self, active: bool) {
        let mut s = self.state.lock();
        if active {
            s.writers += 1;
        } else {
            s.writers -= 1;
            self.changed.notify_all();
        }
    }

    pub(crate) fn enter(
        self: &Arc<Self>,
        stop: &AtomicBool,
        draining: &AtomicBool,
    ) -> Option<Turn> {
        self.acquire(stop, draining, None)
    }
    pub(crate) fn enter_direct(
        self: &Arc<Self>,
        stop: &AtomicBool,
        draining: &AtomicBool,
        queued: &AtomicUsize,
        near_end: bool,
    ) -> Option<Turn> {
        self.acquire(stop, draining, Some(DirectDemand { queued, near_end }))
    }
    fn acquire(
        self: &Arc<Self>,
        stop: &AtomicBool,
        draining: &AtomicBool,
        demand: Option<DirectDemand<'_>>,
    ) -> Option<Turn> {
        let direct = demand.is_some();
        let mut s = self.state.lock();
        let id = s.next;
        s.next = s.next.wrapping_add(1);
        s.waiting.push((id, false, direct));
        let start = Instant::now();
        loop {
            let i = s.waiting.iter().position(|w| w.0 == id).unwrap();
            if stop.load(Ordering::Acquire) {
                s.waiting.remove(i);
                self.changed.notify_all();
                return None;
            }
            s.waiting[i].1 = draining.load(Ordering::Acquire);
            // Allow one finishing job to pass, then grant the FIFO head.
            let direct_limit = self.direct_limit.load(Ordering::Acquire);
            let direct_available = direct_limit == 0 || s.direct_running < direct_limit;
            // A saturated direct-unpack sublimit must not block regular extraction.
            let head = s.waiting.iter().position(|w| !w.2 || direct_available);
            let chosen = if s.last_priority {
                head
            } else {
                s.waiting
                    .iter()
                    .position(|w| w.1 && (!w.2 || direct_available))
                    .or(head)
            };
            // Give a congested writer a head start, never let continuous writes
            // starve a volume. Already-running extraction is never suspended.
            let busy = s.writers > 0;
            let configured = self.limit.load(Ordering::Acquire);
            let limit = if busy { 1 } else { configured };
            let yielding = busy
                && start.elapsed() < writer_head_start(configured, demand.as_ref(), s.waiting[i].1);
            if s.running < limit && chosen == Some(i) && !yielding {
                s.waiting.remove(i);
                s.last_priority = Some(i) != head;
                if direct {
                    s.direct_running += 1;
                }
                s.running += 1;
                self.changed.notify_all();
                if start.elapsed() >= Duration::from_millis(50) {
                    tracing::debug!(
                        wait_ms = start.elapsed().as_millis() as u64,
                        limit,
                        "Unpack slot granted"
                    );
                }
                return Some(Turn {
                    gate: self.clone(),
                    direct,
                });
            }
            self.changed.wait_for(&mut s, Duration::from_millis(20));
        }
    }
}

/// Always account for reading the download disk. Remote staging additionally
/// shares the destination directory's budget. Use one lock order across jobs.
#[derive(Clone)]
pub(crate) struct Extraction(Vec<Arc<Gate>>, Option<super::PauseContext>);
impl Extraction {
    pub(crate) fn new(cfg: &Config, staging: &std::path::Path) -> Self {
        let mut gates = vec![Gate::for_config(cfg)];
        if let Some(remote) = staging.ancestors().find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".nzbrush_unpack_"))
        }) {
            if let Some(base) = remote.parent() {
                gates.push(Gate::for_root(cfg, base));
                gates.sort_unstable_by_key(Arc::as_ptr);
                gates.dedup_by(|a, b| Arc::ptr_eq(a, b));
            }
        }
        Self(gates, super::PauseContext::capture(cfg.pause_on_unpack))
    }

    pub(super) fn pause_downloads(&self) -> Option<super::types::StageHold> {
        self.1.as_ref().map(super::PauseContext::hold)
    }

    pub(crate) fn enter(&self, stop: &AtomicBool) -> Option<Vec<Turn>> {
        let normal = AtomicBool::new(false);
        self.0.iter().map(|g| g.enter(stop, &normal)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_backlog_shortens_only_the_writer_head_start() {
        let queued = AtomicUsize::new(1);
        let demand = DirectDemand {
            queued: &queued,
            near_end: false,
        };
        for (count, ms) in [(1, 120), (2, 60), (3, 40), (6, 20), (24, 20)] {
            queued.store(count, Ordering::Release);
            assert_eq!(
                writer_head_start(1, Some(&demand), false),
                Duration::from_millis(ms)
            );
        }
        assert_eq!(
            writer_head_start(2, Some(&demand), false),
            Duration::from_millis(30)
        );
        assert_eq!(writer_head_start(1, None, true), Duration::from_millis(120));
        queued.store(1, Ordering::Release);
        let tail = DirectDemand {
            near_end: true,
            ..demand
        };
        assert_eq!(
            writer_head_start(1, Some(&tail), false),
            Duration::from_millis(20)
        );
        assert_eq!(writer_head_start(1, Some(&tail), true), Duration::ZERO);
    }

    #[test]
    fn draining_direct_still_obeys_writer_serialization_and_cancellation() {
        let gate = Arc::new(Gate::new(3));
        let stop = AtomicBool::new(false);
        let draining = AtomicBool::new(true);
        let queued = AtomicUsize::new(6);
        gate.writer_pressure(true);
        let held = gate.enter_direct(&stop, &draining, &queued, true).unwrap();
        std::thread::scope(|s| {
            let worker = s.spawn(|| gate.enter_direct(&stop, &draining, &queued, true));
            // The held turn prevents admission. Observe registration directly
            // rather than making correctness depend on scheduler latency.
            while gate.state.lock().waiting.is_empty() {
                assert!(
                    !worker.is_finished(),
                    "second turn bypassed the busy writer"
                );
                std::thread::yield_now();
            }
            stop.store(true, Ordering::Release);
            assert!(worker.join().unwrap().is_none());
        });
        assert!(gate.state.lock().waiting.is_empty());
        drop(held);
        gate.writer_pressure(false);
        assert_eq!(gate.state.lock().running, 0);
    }

    #[test]
    fn direct_sublimit_does_not_park_regular_extraction_and_refresh_wakes_waiter() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.max_concurrent_unpack = 3;
        cfg.direct_unpack_threads = 1;
        let gate = Gate::for_config(&cfg);
        let no = AtomicBool::new(false);
        let first = gate
            .enter_direct(&no, &no, &AtomicUsize::new(1), false)
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let other = Arc::clone(&gate);
        let worker = std::thread::spawn(move || {
            let no = AtomicBool::new(false);
            let second = other
                .enter_direct(&no, &no, &AtomicUsize::new(1), false)
                .unwrap();
            tx.send(second).unwrap();
        });
        let start = nzbrush_test_support::Stopwatch::start();

        while gate.state.lock().waiting.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::yield_now();
        }
        let normal = gate.enter(&no, &no).unwrap();
        assert!(rx.try_recv().is_err());
        cfg.direct_unpack_threads = 2;
        Gate::refresh(&cfg);
        let second = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
        assert_eq!(gate.state.lock().direct_running, 2);
        drop((normal, second, first));
        assert_eq!(gate.state.lock().direct_running, 0);
    }

    #[tokio::test]
    async fn config_readers_progress_during_both_gate_refresh_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = crate::engine::NzbEngine::new(Config::with_base_dir(tmp.path())).unwrap();
        let gate = Gate::for_config(&engine.config_snapshot());
        for limit in [3, 4] {
            // Stop refresh at its registry lookup, irrespective of filesystem speed.
            let registry = GATES.lock();
            let writer = engine.clone();
            let worker = std::thread::spawn(move || {
                if limit == 3 {
                    writer
                        .try_update_config_with(|cfg| {
                            cfg.max_concurrent_unpack = limit;
                            Ok::<_, nzbrush_core::error::NzbError>(())
                        })
                        .unwrap();
                } else {
                    writer.update_config(|cfg| cfg.max_concurrent_unpack = limit);
                }
            });
            let start = nzbrush_test_support::Poll::within(Duration::from_secs(3));

            let visible = loop {
                if engine
                    .config
                    .try_lock()
                    .is_some_and(|cfg| cfg.max_concurrent_unpack == limit)
                {
                    break true;
                }
                if start.expired() {
                    break false;
                }
                start.retry_blocking();
            };
            let before = gate.limit.load(Ordering::Acquire);
            drop(registry);
            worker.join().unwrap();
            assert!(visible);
            assert_ne!(before, limit);
            assert_eq!(gate.limit.load(Ordering::Acquire), limit);
        }
    }

    #[test]
    fn remote_output_shares_destination_slots_and_live_profile_changes() {
        use nzbrush_core::config::StorageIoProfile;
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            download_dir: tmp.path().join("source"),
            storage_io_profile: StorageIoProfile::Ssd,
            ..Default::default()
        };
        let remote = tmp.path().join("other/.nzbrush_unpack_job");
        let a = Extraction::new(&cfg, &remote);
        let b = Extraction::new(&cfg, &remote.with_file_name(".nzbrush_unpack_job2"));
        assert_eq!(a.0.len(), 2);
        assert!(a.0.iter().zip(&b.0).all(|(x, y)| Arc::ptr_eq(x, y)));
        let g = Gate::for_config(&cfg);
        assert_eq!(g.limit.load(Ordering::Acquire), 2);
        cfg.max_concurrent_unpack = 3;
        Gate::refresh(&cfg);
        assert_eq!(Gate::for_config(&cfg).limit.load(Ordering::Acquire), 3);
        cfg.max_concurrent_unpack = 0;
        cfg.storage_io_profile = StorageIoProfile::Hdd;
        Gate::refresh(&cfg);
        assert!(a
            .0
            .iter()
            .all(|gate| gate.limit.load(Ordering::Acquire) == 1));
        let no = AtomicBool::new(false);
        let turns = a.enter(&no).unwrap();
        assert_eq!(turns.len(), 2);
        assert!(b.enter(&AtomicBool::new(true)).is_none());
        drop(turns);
        assert!(a.0.iter().all(|g| g.state.lock().running == 0));
    }

    #[test]
    fn two_writers_do_not_clear_one_anothers_pressure() {
        let g = Arc::new(Gate::new(2));
        g.writer_pressure(true);
        g.writer_pressure(true);
        g.writer_pressure(false);
        assert_eq!(g.state.lock().writers, 1);
        let no = AtomicBool::new(false);
        let t = nzbrush_test_support::Stopwatch::start();

        let _turn = g.enter(&no, &no).unwrap();
        assert!(t.elapsed() >= Duration::from_millis(30));
        g.writer_pressure(false);
        assert_eq!(g.state.lock().writers, 0);
    }

    #[test]
    fn drain_overtakes_once_and_cancel_releases_ticket() {
        let gate = Arc::new(Gate::new(1));
        let no = AtomicBool::new(false);
        let held = gate.enter(&no, &no).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            for i in 0..3 {
                let g = gate.clone();
                let tx = tx.clone();
                s.spawn(move || {
                    let _turn = g
                        .enter(&AtomicBool::new(false), &AtomicBool::new(i > 0))
                        .unwrap();
                    tx.send(i).unwrap();
                });
                let start = nzbrush_test_support::Stopwatch::start();

                while gate.state.lock().waiting.len() < i + 1 {
                    assert!(start.elapsed() < Duration::from_secs(3));
                    std::thread::yield_now();
                }
            }
            assert!(gate.enter(&AtomicBool::new(true), &no).is_none());
            drop(held);
        });
        drop(tx);
        assert_eq!(rx.into_iter().collect::<Vec<_>>(), [1, 0, 2]);
        assert_eq!(gate.state.lock().running, 0);
    }
}
