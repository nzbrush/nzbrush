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
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Weak,
    },
    time::{Duration, Instant},
};

static GATES: LazyLock<Mutex<HashMap<PathBuf, Weak<Gate>>>> = LazyLock::new(Default::default);

#[derive(Default)]
struct State {
    running: usize,
    writers: usize,
    next: u64,
    waiting: Vec<(u64, bool)>,
    last_priority: bool,
}
pub(crate) struct Gate {
    limit: usize,
    state: Mutex<State>,
    changed: Condvar,
}
pub(crate) struct Turn {
    gate: Arc<Gate>,
}
impl Drop for Turn {
    fn drop(&mut self) {
        let mut s = self.gate.state.lock();
        s.running -= 1;
        self.gate.changed.notify_all();
    }
}
impl Gate {
    pub(crate) fn for_config(cfg: &Config) -> Arc<Self> {
        let key = &cfg.download_dir;
        if let Some(g) = GATES.lock().get(key).and_then(Weak::upgrade) {
            return g;
        }
        let hdd = detect_storage_io_profile(key, cfg.storage_io_profile).profile
            == ResolvedStorageProfile::Hdd;
        let mut gates = GATES.lock();
        gates.retain(|_, v| v.strong_count() > 0);
        if let Some(g) = gates.get(key).and_then(Weak::upgrade) {
            return g;
        }
        let g = Arc::new(Self::new(if hdd { 1 } else { 2 }));
        gates.insert(key.clone(), Arc::downgrade(&g));
        g
    }
    fn new(limit: usize) -> Self {
        Self {
            limit,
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
        let mut s = self.state.lock();
        let id = s.next;
        s.next = s.next.wrapping_add(1);
        s.waiting.push((id, false));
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
            let chosen = if s.last_priority {
                0
            } else {
                s.waiting.iter().position(|w| w.1).unwrap_or_default()
            };
            // Give a congested writer a head start, never let continuous writes
            // starve a volume. Already-running extraction is never suspended.
            let busy = s.writers > 0;
            let limit = if busy { 1 } else { self.limit };
            let yielding = busy
                && start.elapsed() < Duration::from_millis(if self.limit == 1 { 120 } else { 30 });
            if s.running < limit && chosen == i && !yielding {
                s.waiting.remove(i);
                s.last_priority = i != 0;
                s.running += 1;
                self.changed.notify_all();
                if start.elapsed() >= Duration::from_millis(50) {
                    tracing::debug!(
                        wait_ms = start.elapsed().as_millis() as u64,
                        limit = self.limit,
                        "Unpack slot granted"
                    );
                }
                return Some(Turn { gate: self.clone() });
            }
            self.changed.wait_for(&mut s, Duration::from_millis(20));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_writers_do_not_clear_one_anothers_pressure() {
        let g = Arc::new(Gate::new(2));
        g.writer_pressure(true);
        g.writer_pressure(true);
        g.writer_pressure(false);
        assert_eq!(g.state.lock().writers, 1);
        let no = AtomicBool::new(false);
        let t = Instant::now();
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
                let start = Instant::now();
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
