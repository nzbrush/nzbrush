use super::super::*;
use super::DirectUnpackTracker;
use std::sync::mpsc as std_mpsc;
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::engine) struct DirectUnpackStats {
    pub(in crate::engine) active_unpack_us: u64,
    pub(in crate::engine) queued_peak_vols: usize,
    pub(in crate::engine) queued_peak_bytes: u64,
    pub(in crate::engine) unpacked_bytes: u64,
}

impl DirectUnpackStats {
    pub(in crate::engine) fn direct_unpack_ms(self) -> u64 {
        if self.active_unpack_us == 0 {
            0
        } else {
            (self.active_unpack_us / 1000).max(1)
        }
    }

    pub(in crate::engine) fn bytes_per_sec(self) -> u64 {
        let ms = self.direct_unpack_ms();
        if ms > 0 && self.unpacked_bytes > 0 {
            self.unpacked_bytes.saturating_mul(1000) / ms.max(1)
        } else {
            0
        }
    }
}

pub(in crate::engine) struct DirectUnpackFinalState {
    pub(in crate::engine) was_started: bool,
    pub(in crate::engine) was_aborted: bool,
    pub(super) abort_reason: Option<String>,
    pub(super) report: Option<ExtractReport>,
    pub(super) tracker: DirectUnpackTracker,
    pub(in crate::engine) stats: DirectUnpackStats,
    pub(in crate::engine) drain_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectUnpackDrainPoll {
    Continue,
    Cancel,
    Shutdown,
    Pause,
}

pub(super) struct DirectUnpackPausedDrain {
    pub(super) unpacker: Option<DirectUnpacker>,
    pub(super) next_du_order: usize,
    pub(super) completed_for_du: BTreeMap<usize, Option<PathBuf>>,
    pub(super) stats: DirectUnpackStats,
}

pub(super) enum DirectUnpackDrainOutcome {
    Committed(Box<DirectUnpackFinalState>),
    Cancelled,
    PausedByShutdown,
    PausedByUser(Box<DirectUnpackPausedDrain>),
}

enum WorkerCommand {
    Volume {
        order_idx: usize,
        trigger_filename: String,
        path: Option<PathBuf>,
        byte_len: u64,
    },
    DrainBarrier(oneshot::Sender<()>),
    Wakeup,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownMode {
    FinishAndCommit,
    Pause,
    AbortAndDrop,
}

#[cfg(test)]
type VolumeHook = Arc<dyn Fn(usize) + Send + Sync>;

#[cfg(test)]
type EngineFedLog = Arc<Mutex<Vec<(String, usize)>>>;

struct WorkerShared {
    abort_info: Mutex<Option<(String, String)>>,
    abort_flag: AtomicBool,
    stop_immediately: AtomicBool,
    shutdown_mode: Mutex<ShutdownMode>,
    queued_vols: AtomicUsize,
    queued_bytes: AtomicU64,
    peak_queued_vols: AtomicUsize,
    peak_queued_bytes: AtomicU64,
    active_unpack_us: AtomicU64,
    unpacked_bytes: AtomicU64,
    #[cfg(test)]
    test_on_before_volume: Option<VolumeHook>,
    #[cfg(test)]
    test_on_after_volume: Option<VolumeHook>,
    #[cfg(test)]
    test_fed_orders: Mutex<Vec<usize>>,
    #[cfg(test)]
    test_engine_before_volume: Mutex<Option<VolumeHook>>,
    #[cfg(test)]
    test_engine_after_volume: Mutex<Option<VolumeHook>>,
    #[cfg(test)]
    test_engine_fed_log: Mutex<Option<EngineFedLog>>,
}

impl WorkerShared {
    fn new() -> Self {
        Self {
            abort_info: Mutex::new(None),
            abort_flag: AtomicBool::new(false),
            stop_immediately: AtomicBool::new(false),
            shutdown_mode: Mutex::new(ShutdownMode::AbortAndDrop),
            queued_vols: AtomicUsize::new(0),
            queued_bytes: AtomicU64::new(0),
            peak_queued_vols: AtomicUsize::new(0),
            peak_queued_bytes: AtomicU64::new(0),
            active_unpack_us: AtomicU64::new(0),
            unpacked_bytes: AtomicU64::new(0),
            #[cfg(test)]
            test_on_before_volume: None,
            #[cfg(test)]
            test_on_after_volume: None,
            #[cfg(test)]
            test_fed_orders: Mutex::new(Vec::new()),
            #[cfg(test)]
            test_engine_before_volume: Mutex::new(None),
            #[cfg(test)]
            test_engine_after_volume: Mutex::new(None),
            #[cfg(test)]
            test_engine_fed_log: Mutex::new(None),
        }
    }

    fn seed_stats(&self, prior: DirectUnpackStats) {
        if prior.active_unpack_us > 0 {
            self.active_unpack_us
                .fetch_add(prior.active_unpack_us, Ordering::Relaxed);
        }
        if prior.queued_peak_vols > 0 {
            self.peak_queued_vols
                .fetch_max(prior.queued_peak_vols, Ordering::Relaxed);
        }
        if prior.queued_peak_bytes > 0 {
            self.peak_queued_bytes
                .fetch_max(prior.queued_peak_bytes, Ordering::Relaxed);
        }
        if prior.unpacked_bytes > 0 {
            self.unpacked_bytes
                .fetch_max(prior.unpacked_bytes, Ordering::Relaxed);
        }
    }

    fn on_enqueue_volume(&self, byte_len: u64) {
        let qv = self.queued_vols.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak_queued_vols.fetch_max(qv, Ordering::AcqRel);
        let qb = self.queued_bytes.fetch_add(byte_len, Ordering::AcqRel) + byte_len;
        self.peak_queued_bytes.fetch_max(qb, Ordering::AcqRel);
    }

    fn on_dequeue_volume(&self, byte_len: u64) {
        let mut cur_v = self.queued_vols.load(Ordering::Relaxed);
        loop {
            match self.queued_vols.compare_exchange_weak(
                cur_v,
                cur_v.saturating_sub(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(v) => cur_v = v,
            }
        }
        let mut cur_b = self.queued_bytes.load(Ordering::Relaxed);
        loop {
            match self.queued_bytes.compare_exchange_weak(
                cur_b,
                cur_b.saturating_sub(byte_len),
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(b) => cur_b = b,
            }
        }
    }

    fn record_active_unpack(&self, elapsed: Duration) {
        if !elapsed.is_zero() {
            let us = u64::try_from(elapsed.as_micros())
                .unwrap_or(u64::MAX)
                .max(1);
            self.active_unpack_us.fetch_add(us, Ordering::AcqRel);
        }
    }

    fn snapshot_stats(&self) -> DirectUnpackStats {
        DirectUnpackStats {
            active_unpack_us: self.active_unpack_us.load(Ordering::Acquire),
            queued_peak_vols: self.peak_queued_vols.load(Ordering::Acquire),
            queued_peak_bytes: self.peak_queued_bytes.load(Ordering::Acquire),
            unpacked_bytes: self.unpacked_bytes.load(Ordering::Acquire),
        }
    }
}

struct PausedWorkerExit {
    unpacker: Option<DirectUnpacker>,
    tracker: DirectUnpackTracker,
    worker_next_du_order: usize,
    unconsumed_items: Vec<(usize, String, Option<PathBuf>, u64)>,
    stats: DirectUnpackStats,
}

enum WorkerExit {
    Finished(Box<DirectUnpackFinalState>),
    Paused(Box<PausedWorkerExit>),
}

struct BarrierExitGuard {
    barrier: Arc<DirectUnpackWorkerBarrier>,
}

impl Drop for BarrierExitGuard {
    fn drop(&mut self) {
        self.barrier.signal_done();
    }
}

struct ActiveWorker {
    cmd_tx: Option<std_mpsc::Sender<WorkerCommand>>,
    shared: Arc<WorkerShared>,
    done_rx: Option<oneshot::Receiver<WorkerExit>>,
    progress: Arc<AtomicUsize>,
    _barrier: Arc<DirectUnpackWorkerBarrier>,
}

/// Asynchronous coordinator offloading `DirectUnpacker` disk probes, RAR4/RAR5 header parsing,
/// AES decryption, LZ/Huffman decompression, and `_UNPACK_<id>` writes/cleanup onto a dedicated
/// background OS thread per active download session so NNTP socket consumption never stalls.
pub(in crate::engine) struct DirectUnpackSession {
    enabled: bool,
    total_vols: usize,
    next_du_order: usize,
    completed_for_du: BTreeMap<usize, Option<PathBuf>>,
    completed_sizes: HashMap<usize, u64>,
    trigger_filenames: HashMap<usize, String>,
    disabled_tracker: Option<DirectUnpackTracker>,
    fallback_stats: DirectUnpackStats,
    worker: Option<ActiveWorker>,
}

impl DirectUnpackSession {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::engine) fn new(
        nzo_id: &str,
        direct_unpacker: Option<DirectUnpacker>,
        du_tracker: DirectUnpackTracker,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        progress_map: Option<&DirectUnpackProgressMap>,
    ) -> Self {
        Self::new_with_prior_stats(
            nzo_id,
            direct_unpacker,
            du_tracker,
            next_du_order,
            completed_for_du,
            DirectUnpackStats::default(),
            progress_map,
        )
    }

    pub(super) fn new_with_prior_stats(
        nzo_id: &str,
        direct_unpacker: Option<DirectUnpacker>,
        du_tracker: DirectUnpackTracker,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        prior_stats: DirectUnpackStats,
        progress_map: Option<&DirectUnpackProgressMap>,
    ) -> Self {
        let shared = Arc::new(WorkerShared::new());
        shared.seed_stats(prior_stats);
        Self::new_with_shared(
            nzo_id,
            direct_unpacker,
            du_tracker,
            next_du_order,
            completed_for_du,
            shared,
            progress_map,
        )
    }

    #[cfg(test)]
    pub(in crate::engine) fn install_engine_test_hooks(
        &self,
        nzo_id: &str,
        before: Option<super::super::DirectUnpackVolumeHook>,
        after: Option<super::super::DirectUnpackVolumeHook>,
        fed_log: EngineFedLog,
    ) {
        if let Some(ref w) = self.worker {
            if let Some(b) = before {
                let id = nzo_id.to_string();
                *w.shared.test_engine_before_volume.lock() = Some(Arc::new(move |idx| b(&id, idx)));
            }
            if let Some(a) = after {
                let id = nzo_id.to_string();
                *w.shared.test_engine_after_volume.lock() = Some(Arc::new(move |idx| a(&id, idx)));
            }
            *w.shared.test_engine_fed_log.lock() = Some(fed_log);
        }
    }

    fn new_with_shared(
        nzo_id: &str,
        direct_unpacker: Option<DirectUnpacker>,
        du_tracker: DirectUnpackTracker,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        shared: Arc<WorkerShared>,
        progress_map: Option<&DirectUnpackProgressMap>,
    ) -> Self {
        let enabled = du_tracker.enabled;
        let total_vols = du_tracker.total_vols;
        let fallback_stats = shared.snapshot_stats();
        let Some(du) = direct_unpacker else {
            return Self {
                enabled,
                total_vols,
                next_du_order,
                completed_for_du,
                completed_sizes: HashMap::new(),
                trigger_filenames: HashMap::new(),
                disabled_tracker: Some(du_tracker),
                fallback_stats,
                worker: None,
            };
        };

        let barrier = Arc::new(DirectUnpackWorkerBarrier::new());
        if let Some(map) = progress_map {
            let mut guard = map.lock();
            guard.retain(|_, entry| {
                entry.barriers.retain(|b| !b.is_done());
                entry.live.is_some() || !entry.barriers.is_empty()
            });
            guard
                .entry(nzo_id.to_string())
                .or_default()
                .barriers
                .push(Arc::clone(&barrier));
        }
        let exit_guard = BarrierExitGuard {
            barrier: Arc::clone(&barrier),
        };

        let progress = du.progress_handle();
        let (cmd_tx, cmd_rx) = std_mpsc::channel::<WorkerCommand>();
        let (done_tx, done_rx) = oneshot::channel::<WorkerExit>();
        let init_slot = Arc::new(Mutex::new(Some((du, du_tracker))));
        let dispatch = tracing::dispatcher::get_default(|d| d.clone());
        let parent_span = tracing::Span::current();
        let nzo_id_owned = nzo_id.to_string();
        let shared_for_thread = Arc::clone(&shared);
        let init_for_thread = Arc::clone(&init_slot);
        let initial_order = next_du_order;

        match std::thread::Builder::new()
            .name("nzbrush-direct-unpack".into())
            .spawn(move || {
                let _exit_guard = exit_guard;
                {
                    let Some((du, tracker)) = init_for_thread.lock().take() else {
                        return;
                    };
                    tracing::dispatcher::with_default(&dispatch, || {
                        let span = tracing::error_span!(
                            parent: &parent_span,
                            "direct_unpack",
                            nzo_id = %nzo_id_owned
                        );
                        let _enter = span.enter();
                        run_direct_unpack_worker(
                            nzo_id_owned,
                            du,
                            tracker,
                            initial_order,
                            cmd_rx,
                            shared_for_thread,
                            done_tx,
                        );
                    });
                }
            }) {
            Ok(_join_handle) => Self {
                enabled: true,
                total_vols,
                next_du_order,
                completed_for_du,
                completed_sizes: HashMap::new(),
                trigger_filenames: HashMap::new(),
                disabled_tracker: None,
                fallback_stats,
                worker: Some(ActiveWorker {
                    cmd_tx: Some(cmd_tx),
                    shared,
                    done_rx: Some(done_rx),
                    progress,
                    _barrier: barrier,
                }),
            },
            Err(e) => {
                tracing::warn!(
                    component = "download",
                    nzo_id = %nzo_id,
                    error = %e,
                    "Failed to spawn nzbrush-direct-unpack worker thread; falling back to post-processing unpack"
                );
                let fallback_tracker = init_slot
                    .lock()
                    .take()
                    .map(|(mut du, mut tr)| {
                        du.abort("Failed to spawn Direct Unpack background thread");
                        let du_opt = Some(du);
                        tr.observe(nzo_id, &du_opt, "<spawn>");
                        if let Some(mut du) = du_opt {
                            du.detach_unpack_dir();
                            drop(du);
                        }
                        tr
                    })
                    .unwrap_or_else(|| DirectUnpackTracker::new(false, total_vols));
                if let Some(map) = progress_map {
                    let mut guard = map.lock();
                    if let Some(entry) = guard.get_mut(nzo_id) {
                        entry.barriers.retain(|b| !b.is_done());
                        if entry.live.is_none() && entry.barriers.is_empty() {
                            guard.remove(nzo_id);
                        }
                    }
                }
                Self {
                    enabled: false,
                    total_vols,
                    next_du_order,
                    completed_for_du,
                    completed_sizes: HashMap::new(),
                    trigger_filenames: HashMap::new(),
                    disabled_tracker: Some(fallback_tracker),
                    fallback_stats,
                    worker: None,
                }
            }
        }
    }

    pub(super) fn is_enabled(&self) -> bool {
        self.worker.is_some()
    }

    pub(super) fn progress_handle(&self) -> Option<Arc<AtomicUsize>> {
        self.worker.as_ref().map(|w| Arc::clone(&w.progress))
    }

    pub(super) fn next_du_order(&self) -> usize {
        self.next_du_order
    }

    pub(super) fn clear_pending_completed_cache(&mut self) {
        self.completed_for_du.clear();
        self.completed_sizes.clear();
        self.trigger_filenames.clear();
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::engine) fn queued_backlog(&self) -> (usize, u64) {
        match self.worker.as_ref() {
            Some(w) => (
                w.shared.queued_vols.load(Ordering::Acquire),
                w.shared.queued_bytes.load(Ordering::Acquire),
            ),
            None => (0, 0),
        }
    }

    pub(super) fn record_completed_volume(
        &mut self,
        order_idx: usize,
        trigger_filename: &str,
        path: Option<PathBuf>,
    ) {
        self.record_completed_volume_with_size(order_idx, trigger_filename, path, None);
    }

    /// Record a completed (`Some(fpath)`) or failed/incomplete (`None`) volume at `order_idx` and
    /// immediately dispatch any newly contiguous volumes starting at `next_du_order` to the
    /// background worker thread without performing disk I/O on the async download task when
    /// `known_bytes` is provided.
    pub(in crate::engine) fn record_completed_volume_with_size(
        &mut self,
        order_idx: usize,
        trigger_filename: &str,
        path: Option<PathBuf>,
        known_bytes: Option<u64>,
    ) {
        if order_idx < self.next_du_order {
            return;
        }
        if let Some(sz) = known_bytes {
            self.completed_sizes.insert(order_idx, sz);
        } else {
            self.completed_sizes.remove(&order_idx);
        }
        self.completed_for_du.insert(order_idx, path);
        self.trigger_filenames
            .insert(order_idx, trigger_filename.to_string());
        self.drain_ready();
    }

    /// Pop all contiguous entries starting at `next_du_order` and enqueue them onto the worker.
    pub(super) fn drain_ready(&mut self) {
        while let Some(path) = self.completed_for_du.remove(&self.next_du_order) {
            let order_idx = self.next_du_order;
            self.next_du_order += 1;
            let known_sz = self.completed_sizes.remove(&order_idx);
            let trigger_filename = self
                .trigger_filenames
                .remove(&order_idx)
                .or_else(|| {
                    path.as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "unknown".to_string());
            if let Some(ref worker) = self.worker {
                if let Some(ref tx) = worker.cmd_tx {
                    let has_path = path.is_some();
                    let byte_len = if has_path {
                        known_sz.unwrap_or_else(|| {
                            path.as_ref()
                                .and_then(|p| std::fs::metadata(p).ok())
                                .map(|m| m.len())
                                .unwrap_or(0)
                        })
                    } else {
                        0
                    };
                    if has_path {
                        worker.shared.on_enqueue_volume(byte_len);
                    }
                    if tx
                        .send(WorkerCommand::Volume {
                            order_idx,
                            trigger_filename,
                            path,
                            byte_len,
                        })
                        .is_err()
                        && has_path
                    {
                        worker.shared.on_dequeue_volume(byte_len);
                    }
                }
            }
        }
    }

    /// Signal an immediate mid-download Direct Unpack abort so any unstarted queued volumes are
    /// skipped and `_UNPACK_<id>` is cleaned up on the background worker thread.
    pub(super) fn abort(&mut self, reason: &str, trigger_filename: &str) {
        let Some(ref worker) = self.worker else {
            return;
        };
        {
            let mut guard = worker.shared.abort_info.lock();
            if guard.is_none() {
                *guard = Some((reason.to_string(), trigger_filename.to_string()));
            }
        }
        worker.shared.abort_flag.store(true, Ordering::Release);
        if let Some(ref tx) = worker.cmd_tx {
            let _ = tx.send(WorkerCommand::Wakeup);
        }
    }

    /// Gracefully pause Direct Unpack: finishes only the single volume currently mid-`feed_volume`
    /// (if any), skips unstarted queued volumes, flushes active extracted files on the worker
    /// thread, and restores unconsumed items into `(next_du_order, completed_for_du)` for resume.
    pub(super) async fn pause_and_into_parts(
        &mut self,
    ) -> (
        Option<DirectUnpacker>,
        DirectUnpackTracker,
        usize,
        BTreeMap<usize, Option<PathBuf>>,
        DirectUnpackStats,
    ) {
        let Some(mut worker) = self.worker.take() else {
            let tracker = self
                .disabled_tracker
                .take()
                .unwrap_or_else(|| DirectUnpackTracker::new(self.enabled, self.total_vols));
            return (
                None,
                tracker,
                self.next_du_order,
                std::mem::take(&mut self.completed_for_du),
                self.fallback_stats,
            );
        };

        *worker.shared.shutdown_mode.lock() = ShutdownMode::Pause;
        worker
            .shared
            .stop_immediately
            .store(true, Ordering::Release);
        drop(worker.cmd_tx.take());

        if let Some(done_rx) = worker.done_rx.take() {
            if let Ok(WorkerExit::Paused(paused)) = done_rx.await {
                let PausedWorkerExit {
                    unpacker,
                    tracker,
                    worker_next_du_order,
                    unconsumed_items,
                    stats,
                } = *paused;
                self.fallback_stats = stats;
                for (order_idx, trigger_filename, path, byte_len) in unconsumed_items {
                    if path.is_some() {
                        self.completed_sizes.insert(order_idx, byte_len);
                    }
                    self.completed_for_du.insert(order_idx, path);
                    self.trigger_filenames.insert(order_idx, trigger_filename);
                }
                self.next_du_order = worker_next_du_order;
                return (
                    unpacker,
                    tracker,
                    self.next_du_order,
                    std::mem::take(&mut self.completed_for_du),
                    stats,
                );
            }
        }
        let stats = worker.shared.snapshot_stats();
        self.fallback_stats = stats;
        (
            None,
            DirectUnpackTracker::new(self.enabled, self.total_vols),
            self.next_du_order,
            std::mem::take(&mut self.completed_for_du),
            stats,
        )
    }

    async fn commit_worker_now(
        &mut self,
        mut worker: ActiveWorker,
        drain_started_at: Instant,
        had_pending_backlog: bool,
    ) -> DirectUnpackFinalState {
        *worker.shared.shutdown_mode.lock() = ShutdownMode::FinishAndCommit;
        drop(worker.cmd_tx.take());

        if let Some(done_rx) = worker.done_rx.take() {
            if let Ok(WorkerExit::Finished(mut state)) = done_rx.await {
                let drain_elapsed = drain_started_at.elapsed();
                state.drain_ms = if !state.was_started {
                    0
                } else if had_pending_backlog && !drain_elapsed.is_zero() {
                    (drain_elapsed.as_millis() as u64).max(1)
                } else {
                    drain_elapsed.as_millis() as u64
                };
                self.fallback_stats = state.stats;
                return *state;
            }
        }
        let stats = worker.shared.snapshot_stats();
        self.fallback_stats = stats;
        DirectUnpackFinalState {
            was_started: false,
            was_aborted: true,
            abort_reason: Some("Direct Unpack worker terminated unexpectedly".to_string()),
            report: None,
            tracker: DirectUnpackTracker::new(self.enabled, self.total_vols),
            stats,
            drain_ms: 0,
        }
    }

    /// Drain all remaining queued volumes and call `DirectUnpacker::finish()` on the worker thread
    /// while registering `nzo_id` in `local_unpack_ids` during the final wait.
    pub(in crate::engine) async fn finish_and_commit(
        &mut self,
        local_unpack_ids: &Mutex<HashSet<String>>,
        nzo_id: &str,
    ) -> DirectUnpackFinalState {
        self.drain_ready();
        let Some(worker) = self.worker.take() else {
            let tracker = self
                .disabled_tracker
                .take()
                .unwrap_or_else(|| DirectUnpackTracker::new(self.enabled, self.total_vols));
            return DirectUnpackFinalState {
                was_started: false,
                was_aborted: false,
                abort_reason: None,
                report: None,
                tracker,
                stats: self.fallback_stats,
                drain_ms: 0,
            };
        };

        let had_pending_backlog = worker.shared.queued_vols.load(Ordering::Acquire) > 0;
        let drain_started_at = Instant::now();
        local_unpack_ids.lock().insert(nzo_id.to_string());
        let _activity = ActiveJobGuard {
            set: local_unpack_ids,
            nzo_id: nzo_id.to_string(),
        };
        self.commit_worker_now(worker, drain_started_at, had_pending_backlog)
            .await
    }

    /// Drain all remaining queued volumes while polling for user/queue/category pause, job
    /// cancellation, or engine shutdown so a 100%-downloaded job never blocks uninterruptibly or
    /// overwrites `Paused` with `Completed`.
    pub(super) async fn finish_and_commit_interruptible<F>(
        &mut self,
        local_unpack_ids: &Mutex<HashSet<String>>,
        nzo_id: &str,
        shutdown_notify: &tokio::sync::Notify,
        interrupt_notify: &tokio::sync::Notify,
        mut poll_interrupt: F,
    ) -> DirectUnpackDrainOutcome
    where
        F: FnMut() -> DirectUnpackDrainPoll,
    {
        self.drain_ready();

        match poll_interrupt() {
            DirectUnpackDrainPoll::Cancel => {
                let _ = self.abort_and_shutdown().await;
                return DirectUnpackDrainOutcome::Cancelled;
            }
            DirectUnpackDrainPoll::Shutdown => {
                let _ = self.abort_and_shutdown().await;
                return DirectUnpackDrainOutcome::PausedByShutdown;
            }
            DirectUnpackDrainPoll::Pause => {
                let (unpacker, _tracker, next_du_order, completed_for_du, stats) =
                    self.pause_and_into_parts().await;
                return DirectUnpackDrainOutcome::PausedByUser(Box::new(DirectUnpackPausedDrain {
                    unpacker,
                    next_du_order,
                    completed_for_du,
                    stats,
                }));
            }
            DirectUnpackDrainPoll::Continue => {}
        }

        let Some(ref worker_ref) = self.worker else {
            return DirectUnpackDrainOutcome::Committed(Box::new(
                self.finish_and_commit(local_unpack_ids, nzo_id).await,
            ));
        };

        let had_pending_backlog = worker_ref.shared.queued_vols.load(Ordering::Acquire) > 0;
        let drain_started_at = Instant::now();
        local_unpack_ids.lock().insert(nzo_id.to_string());
        let _activity = ActiveJobGuard {
            set: local_unpack_ids,
            nzo_id: nzo_id.to_string(),
        };

        let (barrier_tx, mut barrier_rx) = oneshot::channel::<()>();
        let sent_barrier = worker_ref
            .cmd_tx
            .as_ref()
            .is_some_and(|tx| tx.send(WorkerCommand::DrainBarrier(barrier_tx)).is_ok());

        if sent_barrier {
            let mut tick = tokio::time::interval(Duration::from_millis(15));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let interrupt_fut = interrupt_notify.notified();
                tokio::pin!(interrupt_fut);
                interrupt_fut.as_mut().enable();
                if poll_interrupt() == DirectUnpackDrainPoll::Continue {
                    tokio::select! {
                        biased;
                        _ = &mut barrier_rx => {
                            break;
                        }
                        _ = interrupt_fut => {}
                        _ = shutdown_notify.notified() => {}
                        _ = tick.tick() => {}
                    }
                }
                match poll_interrupt() {
                    DirectUnpackDrainPoll::Continue => {}
                    DirectUnpackDrainPoll::Cancel => {
                        drop(_activity);
                        let _ = self.abort_and_shutdown().await;
                        return DirectUnpackDrainOutcome::Cancelled;
                    }
                    DirectUnpackDrainPoll::Shutdown => {
                        drop(_activity);
                        let _ = self.abort_and_shutdown().await;
                        return DirectUnpackDrainOutcome::PausedByShutdown;
                    }
                    DirectUnpackDrainPoll::Pause => {
                        drop(_activity);
                        let (unpacker, _tracker, next_du_order, completed_for_du, stats) =
                            self.pause_and_into_parts().await;
                        return DirectUnpackDrainOutcome::PausedByUser(Box::new(
                            DirectUnpackPausedDrain {
                                unpacker,
                                next_du_order,
                                completed_for_du,
                                stats,
                            },
                        ));
                    }
                }
            }
        }

        // Re-check right after barrier completion so a pause/cancel arriving just as the last
        // volume finished `feed_volume` still preserves paused DirectUnpacker state instead of
        // calling `du.finish()` and advancing to post-processing.
        match poll_interrupt() {
            DirectUnpackDrainPoll::Cancel => {
                drop(_activity);
                let _ = self.abort_and_shutdown().await;
                return DirectUnpackDrainOutcome::Cancelled;
            }
            DirectUnpackDrainPoll::Shutdown => {
                drop(_activity);
                let _ = self.abort_and_shutdown().await;
                return DirectUnpackDrainOutcome::PausedByShutdown;
            }
            DirectUnpackDrainPoll::Pause => {
                drop(_activity);
                let (unpacker, _tracker, next_du_order, completed_for_du, stats) =
                    self.pause_and_into_parts().await;
                return DirectUnpackDrainOutcome::PausedByUser(Box::new(DirectUnpackPausedDrain {
                    unpacker,
                    next_du_order,
                    completed_for_du,
                    stats,
                }));
            }
            DirectUnpackDrainPoll::Continue => {}
        }

        let Some(worker) = self.worker.take() else {
            return DirectUnpackDrainOutcome::Committed(Box::new(
                self.finish_and_commit(local_unpack_ids, nzo_id).await,
            ));
        };
        DirectUnpackDrainOutcome::Committed(Box::new(
            self.commit_worker_now(worker, drain_started_at, had_pending_backlog)
                .await,
        ))
    }

    /// Stop after any currently active volume (skipping unstarted queued volumes), drop
    /// `DirectUnpacker` on the worker thread so `_UNPACK_<id>` removal never blocks Tokio, and
    /// return the final telemetry snapshot.
    pub(super) async fn abort_and_shutdown(&mut self) -> DirectUnpackFinalState {
        let Some(mut worker) = self.worker.take() else {
            let tracker = self
                .disabled_tracker
                .take()
                .unwrap_or_else(|| DirectUnpackTracker::new(self.enabled, self.total_vols));
            return DirectUnpackFinalState {
                was_started: false,
                was_aborted: false,
                abort_reason: None,
                report: None,
                tracker,
                stats: self.fallback_stats,
                drain_ms: 0,
            };
        };

        *worker.shared.shutdown_mode.lock() = ShutdownMode::AbortAndDrop;
        worker
            .shared
            .stop_immediately
            .store(true, Ordering::Release);
        drop(worker.cmd_tx.take());

        if let Some(done_rx) = worker.done_rx.take() {
            if let Ok(WorkerExit::Finished(state)) = done_rx.await {
                self.fallback_stats = state.stats;
                return *state;
            }
        }
        let stats = worker.shared.snapshot_stats();
        self.fallback_stats = stats;
        DirectUnpackFinalState {
            was_started: false,
            was_aborted: true,
            abort_reason: Some("Direct Unpack worker terminated unexpectedly".to_string()),
            report: None,
            tracker: DirectUnpackTracker::new(self.enabled, self.total_vols),
            stats,
            drain_ms: 0,
        }
    }
}

impl Drop for DirectUnpackSession {
    fn drop(&mut self) {
        if let Some(mut worker) = self.worker.take() {
            *worker.shared.shutdown_mode.lock() = ShutdownMode::AbortAndDrop;
            worker
                .shared
                .stop_immediately
                .store(true, Ordering::Release);
            drop(worker.cmd_tx.take());
        }
    }
}

fn apply_pending_abort(
    shared: &WorkerShared,
    nzo_id: &str,
    du_opt: &mut Option<DirectUnpacker>,
    du_tracker: &mut DirectUnpackTracker,
    applied_external_abort: &mut bool,
) {
    if !*applied_external_abort && shared.abort_flag.load(Ordering::Acquire) {
        *applied_external_abort = true;
        if let Some((reason, trigger_filename)) = shared.abort_info.lock().clone() {
            if let Some(ref mut du) = du_opt {
                if !du.is_aborted() {
                    du.abort(&reason);
                }
            }
            du_tracker.observe(nzo_id, du_opt, &trigger_filename);
        }
    }
}

fn run_direct_unpack_worker(
    nzo_id: String,
    du: DirectUnpacker,
    mut du_tracker: DirectUnpackTracker,
    mut worker_next_du_order: usize,
    cmd_rx: std_mpsc::Receiver<WorkerCommand>,
    shared: Arc<WorkerShared>,
    done_tx: oneshot::Sender<WorkerExit>,
) {
    let mut du_opt = Some(du);
    let mut applied_external_abort = false;
    let mut unconsumed_items: Vec<(usize, String, Option<PathBuf>, u64)> = Vec::new();

    loop {
        apply_pending_abort(
            &shared,
            &nzo_id,
            &mut du_opt,
            &mut du_tracker,
            &mut applied_external_abort,
        );
        if shared.stop_immediately.load(Ordering::Acquire) {
            break;
        }
        let cmd = match cmd_rx.recv() {
            Ok(cmd) => cmd,
            Err(_) => break,
        };
        apply_pending_abort(
            &shared,
            &nzo_id,
            &mut du_opt,
            &mut du_tracker,
            &mut applied_external_abort,
        );
        if shared.stop_immediately.load(Ordering::Acquire) {
            if let WorkerCommand::Volume {
                order_idx,
                trigger_filename,
                path,
                byte_len,
            } = cmd
            {
                if path.is_some() {
                    shared.on_dequeue_volume(byte_len);
                }
                unconsumed_items.push((order_idx, trigger_filename, path, byte_len));
            }
            break;
        }

        match cmd {
            WorkerCommand::Wakeup => {}
            WorkerCommand::DrainBarrier(barrier_tx) => {
                let _ = barrier_tx.send(());
            }
            WorkerCommand::Volume {
                order_idx,
                trigger_filename,
                path,
                byte_len,
            } => {
                #[cfg(test)]
                if let Some(ref hook) = shared.test_on_before_volume {
                    hook(order_idx);
                }
                #[cfg(test)]
                if let Some(hook) = shared.test_engine_before_volume.lock().clone() {
                    hook(order_idx);
                }
                apply_pending_abort(
                    &shared,
                    &nzo_id,
                    &mut du_opt,
                    &mut du_tracker,
                    &mut applied_external_abort,
                );
                if shared.stop_immediately.load(Ordering::Acquire) {
                    if path.is_some() {
                        shared.on_dequeue_volume(byte_len);
                    }
                    unconsumed_items.push((order_idx, trigger_filename, path, byte_len));
                    break;
                }
                worker_next_du_order = order_idx + 1;
                let has_path = path.is_some();
                if let (Some(fpath), Some(du)) = (path, du_opt.as_mut()) {
                    if !du.is_aborted() && !shared.abort_flag.load(Ordering::Acquire) {
                        let unpack_started = Instant::now();
                        let is_rar = nzbrush_core::archive::detect_archive_format(&fpath)
                            .map(|f| {
                                matches!(
                                    f,
                                    nzbrush_core::archive::ArchiveFormat::Rar4
                                        | nzbrush_core::archive::ArchiveFormat::Rar5
                                )
                            })
                            .unwrap_or(false);
                        if is_rar
                            && !du.is_aborted()
                            && !shared.abort_flag.load(Ordering::Acquire)
                            && (du.is_started() || is_first_rar_volume(&fpath))
                        {
                            #[cfg(test)]
                            {
                                shared.test_fed_orders.lock().push(order_idx);
                                if let Some(log) = shared.test_engine_fed_log.lock().clone() {
                                    log.lock().push((nzo_id.clone(), order_idx));
                                }
                            }
                            let _ = du.feed_volume(&fpath);
                            shared.record_active_unpack(unpack_started.elapsed());
                        }
                    }
                }
                if has_path {
                    shared.on_dequeue_volume(byte_len);
                }
                du_tracker.observe(&nzo_id, &du_opt, &trigger_filename);
                #[cfg(test)]
                if let Some(ref hook) = shared.test_on_after_volume {
                    hook(order_idx);
                }
                #[cfg(test)]
                if let Some(hook) = shared.test_engine_after_volume.lock().clone() {
                    hook(order_idx);
                }
            }
        }
    }

    apply_pending_abort(
        &shared,
        &nzo_id,
        &mut du_opt,
        &mut du_tracker,
        &mut applied_external_abort,
    );

    let mode = *shared.shutdown_mode.lock();
    match mode {
        ShutdownMode::Pause => {
            while let Ok(cmd) = cmd_rx.try_recv() {
                if let WorkerCommand::Volume {
                    order_idx,
                    trigger_filename,
                    path,
                    byte_len,
                } = cmd
                {
                    if path.is_some() {
                        shared.on_dequeue_volume(byte_len);
                    }
                    unconsumed_items.push((order_idx, trigger_filename, path, byte_len));
                }
            }
            if let Some(ref mut du) = du_opt {
                if du.is_aborted() {
                    if let Some(mut aborted_du) = du_opt.take() {
                        aborted_du.detach_unpack_dir();
                        drop(aborted_du);
                    }
                } else {
                    let flush_started = Instant::now();
                    du.flush_active_files();
                    if du.is_started() {
                        shared.record_active_unpack(flush_started.elapsed());
                    }
                }
            }
            let stats = shared.snapshot_stats();
            let _ = done_tx.send(WorkerExit::Paused(Box::new(PausedWorkerExit {
                unpacker: du_opt,
                tracker: du_tracker,
                worker_next_du_order,
                unconsumed_items,
                stats,
            })));
        }
        ShutdownMode::FinishAndCommit => {
            while let Ok(cmd) = cmd_rx.try_recv() {
                if let WorkerCommand::Volume { path, byte_len, .. } = cmd {
                    if path.is_some() {
                        shared.on_dequeue_volume(byte_len);
                    }
                }
            }
            let was_started = du_opt.as_ref().is_some_and(|du| du.is_started());
            let was_aborted = du_opt.as_ref().is_some_and(|du| du.is_aborted());
            let abort_reason = du_opt
                .as_ref()
                .and_then(|du| du.abort_reason().map(str::to_string));
            let finish_started = Instant::now();
            let report = du_opt.take().and_then(|du| du.finish());
            if was_started && !was_aborted {
                shared.record_active_unpack(finish_started.elapsed());
            }
            if let Some(ref rep) = report {
                let extracted_bytes: u64 = rep
                    .extracted_files
                    .iter()
                    .filter_map(|p| std::fs::metadata(p).ok())
                    .map(|m| m.len())
                    .fold(0u64, u64::saturating_add);
                shared
                    .unpacked_bytes
                    .store(extracted_bytes, Ordering::Release);
            }
            let stats = shared.snapshot_stats();
            let _ = done_tx.send(WorkerExit::Finished(Box::new(DirectUnpackFinalState {
                was_started,
                was_aborted,
                abort_reason,
                report,
                tracker: du_tracker,
                stats,
                drain_ms: 0,
            })));
        }
        ShutdownMode::AbortAndDrop => {
            while let Ok(cmd) = cmd_rx.try_recv() {
                if let WorkerCommand::Volume { path, byte_len, .. } = cmd {
                    if path.is_some() {
                        shared.on_dequeue_volume(byte_len);
                    }
                }
            }
            let was_started = du_opt.as_ref().is_some_and(|du| du.is_started());
            let was_aborted = du_opt.as_ref().is_some_and(|du| du.is_aborted());
            let abort_reason = du_opt
                .as_ref()
                .and_then(|du| du.abort_reason().map(str::to_string));
            if let Some(mut du) = du_opt.take() {
                du.detach_unpack_dir();
                drop(du);
            }
            let stats = shared.snapshot_stats();
            let _ = done_tx.send(WorkerExit::Finished(Box::new(DirectUnpackFinalState {
                was_started,
                was_aborted,
                abort_reason,
                report: None,
                tracker: du_tracker,
                stats,
                drain_ms: 0,
            })));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::archive::create_rar4_volumes_real;
    use std::sync::{Barrier, Condvar, Mutex as StdMutex};

    fn make_payload(len: usize, seed: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(73).wrapping_add(seed)) & 0xFF) as u8)
            .collect()
    }

    fn make_rar_volumes(
        dir: &Path,
        count: usize,
        payload_len: usize,
    ) -> (Vec<u8>, Vec<(String, PathBuf)>) {
        std::fs::create_dir_all(dir).unwrap();
        let data = make_payload(payload_len, 19);
        let names: Vec<String> = (1..=count).map(|i| format!("rel.part{i}.rar")).collect();
        let paths = create_rar4_volumes_real(
            &[("movie.bin", data.as_slice())],
            dir,
            &names,
            true,
            Some("secret-pw"),
        )
        .unwrap();
        assert_eq!(paths.len(), count);
        let pairs = names.into_iter().zip(paths).collect();
        (data, pairs)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn background_worker_runs_nonblocking_on_named_thread_and_commits_report() {
        let tmp = tempfile::tempdir().unwrap();
        let (expected, vols) = make_rar_volumes(&tmp.path().join("vols"), 3, 192 * 1024);
        let unpack_dir = tmp.path().join("_UNPACK_nzo1");

        let entered_vol0 = Arc::new(Barrier::new(2));
        let release_vol0 = Arc::new(Barrier::new(2));
        let entered_vol2 = Arc::new(Barrier::new(2));
        let release_vol2 = Arc::new(Barrier::new(2));
        let observed_thread_name = Arc::new(Mutex::new(None::<String>));

        let ev0 = Arc::clone(&entered_vol0);
        let rv0 = Arc::clone(&release_vol0);
        let ev2 = Arc::clone(&entered_vol2);
        let rv2 = Arc::clone(&release_vol2);
        let tname = Arc::clone(&observed_thread_name);

        let mut shared = WorkerShared::new();
        shared.test_on_before_volume = Some(Arc::new(move |order_idx| {
            if order_idx == 0 {
                *tname.lock() = std::thread::current().name().map(str::to_string);
                ev0.wait();
                rv0.wait();
            } else if order_idx == 2 {
                ev2.wait();
                rv2.wait();
            }
        }));
        let shared = Arc::new(shared);

        let du = DirectUnpacker::with_password_strings(
            unpack_dir.clone(),
            false,
            vec!["secret-pw".to_string()],
        );
        let tracker = DirectUnpackTracker::new(true, vols.len());
        let mut session = DirectUnpackSession::new_with_shared(
            "nzo1",
            Some(du),
            tracker,
            0,
            BTreeMap::new(),
            Arc::clone(&shared),
            None,
        );
        let progress = session.progress_handle().expect("progress handle");

        // Enqueue all 3 volumes; calls must return immediately even while vol 0 is gated!
        for (idx, (name, path)) in vols.iter().enumerate() {
            session.record_completed_volume(idx, name, Some(path.clone()));
        }
        assert_eq!(session.next_du_order(), 3);

        tokio::task::spawn_blocking(move || {
            entered_vol0.wait();
        })
        .await
        .unwrap();
        assert_eq!(
            observed_thread_name.lock().as_deref(),
            Some("nzbrush-direct-unpack")
        );
        assert_eq!(progress.load(Ordering::Relaxed), 0);

        // Release vol 0; vol 0 and vol 1 unpack in background, then worker parks at vol 2 gate.
        tokio::task::spawn_blocking(move || {
            release_vol0.wait();
        })
        .await
        .unwrap();
        tokio::task::spawn_blocking(move || {
            entered_vol2.wait();
        })
        .await
        .unwrap();
        assert_eq!(progress.load(Ordering::Relaxed), 2);

        // Start `finish_and_commit` concurrently and verify `local_unpack_ids` tracks the wait!
        let local_unpack_ids = Arc::new(Mutex::new(HashSet::<String>::new()));
        let ids_for_finish = Arc::clone(&local_unpack_ids);
        let finish_task =
            tokio::spawn(async move { session.finish_and_commit(&ids_for_finish, "nzo1").await });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !local_unpack_ids.lock().contains("nzo1") {
            assert!(Instant::now() < deadline, "local_unpack_ids not registered");
            tokio::task::yield_now().await;
        }

        tokio::task::spawn_blocking(move || {
            release_vol2.wait();
        })
        .await
        .unwrap();
        let final_state = finish_task.await.unwrap();
        assert!(!local_unpack_ids.lock().contains("nzo1"));
        assert!(final_state.was_started);
        assert!(!final_state.was_aborted);
        let report = final_state.report.expect("DirectUnpack report");
        assert_eq!(report.extracted_files.len(), 1);
        assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), expected);
        assert_eq!(*shared.test_fed_orders.lock(), vec![0, 1, 2]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn out_of_order_volume_completions_feed_strictly_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        let (expected, vols) = make_rar_volumes(&tmp.path().join("vols"), 3, 150 * 1024);
        let unpack_dir = tmp.path().join("_UNPACK_nzo_ooo");

        let shared = Arc::new(WorkerShared::new());
        let du =
            DirectUnpacker::with_password_strings(unpack_dir, false, vec!["secret-pw".to_string()]);
        let tracker = DirectUnpackTracker::new(true, 3);
        let mut session = DirectUnpackSession::new_with_shared(
            "nzo_ooo",
            Some(du),
            tracker,
            0,
            BTreeMap::new(),
            Arc::clone(&shared),
            None,
        );

        // Complete out of order: 2, then 0, then 1.
        session.record_completed_volume(2, &vols[2].0, Some(vols[2].1.clone()));
        assert_eq!(session.next_du_order(), 0);

        session.record_completed_volume(0, &vols[0].0, Some(vols[0].1.clone()));
        assert_eq!(session.next_du_order(), 1);

        session.record_completed_volume(1, &vols[1].0, Some(vols[1].1.clone()));
        assert_eq!(session.next_du_order(), 3);

        let local_unpack_ids = Mutex::new(HashSet::new());
        let final_state = session
            .finish_and_commit(&local_unpack_ids, "nzo_ooo")
            .await;
        assert!(final_state.was_started);
        assert!(!final_state.was_aborted);
        assert_eq!(*shared.test_fed_orders.lock(), vec![0, 1, 2]);
        let report = final_state.report.expect("DirectUnpack report");
        assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pause_mid_backlog_preserves_unconsumed_queue_and_resumes_losslessly() {
        let tmp = tempfile::tempdir().unwrap();
        let (expected, vols) = make_rar_volumes(&tmp.path().join("vols"), 4, 240 * 1024);
        let unpack_dir = tmp.path().join("_UNPACK_nzo_pause");

        let after_vol0_entered = Arc::new(Barrier::new(2));
        let pause_signaled = Arc::new((StdMutex::new(false), Condvar::new()));
        let av0 = Arc::clone(&after_vol0_entered);
        let ps = Arc::clone(&pause_signaled);

        let mut shared1 = WorkerShared::new();
        shared1.test_on_after_volume = Some(Arc::new(move |order_idx| {
            if order_idx == 0 {
                av0.wait();
                let (lock, cvar) = &*ps;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cvar.wait(ready).unwrap();
                }
            }
        }));
        let shared1 = Arc::new(shared1);

        let du = DirectUnpacker::with_password_strings(
            unpack_dir.clone(),
            false,
            vec!["secret-pw".to_string()],
        );
        let tracker = DirectUnpackTracker::new(true, 4);
        let mut session1 = DirectUnpackSession::new_with_shared(
            "nzo_pause",
            Some(du),
            tracker,
            0,
            BTreeMap::new(),
            Arc::clone(&shared1),
            None,
        );

        // Queue volumes 0, 1, 2 (leaving 3 for after resume); wait until vol 0 unpacked on worker
        // while vols 1 & 2 sit unconsumed in `cmd_rx`.
        for (idx, (name, path)) in vols.iter().enumerate().take(3) {
            session1.record_completed_volume(idx, name, Some(path.clone()));
        }
        tokio::task::spawn_blocking(move || {
            after_vol0_entered.wait();
        })
        .await
        .unwrap();

        // Trigger pause while worker is still inside vol 0's post-hook, then release hook once
        // `stop_immediately` is visible so the worker exits without starting vol 1 or vol 2!
        let shared1_poll = Arc::clone(&shared1);
        let release_hook = tokio::spawn(async move {
            while !shared1_poll.stop_immediately.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
            let (lock, cvar) = &*pause_signaled;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        });

        let (paused_du, paused_tracker, next_du_order, completed_for_du, paused_stats) =
            session1.pause_and_into_parts().await;
        release_hook.await.unwrap();

        assert_eq!(*shared1.test_fed_orders.lock(), vec![0]);
        assert!(paused_stats.direct_unpack_ms() >= 1);
        assert_eq!(paused_stats.queued_peak_vols, 3);
        assert_eq!(next_du_order, 1);
        assert_eq!(
            completed_for_du.keys().copied().collect::<Vec<_>>(),
            vec![1, 2]
        );
        let du = paused_du.expect("paused DirectUnpacker must be returned");
        assert!(du.is_started() && !du.is_aborted());
        assert_eq!(du.consumed_volume_count(), 1);
        assert!(unpack_dir.join("movie.bin").is_file());

        // Resume into a fresh `DirectUnpackSession` with the returned state, complete vol 3,
        // and verify only volumes 1, 2, 3 are fed and final output is byte-identical!
        let shared2 = Arc::new(WorkerShared::new());
        let mut session2 = DirectUnpackSession::new_with_shared(
            "nzo_pause",
            Some(du),
            paused_tracker,
            next_du_order,
            completed_for_du,
            Arc::clone(&shared2),
            None,
        );
        session2.drain_ready();
        session2.record_completed_volume(3, &vols[3].0, Some(vols[3].1.clone()));

        let local_unpack_ids = Mutex::new(HashSet::new());
        let final_state = session2
            .finish_and_commit(&local_unpack_ids, "nzo_pause")
            .await;
        assert_eq!(*shared2.test_fed_orders.lock(), vec![1, 2, 3]);
        let report = final_state.report.expect("resumed DirectUnpack report");
        assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mid_download_abort_skips_queued_volumes_and_cleans_unpack_dir_off_thread() {
        let tmp = tempfile::tempdir().unwrap();
        let (_expected, vols) = make_rar_volumes(&tmp.path().join("vols"), 4, 240 * 1024);
        let unpack_dir = tmp.path().join("_UNPACK_nzo_abort");

        let after_vol0_entered = Arc::new(Barrier::new(2));
        let abort_signaled = Arc::new((StdMutex::new(false), Condvar::new()));
        let av0 = Arc::clone(&after_vol0_entered);
        let asig = Arc::clone(&abort_signaled);

        let mut shared = WorkerShared::new();
        shared.test_on_after_volume = Some(Arc::new(move |order_idx| {
            if order_idx == 0 {
                av0.wait();
                let (lock, cvar) = &*asig;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cvar.wait(ready).unwrap();
                }
            }
        }));
        let shared = Arc::new(shared);

        let du = DirectUnpacker::with_password_strings(
            unpack_dir.clone(),
            false,
            vec!["secret-pw".to_string()],
        );
        let tracker = DirectUnpackTracker::new(true, 4);
        let mut session = DirectUnpackSession::new_with_shared(
            "nzo_abort",
            Some(du),
            tracker,
            0,
            BTreeMap::new(),
            Arc::clone(&shared),
            None,
        );

        // Queue volumes 0, 1, 2; wait until vol 0 creates `_UNPACK_nzo_abort/movie.bin`.
        for (idx, (name, path)) in vols.iter().enumerate().take(3) {
            session.record_completed_volume(idx, name, Some(path.clone()));
        }
        tokio::task::spawn_blocking(move || {
            after_vol0_entered.wait();
        })
        .await
        .unwrap();
        assert!(unpack_dir.exists());

        // Abort due to corrupt volume 3 while volumes 1 & 2 are still sitting in `cmd_rx`!
        session.abort("Incomplete/corrupt volume requires PAR2 repair", &vols[3].0);
        session.record_completed_volume(3, &vols[3].0, None);
        {
            let (lock, cvar) = &*abort_signaled;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

        // Even through `finish_and_commit` (repairable download reaching postproc), queued
        // volumes 1 & 2 must be skipped without unpacking and `_UNPACK_` must be removed!
        let local_unpack_ids = Mutex::new(HashSet::new());
        let final_state = session
            .finish_and_commit(&local_unpack_ids, "nzo_abort")
            .await;
        assert_eq!(*shared.test_fed_orders.lock(), vec![0]);
        assert!(final_state.was_started);
        assert!(final_state.was_aborted);
        assert!(final_state.report.is_none());
        assert_eq!(
            final_state.tracker.aborted_on,
            Some((
                1,
                "rel.part4.rar".to_string(),
                "Incomplete/corrupt volume requires PAR2 repair".to_string()
            ))
        );
        assert!(!unpack_dir.exists());

        // Also verify `abort_and_shutdown` / unexpected `Drop` cleans up `_UNPACK_` off-thread.
        let unpack_dir2 = tmp.path().join("_UNPACK_nzo_drop");
        let du2 = DirectUnpacker::with_password_strings(
            unpack_dir2.clone(),
            false,
            vec!["secret-pw".to_string()],
        );
        let mut session_drop = DirectUnpackSession::new(
            "nzo_drop",
            Some(du2),
            DirectUnpackTracker::new(true, 4),
            0,
            BTreeMap::new(),
            None,
        );
        let progress2 = session_drop.progress_handle().unwrap();
        session_drop.record_completed_volume(0, &vols[0].0, Some(vols[0].1.clone()));
        let deadline = Instant::now() + Duration::from_secs(5);
        while progress2.load(Ordering::Relaxed) < 1 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(unpack_dir2.exists());
        drop(session_drop);
        let deadline = Instant::now() + Duration::from_secs(5);
        while unpack_dir2.exists() {
            assert!(
                Instant::now() < deadline,
                "Drop must clean up _UNPACK_ off-thread"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_drop_and_immediate_reentry_awaits_worker_teardown_without_race_deletion() {
        let tmp = tempfile::tempdir().unwrap();
        let engine = NzbEngine::new(Config::with_base_dir(tmp.path().join("data"))).unwrap();
        let (expected, vols) = make_rar_volumes(&tmp.path().join("vols"), 3, 192 * 1024);
        let nzo_id = "nzo_reentry_race";
        let work_dir = tmp.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let unpack_dir = work_dir.join(format!("_UNPACK_{nzo_id}"));

        // Gate Session #1 at volume 2 (`order_idx == 1`) AFTER volume 1 (`order_idx == 0`)
        // has already extracted partial `movie.bin` into `_UNPACK_<nzo_id>`.
        let entered_vol1 = Arc::new(Barrier::new(2));
        let release_vol1 = Arc::new((StdMutex::new(false), Condvar::new()));
        let ev1 = Arc::clone(&entered_vol1);
        let rv1 = Arc::clone(&release_vol1);

        let mut shared1 = WorkerShared::new();
        shared1.test_on_before_volume = Some(Arc::new(move |order_idx| {
            if order_idx == 1 {
                ev1.wait();
                let (lock, cvar) = &*rv1;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cvar.wait(released).unwrap();
                }
            }
        }));
        let shared1 = Arc::new(shared1);

        let du1 = DirectUnpacker::with_password_strings(
            unpack_dir.clone(),
            false,
            vec!["secret-pw".to_string()],
        );
        let mut session1 = DirectUnpackSession::new_with_shared(
            nzo_id,
            Some(du1),
            DirectUnpackTracker::new(true, vols.len()),
            0,
            BTreeMap::new(),
            Arc::clone(&shared1),
            Some(&engine.direct_unpack_progress),
        );
        session1.record_completed_volume(0, &vols[0].0, Some(vols[0].1.clone()));
        session1.record_completed_volume(1, &vols[1].0, Some(vols[1].1.clone()));

        tokio::task::spawn_blocking(move || {
            entered_vol1.wait();
        })
        .await
        .unwrap();
        assert!(
            unpack_dir.join("movie.bin").is_file(),
            "Session #1 must have written partial movie.bin before blocking on volume 2"
        );

        // Drop Session #1 mid-flight (simulating `?` early error return or aborted Tokio task).
        drop(session1);

        // Immediately spawn re-entry attempt #2 on the exact same `_UNPACK_<nzo_id>`, gated by
        // `await_direct_unpack_worker_exit` just like `prepare_download_phase` / `download_job_files`.
        let barrier_completed = Arc::new(AtomicBool::new(false));
        let barrier_completed_for_task = Arc::clone(&barrier_completed);
        let engine_for_reentry = Arc::clone(&engine);
        let unpack_dir_for_reentry = unpack_dir.clone();
        let work_dir_for_reentry = work_dir.clone();
        let vols_for_reentry = vols.clone();
        let reentry_task = tokio::spawn(async move {
            engine_for_reentry
                .await_direct_unpack_worker_exit(nzo_id)
                .await;
            barrier_completed_for_task.store(true, Ordering::Release);

            // Session #1's `DirectUnpacker::drop` (including detach + `remove_dir_all`) MUST have
            // completely finished before `await_direct_unpack_worker_exit` returned.
            assert!(
                !unpack_dir_for_reentry.exists(),
                "old _UNPACK_ must already be removed before re-entry proceeds"
            );
            let leftover_unpack: Vec<_> = std::fs::read_dir(&work_dir_for_reentry)
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with("_UNPACK_"))
                .collect();
            assert!(
                leftover_unpack.is_empty(),
                "no _UNPACK_ or _UNPACK_DEAD_ directory may remain: {leftover_unpack:?}"
            );

            let du2 = DirectUnpacker::with_password_strings(
                unpack_dir_for_reentry,
                false,
                vec!["secret-pw".to_string()],
            );
            let mut session2 = DirectUnpackSession::new(
                nzo_id,
                Some(du2),
                DirectUnpackTracker::new(true, vols_for_reentry.len()),
                0,
                BTreeMap::new(),
                Some(&engine_for_reentry.direct_unpack_progress),
            );
            for (idx, (name, path)) in vols_for_reentry.iter().enumerate() {
                session2.record_completed_volume(idx, name, Some(path.clone()));
            }
            let final_state = session2
                .finish_and_commit(&engine_for_reentry.local_unpack_ids, nzo_id)
                .await;
            engine_for_reentry
                .await_direct_unpack_worker_exit(nzo_id)
                .await;
            final_state
        });

        // Hold worker #1 blocked for 50ms and verify re-entry is still waiting on the barrier.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !barrier_completed.load(Ordering::Acquire),
            "await_direct_unpack_worker_exit must block while worker #1 is still in-flight"
        );

        {
            let (lock, cvar) = &*release_vol1;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

        let final_state2 = reentry_task.await.unwrap();
        assert!(final_state2.was_started && !final_state2.was_aborted);
        let report2 = final_state2
            .report
            .expect("Session #2 DirectUnpack report must commit cleanly");
        assert_eq!(report2.extracted_files.len(), 1);
        assert!(
            unpack_dir.join("movie.bin").is_file(),
            "Session #2's extracted file in _UNPACK_<nzo_id> must survive 100% intact"
        );
        assert_eq!(
            std::fs::read(&report2.extracted_files[0]).unwrap(),
            expected
        );
        assert!(!engine.direct_unpack_progress.lock().contains_key(nzo_id));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn download_job_files_error_and_all_exit_modes_await_worker_teardown_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.direct_unpack = true;
        let engine = NzbEngine::new(cfg).unwrap();
        let (expected, vols) = make_rar_volumes(&tmp.path().join("vols"), 3, 192 * 1024);

        // 1. Normal completion (`finish_and_commit`) + `await_direct_unpack_worker_exit`
        {
            let id = "nzo_exit_normal";
            let unpack_dir = tmp.path().join(format!("_UNPACK_{id}"));
            let du = DirectUnpacker::with_password_strings(
                unpack_dir.clone(),
                false,
                vec!["secret-pw".to_string()],
            );
            let mut session = DirectUnpackSession::new(
                id,
                Some(du),
                DirectUnpackTracker::new(true, vols.len()),
                0,
                BTreeMap::new(),
                Some(&engine.direct_unpack_progress),
            );
            for (idx, (name, path)) in vols.iter().enumerate() {
                session.record_completed_volume(idx, name, Some(path.clone()));
            }
            let st = session
                .finish_and_commit(&engine.local_unpack_ids, id)
                .await;
            tokio::time::timeout(
                Duration::from_secs(5),
                engine.await_direct_unpack_worker_exit(id),
            )
            .await
            .expect("normal exit barrier must not hang");
            let report = st.report.expect("committed report");
            assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), expected);
            assert!(!engine.direct_unpack_progress.lock().contains_key(id));
        }

        // 2. Pause (`pause_and_into_parts`) + `await_direct_unpack_worker_exit`
        {
            let id = "nzo_exit_pause";
            let unpack_dir = tmp.path().join(format!("_UNPACK_{id}"));
            let du = DirectUnpacker::with_password_strings(
                unpack_dir.clone(),
                false,
                vec!["secret-pw".to_string()],
            );
            let mut session = DirectUnpackSession::new(
                id,
                Some(du),
                DirectUnpackTracker::new(true, vols.len()),
                0,
                BTreeMap::new(),
                Some(&engine.direct_unpack_progress),
            );
            session.record_completed_volume(0, &vols[0].0, Some(vols[0].1.clone()));
            let progress = session.progress_handle().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while progress.load(Ordering::Relaxed) < 1 {
                assert!(Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let (paused_du, _, _, _, _) = session.pause_and_into_parts().await;
            tokio::time::timeout(
                Duration::from_secs(5),
                engine.await_direct_unpack_worker_exit(id),
            )
            .await
            .expect("pause exit barrier must not hang");
            assert!(paused_du.is_some());
            assert!(unpack_dir.join("movie.bin").is_file());
            assert!(!engine.direct_unpack_progress.lock().contains_key(id));
            drop(paused_du);
        }

        // 3. Explicit abort (`abort_and_shutdown`) + `await_direct_unpack_worker_exit`
        {
            let id = "nzo_exit_abort";
            let unpack_dir = tmp.path().join(format!("_UNPACK_{id}"));
            let du = DirectUnpacker::with_password_strings(
                unpack_dir.clone(),
                false,
                vec!["secret-pw".to_string()],
            );
            let mut session = DirectUnpackSession::new(
                id,
                Some(du),
                DirectUnpackTracker::new(true, vols.len()),
                0,
                BTreeMap::new(),
                Some(&engine.direct_unpack_progress),
            );
            session.record_completed_volume(0, &vols[0].0, Some(vols[0].1.clone()));
            let progress = session.progress_handle().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while progress.load(Ordering::Relaxed) < 1 {
                assert!(Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let _ = session.abort_and_shutdown().await;
            tokio::time::timeout(
                Duration::from_secs(5),
                engine.await_direct_unpack_worker_exit(id),
            )
            .await
            .expect("abort exit barrier must not hang");
            assert!(!unpack_dir.exists());
            assert!(!engine.direct_unpack_progress.lock().contains_key(id));
        }

        // 4. End-to-end `download_job_files` early `?` error return awaits worker teardown
        // synchronously before returning to the caller.
        let vol0_len = std::fs::metadata(&vols[0].1).unwrap().len();
        let vol1_len = std::fs::metadata(&vols[1].1).unwrap().len();
        let nzb_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester" date="1700000000" subject="rel [1/2] - &quot;rel.part1.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="{vol0_len}" number="1">seg1@nzbrush.invalid</segment>
    </segments>
  </file>
  <file poster="tester" date="1700000000" subject="rel [2/2] - &quot;rel.part2.rar&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="{vol1_len}" number="1">seg2@nzbrush.invalid</segment>
    </segments>
  </file>
</nzb>"#
        );
        let add = engine
            .add_nzb_bytes(
                "rel.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("RelTearDownJob".into()),
                    password: Some("secret-pw".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let mut job = engine.get_job(&nzo_id).unwrap().unwrap();
        std::fs::create_dir_all(&job.work_dir).unwrap();
        let files = engine.get_job_files(&nzo_id).unwrap();
        let part1 = files
            .iter()
            .find(|f| f.filename == "rel.part1.rar")
            .unwrap();
        std::fs::copy(&vols[0].1, job.work_dir.join("rel.part1.rar")).unwrap();
        engine
            .update_job_file_meta(&nzo_id, part1.file_index, Some(vol0_len), None, true)
            .unwrap();

        // Force `admit_next_pending_file` for `rel.part2.rar` inside `stream_loop` to exit via `?`
        // right after `prepare_download_phase` has spawned `DirectUnpackSession` and enqueued
        // pre-completed `rel.part1.rar` onto the background OS thread.
        engine.open_handles_sem.close();
        let res = tokio::time::timeout(Duration::from_secs(5), engine.download_job_files(&mut job))
            .await
            .expect("download_job_files error teardown must not hang");
        assert!(matches!(res, Err(NzbError::Storage(_))));

        let unpack_dir = job.work_dir.join(format!("_UNPACK_{nzo_id}"));
        assert!(
            !unpack_dir.exists(),
            "_UNPACK_<nzo_id> must already be removed before download_job_files returns Err"
        );
        let leftover: Vec<_> = std::fs::read_dir(&job.work_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("_UNPACK_"))
            .collect();
        assert!(
            leftover.is_empty(),
            "no _UNPACK_DEAD_ may remain: {leftover:?}"
        );
        assert!(!engine.direct_unpack_progress.lock().contains_key(&nzo_id));
    }
}
