mod tracker;

#[cfg(test)]
pub(in crate::engine) use tracker::DirectUnpackFinalState;
#[cfg(not(test))]
pub(in crate::engine::download) use tracker::DirectUnpackFinalState;
pub(in crate::engine::download) use tracker::{
    DirectUnpackDrainOutcome, DirectUnpackDrainPoll, DirectUnpackPausedDrain,
};

use super::super::checkpoint::DirectUnpackStats;
use super::super::*;
#[cfg(test)]
use tracker::EngineFedLog;
use tracker::{
    run_direct_unpack_worker, ActiveWorker, BarrierExitGuard, DirectUnpackTracker,
    PausedWorkerExit, ShutdownMode, WorkerCommand, WorkerExit, WorkerShared,
};

use std::sync::mpsc as std_mpsc;
use tokio::sync::oneshot;

/// Returns `true` if `path` is a RAR4 or RAR5 data volume eligible for `DirectUnpacker`, using
/// `header_hint` in RAM when available or reading up to 8 leading bytes from disk when `None`.
pub(in crate::engine::download) fn check_rar_volume(
    path: &Path,
    header_hint: Option<&[u8]>,
) -> bool {
    if nzbrush_core::rar_recovery::is_rar_rev_file(path)
        || nzbrush_core::archive::is_7z_continuation_volume(path)
        || nzbrush_core::archive::parse_zip_volume_path(path).is_some()
    {
        return false;
    }
    let check_magic = |hdr: &[u8]| {
        (hdr.len() >= 8 && &hdr[..8] == b"Rar!\x1a\x07\x01\x00")
            || (hdr.len() >= 7 && &hdr[..7] == b"Rar!\x1a\x07\x00")
    };
    if let Some(hdr) = header_hint {
        check_magic(hdr)
    } else {
        let mut buf = [0u8; 8];
        let n = std::fs::File::open(path)
            .ok()
            .and_then(|mut f| std::io::Read::read(&mut f, &mut buf).ok())
            .unwrap_or(0);
        check_magic(&buf[..n])
    }
}

pub(in crate::engine::download) enum DirectUnpackVolume {
    Completed {
        path: PathBuf,
        known_bytes: Option<u64>,
        is_rar_hint: Option<bool>,
    },
    Failed {
        abort_reason: Option<&'static str>,
    },
}

/// Asynchronous coordinator offloading `DirectUnpacker` disk probes, RAR4/RAR5 header parsing,
/// AES decryption, LZ/Huffman decompression, and `_UNPACK_<id>` writes/cleanup onto a dedicated
/// background OS thread per active download session so NNTP socket consumption never stalls.
#[cfg(test)]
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

#[cfg(not(test))]
pub(in crate::engine::download) struct DirectUnpackSession {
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
    #[cfg(test)]
    pub(in crate::engine) fn new_for_test(
        nzo_id: &str,
        direct_unpacker: Option<DirectUnpacker>,
        enabled: bool,
        total_vols: usize,
    ) -> Self {
        Self::new(
            nzo_id,
            direct_unpacker,
            DirectUnpackTracker::new(enabled, total_vols),
            0,
            BTreeMap::new(),
            None,
        )
    }

    #[cfg(test)]
    fn new(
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

    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine::download) fn spawn<'a>(
        nzo_id: &str,
        direct_unpacker: Option<DirectUnpacker>,
        du_total_vols: Option<usize>,
        resumed_first_vol: Option<&str>,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        prior_stats: DirectUnpackStats,
        progress_map: &'a DirectUnpackProgressMap,
    ) -> (Self, Option<DirectUnpackProgressGuard<'a>>) {
        let mut du_tracker =
            DirectUnpackTracker::new(direct_unpacker.is_some(), du_total_vols.unwrap_or(0));
        if let Some(first_vol) = resumed_first_vol {
            du_tracker.mark_resumed_from_pause(nzo_id, first_vol);
        }
        let session = Self::new_with_prior_stats(
            nzo_id,
            direct_unpacker,
            du_tracker,
            next_du_order,
            completed_for_du,
            prior_stats,
            Some(progress_map),
        );
        let guard = session.progress_handle().map(|handle| {
            progress_map
                .lock()
                .entry(nzo_id.to_string())
                .or_default()
                .live = Some((handle, du_total_vols));
            DirectUnpackProgressGuard {
                map: progress_map,
                nzo_id: nzo_id.to_string(),
            }
        });
        (session, guard)
    }

    fn new_with_prior_stats(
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
        before: Option<super::super::DirectUnpackVolumeHook>,
        after: Option<super::super::DirectUnpackVolumeHook>,
        fed_log: EngineFedLog,
    ) {
        if let Some(ref w) = self.worker {
            *w.shared.test_engine_before_volume.lock() = before;
            *w.shared.test_engine_after_volume.lock() = after;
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
                    cursor: {
                        let cursor = Arc::new(nzbrush_nntp::pool::OrderedConsumer::default());
                        cursor.advance_to(next_du_order);
                        cursor
                    },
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

    pub(super) fn schedule_on(&self, cfg: &Config) {
        if let Some(worker) = &self.worker {
            let _ = worker
                .shared
                .gate
                .set(crate::unpack_io::Gate::for_config(cfg));
        }
    }

    pub(in crate::engine::download) fn is_enabled(&self) -> bool {
        self.worker.is_some()
    }

    // This is the first gap in the ordered input, not the count of volumes
    // already extracted. Paused sessions rebuild it from their resume cursor.
    pub(super) fn article_hint(
        &self,
        order: usize,
    ) -> Option<nzbrush_nntp::pool::OrderedArticleHint> {
        self.worker
            .as_ref()
            .map(|worker| nzbrush_nntp::pool::OrderedArticleHint {
                order,
                cursor: Arc::clone(&worker.cursor),
            })
    }

    pub(super) fn promoted_retries(&self) -> usize {
        self.worker
            .as_ref()
            .map_or(0, |w| w.cursor.promoted_retries())
    }

    pub(super) fn waiting_order(&self) -> Option<usize> {
        let worker = self.worker.as_ref()?;
        (worker.shared.queued_vols.load(Ordering::Relaxed) == 0).then_some(self.next_du_order)
    }

    fn progress_handle(&self) -> Option<Arc<AtomicUsize>> {
        self.worker.as_ref().map(|w| Arc::clone(&w.progress))
    }

    #[cfg(test)]
    fn next_du_order(&self) -> usize {
        self.next_du_order
    }

    pub(in crate::engine::download) fn prepare_resume_scan(&mut self) -> Option<usize> {
        self.completed_for_du.clear();
        self.completed_sizes.clear();
        self.trigger_filenames.clear();
        self.is_enabled().then_some(self.next_du_order)
    }

    pub(in crate::engine) fn queued_backlog(&self) -> (usize, u64) {
        match self.worker.as_ref() {
            Some(w) => (
                w.shared.queued_vols.load(Ordering::Acquire),
                w.shared.queued_bytes.load(Ordering::Acquire),
            ),
            None => (0, 0),
        }
    }

    pub(in crate::engine::download) fn record_volume(
        &mut self,
        order_idx: usize,
        trigger_filename: &str,
        volume: DirectUnpackVolume,
    ) {
        match volume {
            DirectUnpackVolume::Completed {
                path,
                known_bytes,
                is_rar_hint,
            } => {
                self.record_completed_volume_with_hint(
                    order_idx,
                    trigger_filename,
                    Some(path),
                    known_bytes,
                    is_rar_hint,
                );
            }
            DirectUnpackVolume::Failed { abort_reason } => {
                if let Some(reason) = abort_reason {
                    self.abort(reason, trigger_filename);
                }
                self.record_completed_volume_with_hint(
                    order_idx,
                    trigger_filename,
                    None,
                    None,
                    None,
                );
            }
        }
    }

    #[cfg(test)]
    fn record_completed_volume(
        &mut self,
        order_idx: usize,
        trigger_filename: &str,
        path: Option<PathBuf>,
    ) {
        self.record_completed_volume_with_hint(order_idx, trigger_filename, path, None, None);
    }

    #[cfg(test)]
    pub(in crate::engine) fn record_completed_volume_with_size(
        &mut self,
        order_idx: usize,
        trigger_filename: &str,
        path: Option<PathBuf>,
        known_bytes: Option<u64>,
    ) {
        self.record_completed_volume_with_hint(
            order_idx,
            trigger_filename,
            path,
            known_bytes,
            None,
        );
    }

    fn record_completed_volume_with_hint(
        &mut self,
        order_idx: usize,
        trigger_filename: &str,
        path: Option<PathBuf>,
        known_bytes: Option<u64>,
        is_rar_hint: Option<bool>,
    ) {
        if order_idx < self.next_du_order {
            return;
        }
        let is_enabled = self.is_enabled();
        let effective_path = match path {
            Some(fpath) => {
                let is_rar = is_rar_hint.unwrap_or_else(|| {
                    if is_enabled {
                        check_rar_volume(&fpath, None)
                    } else {
                        false
                    }
                });
                if is_rar {
                    Some(fpath)
                } else {
                    None
                }
            }
            None => None,
        };
        if effective_path.is_some() {
            if let Some(sz) = known_bytes {
                self.completed_sizes.insert(order_idx, sz);
            } else {
                self.completed_sizes.remove(&order_idx);
            }
        } else {
            self.completed_sizes.remove(&order_idx);
        }
        self.completed_for_du.insert(order_idx, effective_path);
        self.trigger_filenames
            .insert(order_idx, trigger_filename.to_string());
        self.drain_ready();
    }

    /// Pop all contiguous entries starting at `next_du_order` and enqueue them onto the worker.
    fn drain_ready(&mut self) {
        while let Some(path) = self.completed_for_du.remove(&self.next_du_order) {
            let order_idx = self.next_du_order;
            self.next_du_order += 1;
            if let Some(worker) = &self.worker {
                worker.cursor.advance_to(self.next_du_order);
            }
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

    /// Enqueue a file-scoped mid-download Direct Unpack abort (`trigger_filename`) onto the worker
    /// thread so only the affected RAR set is poisoned and cleaned up while sibling RAR sets keep
    /// unpacking.
    fn abort(&mut self, reason: &str, trigger_filename: &str) {
        let Some(ref worker) = self.worker else {
            return;
        };
        worker
            .shared
            .pending_file_aborts
            .lock()
            .push((reason.to_string(), trigger_filename.to_string()));
        worker
            .shared
            .has_pending_file_aborts
            .store(true, Ordering::Release);
        if let Some(ref tx) = worker.cmd_tx {
            let _ = tx.send(WorkerCommand::Wakeup);
        }
    }

    /// Gracefully pause Direct Unpack: finishes only the single volume currently mid-`feed_volume`
    /// (if any), skips unstarted queued volumes, flushes active extracted files on the worker
    /// thread, and restores unconsumed items into `(next_du_order, completed_for_du)` for resume.
    pub(in crate::engine::download) async fn pause_and_into_parts(
        &mut self,
    ) -> (
        Option<DirectUnpacker>,
        usize,
        BTreeMap<usize, Option<PathBuf>>,
        DirectUnpackStats,
    ) {
        let (unpacker, _tracker, next_order, completed, stats) =
            self.pause_and_into_parts_with_tracker().await;
        (unpacker, next_order, completed, stats)
    }

    async fn pause_and_into_parts_with_tracker(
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

    /// Drain all remaining queued volumes and call `DirectUnpacker::finish_preserving_set_slots()`
    /// on the worker thread while registering `nzo_id` in `local_unpack_ids` during the final wait.
    #[cfg(test)]
    pub(in crate::engine) async fn finish_and_commit(
        &mut self,
        local_unpack_ids: &Mutex<HashSet<String>>,
        nzo_id: &str,
    ) -> DirectUnpackFinalState {
        self.finish_and_commit_now(local_unpack_ids, nzo_id).await
    }

    async fn finish_and_commit_now(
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
        if let Some(w) = &self.worker {
            w.shared.draining.store(true, Ordering::Release);
        }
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
                let (unpacker, next_du_order, completed_for_du, stats) =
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
                self.finish_and_commit_now(local_unpack_ids, nzo_id).await,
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
                        let (unpacker, next_du_order, completed_for_du, stats) =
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
                let (unpacker, next_du_order, completed_for_du, stats) =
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
                self.finish_and_commit_now(local_unpack_ids, nzo_id).await,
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

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::archive::create_rar4_volumes_real;
    use std::sync::{Barrier, Condvar, Mutex as StdMutex};

    pub(super) fn make_payload(len: usize, seed: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(73).wrapping_add(seed)) & 0xFF) as u8)
            .collect()
    }

    pub(super) fn make_rar_volumes(
        dir: &Path,
        count: usize,
        payload_len: usize,
    ) -> (Vec<u8>, Vec<(String, PathBuf)>) {
        make_named_rar_volumes(dir, "rel", "movie.bin", count, payload_len, 19)
    }

    pub(super) fn make_named_rar_volumes(
        dir: &Path,
        stem: &str,
        member_name: &str,
        count: usize,
        payload_len: usize,
        seed: usize,
    ) -> (Vec<u8>, Vec<(String, PathBuf)>) {
        std::fs::create_dir_all(dir).unwrap();
        let data = make_payload(payload_len, seed);
        let names: Vec<String> = (1..=count).map(|i| format!("{stem}.part{i}.rar")).collect();
        let paths = create_rar4_volumes_real(
            &[(member_name, data.as_slice())],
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

        let local_unpack_ids = Arc::new(Mutex::new(HashSet::<String>::new()));
        let ids_for_finish = Arc::clone(&local_unpack_ids);
        let finish_task =
            tokio::spawn(async move { session.finish_and_commit(&ids_for_finish, "nzo1").await });

        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
        while !local_unpack_ids.lock().contains("nzo1") {
            assert!(!deadline.expired(), "local_unpack_ids not registered");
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
        // Hold the first volume before dequeue accounting so the measured
        // backlog reaches three regardless of producer/worker scheduling.
        let backlog_ready = Arc::new(Barrier::new(2));
        let worker_ready = Arc::clone(&backlog_ready);
        shared1.test_on_before_volume = Some(Arc::new(move |order_idx| {
            if order_idx == 0 {
                worker_ready.wait();
            }
        }));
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

        for (idx, (name, path)) in vols.iter().enumerate().take(3) {
            session1.record_completed_volume(idx, name, Some(path.clone()));
        }
        tokio::task::spawn_blocking(move || {
            backlog_ready.wait();
            after_vol0_entered.wait();
        })
        .await
        .unwrap();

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
            session1.pause_and_into_parts_with_tracker().await;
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

        for (idx, (name, path)) in vols.iter().enumerate().take(3) {
            session.record_completed_volume(idx, name, Some(path.clone()));
        }
        tokio::task::spawn_blocking(move || {
            after_vol0_entered.wait();
        })
        .await
        .unwrap();
        assert!(unpack_dir.exists());

        session.abort("Incomplete/corrupt volume requires PAR2 repair", &vols[3].0);
        session.record_completed_volume(3, &vols[3].0, None);
        {
            let (lock, cvar) = &*abort_signaled;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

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
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
        while progress2.load(Ordering::Relaxed) < 1 {
            assert!(!deadline.expired());
            deadline.retry().await;
        }
        assert!(unpack_dir2.exists());
        drop(session_drop);
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
        while unpack_dir2.exists() {
            assert!(
                !deadline.expired(),
                "Drop must clean up _UNPACK_ off-thread"
            );
            deadline.retry().await;
        }
    }
}
