use super::super::super::checkpoint::DirectUnpackStats;
use super::super::super::ingest::sanitize_log_filename;
use super::super::super::*;
use std::sync::mpsc as std_mpsc;
use tokio::sync::oneshot;

pub(super) struct DirectUnpackTracker {
    pub(super) enabled: bool,
    pub(super) total_vols: usize,
    logged_started: bool,
    logged_aborted: bool,
    #[cfg(test)]
    pub(super) aborted_on: Option<(usize, String, String)>,
    #[cfg(not(test))]
    aborted_on: Option<(usize, String, String)>,
}

impl DirectUnpackTracker {
    pub(super) fn new(enabled: bool, total_vols: usize) -> Self {
        Self {
            enabled,
            total_vols,
            logged_started: false,
            logged_aborted: false,
            aborted_on: None,
        }
    }

    pub(super) fn mark_resumed_from_pause(&mut self, nzo_id: &str, first_vol: &str) {
        tracing::debug!(
            component = "download",
            nzo_id = %nzo_id,
            first_vol = %sanitize_log_filename(first_vol),
            total_vols = self.total_vols,
            resumed_from_pause = true,
            "Direct Unpack started (resumed from paused session)"
        );
        self.logged_started = true;
    }

    pub(super) fn observe(
        &mut self,
        nzo_id: &str,
        direct_unpacker: &Option<DirectUnpacker>,
        trigger_filename: &str,
    ) {
        let Some(du) = direct_unpacker.as_ref() else {
            return;
        };
        let safe_trigger = sanitize_log_filename(trigger_filename);
        if !self.logged_started && du.is_started() {
            self.logged_started = true;
            tracing::debug!(
                component = "download",
                nzo_id = %nzo_id,
                first_vol = %safe_trigger,
                total_vols = self.total_vols,
                resumed_from_pause = false,
                "Direct Unpack started"
            );
        }
        if !self.logged_aborted && du.is_aborted() {
            self.logged_aborted = true;
            let reason = du.abort_reason().unwrap_or("unknown").to_string();
            let relevant = self.logged_started
                || self.total_vols > 0
                || reason.contains("Direct Unpack")
                || reason.contains("RAR")
                || reason.contains("password")
                || reason.contains("encrypted");
            if relevant {
                let vol_index = du.consumed_volume_count();
                let safe_reason = sanitize_log_filename(&reason);
                self.aborted_on = Some((vol_index, safe_trigger.clone(), safe_reason.clone()));
                tracing::warn!(
                    component = "download",
                    nzo_id = %nzo_id,
                    vol_index,
                    filename = %safe_trigger,
                    reason = %safe_reason,
                    "Direct Unpack aborted mid-download; falling back to post-processing unpack"
                );
            }
        }
    }
}

#[cfg(test)]
pub(in crate::engine) struct DirectUnpackFinalState {
    pub(in crate::engine) was_started: bool,
    pub(in crate::engine) was_aborted: bool,
    pub(super) abort_reason: Option<String>,
    pub(in crate::engine::download) report: Option<ExtractReport>,
    pub(super) tracker: DirectUnpackTracker,
    pub(in crate::engine) stats: DirectUnpackStats,
    pub(in crate::engine::download) drain_ms: u64,
}

#[cfg(not(test))]
pub(in crate::engine::download) struct DirectUnpackFinalState {
    pub(super) was_started: bool,
    pub(super) was_aborted: bool,
    pub(super) abort_reason: Option<String>,
    pub(in crate::engine::download) report: Option<ExtractReport>,
    pub(super) tracker: DirectUnpackTracker,
    pub(in crate::engine::download) stats: DirectUnpackStats,
    pub(in crate::engine::download) drain_ms: u64,
}

impl DirectUnpackFinalState {
    pub(in crate::engine::download) fn format_summary(
        &self,
        include_report: bool,
    ) -> (String, Option<String>) {
        if !self.tracker.enabled {
            return ("disabled".to_string(), None);
        }
        if include_report {
            if let Some(ref rep) = self.report {
                let n = rep.extracted_files.len();
                let noun = if n == 1 { "file" } else { "files" };
                return (
                    format!("completed(extracted={n})"),
                    Some(format!("Direct Unpack: completed ({n} {noun})")),
                );
            }
        }
        if let Some((_, ref fname, ref reason)) = self.tracker.aborted_on {
            return (
                format!("aborted(reason={reason})"),
                Some(format!(
                    "Direct Unpack: aborted on {fname} ({reason}), falling back to post-processing"
                )),
            );
        }
        if self.was_aborted && (self.was_started || self.tracker.total_vols > 0) {
            let reason = self.abort_reason.as_deref().unwrap_or("unknown");
            return (
                format!("aborted(reason={reason})"),
                Some(format!(
                    "Direct Unpack: aborted ({reason}), falling back to post-processing"
                )),
            );
        }
        if self.was_started {
            return (
                "aborted(reason=incomplete archive volumes)".to_string(),
                Some(
                    "Direct Unpack: aborted (incomplete archive volumes), falling back to post-processing"
                        .to_string(),
                ),
            );
        }
        ("not_applicable".to_string(), None)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::engine::download) enum DirectUnpackDrainPoll {
    Continue,
    Cancel,
    Shutdown,
    Pause,
}

pub(in crate::engine::download) struct DirectUnpackPausedDrain {
    pub(in crate::engine::download) unpacker: Option<DirectUnpacker>,
    pub(in crate::engine::download) next_du_order: usize,
    pub(in crate::engine::download) completed_for_du: BTreeMap<usize, Option<PathBuf>>,
    pub(in crate::engine::download) stats: DirectUnpackStats,
}

pub(in crate::engine::download) enum DirectUnpackDrainOutcome {
    Committed(Box<DirectUnpackFinalState>),
    Cancelled,
    PausedByShutdown,
    PausedByUser(Box<DirectUnpackPausedDrain>),
}

pub(super) enum WorkerCommand {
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
pub(super) enum ShutdownMode {
    FinishAndCommit,
    Pause,
    AbortAndDrop,
}

#[cfg(test)]
pub(super) type VolumeHook = Arc<dyn Fn(usize) + Send + Sync>;

#[cfg(test)]
pub(super) type EngineFedLog = Arc<Mutex<Vec<(String, usize)>>>;

pub(super) struct WorkerShared {
    pub(super) gate: std::sync::OnceLock<Arc<crate::unpack_io::Gate>>,
    pub(super) draining: AtomicBool,
    pub(super) pending_file_aborts: Mutex<Vec<(String, String)>>,
    pub(super) has_pending_file_aborts: AtomicBool,
    pub(super) stop_immediately: AtomicBool,
    pub(super) shutdown_mode: Mutex<ShutdownMode>,
    pub(super) queued_vols: AtomicUsize,
    pub(super) queued_bytes: AtomicU64,
    pub(super) peak_queued_vols: AtomicUsize,
    pub(super) peak_queued_bytes: AtomicU64,
    pub(super) active_unpack_us: AtomicU64,
    pub(super) unpacked_bytes: AtomicU64,
    #[cfg(test)]
    pub(super) test_on_before_volume: Option<VolumeHook>,
    #[cfg(test)]
    pub(super) test_on_after_volume: Option<VolumeHook>,
    #[cfg(test)]
    pub(super) test_fed_orders: Mutex<Vec<usize>>,
    #[cfg(test)]
    pub(super) test_engine_before_volume: Mutex<Option<DirectUnpackVolumeHook>>,
    #[cfg(test)]
    pub(super) test_engine_after_volume: Mutex<Option<DirectUnpackVolumeHook>>,
    #[cfg(test)]
    pub(super) test_engine_fed_log: Mutex<Option<EngineFedLog>>,
}

impl WorkerShared {
    pub(super) fn new() -> Self {
        Self {
            gate: Default::default(),
            draining: AtomicBool::new(false),
            pending_file_aborts: Mutex::new(Vec::new()),
            has_pending_file_aborts: AtomicBool::new(false),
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

    pub(super) fn seed_stats(&self, prior: DirectUnpackStats) {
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

    pub(super) fn on_enqueue_volume(&self, byte_len: u64) {
        let qv = self.queued_vols.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak_queued_vols.fetch_max(qv, Ordering::AcqRel);
        let qb = self.queued_bytes.fetch_add(byte_len, Ordering::AcqRel) + byte_len;
        self.peak_queued_bytes.fetch_max(qb, Ordering::AcqRel);
    }

    pub(super) fn on_dequeue_volume(&self, byte_len: u64) {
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

    pub(super) fn record_active_unpack(&self, elapsed: Duration) {
        if !elapsed.is_zero() {
            let us = u64::try_from(elapsed.as_micros())
                .unwrap_or(u64::MAX)
                .max(1);
            self.active_unpack_us.fetch_add(us, Ordering::AcqRel);
        }
    }

    pub(super) fn snapshot_stats(&self) -> DirectUnpackStats {
        DirectUnpackStats {
            active_unpack_us: self.active_unpack_us.load(Ordering::Acquire),
            queued_peak_vols: self.peak_queued_vols.load(Ordering::Acquire),
            queued_peak_bytes: self.peak_queued_bytes.load(Ordering::Acquire),
            unpacked_bytes: self.unpacked_bytes.load(Ordering::Acquire),
        }
    }
}

pub(super) struct PausedWorkerExit {
    pub(super) unpacker: Option<DirectUnpacker>,
    pub(super) tracker: DirectUnpackTracker,
    pub(super) worker_next_du_order: usize,
    pub(super) unconsumed_items: Vec<(usize, String, Option<PathBuf>, u64)>,
    pub(super) stats: DirectUnpackStats,
}

pub(super) enum WorkerExit {
    Finished(Box<DirectUnpackFinalState>),
    Paused(Box<PausedWorkerExit>),
}

pub(super) struct BarrierExitGuard {
    pub(super) barrier: Arc<DirectUnpackWorkerBarrier>,
}

impl Drop for BarrierExitGuard {
    fn drop(&mut self) {
        self.barrier.signal_done();
    }
}

pub(super) struct ActiveWorker {
    pub(super) cmd_tx: Option<std_mpsc::Sender<WorkerCommand>>,
    pub(super) shared: Arc<WorkerShared>,
    pub(super) done_rx: Option<oneshot::Receiver<WorkerExit>>,
    pub(super) progress: Arc<AtomicUsize>,
    pub(super) cursor: Arc<nzbrush_nntp::pool::OrderedConsumer>,
    pub(super) _barrier: Arc<DirectUnpackWorkerBarrier>,
}

fn apply_pending_aborts(
    shared: &WorkerShared,
    nzo_id: &str,
    du_opt: &mut Option<DirectUnpacker>,
    du_tracker: &mut DirectUnpackTracker,
) {
    if !shared.has_pending_file_aborts.swap(false, Ordering::AcqRel) {
        return;
    }
    let pending: Vec<(String, String)> = {
        let mut guard = shared.pending_file_aborts.lock();
        std::mem::take(&mut *guard)
    };
    for (reason, trigger_filename) in pending {
        if let Some(ref mut du) = du_opt {
            du.abort_for_file(&reason, &trigger_filename);
        }
        du_tracker.observe(nzo_id, du_opt, &trigger_filename);
    }
}

pub(super) fn run_direct_unpack_worker(
    nzo_id: String,
    du: DirectUnpacker,
    mut du_tracker: DirectUnpackTracker,
    mut worker_next_du_order: usize,
    cmd_rx: std_mpsc::Receiver<WorkerCommand>,
    shared: Arc<WorkerShared>,
    done_tx: oneshot::Sender<WorkerExit>,
) {
    let mut du_opt = Some(du);
    let mut unconsumed_items: Vec<(usize, String, Option<PathBuf>, u64)> = Vec::new();

    loop {
        apply_pending_aborts(&shared, &nzo_id, &mut du_opt, &mut du_tracker);
        if shared.stop_immediately.load(Ordering::Acquire) {
            break;
        }
        let cmd = match cmd_rx.recv() {
            Ok(cmd) => cmd,
            Err(_) => break,
        };
        apply_pending_aborts(&shared, &nzo_id, &mut du_opt, &mut du_tracker);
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
                    hook(&nzo_id, order_idx, &shared.stop_immediately);
                }
                apply_pending_aborts(&shared, &nzo_id, &mut du_opt, &mut du_tracker);
                let ready = path.as_ref().zip(du_opt.as_ref()).is_some_and(|(p, du)| {
                    !du.is_globally_aborted()
                        && du.can_accept_volume(p)
                        && matches!(
                            nzbrush_core::archive::detect_archive_format(p),
                            Some(
                                nzbrush_core::archive::ArchiveFormat::Rar4
                                    | nzbrush_core::archive::ArchiveFormat::Rar5
                            )
                        )
                });
                let _turn = if ready {
                    shared.gate.get().and_then(|g| {
                        // File order also includes non-RAR items. Use actual
                        // consumed volumes only when a single set is known.
                        let near_end = du_opt.as_ref().is_some_and(|du| {
                            matches!(
                                du_tracker
                                    .total_vols
                                    .checked_sub(du.consumed_volume_count()),
                                Some(1..=3)
                            )
                        });
                        g.enter_direct(
                            &shared.stop_immediately,
                            &shared.draining,
                            &shared.queued_vols,
                            near_end,
                        )
                    })
                } else {
                    None
                };
                // A file can be poisoned while queued behind another job.
                apply_pending_aborts(&shared, &nzo_id, &mut du_opt, &mut du_tracker);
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
                    if ready && !du.is_globally_aborted() && du.can_accept_volume(&fpath) {
                        let unpack_started = Instant::now();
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
                    hook(&nzo_id, order_idx, &shared.stop_immediately);
                }
            }
        }
    }

    apply_pending_aborts(&shared, &nzo_id, &mut du_opt, &mut du_tracker);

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
                if du.is_globally_aborted() {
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
            let mut abort_reason = du_opt
                .as_ref()
                .and_then(|du| du.abort_reason().map(str::to_string));
            let finish_started = Instant::now();
            let report = du_opt
                .take()
                .and_then(|du| du.finish_preserving_set_slots());
            let was_aborted = report.is_none() && (abort_reason.is_some() || was_started);
            if report.is_some() {
                abort_reason = None;
            }
            if was_started && report.is_some() {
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
    use super::super::tests::{make_named_rar_volumes, make_rar_volumes};
    use super::super::DirectUnpackSession;
    use super::*;
    use std::sync::{Barrier, Condvar, Mutex as StdMutex};

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_scoped_abort_poisons_only_target_set_while_sibling_set_commits() {
        let tmp = tempfile::tempdir().unwrap();
        let vols_dir = tmp.path().join("vols");
        let (_exp_a, set_a) =
            make_named_rar_volumes(&vols_dir, "S01E01", "ep1.bin", 3, 180 * 1024, 11);
        let (exp_b, set_b) =
            make_named_rar_volumes(&vols_dir, "S01E02", "ep2.bin", 2, 160 * 1024, 29);
        let unpack_dir = tmp.path().join("_UNPACK_nzo_multiset_abort");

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
        let mut session = DirectUnpackSession::new_with_shared(
            "nzo_multiset_abort",
            Some(du),
            DirectUnpackTracker::new(true, 5),
            0,
            BTreeMap::new(),
            Arc::clone(&shared),
            None,
        );

        // Enqueue S01E01.part1 (idx 0) and S01E01.part2 (idx 1) while worker pauses after idx 0.
        session.record_completed_volume(0, &set_a[0].0, Some(set_a[0].1.clone()));
        session.record_completed_volume(1, &set_a[1].0, Some(set_a[1].1.clone()));
        tokio::task::spawn_blocking(move || {
            after_vol0_entered.wait();
        })
        .await
        .unwrap();

        // S01E01.part3 fails assembly -> file-scoped abort for S01E01 ONLY!
        session.abort(
            "Incomplete/corrupt volume requires PAR2 repair",
            &set_a[2].0,
        );
        session.record_completed_volume(2, &set_a[2].0, None);
        // Sibling set S01E02.part1..2 completes cleanly!
        session.record_completed_volume(3, &set_b[0].0, Some(set_b[0].1.clone()));
        session.record_completed_volume(4, &set_b[1].0, Some(set_b[1].1.clone()));

        {
            let (lock, cvar) = &*abort_signaled;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

        let local_unpack_ids = Mutex::new(HashSet::new());
        let final_state = session
            .finish_and_commit(&local_unpack_ids, "nzo_multiset_abort")
            .await;

        // Queued S01E01.part2 (order 1) MUST be skipped, while S01E02 (orders 3 & 4) MUST unpack!
        assert_eq!(*shared.test_fed_orders.lock(), vec![0, 3, 4]);
        assert!(final_state.was_started);
        assert!(!final_state.was_aborted);
        assert!(!unpack_dir.join("ep1.bin").exists());
        let report = final_state
            .report
            .expect("sibling set S01E02 must commit DirectUnpack report");
        assert_eq!(report.extracted_files.len(), 1);
        assert_eq!(std::fs::read(&report.extracted_files[0]).unwrap(), exp_b);

        let meta = report
            .direct_unpack_multiset
            .as_ref()
            .expect("multi-set metadata must be attached to ExtractReport");
        assert_eq!(meta.completed_sets.len(), 1);
        assert!(meta.had_partial_set_abort);
        assert_eq!(meta.aborted_sets_count, 1);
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

        drop(session1);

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

        assert!(
            !nzbrush_test_support::until(Duration::from_millis(50), || barrier_completed
                .load(Ordering::Acquire))
            .await
        );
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
            let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
            while progress.load(Ordering::Relaxed) < 1 {
                assert!(!deadline.expired());
                deadline.retry().await;
            }
            let (paused_du, _, _, _) = session.pause_and_into_parts().await;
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
            let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(5));
            while progress.load(Ordering::Relaxed) < 1 {
                assert!(!deadline.expired());
                deadline.retry().await;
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
