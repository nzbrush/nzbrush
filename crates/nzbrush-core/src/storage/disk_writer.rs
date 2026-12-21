use super::fadvise::advise_sequential;
use super::pool::release_article_bufs;
use super::prealloc::{set_len_and_trim_prealloc, try_preallocate_file};
use super::{
    map_disk_err, write_all_vectored, DecodeMemoryPermit, StorageFault, StorageFaultProbe,
    StorageMetrics, VerifiedSegmentRecord,
};
use crate::error::{NzbError, Result};
use parking_lot::{Condvar, Mutex};
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

static ACTIVE_PATH_DELAY_HOOKS: AtomicUsize = AtomicUsize::new(0);
static PATH_WRITE_DELAYS: Mutex<Vec<(u64, PathBuf, Duration)>> = Mutex::new(Vec::new());
static NEXT_PATH_DELAY_ID: AtomicU64 = AtomicU64::new(1);

/// RAII guard for per-path write latency injection in deterministic slow-disk tests.
/// Scoped to a directory prefix so parallel test cases never interfere with one another.
pub struct PathWriteDelayGuard {
    id: u64,
}

impl Drop for PathWriteDelayGuard {
    fn drop(&mut self) {
        let mut hooks = PATH_WRITE_DELAYS.lock();
        let before = hooks.len();
        hooks.retain(|(id, _, _)| *id != self.id);
        let removed = before.saturating_sub(hooks.len());
        if removed > 0 {
            ACTIVE_PATH_DELAY_HOOKS.fetch_sub(removed, Ordering::Release);
        }
    }
}

/// Register an artificial per-batch write delay for files under `path_prefix`.
pub fn register_path_write_delay(path_prefix: PathBuf, delay: Duration) -> PathWriteDelayGuard {
    let id = NEXT_PATH_DELAY_ID.fetch_add(1, Ordering::Relaxed);
    let mut hooks = PATH_WRITE_DELAYS.lock();
    hooks.push((id, path_prefix, delay));
    ACTIVE_PATH_DELAY_HOOKS.fetch_add(1, Ordering::Release);
    PathWriteDelayGuard { id }
}

/// Compute lowercase hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}

#[inline]
fn lookup_path_write_delay(path: &Path) -> Option<Duration> {
    if ACTIVE_PATH_DELAY_HOOKS.load(Ordering::Acquire) == 0 {
        return None;
    }
    let hooks = PATH_WRITE_DELAYS.lock();
    hooks
        .iter()
        .rev()
        .find(|(_, prefix, _)| path.starts_with(prefix))
        .map(|(_, _, d)| *d)
}

/// Contiguous byte run `[start, end)` composed of one or more adjacent decoded segments.
#[derive(Debug)]
pub struct DiskWriteRun {
    pub start: u64,
    pub end: u64,
    pub segs: Vec<(u64, Vec<u8>)>,
    pub permits: Vec<DecodeMemoryPermit>,
}

/// Self-releasing batch of decoded segment buffers extracted from [`super::FileAssembler`].
///
/// Any buffers still present when [`DiskWriteBatch`] is dropped (e.g., on cancellation or mid-batch
/// write failure) are automatically returned to `ARTICLE_BUF_POOL` and deducted from
/// [`StorageMetrics::current_cache_bytes`].
pub struct DiskWriteBatch {
    /// Schedule this batch with nearby writes to the same file on rotational media.
    pub rotational: bool,
    enqueued_at: Option<Instant>,
    pub file_index: usize,
    pub filename: String,
    pub path: PathBuf,
    pub prealloc_target: Option<u64>,
    pub runs: Vec<DiskWriteRun>,
    pub verified_segs: Vec<VerifiedSegmentRecord>,
    pub total_bytes: usize,
    pub(super) unaccounted_cache_bytes: usize,
    pub(super) metrics: Arc<StorageMetrics>,
}

impl DiskWriteBatch {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        file_index: usize,
        filename: String,
        path: PathBuf,
        prealloc_target: Option<u64>,
        runs: Vec<DiskWriteRun>,
        verified_segs: Vec<VerifiedSegmentRecord>,
        total_bytes: usize,
        metrics: Arc<StorageMetrics>,
    ) -> Self {
        Self {
            file_index,
            filename,
            path,
            prealloc_target,
            runs,
            verified_segs,
            total_bytes,
            rotational: false,
            enqueued_at: None,
            unaccounted_cache_bytes: total_bytes,
            metrics,
        }
    }
}

impl Drop for DiskWriteBatch {
    fn drop(&mut self) {
        let mut permits = Vec::new();
        release_article_bufs(self.runs.drain(..).flat_map(|mut run| {
            permits.append(&mut run.permits);
            run.segs.into_iter().map(|(_, buf)| buf)
        }));
        if self.unaccounted_cache_bytes > 0 {
            self.metrics.record_cache_sub(self.unaccounted_cache_bytes);
            self.unaccounted_cache_bytes = 0;
        }
        drop(permits);
    }
}

#[derive(Debug)]
pub struct DiskFinalizeResult {
    pub disk_crc32: Option<u32>,
    pub elapsed: Duration,
    pub did_write_op: bool,
}

#[derive(Debug)]
pub enum DiskOpOutcome {
    Flushed {
        file_len: Option<u64>,
        elapsed: Duration,
    },
    Truncated(Result<()>),
    SetLenAndClosed(Result<()>),
    Finalized(Result<DiskFinalizeResult>),
    Closed,
}

#[derive(Debug)]
pub enum DiskWriteEvent {
    BatchFlushed {
        file_index: usize,
        queued_bytes: usize,
        written_runs: Vec<(u64, u64)>,
        verified_segs: Vec<VerifiedSegmentRecord>,
        write_ops: u64,
        elapsed: Duration,
    },
    BatchError {
        file_index: usize,
        filename: String,
        queued_bytes: usize,
        err: NzbError,
    },
    OpCompleted {
        op_id: u64,
        file_index: usize,
        outcome: DiskOpOutcome,
    },
}

pub enum DiskWriteCommand {
    WriteBatch(DiskWriteBatch),
    /// Wait for preceding writes and this file's CRC only.
    FlushFile {
        op_id: u64,
        file_index: usize,
        close_handle: bool,
    },
    /// Global CRC drain, including unrelated files.
    FlushBarrier {
        op_id: u64,
        file_index: usize,
        close_handle: bool,
    },
    TruncateFile {
        op_id: u64,
        file_index: usize,
        path: PathBuf,
        authoritative_len: u64,
        prealloc_target: Option<u64>,
    },
    SetFileLenAndClose {
        op_id: u64,
        file_index: usize,
        path: PathBuf,
        target_len: u64,
        only_if_shorter: bool,
    },
    FinalizeFile {
        op_id: u64,
        file_index: usize,
        filename: String,
        path: PathBuf,
        total_size: u64,
        prealloc_target: Option<u64>,
        need_disk_crc32: bool,
    },
    CloseFile {
        op_id: Option<u64>,
        file_index: usize,
    },
    CloseAllAndShutdown,
}

struct OpenDiskFile {
    file: File,
    preallocated_size: u64,
    cursor: Option<u64>,
}

/// Dedicated OS-thread worker owning open target file handles and executing all physical disk
/// writes, preallocations, truncations, and finalizations off the async NNTP download coordinator.
pub struct DiskWriter {
    timing: Arc<Mutex<WriterTimings>>,
    cmd_tx: Option<mpsc::Sender<DiskWriteCommand>>,
    abort_flag: Arc<AtomicBool>,
    write_delay_ms: Arc<AtomicU64>,
    #[cfg(test)]
    crc_delay_ms: Arc<AtomicU64>,
    open_handle_count: Arc<AtomicUsize>,
    join_handle: Option<JoinHandle<()>>,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct WriterTimings {
    pub prealloc_attempts: u64,
    pub prealloc_successes: u64,
    pub prealloc_sum_us: u64,
    pub prealloc_max_us: u64,
    pub prealloc_p95_us: u64,
    pub batch_queue_sum_us: u64,
    pub batch_queue_max_us: u64,
    pub batch_queue_p95_us: u64,
}
impl DiskWriter {
    pub fn timings(&self) -> WriterTimings {
        *self.timing.lock()
    }
    pub fn spawn_with_sink<F>(
        metrics: Arc<StorageMetrics>,
        fault_probe: Option<StorageFaultProbe>,
        event_sink: F,
    ) -> Result<Self>
    where
        F: Fn(DiskWriteEvent) + Send + 'static,
    {
        Self::spawn_for_job("", metrics, fault_probe, event_sink)
    }

    pub fn spawn_for_job<F>(
        nzo_id: &str,
        metrics: Arc<StorageMetrics>,
        fault_probe: Option<StorageFaultProbe>,
        event_sink: F,
    ) -> Result<Self>
    where
        F: Fn(DiskWriteEvent) + Send + 'static,
    {
        let job = nzo_id.to_owned();
        let timing = Arc::new(Mutex::new(WriterTimings::default()));
        let worker_timing = Arc::clone(&timing);
        let (cmd_tx, cmd_rx) = mpsc::channel::<DiskWriteCommand>();
        let abort_flag = Arc::new(AtomicBool::new(false));
        let write_delay_ms = Arc::new(AtomicU64::new(0));
        let crc_delay_ms = Arc::new(AtomicU64::new(0));
        let open_handle_count = Arc::new(AtomicUsize::new(0));

        let abort_worker = Arc::clone(&abort_flag);
        let delay_worker = Arc::clone(&write_delay_ms);
        let crc_delay_worker = Arc::clone(&crc_delay_ms);
        let open_count_worker = Arc::clone(&open_handle_count);

        let join_handle = std::thread::Builder::new()
            .name("nzbrush-disk-writer".into())
            .spawn(move || {
                run_disk_writer_loop(
                    &job,
                    worker_timing,
                    cmd_rx,
                    metrics,
                    fault_probe,
                    abort_worker,
                    delay_worker,
                    crc_delay_worker,
                    open_count_worker,
                    event_sink,
                );
            })
            .map_err(|e| NzbError::Storage(format!("Failed spawning disk writer thread: {e}")))?;

        Ok(Self {
            timing,
            cmd_tx: Some(cmd_tx),
            abort_flag,
            write_delay_ms,
            #[cfg(test)]
            crc_delay_ms,
            open_handle_count,
            join_handle: Some(join_handle),
        })
    }

    pub fn spawn_channel(
        metrics: Arc<StorageMetrics>,
        fault_probe: Option<StorageFaultProbe>,
    ) -> Result<(Self, mpsc::Receiver<DiskWriteEvent>)> {
        let (ev_tx, ev_rx) = mpsc::channel();
        let writer = Self::spawn_with_sink(metrics, fault_probe, move |ev| {
            let _ = ev_tx.send(ev);
        })?;
        Ok((writer, ev_rx))
    }

    pub fn set_write_delay_ms(&self, delay_ms: u64) {
        self.write_delay_ms.store(delay_ms, Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn set_crc_delay_ms(&self, delay_ms: u64) {
        self.crc_delay_ms.store(delay_ms, Ordering::Release);
    }

    /// Live count of file descriptors currently held open by the worker thread.
    pub fn open_handle_count(&self) -> usize {
        self.open_handle_count.load(Ordering::Acquire)
    }

    pub fn send(&self, mut cmd: DiskWriteCommand) -> Result<()> {
        let Some(ref tx) = self.cmd_tx else {
            return Err(NzbError::Storage(
                "Disk writer channel already closed".into(),
            ));
        };
        if let DiskWriteCommand::WriteBatch(b) = &mut cmd {
            b.enqueued_at = Some(Instant::now());
        }
        tx.send(cmd)
            .map_err(|_| NzbError::Storage("Disk writer worker exited unexpectedly".into()))
    }

    pub fn request_abort(&self) {
        self.abort_flag.store(true, Ordering::Release);
    }

    /// Initiate graceful drain of all previously queued commands followed by handle teardown,
    /// returning the worker thread `JoinHandle` so async callers can join inside `spawn_blocking`.
    pub fn begin_graceful_shutdown(&mut self) -> Option<JoinHandle<()>> {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(DiskWriteCommand::CloseAllAndShutdown);
        }
        self.join_handle.take()
    }

    /// Immediately flag abort (skipping unstarted queued batches and releasing pooled buffers),
    /// drop the command sender, and return the worker `JoinHandle` to await handle closure.
    pub fn begin_abort_shutdown(&mut self) -> Option<JoinHandle<()>> {
        self.abort_flag.store(true, Ordering::Release);
        self.cmd_tx.take();
        self.join_handle.take()
    }

    pub fn shutdown_and_join_blocking(&mut self) {
        if let Some(jh) = self.begin_graceful_shutdown() {
            let _ = jh.join();
        }
    }

    pub fn abort_and_join_blocking(&mut self) {
        if let Some(jh) = self.begin_abort_shutdown() {
            let _ = jh.join();
        }
    }
}

impl Drop for DiskWriter {
    fn drop(&mut self) {
        if self.join_handle.is_some() {
            self.abort_and_join_blocking();
        }
    }
}

fn sleep_interruptible(total: Duration, abort_flag: &AtomicBool) -> bool {
    let deadline = Instant::now() + total;
    loop {
        if abort_flag.load(Ordering::Acquire) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let step = (deadline - now).min(Duration::from_millis(5));
        std::thread::sleep(step);
    }
}

#[derive(Default)]
struct Reservations {
    elapsed: Duration,
    latency: super::DiskWriteHistogram,
    reserved: u64,
}
impl Reservations {
    fn attempt(&mut self, file: &File, target: u64) {
        let start = Instant::now();
        self.reserved += u64::from(try_preallocate_file(file, target));
        let elapsed = start.elapsed();
        self.elapsed += elapsed;
        self.latency.record(elapsed);
    }
}

fn ensure_open_disk_file<'a>(
    reservations: &mut Reservations,
    open_files: &'a mut HashMap<usize, OpenDiskFile>,
    open_handle_count: &AtomicUsize,
    file_index: usize,
    path: &Path,
    prealloc_target: Option<u64>,
) -> Result<&'a mut OpenDiskFile> {
    let cur_len = open_files.len();
    let entry = match open_files.entry(file_index) {
        std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
        std::collections::hash_map::Entry::Vacant(v) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(map_disk_err)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)
                .map_err(map_disk_err)?;
            open_handle_count.store(cur_len + 1, Ordering::Release);
            v.insert(OpenDiskFile {
                file,
                preallocated_size: 0,
                cursor: None,
            })
        }
    };
    if let Some(target) = prealloc_target {
        if target > entry.preallocated_size {
            reservations.attempt(&entry.file, target);
            entry.preallocated_size = target;
        }
    }
    Ok(entry)
}

fn close_disk_file(
    open_files: &mut HashMap<usize, OpenDiskFile>,
    open_handle_count: &AtomicUsize,
    file_index: usize,
) -> Option<OpenDiskFile> {
    let removed = open_files.remove(&file_index);
    if removed.is_some() {
        open_handle_count.store(open_files.len(), Ordering::Release);
    }
    removed
}

const MAX_CRC_WORKERS: usize = 2;

#[inline]
fn emit_disk_event<F>(sink: &Mutex<F>, ev: DiskWriteEvent)
where
    F: Fn(DiskWriteEvent),
{
    (sink.lock())(ev);
}

fn compute_file_crc32_interruptible(
    path: &Path,
    metrics: &StorageMetrics,
    abort_flag: &AtomicBool,
) -> Result<u32> {
    if abort_flag.load(Ordering::Acquire) {
        return Err(NzbError::Cancelled);
    }
    let mut file = File::open(path)?;
    let _ = advise_sequential(&file);
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if abort_flag.load(Ordering::Relaxed) {
            return Err(NzbError::Cancelled);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        metrics.record_read(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

struct CrcJob {
    op_id: u64,
    file_index: usize,
    path: PathBuf,
    started: Instant,
    did_write_op: bool,
}

#[derive(Default)]
struct CrcSharedState {
    queue: VecDeque<CrcJob>,
    in_flight_by_file: HashMap<usize, usize>,
    total_pending: usize,
    shutting_down: bool,
}

struct CrcShared<F> {
    state: Mutex<CrcSharedState>,
    work_cv: Condvar,
    done_cv: Condvar,
    pending_atomic: AtomicUsize,
    metrics: Arc<StorageMetrics>,
    abort_flag: Arc<AtomicBool>,
    crc_delay_ms: Arc<AtomicU64>,
    event_sink: Arc<Mutex<F>>,
}

struct CrcOffloadPool<F> {
    shared: Arc<CrcShared<F>>,
    workers: Vec<JoinHandle<()>>,
}

impl<F> CrcOffloadPool<F>
where
    F: Fn(DiskWriteEvent) + Send + 'static,
{
    fn new(
        metrics: Arc<StorageMetrics>,
        abort_flag: Arc<AtomicBool>,
        crc_delay_ms: Arc<AtomicU64>,
        event_sink: Arc<Mutex<F>>,
    ) -> Self {
        Self {
            shared: Arc::new(CrcShared {
                state: Mutex::new(CrcSharedState::default()),
                work_cv: Condvar::new(),
                done_cv: Condvar::new(),
                pending_atomic: AtomicUsize::new(0),
                metrics,
                abort_flag,
                crc_delay_ms,
                event_sink,
            }),
            workers: Vec::new(),
        }
    }

    fn submit_or_run_inline(&mut self, job: CrcJob) {
        let cur_pending = self.shared.pending_atomic.load(Ordering::Acquire);
        if self.workers.len() < MAX_CRC_WORKERS && cur_pending >= self.workers.len() {
            let shared_worker = Arc::clone(&self.shared);
            let idx = self.workers.len();
            match std::thread::Builder::new()
                .name(format!("nzbrush-disk-crc-{idx}"))
                .spawn(move || run_crc_worker(shared_worker))
            {
                Ok(jh) => self.workers.push(jh),
                Err(_) if self.workers.is_empty() => {
                    let res = execute_crc_job(
                        &job,
                        &self.shared.metrics,
                        &self.shared.abort_flag,
                        &self.shared.crc_delay_ms,
                    );
                    emit_disk_event(
                        &self.shared.event_sink,
                        DiskWriteEvent::OpCompleted {
                            op_id: job.op_id,
                            file_index: job.file_index,
                            outcome: DiskOpOutcome::Finalized(res),
                        },
                    );
                    return;
                }
                Err(_) => {}
            }
        }

        self.shared.pending_atomic.fetch_add(1, Ordering::AcqRel);
        {
            let mut st = self.shared.state.lock();
            st.total_pending += 1;
            *st.in_flight_by_file.entry(job.file_index).or_insert(0) += 1;
            st.queue.push_back(job);
        }
        self.shared.work_cv.notify_one();
    }

    #[inline]
    fn wait_file(&self, file_index: usize) {
        if self.shared.pending_atomic.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut st = self.shared.state.lock();
        while st.in_flight_by_file.get(&file_index).copied().unwrap_or(0) > 0 {
            self.shared.done_cv.wait(&mut st);
        }
    }

    #[inline]
    fn wait_all(&self) {
        if self.shared.pending_atomic.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut st = self.shared.state.lock();
        while st.total_pending > 0 {
            self.shared.done_cv.wait(&mut st);
        }
    }

    fn shutdown_and_join(&mut self) {
        if self.workers.is_empty() {
            return;
        }
        {
            let mut st = self.shared.state.lock();
            st.shutting_down = true;
        }
        self.shared.work_cv.notify_all();
        for jh in self.workers.drain(..) {
            let _ = jh.join();
        }
    }
}

fn run_crc_worker<F>(shared: Arc<CrcShared<F>>)
where
    F: Fn(DiskWriteEvent) + Send + 'static,
{
    loop {
        let job = {
            let mut st = shared.state.lock();
            loop {
                if let Some(job) = st.queue.pop_front() {
                    break Some(job);
                }
                if st.shutting_down {
                    break None;
                }
                shared.work_cv.wait(&mut st);
            }
        };
        let Some(job) = job else {
            break;
        };

        let res = execute_crc_job(
            &job,
            &shared.metrics,
            &shared.abort_flag,
            &shared.crc_delay_ms,
        );

        emit_disk_event(
            &shared.event_sink,
            DiskWriteEvent::OpCompleted {
                op_id: job.op_id,
                file_index: job.file_index,
                outcome: DiskOpOutcome::Finalized(res),
            },
        );

        let mut st = shared.state.lock();
        if let Some(cnt) = st.in_flight_by_file.get_mut(&job.file_index) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                st.in_flight_by_file.remove(&job.file_index);
            }
        }
        st.total_pending = st.total_pending.saturating_sub(1);
        shared.pending_atomic.fetch_sub(1, Ordering::Release);
        shared.done_cv.notify_all();
    }
}

fn execute_crc_job(
    job: &CrcJob,
    metrics: &StorageMetrics,
    abort_flag: &AtomicBool,
    crc_delay_ms: &AtomicU64,
) -> Result<DiskFinalizeResult> {
    if abort_flag.load(Ordering::Acquire) {
        return Err(NzbError::Cancelled);
    }
    let delay_ms = crc_delay_ms.load(Ordering::Acquire);
    if delay_ms > 0 && !sleep_interruptible(Duration::from_millis(delay_ms), abort_flag) {
        return Err(NzbError::Cancelled);
    }
    let crc = compute_file_crc32_interruptible(&job.path, metrics, abort_flag)?;
    Ok(DiskFinalizeResult {
        disk_crc32: Some(crc),
        elapsed: job.started.elapsed(),
        did_write_op: job.did_write_op,
    })
}

// A metadata-only fence for a different file still runs in FIFO order.
// Only carry a scheduling hint to the *next* closed window, never a command.
fn affinity_after_fence(previous: Option<usize>, cmd: &DiskWriteCommand) -> Option<usize> {
    match cmd {
        DiskWriteCommand::FlushFile { file_index, .. }
        | DiskWriteCommand::FlushBarrier { file_index, .. }
        | DiskWriteCommand::CloseFile { file_index, .. } => {
            previous.filter(|last| last != file_index)
        }
        _ => None,
    }
}

#[test]
fn unrelated_barriers_keep_only_the_previous_hdd_hint() {
    let barrier = DiskWriteCommand::FlushBarrier {
        op_id: 1,
        file_index: 2,
        close_handle: true,
    };
    let close = DiskWriteCommand::CloseFile {
        op_id: None,
        file_index: 2,
    };
    for cmd in [barrier, close] {
        assert_eq!(affinity_after_fence(Some(1), &cmd), Some(1));
        assert_eq!(affinity_after_fence(Some(2), &cmd), None);
        assert_eq!(affinity_after_fence(None, &cmd), None);
    }
    assert_eq!(
        affinity_after_fence(Some(1), &DiskWriteCommand::CloseAllAndShutdown),
        None
    );
}

// Never wait for lookahead. Only reorder a closed window of independent files.
// Each file keeps FIFO order. Any non-write command fences both sides.
fn next_command(
    rx: &mpsc::Receiver<DiskWriteCommand>,
    ready: &mut VecDeque<DiskWriteCommand>,
    preferred: Option<usize>,
) -> Option<DiskWriteCommand> {
    if let Some(cmd) = ready.pop_front() {
        return Some(cmd);
    }
    let first = rx.recv().ok()?;
    let DiskWriteCommand::WriteBatch(ref b) = first else {
        return Some(first);
    };
    if !b.rotational {
        return Some(first);
    }
    let mut bytes = b.total_bytes;
    let mut keys = [0usize; 16];
    keys[0] = b.file_index;
    let mut count = 1;
    while count < keys.len() && bytes < 32 * 1024 * 1024 {
        let Ok(next) = rx.try_recv() else { break };
        let DiskWriteCommand::WriteBatch(ref b) = next else {
            ready.push_back(next);
            break;
        };
        if !b.rotational {
            ready.push_back(next);
            break;
        }
        bytes = bytes.saturating_add(b.total_bytes);
        let i = keys[..count]
            .iter()
            .rposition(|k| *k == b.file_index)
            .map_or(count, |p| p + 1);
        keys.copy_within(i..count, i + 1);
        keys[i] = b.file_index;
        ready.insert(i - 1, next);
        count += 1;
    }
    // Continue the last file across windows, but never pull in another batch
    // or rotate a fence. Consume this entire closed window before refilling.
    if let Some(previous) = preferred {
        if let Some(i) = keys[..count]
            .iter()
            .position(|&k| k == previous && keys[0] != previous)
        {
            let len = keys[i..count]
                .iter()
                .take_while(|&&k| k == previous)
                .count();
            ready.push_front(first);
            ready.make_contiguous()[..i + len].rotate_right(len);
            return ready.pop_front();
        }
    }
    Some(first)
}

#[cfg(test)]
#[test]
fn hdd_groups_files_without_crossing_a_barrier() {
    for fence in [
        DiskWriteCommand::FlushFile {
            op_id: 0,
            file_index: 2,
            close_handle: false,
        },
        DiskWriteCommand::FlushBarrier {
            op_id: 0,
            file_index: 2,
            close_handle: false,
        },
    ] {
        let mut fence = Some(fence);
        let (tx, rx) = mpsc::channel();
        let mut ready = VecDeque::new();
        for (idx, k) in [1, 2, 1, 3, 2, 0, 2, 1].into_iter().enumerate() {
            tx.send(if k == 0 {
                fence.take().unwrap()
            } else {
                let mut batch = DiskWriteBatch::new(
                    k,
                    idx.to_string(),
                    PathBuf::new(),
                    None,
                    vec![],
                    vec![],
                    0,
                    Arc::default(),
                );
                batch.rotational = true;
                DiskWriteCommand::WriteBatch(batch)
            })
            .unwrap();
        }
        drop(tx);
        let mut got = Vec::new();
        while let Some(cmd) = next_command(&rx, &mut ready, None) {
            got.push(match cmd {
                DiskWriteCommand::WriteBatch(b) => b.filename.parse::<usize>().unwrap(),
                _ => 99,
            });
        }
        assert_eq!(got, [0, 2, 1, 4, 3, 99, 6, 7]);
    }
}

#[test]
fn hdd_window_affinity_reduces_switches_without_reordering_file_batches() {
    fn replay(affinity: bool, batch_bytes: usize) -> usize {
        let (tx, rx) = mpsc::channel();
        for i in 0..64 {
            let mut batch = DiskWriteBatch::new(
                i % 4,
                i.to_string(),
                PathBuf::new(),
                None,
                vec![],
                vec![],
                0,
                Arc::default(),
            );
            batch.rotational = true;
            batch.total_bytes = batch_bytes;
            tx.send(DiskWriteCommand::WriteBatch(batch)).unwrap();
        }
        drop(tx);
        let mut ready = VecDeque::new();
        let mut previous = None;
        let mut switches = 0;
        let mut next = [0, 1, 2, 3];
        while let Some(DiskWriteCommand::WriteBatch(b)) =
            next_command(&rx, &mut ready, previous.filter(|_| affinity))
        {
            assert_eq!(b.filename, next[b.file_index].to_string());
            next[b.file_index] += 4;
            if previous
                .replace(b.file_index)
                .is_some_and(|old| old != b.file_index)
            {
                switches += 1;
            }
        }
        assert_eq!(next, [64, 65, 66, 67]);
        switches
    }
    // Four count-limited windows, then eight byte-limited windows.
    assert_eq!((replay(false, 1), replay(true, 1)), (15, 12));
    assert_eq!((replay(false, 4 << 20), replay(true, 4 << 20)), (31, 24));
}

#[allow(clippy::too_many_arguments)]
fn run_disk_writer_loop<F>(
    nzo_id: &str,
    timing: Arc<Mutex<WriterTimings>>,
    cmd_rx: mpsc::Receiver<DiskWriteCommand>,
    metrics: Arc<StorageMetrics>,
    fault_probe: Option<StorageFaultProbe>,
    abort_flag: Arc<AtomicBool>,
    write_delay_ms: Arc<AtomicU64>,
    crc_delay_ms: Arc<AtomicU64>,
    open_handle_count: Arc<AtomicUsize>,
    event_sink: F,
) where
    F: Fn(DiskWriteEvent) + Send + 'static,
{
    let event_sink = Arc::new(Mutex::new(event_sink));
    let mut crc_pool = CrcOffloadPool::new(
        Arc::clone(&metrics),
        Arc::clone(&abort_flag),
        crc_delay_ms,
        Arc::clone(&event_sink),
    );
    let mut open_files: HashMap<usize, OpenDiskFile> = HashMap::new();
    let current_fault = || -> Option<StorageFault> { fault_probe.as_ref().and_then(|p| p()) };

    let mut ready = VecDeque::new();
    let mut preferred = None;
    let mut last_file = None;
    let mut switches = 0u64;
    let mut completed_batches = 0u64;
    let mut queue_wait = Duration::ZERO;
    let mut queue_hist = super::DiskWriteHistogram::default();
    let mut reservations = Reservations::default();
    let mut service = Duration::ZERO;
    let mut write_service = Duration::ZERO;
    while let Some(cmd) = next_command(&cmd_rx, &mut ready, preferred) {
        preferred = affinity_after_fence(preferred, &cmd);
        match cmd {
            DiskWriteCommand::WriteBatch(mut batch) => {
                if abort_flag.load(Ordering::Acquire) {
                    // Dropping `batch` returns pooled buffers and updates StorageMetrics.
                    drop(batch);
                    continue;
                }

                let file_index = batch.file_index;
                let wait = batch.enqueued_at.map_or(Duration::ZERO, |t| t.elapsed());
                crc_pool.wait_file(file_index);
                let queued_bytes = batch.total_bytes;

                let local_delay = write_delay_ms.load(Ordering::Acquire);
                let delay = if local_delay > 0 {
                    Some(Duration::from_millis(local_delay))
                } else {
                    lookup_path_write_delay(&batch.path)
                };
                if let Some(d) = delay {
                    if !sleep_interruptible(d, &abort_flag) {
                        drop(batch);
                        continue;
                    }
                }

                let started = Instant::now();

                if let Some(fault) = current_fault() {
                    match fault {
                        StorageFault::FailBeforeWrite => {
                            let filename = std::mem::take(&mut batch.filename);
                            drop(batch);
                            let _ =
                                close_disk_file(&mut open_files, &open_handle_count, file_index);
                            emit_disk_event(
                                &event_sink,
                                DiskWriteEvent::BatchError {
                                    file_index,
                                    filename,
                                    queued_bytes,
                                    err: NzbError::Storage(
                                        "Injected fault: FailBeforeWrite".into(),
                                    ),
                                },
                            );
                            continue;
                        }
                        StorageFault::DiskFullTemp => {
                            let filename = std::mem::take(&mut batch.filename);
                            drop(batch);
                            let _ =
                                close_disk_file(&mut open_files, &open_handle_count, file_index);
                            emit_disk_event(
                                &event_sink,
                                DiskWriteEvent::BatchError {
                                    file_index,
                                    filename,
                                    queued_bytes,
                                    err: NzbError::DiskFull(
                                        "Injected fault: temporary download disk full".into(),
                                    ),
                                },
                            );
                            continue;
                        }
                        StorageFault::FailAfterWriteBeforeSync => {}
                    }
                }

                let reserved_before = reservations.elapsed;
                let entry = match ensure_open_disk_file(
                    &mut reservations,
                    &mut open_files,
                    &open_handle_count,
                    file_index,
                    &batch.path,
                    batch.prealloc_target,
                ) {
                    Ok(e) => e,
                    Err(err) => {
                        let filename = std::mem::take(&mut batch.filename);
                        drop(batch);
                        emit_disk_event(
                            &event_sink,
                            DiskWriteEvent::BatchError {
                                file_index,
                                filename,
                                queued_bytes,
                                err,
                            },
                        );
                        continue;
                    }
                };

                let runs = std::mem::take(&mut batch.runs);
                let mut written_runs = Vec::with_capacity(runs.len());
                let mut write_ops = 0u64;
                let mut write_err: Option<NzbError> = None;

                let mut runs_iter = runs.into_iter();
                for run in &mut runs_iter {
                    let run_start = run.start;
                    let run_end = run.end;
                    let run_bytes = (run_end - run_start) as usize;
                    if run_bytes > 0 {
                        let res = (|| -> std::io::Result<()> {
                            if entry.cursor != Some(run_start) {
                                entry.file.seek(SeekFrom::Start(run_start))?;
                            }
                            if run.segs.len() == 1 {
                                entry.file.write_all(&run.segs[0].1)?;
                            } else {
                                write_all_vectored(&mut entry.file, &run.segs)?;
                            }
                            Ok(())
                        })();
                        if let Err(e) = res {
                            entry.cursor = None;
                            write_err = Some(map_disk_err(e));
                            release_article_bufs(run.segs.into_iter().map(|(_, buf)| buf));
                            break;
                        }
                        entry.cursor = Some(run_end);
                        written_runs.push((run_start, run_end));
                        write_ops += 1;
                        metrics.record_cache_sub(run_bytes);
                        batch.unaccounted_cache_bytes =
                            batch.unaccounted_cache_bytes.saturating_sub(run_bytes);
                        metrics.record_write(run_bytes as u64);
                    }
                    // Recycle payloads before waking readers. A single batch may span
                    // many non-contiguous writes, but durability remains batch-scoped.
                    release_article_bufs(run.segs.into_iter().map(|(_, buf)| buf));
                    drop(run.permits);
                }
                for remaining in runs_iter {
                    release_article_bufs(remaining.segs.into_iter().map(|(_, buf)| buf));
                }

                if let Some(err) = write_err {
                    let filename = std::mem::take(&mut batch.filename);
                    drop(batch);
                    let _ = close_disk_file(&mut open_files, &open_handle_count, file_index);
                    emit_disk_event(
                        &event_sink,
                        DiskWriteEvent::BatchError {
                            file_index,
                            filename,
                            queued_bytes,
                            err,
                        },
                    );
                    continue;
                }

                metrics.cache_flushes.fetch_add(1, Ordering::Relaxed);

                if current_fault() == Some(StorageFault::FailAfterWriteBeforeSync) {
                    let filename = std::mem::take(&mut batch.filename);
                    drop(batch);
                    let _ = close_disk_file(&mut open_files, &open_handle_count, file_index);
                    emit_disk_event(
                        &event_sink,
                        DiskWriteEvent::BatchError {
                            file_index,
                            filename,
                            queued_bytes,
                            err: NzbError::Storage(
                                "Injected fault: FailAfterWriteBeforeSync".into(),
                            ),
                        },
                    );
                    continue;
                }

                if let Err(e) = entry.file.flush() {
                    let filename = std::mem::take(&mut batch.filename);
                    drop(batch);
                    let _ = close_disk_file(&mut open_files, &open_handle_count, file_index);
                    emit_disk_event(
                        &event_sink,
                        DiskWriteEvent::BatchError {
                            file_index,
                            filename,
                            queued_bytes,
                            err: map_disk_err(e),
                        },
                    );
                    continue;
                }

                let verified_segs = std::mem::take(&mut batch.verified_segs);
                let elapsed = started.elapsed();
                completed_batches += 1;
                queue_wait += wait;
                queue_hist.record(wait);
                let reservation_time = reservations.elapsed.saturating_sub(reserved_before);
                service += elapsed;
                let elapsed = elapsed.saturating_sub(reservation_time);
                {
                    let mut live = timing.lock();
                    live.batch_queue_sum_us = queue_wait.as_micros() as u64;
                    live.batch_queue_max_us = queue_hist.max_us();
                    live.batch_queue_p95_us = queue_hist.p95_us();
                    if live.prealloc_attempts != reservations.latency.count() {
                        live.prealloc_attempts = reservations.latency.count();
                        live.prealloc_successes = reservations.reserved;
                        live.prealloc_sum_us = reservations.elapsed.as_micros() as u64;
                        live.prealloc_max_us = reservations.latency.max_us();
                        live.prealloc_p95_us = reservations.latency.p95_us();
                    }
                }
                write_service += elapsed;
                if last_file
                    .replace(file_index)
                    .is_some_and(|last| last != file_index)
                {
                    switches += 1;
                }
                preferred = batch.rotational.then_some(file_index);
                drop(batch);

                emit_disk_event(
                    &event_sink,
                    DiskWriteEvent::BatchFlushed {
                        file_index,
                        queued_bytes,
                        written_runs,
                        verified_segs,
                        write_ops,
                        elapsed,
                    },
                );
            }

            DiskWriteCommand::FlushFile {
                op_id,
                file_index,
                close_handle,
            }
            | DiskWriteCommand::FlushBarrier {
                op_id,
                file_index,
                close_handle,
            } => {
                let started = Instant::now();
                if matches!(cmd, DiskWriteCommand::FlushFile { .. }) {
                    crc_pool.wait_file(file_index);
                } else {
                    crc_pool.wait_all();
                }
                let mut file_len = None;
                if close_handle {
                    if let Some(mut entry) =
                        close_disk_file(&mut open_files, &open_handle_count, file_index)
                    {
                        let _ = entry.file.flush();
                        file_len = entry.file.metadata().ok().map(|m| m.len());
                    }
                } else if let Some(entry) = open_files.get_mut(&file_index) {
                    let _ = entry.file.flush();
                    file_len = entry.file.metadata().ok().map(|m| m.len());
                }
                emit_disk_event(
                    &event_sink,
                    DiskWriteEvent::OpCompleted {
                        op_id,
                        file_index,
                        outcome: DiskOpOutcome::Flushed {
                            file_len,
                            elapsed: started.elapsed(),
                        },
                    },
                );
            }

            DiskWriteCommand::TruncateFile {
                op_id,
                file_index,
                path,
                authoritative_len,
                prealloc_target,
            } => {
                crc_pool.wait_file(file_index);
                if abort_flag.load(Ordering::Acquire) {
                    emit_disk_event(
                        &event_sink,
                        DiskWriteEvent::OpCompleted {
                            op_id,
                            file_index,
                            outcome: DiskOpOutcome::Truncated(Err(NzbError::Cancelled)),
                        },
                    );
                    continue;
                }
                let res = (|| -> Result<()> {
                    if open_files.contains_key(&file_index) || path.is_file() {
                        let entry = ensure_open_disk_file(
                            &mut reservations,
                            &mut open_files,
                            &open_handle_count,
                            file_index,
                            &path,
                            None,
                        )?;
                        let actual_len = entry.file.metadata().map_err(map_disk_err)?.len();
                        if actual_len > authoritative_len
                            || entry.preallocated_size > authoritative_len
                        {
                            let trim_to = actual_len.min(authoritative_len);
                            set_len_and_trim_prealloc(
                                &entry.file,
                                actual_len,
                                trim_to,
                                entry.preallocated_size,
                            )
                            .map_err(map_disk_err)?;
                            entry.file.flush().map_err(map_disk_err)?;
                            entry.preallocated_size = trim_to;
                            entry.cursor = None;
                        }
                        if let Some(target) = prealloc_target {
                            if target > entry.preallocated_size {
                                reservations.attempt(&entry.file, target);
                                entry.preallocated_size = target;
                            }
                        }
                    }
                    Ok(())
                })();
                emit_disk_event(
                    &event_sink,
                    DiskWriteEvent::OpCompleted {
                        op_id,
                        file_index,
                        outcome: DiskOpOutcome::Truncated(res),
                    },
                );
            }

            DiskWriteCommand::SetFileLenAndClose {
                op_id,
                file_index,
                path,
                target_len,
                only_if_shorter,
            } => {
                crc_pool.wait_file(file_index);
                let res = (|| -> Result<()> {
                    if let Some(mut entry) =
                        close_disk_file(&mut open_files, &open_handle_count, file_index)
                    {
                        let cur_len = entry.file.metadata().map_err(map_disk_err)?.len();
                        if !only_if_shorter || cur_len < target_len {
                            let _ = entry.file.set_len(target_len);
                        }
                        let _ = entry.file.flush();
                    } else if path.exists() {
                        if let Ok(f) = OpenOptions::new().write(true).open(&path) {
                            let should_set = if only_if_shorter {
                                f.metadata().map(|m| m.len() < target_len).unwrap_or(false)
                            } else {
                                true
                            };
                            if should_set {
                                let _ = f.set_len(target_len);
                            }
                        }
                    }
                    Ok(())
                })();
                emit_disk_event(
                    &event_sink,
                    DiskWriteEvent::OpCompleted {
                        op_id,
                        file_index,
                        outcome: DiskOpOutcome::SetLenAndClosed(res),
                    },
                );
            }

            DiskWriteCommand::FinalizeFile {
                op_id,
                file_index,
                filename: _,
                path,
                total_size,
                prealloc_target,
                need_disk_crc32,
            } => {
                crc_pool.wait_file(file_index);
                if abort_flag.load(Ordering::Acquire) {
                    let _ = close_disk_file(&mut open_files, &open_handle_count, file_index);
                    emit_disk_event(
                        &event_sink,
                        DiskWriteEvent::OpCompleted {
                            op_id,
                            file_index,
                            outcome: DiskOpOutcome::Finalized(Err(NzbError::Cancelled)),
                        },
                    );
                    continue;
                }

                let started = Instant::now();
                let prep_res = (|| -> Result<bool> {
                    if !open_files.contains_key(&file_index) && !path.is_file() {
                        if let Some(fault) = current_fault() {
                            match fault {
                                StorageFault::FailBeforeWrite => {
                                    return Err(NzbError::Storage(
                                        "Injected fault: FailBeforeWrite".into(),
                                    ));
                                }
                                StorageFault::DiskFullTemp => {
                                    return Err(NzbError::DiskFull(
                                        "Injected fault: temporary download disk full".into(),
                                    ));
                                }
                                StorageFault::FailAfterWriteBeforeSync => {}
                            }
                        }
                    }

                    let mut did_write_op = false;
                    let _ = ensure_open_disk_file(
                        &mut reservations,
                        &mut open_files,
                        &open_handle_count,
                        file_index,
                        &path,
                        prealloc_target,
                    )?;
                    let mut entry =
                        close_disk_file(&mut open_files, &open_handle_count, file_index).unwrap();
                    let actual_len = entry.file.metadata().map_err(map_disk_err)?.len();
                    let need_trim =
                        actual_len != total_size || entry.preallocated_size > total_size;
                    if need_trim {
                        set_len_and_trim_prealloc(
                            &entry.file,
                            actual_len,
                            total_size,
                            entry.preallocated_size,
                        )
                        .map_err(map_disk_err)?;
                        did_write_op = true;
                    }
                    entry.file.flush().map_err(map_disk_err)?;
                    Ok(did_write_op)
                })();

                let _ = close_disk_file(&mut open_files, &open_handle_count, file_index);

                match prep_res {
                    Err(err) => {
                        emit_disk_event(
                            &event_sink,
                            DiskWriteEvent::OpCompleted {
                                op_id,
                                file_index,
                                outcome: DiskOpOutcome::Finalized(Err(err)),
                            },
                        );
                    }
                    Ok(did_write_op) if !need_disk_crc32 => {
                        emit_disk_event(
                            &event_sink,
                            DiskWriteEvent::OpCompleted {
                                op_id,
                                file_index,
                                outcome: DiskOpOutcome::Finalized(Ok(DiskFinalizeResult {
                                    disk_crc32: None,
                                    elapsed: started.elapsed(),
                                    did_write_op,
                                })),
                            },
                        );
                    }
                    Ok(did_write_op) => {
                        crc_pool.submit_or_run_inline(CrcJob {
                            op_id,
                            file_index,
                            path,
                            started,
                            did_write_op,
                        });
                    }
                }
            }

            DiskWriteCommand::CloseFile { op_id, file_index } => {
                crc_pool.wait_file(file_index);
                if let Some(mut entry) =
                    close_disk_file(&mut open_files, &open_handle_count, file_index)
                {
                    let _ = entry.file.flush();
                }
                if let Some(op_id) = op_id {
                    emit_disk_event(
                        &event_sink,
                        DiskWriteEvent::OpCompleted {
                            op_id,
                            file_index,
                            outcome: DiskOpOutcome::Closed,
                        },
                    );
                }
            }

            DiskWriteCommand::CloseAllAndShutdown => {
                for (_, mut entry) in open_files.drain() {
                    let _ = entry.file.flush();
                }
                open_handle_count.store(0, Ordering::Release);
                crc_pool.shutdown_and_join();
                break;
            }
        }
    }

    if completed_batches > 0 || reservations.latency.count() > 0 {
        // Sum of individual successful batch waits, not wall time. Service excludes
        // time blocked behind CRC fences and synthetic slow-disk test delays.
        tracing::info!(
            component = "storage",
            nzo_id,
            completed_batches,
            file_switches = switches,
            batch_queue_sum_ms = queue_wait.as_millis() as u64,
            batch_queue_max_us = queue_hist.max_us(),
            batch_queue_p95_us = queue_hist.p95_us(),
            prealloc_max_us = reservations.latency.max_us(),
            prealloc_p95_us = reservations.latency.p95_us(),
            batch_queue_max_ms = queue_hist.max_ms(),
            batch_queue_p95_ms = queue_hist.p95_ms(),
            prealloc_attempts = reservations.latency.count(),
            prealloc_successes = reservations.reserved,
            prealloc_sum_us = reservations.elapsed.as_micros() as u64,
            prealloc_max_ms = reservations.latency.max_ms(),
            prealloc_p95_ms = reservations.latency.p95_ms(),
            batch_service_excl_prealloc_ms = write_service.as_millis() as u64,
            batch_service_sum_ms = service.as_millis() as u64,
            "Disk writer batch timings"
        );
    }
    // Channel closed or aborted: flush (unless aborted), drop every open handle, and join any
    // background CRC workers before thread exit.
    let aborted = abort_flag.load(Ordering::Acquire);
    for (_, mut entry) in open_files.drain() {
        if !aborted {
            let _ = entry.file.flush();
        }
    }
    open_handle_count.store(0, Ordering::Release);
    crc_pool.shutdown_and_join();
}

#[derive(Debug, Clone, Copy)]
pub struct StagedFinalizePlan {
    pub total_size: u64,
    pub prealloc_target: Option<u64>,
    pub in_memory_crc32: Option<u32>,
    pub need_disk_crc32: bool,
}

impl super::FileAssembler {
    fn sequential_keys_from_dispatched(&self) -> (Vec<u64>, usize) {
        let mut seq_keys = Vec::new();
        let mut seq_bytes = 0usize;
        let seq_start = self.dispatched_ranges.contiguous_prefix();
        let mut cursor = self.dispatched_ranges.advance_over_covered(seq_start);
        for (&off, seg) in &self.pending_cache {
            let blen = seg.data.len();
            if off < cursor {
                seq_keys.push(off);
                seq_bytes += blen;
                let end = off + blen as u64;
                if end > cursor {
                    cursor = self.dispatched_ranges.advance_over_covered(end);
                }
            } else if off == cursor {
                seq_keys.push(off);
                seq_bytes += blen;
                cursor = self
                    .dispatched_ranges
                    .advance_over_covered(off + blen as u64);
            } else {
                break;
            }
        }
        (seq_keys, seq_bytes)
    }

    fn pop_keys_into_batch(
        &mut self,
        file_index: usize,
        filename: &str,
        keys_to_flush: Vec<u64>,
    ) -> Option<DiskWriteBatch> {
        if keys_to_flush.is_empty() {
            return None;
        }
        let mut runs: Vec<DiskWriteRun> = Vec::new();
        let mut verified_segs = Vec::with_capacity(keys_to_flush.len());
        let mut total_bytes = 0usize;

        for off in keys_to_flush {
            if let Some(seg) = self.pending_cache.remove(&off) {
                let blen = seg.data.len();
                total_bytes += blen;
                let end = off + blen as u64;
                if end > off {
                    self.dispatched_ranges.insert(off, end);
                }
                verified_segs.push(seg.record);
                if let Some(last) = runs.last_mut() {
                    if last.end == off {
                        last.end = end;
                        last.segs.push((off, seg.data));
                        if let Some(permit) = seg.permit {
                            last.permits.push(permit);
                        }
                        continue;
                    }
                }
                let mut permits = Vec::new();
                if let Some(permit) = seg.permit {
                    permits.push(permit);
                }
                runs.push(DiskWriteRun {
                    start: off,
                    end,
                    segs: vec![(off, seg.data)],
                    permits,
                });
            }
        }

        if runs.is_empty() {
            return None;
        }
        let prealloc_target = if self.direct_write || self.dispatched_ranges.contiguous_prefix() > 0
        {
            self.preallocation_target()
        } else {
            None
        };
        self.cached_bytes = self.cached_bytes.saturating_sub(total_bytes);
        Some(DiskWriteBatch::new(
            file_index,
            filename.to_owned(),
            self.path.clone(),
            prealloc_target,
            runs,
            verified_segs,
            total_bytes,
            Arc::clone(&self.metrics),
        ))
    }

    /// Extract strictly the contiguous sequential prefix starting at the current dispatched write
    /// cursor once at least `min_seq_bytes` are available, never spilling non-contiguous ranges.
    pub fn take_sequential_flush_batch(
        &mut self,
        file_index: usize,
        filename: &str,
        min_seq_bytes: usize,
    ) -> Option<DiskWriteBatch> {
        if self.pending_cache.is_empty() {
            return None;
        }
        let (seq_keys, seq_bytes) = self.sequential_keys_from_dispatched();
        if !seq_keys.is_empty() && seq_bytes >= min_seq_bytes {
            self.pop_keys_into_batch(file_index, filename, seq_keys)
        } else {
            None
        }
    }

    /// Extract a sequential-preferred or spill-triggered [`DiskWriteBatch`] for [`DiskWriter`]
    /// without blocking on disk syscalls.
    ///
    /// - When `self.direct_write == true`: flushes contiguous prefix runs at `min_seq_bytes` and
    ///   spills out-of-order segments once non-sequential cached bytes reach `spill_bytes`.
    /// - When `self.direct_write == false`: strictly flushes contiguous prefix runs from the
    ///   current write offset (`dispatched_ranges.contiguous_prefix()`), never writing sparse
    ///   out-of-order ranges unless emergency cache pressure reaches `self.cache_limit_bytes`.
    pub fn take_flush_batch(
        &mut self,
        file_index: usize,
        filename: &str,
        min_seq_bytes: usize,
        spill_bytes: usize,
    ) -> Option<DiskWriteBatch> {
        if self.pending_cache.is_empty() {
            return None;
        }
        let (seq_keys, seq_bytes) = self.sequential_keys_from_dispatched();
        let remaining_after_seq = self.cached_bytes.saturating_sub(seq_bytes);

        if !self.direct_write {
            let emergency_limit = self.cache_limit_bytes.max(4096);
            if !seq_keys.is_empty()
                && (seq_bytes >= min_seq_bytes || self.cached_bytes >= emergency_limit)
            {
                if remaining_after_seq >= emergency_limit {
                    let all_keys: Vec<u64> = self.pending_cache.keys().copied().collect();
                    return self.pop_keys_into_batch(file_index, filename, all_keys);
                }
                return self.pop_keys_into_batch(file_index, filename, seq_keys);
            }
            if remaining_after_seq >= emergency_limit {
                let all_keys: Vec<u64> = self.pending_cache.keys().copied().collect();
                return self.pop_keys_into_batch(file_index, filename, all_keys);
            }
            return None;
        }

        let spill_limit = spill_bytes.min(self.cache_limit_bytes).max(4096);
        if remaining_after_seq >= spill_limit {
            let all_keys: Vec<u64> = self.pending_cache.keys().copied().collect();
            return self.pop_keys_into_batch(file_index, filename, all_keys);
        }
        if !seq_keys.is_empty() && (seq_bytes >= min_seq_bytes || self.cached_bytes >= spill_limit)
        {
            return self.pop_keys_into_batch(file_index, filename, seq_keys);
        }
        None
    }

    /// Extract all remaining segments in `pending_cache` into a [`DiskWriteBatch`] for [`DiskWriter`].
    pub fn take_all_flush_batch(
        &mut self,
        file_index: usize,
        filename: &str,
    ) -> Option<DiskWriteBatch> {
        if self.pending_cache.is_empty() {
            return None;
        }
        let all_keys: Vec<u64> = self.pending_cache.keys().copied().collect();
        self.pop_keys_into_batch(file_index, filename, all_keys)
    }

    /// Mark `written_runs` as durably written to disk once [`DiskWriter`] emits `BatchFlushed`.
    pub fn confirm_batch_written(&mut self, written_runs: &[(u64, u64)]) {
        for &(start, end) in written_runs {
            if end > start {
                self.written_ranges.insert(start, end);
                self.dispatched_ranges.insert(start, end);
            }
        }
        self.seq_cursor = self.written_ranges.contiguous_prefix();
    }

    /// Returns `true` if `[offset, offset + len)` is already durably written on disk.
    #[inline]
    pub fn is_range_written(&self, offset: u64, len: u64) -> bool {
        len == 0
            || self
                .written_ranges
                .contains_range(offset, offset.saturating_add(len))
    }

    /// Validate in-memory coverage and conflicts after all staged batches have been written to
    /// disk by [`DiskWriter`], returning the parameters needed for `DiskWriteCommand::FinalizeFile`.
    pub fn prepare_staged_finalize(&self) -> Result<StagedFinalizePlan> {
        if !self.pending_cache.is_empty() {
            return Err(NzbError::Storage(format!(
                "Cannot finalize '{}' while {} cached bytes remain unflushed",
                self.path.display(),
                self.cached_bytes
            )));
        }
        if let Some(ref conflict) = self.overlap_conflict {
            return Err(NzbError::Integrity(conflict.clone()));
        }
        if self.authoritative_size.is_none() {
            if let Some(ref conflict) = self.tentative_size_conflict {
                return Err(NzbError::Integrity(conflict.clone()));
            }
        }
        let total_size = self.total_size.ok_or_else(|| {
            NzbError::Integrity("Cannot finalize file with unknown total size".into())
        })?;
        let max_written = self.written_ranges.max_end();
        if max_written > total_size {
            return Err(NzbError::Integrity(format!(
                "Written byte range end ({max_written}) exceeds expected file size ({total_size}) on '{}'",
                self.path.display()
            )));
        }
        if !self.written_ranges.is_complete(total_size) {
            let missing = self.written_ranges.missing_ranges(total_size);
            return Err(NzbError::Integrity(format!(
                "Incomplete file coverage on '{}': {} missing range(s)",
                self.path.display(),
                missing.len()
            )));
        }
        let allow_whole_crc_reread = self.declared_file_crc32.is_some()
            && !self.declared_file_crc_conflicted
            && !(self.authoritative_size.is_some() && self.yenc_headers_conflicted);
        let in_memory_crc32 = self.try_combine_segment_crc32(total_size);
        let need_disk_crc32 = in_memory_crc32.is_none() && allow_whole_crc_reread;
        Ok(StagedFinalizePlan {
            total_size,
            prealloc_target: self.preallocation_target(),
            in_memory_crc32,
            need_disk_crc32,
        })
    }

    /// Complete in-memory whole-file CRC32 verification after `DiskWriteCommand::FinalizeFile`
    /// has trimmed and closed the physical file on [`DiskWriter`].
    pub fn complete_staged_finalize(
        &mut self,
        plan: StagedFinalizePlan,
        disk_crc32: Option<u32>,
    ) -> Result<super::FileFinalizeReport> {
        self.open_file = None;
        self.preallocated_size = plan.total_size;
        let is_multipart = self.verified_segments.len() > 1;
        let allow_whole_crc_reread = self.declared_file_crc32.is_some()
            && !self.declared_file_crc_conflicted
            && !(self.authoritative_size.is_some() && self.yenc_headers_conflicted);
        let computed_crc32 = plan.in_memory_crc32.or(disk_crc32);
        let enforce_whole_crc =
            allow_whole_crc_reread && (!is_multipart || self.has_unverified_part_crc);
        if let (Some(expected), Some(crc)) = (self.declared_file_crc32, computed_crc32) {
            if crc != expected {
                if enforce_whole_crc {
                    return Err(NzbError::Integrity(format!(
                        "Whole-file CRC32 mismatch on '{}': expected {expected:08x}, got {crc:08x}",
                        self.path.display()
                    )));
                }
                tracing::warn!(
                    component = "storage",
                    path = %self.path.display(),
                    expected_crc32 = %format_args!("{expected:08x}"),
                    computed_crc32 = %format_args!("{crc:08x}"),
                    declared_file_crc_conflicted = self.declared_file_crc_conflicted,
                    yenc_headers_conflicted = self.yenc_headers_conflicted,
                    authoritative_size = ?self.authoritative_size,
                    is_multipart,
                    has_unverified_part_crc = self.has_unverified_part_crc,
                    "Ignoring mismatched/conflicted yEnc whole-file crc32= trailer; every part pcrc32= verified cleanly and coverage is complete"
                );
            }
        }
        Ok(super::FileFinalizeReport {
            path: self.path.clone(),
            total_size: plan.total_size,
            computed_crc32,
            declared_crc32: self.declared_file_crc32,
        })
    }
}
