use parking_lot::{Condvar, Mutex};
use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use uuid::Uuid;

/// Prefix for committed post-publish work-dir / stash tombstones in `download_dir`.
///
/// Format: `.nzbrush_trash_gc_<uuid>.__<pid>_<nonce>`
/// - Starts with `.` so `StateStore::find_orphan_dirs` never mistakes a retired tombstone for an
///   orphan download directory.
/// - Carries `gc_<uuid>` so startup `sweep_orphaned_target_fs_staging_dirs` recognizes committed
///   post-publish trash tombstones even after the completed job is no longer active.
const GC_TRASH_PREFIX: &str = ".nzbrush_trash_gc_";

/// Minimum free space (`512 MiB`) required on the parent filesystem to defer directory removal to
/// the background GC thread; below this threshold, cleanup runs synchronously to reclaim blocks
/// immediately before subsequent downloads allocate disk space.
pub(super) const MIN_ASYNC_GC_FREE_BYTES: u64 = 512 * 1024 * 1024;

static GC_TOMBSTONE_NONCE: AtomicU64 = AtomicU64::new(1);
static GLOBAL_ASYNC_GC: OnceLock<Option<Arc<AsyncGcWorker>>> = OnceLock::new();

struct QueuedTombstone {
    seq: u64,
    name: OsString,
    path: PathBuf,
}

#[derive(Default)]
struct AsyncGcState {
    queue: VecDeque<QueuedTombstone>,
    /// Basenames of tombstones currently reserved (pre-rename), queued, or actively being deleted
    /// by this process's `nzbrush-async-gc` thread. Registered *before* `fs::rename` so concurrent
    /// `sweep_orphaned_target_fs_staging_dirs` calls in the same process have zero TOCTOU window.
    live_names: HashSet<OsString>,
    next_seq: u64,
    completed_seq: u64,
    in_flight: usize,
    #[cfg(test)]
    paused_parents: Vec<PathBuf>,
}

struct AsyncGcWorker {
    state: Mutex<AsyncGcState>,
    work_cv: Condvar,
    flush_cv: Condvar,
}

impl AsyncGcWorker {
    fn global() -> Option<&'static Arc<Self>> {
        GLOBAL_ASYNC_GC
            .get_or_init(|| {
                let worker = Arc::new(Self {
                    state: Mutex::new(AsyncGcState::default()),
                    work_cv: Condvar::new(),
                    flush_cv: Condvar::new(),
                });
                let thread_worker = Arc::clone(&worker);
                match std::thread::Builder::new()
                    .name("nzbrush-async-gc".into())
                    .spawn(move || {
                        lower_current_thread_priority();
                        thread_worker.run_loop();
                    }) {
                    Ok(_) => Some(worker),
                    Err(err) => {
                        tracing::warn!(
                            component = "postproc",
                            error = %err,
                            "Failed to spawn nzbrush-async-gc worker thread; falling back to synchronous cleanup"
                        );
                        None
                    }
                }
            })
            .as_ref()
    }

    fn reserve_tombstone(&self, name: &OsString) {
        let mut guard = self.state.lock();
        guard.live_names.insert(name.clone());
    }

    fn cancel_reservation(&self, name: &OsString) {
        let mut guard = self.state.lock();
        guard.live_names.remove(name);
    }

    fn enqueue_reserved(&self, name: OsString, path: PathBuf) {
        let mut guard = self.state.lock();
        let seq = guard.next_seq.saturating_add(1);
        guard.next_seq = seq;
        guard.queue.push_back(QueuedTombstone { seq, name, path });
        self.work_cv.notify_one();
    }

    fn is_live_name(&self, name: &std::ffi::OsStr) -> bool {
        let guard = self.state.lock();
        guard.live_names.contains(name)
    }

    #[allow(dead_code)]
    fn pending_count(&self) -> usize {
        let guard = self.state.lock();
        guard.queue.len().saturating_add(guard.in_flight)
    }

    #[allow(dead_code)]
    fn flush(&self) {
        let mut guard = self.state.lock();
        let target_seq = guard.next_seq;
        while guard.completed_seq < target_seq {
            self.flush_cv.wait(&mut guard);
        }
    }

    fn run_loop(&self) {
        loop {
            let item = {
                let mut guard = self.state.lock();
                loop {
                    if let Some(idx) = Self::next_runnable_index(&guard) {
                        let item = guard.queue.remove(idx).expect("checked runnable index");
                        guard.in_flight = guard.in_flight.saturating_add(1);
                        break item;
                    }
                    self.work_cv.wait(&mut guard);
                }
            };

            let _ = std::panic::catch_unwind(|| {
                let _ = std::fs::remove_dir_all(&item.path);
            });

            let mut guard = self.state.lock();
            guard.in_flight = guard.in_flight.saturating_sub(1);
            guard.live_names.remove(&item.name);
            // Advance `completed_seq` monotonically to the highest contiguous completed sequence;
            // out-of-order dequeue only occurs under `#[cfg(test)]` per-dir pause guards.
            if item.seq > guard.completed_seq && guard.queue.iter().all(|q| q.seq > item.seq) {
                guard.completed_seq = item.seq;
            } else if guard.queue.is_empty() && guard.in_flight == 0 {
                guard.completed_seq = guard.next_seq;
            }
            self.flush_cv.notify_all();
        }
    }

    fn next_runnable_index(state: &AsyncGcState) -> Option<usize> {
        #[cfg(test)]
        {
            if !state.paused_parents.is_empty() {
                return state.queue.iter().position(|item| {
                    let Some(parent) = item.path.parent() else {
                        return true;
                    };
                    !state
                        .paused_parents
                        .iter()
                        .any(|paused| same_dir_path(parent, paused))
                });
            }
        }
        if state.queue.is_empty() {
            None
        } else {
            Some(0)
        }
    }
}

/// Returns `true` when `name` matches `.nzbrush_trash_gc_<id>.__<pid>_<nonce>`.
pub(super) fn is_gc_trash_tombstone_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(GC_TRASH_PREFIX) else {
        return false;
    };
    let Some((id, tail)) = rest.split_once(".__") else {
        return false;
    };
    if id.is_empty() {
        return false;
    }
    let Some((pid_str, nonce_str)) = tail.split_once('_') else {
        return false;
    };
    pid_str.parse::<u32>().is_ok() && nonce_str.parse::<u64>().is_ok()
}

/// Returns `true` when `path` is currently reserved, queued, or actively being unlinked by this
/// live process's asynchronous GC worker.
pub(super) fn is_live_async_gc_tombstone(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let Some(Some(worker)) = GLOBAL_ASYNC_GC.get() else {
        return false;
    };
    worker.is_live_name(name)
}

/// Block until all currently queued and in-flight asynchronous work-dir deletions have completed.
#[allow(dead_code)]
pub(crate) fn flush_async_gc() {
    if let Some(Some(worker)) = GLOBAL_ASYNC_GC.get() {
        worker.flush();
    }
}

/// Return the number of work-dir tombstones currently queued or actively being deleted.
#[allow(dead_code)]
pub(crate) fn pending_async_gc_count() -> usize {
    match GLOBAL_ASYNC_GC.get() {
        Some(Some(worker)) => worker.pending_count(),
        _ => 0,
    }
}

/// Retire a post-publish `work_dir` or `.nzbrush_pubstash_*` directory after `published = true`
/// has been durably committed to SQLite.
///
/// Atomically renames `path` in O(1) to `<parent>/.nzbrush_trash_gc_<uuid>.__<pid>_<nonce>` and
/// offloads recursive `remove_dir_all` to the low-priority `nzbrush-async-gc` thread.
/// Falls back immediately to synchronous `remove_dir_all` when:
/// - `path` has no valid parent or shares a parent directory with `forbidden_target_dir`
///   (`complete_dir` / category `target_base`, keeping zero `.nzbrush_*` dirs in target dirs),
/// - free space on `<parent>` is below `512 MiB`,
/// - `fs::rename` fails (e.g. permissions or mountpoint boundary), or
/// - the background GC worker thread could not be spawned.
pub(crate) fn retire_work_dir_after_publish(path: &Path, forbidden_target_dir: Option<&Path>) {
    retire_dir_with_min_free_bytes(path, forbidden_target_dir, MIN_ASYNC_GC_FREE_BYTES);
}

pub(super) fn retire_dir_with_min_free_bytes(
    path: &Path,
    forbidden_target_dir: Option<&Path>,
    min_free_bytes: u64,
) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        let _ = std::fs::remove_dir_all(path);
        return;
    };
    if forbidden_target_dir.is_some_and(|target| same_dir_path(parent, target)) {
        let _ = std::fs::remove_dir_all(path);
        return;
    }
    if min_free_bytes > 0
        && available_disk_bytes(parent).is_some_and(|avail| avail < min_free_bytes)
    {
        let _ = std::fs::remove_dir_all(path);
        return;
    }
    let Some(worker) = AsyncGcWorker::global() else {
        let _ = std::fs::remove_dir_all(path);
        return;
    };

    let nonce = GC_TOMBSTONE_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tombstone_str = format!("{GC_TRASH_PREFIX}{}.__{pid}_{nonce}", Uuid::new_v4());
    let tombstone_name = OsString::from(&tombstone_str);
    let tombstone_path = parent.join(&tombstone_name);

    worker.reserve_tombstone(&tombstone_name);
    match std::fs::rename(path, &tombstone_path) {
        Ok(()) => {
            worker.enqueue_reserved(tombstone_name, tombstone_path);
        }
        Err(_) => {
            worker.cancel_reservation(&tombstone_name);
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

fn same_dir_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn lower_current_thread_priority() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: On Linux, `nice()` adjusts the scheduling nice value of the calling thread (TID)
        // only, preventing background unlinking from competing equally with download/unpack workers.
        unsafe {
            let _ = libc::nice(10);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_int, c_uint};
        const QOS_CLASS_UTILITY: c_uint = 0x11;
        extern "C" {
            fn pthread_set_qos_class_self_np(qos_class: c_uint, relative_priority: c_int) -> c_int;
        }
        // SAFETY: `pthread_set_qos_class_self_np` only adjusts the Darwin QoS class of the calling
        // background thread (`QOS_CLASS_UTILITY`, below default worker priority).
        unsafe {
            let _ = pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `stat` is writable `libc::statvfs` storage.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let avail_blocks = stat.f_bavail as u64;
    Some(avail_blocks.saturating_mul(block_size))
}

#[cfg(target_os = "macos")]
pub(super) fn available_disk_bytes(path: &Path) -> Option<u64> {
    use std::ffi::{c_char, c_int, c_uint, c_ulong, CString};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct DarwinStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: c_uint,
        f_bfree: c_uint,
        f_bavail: c_uint,
        f_files: c_uint,
        f_ffree: c_uint,
        f_favail: c_uint,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
    }

    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut DarwinStatvfs) -> c_int;
    }

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = DarwinStatvfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: 0,
        f_namemax: 0,
    };
    // SAFETY: `c_path` is a valid NUL-terminated string and `DarwinStatvfs` matches `<sys/statvfs.h>`.
    let rc = unsafe { statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Some(u64::from(stat.f_bavail).saturating_mul(block_size))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn available_disk_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
pub(super) struct AsyncGcDirPauseGuard {
    dir: PathBuf,
}

#[cfg(test)]
impl Drop for AsyncGcDirPauseGuard {
    fn drop(&mut self) {
        if let Some(worker) = AsyncGcWorker::global() {
            let mut guard = worker.state.lock();
            if let Some(pos) = guard.paused_parents.iter().position(|p| p == &self.dir) {
                guard.paused_parents.remove(pos);
            }
            worker.work_cv.notify_all();
        }
    }
}

/// Test-only helper that holds queued async GC tombstones under `dir` until the returned guard
/// drops, without blocking async GC items belonging to other parallel unit tests.
#[cfg(test)]
pub(super) fn pause_async_gc_in_dir_for_test(dir: &Path) -> AsyncGcDirPauseGuard {
    let dir_buf = dir.to_path_buf();
    if let Some(worker) = AsyncGcWorker::global() {
        let mut guard = worker.state.lock();
        guard.paused_parents.push(dir_buf.clone());
    }
    AsyncGcDirPauseGuard { dir: dir_buf }
}
