use crate::http_client::has_nzb_or_container_ext;
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::state::StateStore;
use nzbrush_core::state::WatchFileStateRecord;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Blocking writes cannot be cancelled. Keep the scan serialized even if the
// initiating HTTP request disappears while SQLite is waiting for a writer.
pub(crate) struct WatchPersistence {
    store: Arc<StateStore>,
    guard: Arc<tokio::sync::OwnedMutexGuard<()>>,
}
impl WatchPersistence {
    pub(crate) fn new(store: Arc<StateStore>, guard: tokio::sync::OwnedMutexGuard<()>) -> Self {
        Self {
            store,
            guard: Arc::new(guard),
        }
    }

    pub(crate) async fn discover(
        &self,
        scanner: Arc<WatchScanner>,
        watch_dir: PathBuf,
        require_two_pass_stability: bool,
        stable: std::time::Duration,
    ) -> Result<(Vec<WatchCandidate>, Vec<PathBuf>)> {
        let store = self.store.clone();
        let guard = self.guard.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            if watch_dir.is_dir() {
                scanner.ensure_hydrated(&watch_dir, || store.list_watch_file_states());
            }
            scanner.discover_stable(&watch_dir, require_two_pass_stability, stable)
        })
        .await
        .map_err(|_| NzbError::Storage("Watch discovery worker stopped".into()))?
    }

    async fn write(&self, op: impl FnOnce(&StateStore) -> Result<()> + Send + 'static) {
        let store = self.store.clone();
        let guard = self.guard.clone();
        if !matches!(
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                op(&store)
            })
            .await,
            Ok(Ok(()))
        ) {
            tracing::error!(
                component = "watch",
                "Could not persist watch progress; a restart may replay entries"
            );
        }
    }

    pub(crate) async fn save(&self, record: WatchFileStateRecord) {
        self.write(move |store| store.upsert_watch_file_state(&record))
            .await;
    }

    pub(crate) async fn remove(&self, path: &Path) {
        let key = path.to_string_lossy().into_owned();
        self.write(move |store| store.delete_watch_file_state(&key))
            .await;
    }
}

/// Candidate file discovered in watch directory.
#[derive(Debug, Clone)]
pub struct WatchCandidate {
    pub path: PathBuf,
    pub filename: String,
    pub subdir_category: Option<String>,
}

/// Claimed watch file that encountered a transient failure and could not be restored to its
/// original path (for example because a newer external file already replaced `original_path`).
#[derive(Debug, Clone)]
pub struct WatchClaimedRetry {
    pub claim_path: PathBuf,
    pub original_path: PathBuf,
    pub filename: String,
    pub subdir_category: Option<String>,
}

/// Progress saved across retries when a multi-NZB container partially succeeds before hitting a
/// transient error on a sibling entry.
#[derive(Debug, Clone, Default)]
pub struct PartialContainerProgress {
    pub completed_indices: HashSet<usize>,
    pub had_enqueued: bool,
}

/// RAII guard marking an atomic watch claim path as actively owned by an in-process scan.
pub struct WatchActiveClaimGuard<'a> {
    scanner: &'a WatchScanner,
    path: PathBuf,
}

impl<'a> WatchActiveClaimGuard<'a> {
    pub fn new(scanner: &'a WatchScanner, path: PathBuf) -> Self {
        scanner.mark_claim_active(&path);
        Self { scanner, path }
    }
}

impl Drop for WatchActiveClaimGuard<'_> {
    fn drop(&mut self) {
        self.scanner.unmark_claim_active(&self.path);
    }
}

/// Summary of one watch-directory scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WatchScanReport {
    pub enqueued_jobs: Vec<String>,
    pub skipped_in_progress: Vec<PathBuf>,
    pub failed_files: Vec<(PathBuf, String)>,
    pub removed_files: Vec<PathBuf>,
}

type WatchFileSig = (u64, Option<SystemTime>);

#[derive(Debug, Clone)]
struct HydratedWatchDir {
    dir: PathBuf,
    dev: Option<u64>,
    /// Shallowest canonical ancestor path sharing `dev` whose immediate parent sits on a
    /// different filesystem (`dev(mount_root) != dev(mount_root.parent())`). `None` when `dir`
    /// resides on the root filesystem or when an ancestor `stat` fails. `dir` is considered
    /// unmounted when `mount_root` ceases to be a mountpoint AND `dir`'s current mount boundary
    /// moved strictly shallower (an ancestor of `mount_root`) or back to the root filesystem
    /// (`None`), allowing deeper remounts and symlink retargeting to a different mounted volume.
    mount_root: Option<PathBuf>,
    loaded: bool,
    failed: bool,
}

#[cfg(test)]
type PathDevLookup = std::sync::Arc<dyn Fn(&Path) -> Option<u64> + Send + Sync>;

/// Watch-folder state tracking file size/mtime stability across scans to skip half-written files.
#[derive(Default)]
pub struct WatchScanner {
    hydrated_dir: Mutex<Option<HydratedWatchDir>>,
    empty_mount_warned: Mutex<bool>,
    hydrate_error_warned: Mutex<bool>,
    #[cfg(test)]
    path_dev_override: Mutex<Option<PathDevLookup>>,
    seen_sizes: Mutex<HashMap<PathBuf, (WatchFileSig, std::time::Instant)>>,
    dispatched_meta: Mutex<HashMap<PathBuf, WatchFileSig>>,
    rejected_files: Mutex<HashMap<PathBuf, WatchFileSig>>,
    ingested_files: Mutex<HashMap<PathBuf, WatchFileSig>>,
    partial_containers: Mutex<HashMap<PathBuf, (WatchFileSig, PartialContainerProgress)>>,
    pruned_paths: Mutex<Vec<PathBuf>>,
    relocated_records: Mutex<Vec<WatchFileStateRecord>>,
    claimed_retries: Mutex<Vec<WatchClaimedRetry>>,
    active_claims: Mutex<HashSet<PathBuf>>,
}

impl WatchScanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read `(len, mtime)` metadata signature for a watch file on disk.
    pub fn file_meta_sig(path: &Path) -> Option<(u64, Option<SystemTime>)> {
        std::fs::metadata(path)
            .ok()
            .map(|m| (m.len(), m.modified().ok()))
    }

    /// Convert an optional `SystemTime` into `(secs_since_unix_epoch, subsec_nanos)` for SQLite.
    pub fn system_time_to_unix_parts(st: Option<SystemTime>) -> (Option<i64>, Option<u32>) {
        let Some(t) = st else {
            return (None, None);
        };
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => (
                Some(d.as_secs().min(i64::MAX as u64) as i64),
                Some(d.subsec_nanos()),
            ),
            Err(e) => {
                let d = e.duration();
                let nsec = d.subsec_nanos();
                if nsec == 0 {
                    let secs = d.as_secs().min(i64::MAX as u64) as i64;
                    (Some(-secs), Some(0))
                } else {
                    let secs = d.as_secs().saturating_add(1).min(i64::MAX as u64) as i64;
                    (Some(-secs), Some(1_000_000_000u32.saturating_sub(nsec)))
                }
            }
        }
    }

    /// Reconstruct an optional `SystemTime` from persisted `(secs_since_unix_epoch, subsec_nanos)`.
    pub fn unix_parts_to_system_time(sec: Option<i64>, nsec: Option<u32>) -> Option<SystemTime> {
        let sec = sec?;
        let nsec = nsec.unwrap_or(0).min(999_999_999);
        if sec >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(sec as u64, nsec))
        } else if nsec == 0 {
            UNIX_EPOCH.checked_sub(Duration::new(sec.unsigned_abs(), 0))
        } else {
            let abs_secs = sec.unsigned_abs().saturating_sub(1);
            let back_nsec = 1_000_000_000u32 - nsec;
            UNIX_EPOCH.checked_sub(Duration::new(abs_secs, back_nsec))
        }
    }

    /// Hydrate persisted SQLite `watch_file_state` rows into the in-memory tracking maps.
    pub fn hydrate_persisted_state(&self, records: Vec<WatchFileStateRecord>) {
        let mut rejected = self.rejected_files.lock();
        let mut ingested = self.ingested_files.lock();
        let mut partial = self.partial_containers.lock();
        for rec in records {
            let path = PathBuf::from(rec.path);
            let mtime = Self::unix_parts_to_system_time(rec.mtime_sec, rec.mtime_nsec);
            let sig = (rec.file_len, mtime);
            match rec.status.as_str() {
                "ingested" => {
                    ingested.insert(path, sig);
                }
                "rejected" => {
                    rejected.insert(path, sig);
                }
                "partial" => {
                    let completed_indices: HashSet<usize> =
                        rec.completed_indices.into_iter().collect();
                    if !completed_indices.is_empty() || rec.had_enqueued {
                        partial.insert(
                            path,
                            (
                                sig,
                                PartialContainerProgress {
                                    completed_indices,
                                    had_enqueued: rec.had_enqueued,
                                },
                            ),
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn clear_in_memory_state(&self) {
        self.seen_sizes.lock().clear();
        self.dispatched_meta.lock().clear();
        self.rejected_files.lock().clear();
        self.ingested_files.lock().clear();
        self.partial_containers.lock().clear();
        self.pruned_paths.lock().clear();
        self.relocated_records.lock().clear();
        self.claimed_retries.lock().clear();
    }

    fn reset_unmounted_or_missing_dir(
        &self,
        hydrated_dir: &mut Option<HydratedWatchDir>,
        watch_dir: &Path,
    ) {
        self.clear_in_memory_state();
        if let Some(prev) = hydrated_dir.as_mut() {
            if prev.dir == watch_dir {
                prev.loaded = false;
            } else {
                *hydrated_dir = None;
            }
        }
    }

    fn watch_dir_dev(path: &Path) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(path).ok().map(|m| m.dev())
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }

    fn find_mount_root_with(
        watch_dir: &Path,
        mut dev_of: impl FnMut(&Path) -> Option<u64>,
    ) -> (Option<u64>, Option<PathBuf>) {
        // Canonicalize before walking ancestors so symlinked watch_dirs (e.g.
        // `~/nzbwatch -> /mnt/nas/watch`) and single-segment relative paths resolve their
        // mount boundary along the real filesystem tree.
        let resolved = std::fs::canonicalize(watch_dir).unwrap_or_else(|_| watch_dir.to_path_buf());
        let cur_dev = dev_of(&resolved);
        let Some(cur) = cur_dev else {
            return (None, None);
        };
        let mut boundary = resolved;
        while let Some(parent) = boundary.parent() {
            if parent.as_os_str().is_empty() {
                break;
            }
            match dev_of(parent) {
                Some(p_dev) if p_dev == cur => {
                    boundary = parent.to_path_buf();
                }
                Some(_) => {
                    return (Some(cur), Some(boundary));
                }
                None => {
                    return (Some(cur), None);
                }
            }
        }
        (Some(cur), None)
    }

    fn is_mountpoint_with(mount_root: &Path, mut dev_of: impl FnMut(&Path) -> Option<u64>) -> bool {
        let Some(mr_dev) = dev_of(mount_root) else {
            return false;
        };
        let Some(parent) = mount_root.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return false;
        };
        let Some(parent_dev) = dev_of(parent) else {
            return false;
        };
        mr_dev != parent_dev
    }

    fn path_dev(&self, path: &Path) -> Option<u64> {
        #[cfg(test)]
        if let Some(lookup) = self.path_dev_override.lock().clone() {
            return lookup(path);
        }
        Self::watch_dir_dev(path)
    }

    fn current_watch_dev_and_mount_root(&self, watch_dir: &Path) -> (Option<u64>, Option<PathBuf>) {
        Self::find_mount_root_with(watch_dir, |p| self.path_dev(p))
    }

    fn is_mountpoint_active(&self, mount_root: &Path) -> bool {
        Self::is_mountpoint_with(mount_root, |p| self.path_dev(p))
    }

    /// Returns `true` when the recorded `baseline_mount_root` is no longer a mountpoint AND
    /// `watch_dir`'s current mount boundary is either `None` (back on the root filesystem) or a
    /// strictly shallower ancestor of `baseline_mount_root` (e.g. an inner nested mount unmounted
    /// onto its outer mount). Moving the mount boundary deeper (e.g. `/nas` -> `/nas/usenet`) or
    /// retargeting a symlink onto another mounted volume (`nasA` -> `nasB`) returns `false`.
    fn is_mount_boundary_unmounted(
        &self,
        baseline_mount_root: Option<&Path>,
        cur_mount_root: Option<&Path>,
    ) -> bool {
        baseline_mount_root.is_some_and(|mr| {
            !self.is_mountpoint_active(mr)
                && cur_mount_root.is_none_or(|cur| cur != mr && mr.starts_with(cur))
        })
    }

    /// Returns `true` only for real supported watchable files or valid `.nzbrush_claim_*` files.
    /// Temporary/in-progress download suffixes (`.part`, `.tmp`, `.crdownload`, `.downloading`)
    /// are excluded from `has_watchable_content` because only real watchable files or claim files
    /// prove an active mounted watch directory; stray temp files in a bare unmounted mountpoint
    /// on cold start must not prune persisted SQLite `watch_file_state`.
    fn is_watchable_or_claim_filename(fname: &str) -> bool {
        if fname.starts_with(".nzbrush_claim_") {
            return parse_orphaned_watch_claim_filename(fname).is_some();
        }
        !fname.starts_with('.') && has_nzb_or_container_ext(fname)
    }

    /// Ensure persisted watch state has been hydrated from SQLite for `watch_dir` before scanning.
    /// If `watch_dir` changed, switched filesystem devices/mount boundary (`st_dev` or
    /// `mount_root`), or was previously reset after disappearing/unmounting (e.g. NAS unmount),
    /// in-memory state is cleared and reloaded using only records belonging to `watch_dir`, while
    /// preserving the mounted device & `mount_root` baseline until `discover_candidates` confirms
    /// `watch_dir` is in an active (non-unmounted) state.
    ///
    /// If `load` fails, `loaded` stays `false` and `failed` is set so `discover_candidates` skips
    /// this tick without updating the mount baseline or re-ingesting persisted files, and the
    /// next scan retries hydration.
    pub fn ensure_hydrated(
        &self,
        watch_dir: &Path,
        load: impl FnOnce() -> Result<Vec<WatchFileStateRecord>>,
    ) {
        let (cur_dev, cur_mount_root) = self.current_watch_dev_and_mount_root(watch_dir);
        let mut hydrated_dir = self.hydrated_dir.lock();
        let mut baseline_dev = cur_dev;
        let mut baseline_mount_root = cur_mount_root.clone();
        if let Some(prev) = hydrated_dir.as_mut() {
            if prev.dir == watch_dir {
                let dev_changed = (prev.dev.is_some() && prev.dev != cur_dev)
                    || prev.mount_root != cur_mount_root;
                if prev.loaded && !prev.failed && !dev_changed {
                    return;
                }
                if prev.dev.is_some() {
                    baseline_dev = prev.dev;
                    baseline_mount_root = prev.mount_root.clone();
                }
                prev.loaded = false;
                self.clear_in_memory_state();
            } else {
                // Watch directory path itself changed in config; start a fresh baseline.
                *self.empty_mount_warned.lock() = false;
                *self.hydrate_error_warned.lock() = false;
                self.clear_in_memory_state();
                *hydrated_dir = None;
            }
        }
        match load() {
            Ok(records) => {
                let scoped: Vec<WatchFileStateRecord> = records
                    .into_iter()
                    .filter(|rec| Path::new(&rec.path).starts_with(watch_dir))
                    .collect();
                self.clear_in_memory_state();
                self.hydrate_persisted_state(scoped);
                *self.hydrate_error_warned.lock() = false;
                *hydrated_dir = Some(HydratedWatchDir {
                    dir: watch_dir.to_path_buf(),
                    dev: baseline_dev,
                    mount_root: baseline_mount_root,
                    loaded: true,
                    failed: false,
                });
            }
            Err(e) => {
                if !std::mem::replace(&mut *self.hydrate_error_warned.lock(), true) {
                    tracing::warn!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        error = %e,
                        "Failed to hydrate persisted watch state; deferring scan until retry"
                    );
                } else {
                    tracing::debug!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        error = %e,
                        "Persisted watch state hydration still failing; deferring scan"
                    );
                }
                *hydrated_dir = Some(HydratedWatchDir {
                    dir: watch_dir.to_path_buf(),
                    dev: baseline_dev,
                    mount_root: baseline_mount_root,
                    loaded: false,
                    failed: true,
                });
            }
        }
    }

    /// Clear in-memory watch tracking and re-hydrate from a fresh set of persisted records
    /// (for example after restoring a SQLite state backup).
    pub fn reset_and_hydrate(&self, records: Vec<WatchFileStateRecord>) {
        let mut hydrated_dir = self.hydrated_dir.lock();
        *self.empty_mount_warned.lock() = false;
        *self.hydrate_error_warned.lock() = false;
        self.clear_in_memory_state();
        self.hydrate_persisted_state(records);
        *hydrated_dir = None;
    }

    /// Build a persistable `WatchFileStateRecord` for `path` using `meta_sig` (or current on-disk
    /// metadata if `meta_sig` is `None`).
    pub fn persisted_record_for(
        &self,
        path: &Path,
        status: &str,
        meta_sig: Option<(u64, Option<SystemTime>)>,
        completed_indices: &[usize],
        had_enqueued: bool,
    ) -> Option<WatchFileStateRecord> {
        let (file_len, mtime) = meta_sig.or_else(|| Self::file_meta_sig(path))?;
        let (mtime_sec, mtime_nsec) = Self::system_time_to_unix_parts(mtime);
        let mut sorted_indices = completed_indices.to_vec();
        sorted_indices.sort_unstable();
        sorted_indices.dedup();
        Some(WatchFileStateRecord {
            path: path.to_string_lossy().into_owned(),
            file_len,
            mtime_sec,
            mtime_nsec,
            status: status.to_string(),
            completed_indices: sorted_indices,
            had_enqueued,
        })
    }

    /// Drain paths pruned from `rejected_files`, `ingested_files`, or `partial_containers`
    /// because the underlying files vanished, changed on disk, or relocated.
    pub fn take_pruned_paths(&self) -> Vec<PathBuf> {
        std::mem::take(&mut *self.pruned_paths.lock())
    }

    /// Drain partial container records relocated from an orphaned claim path back to its original
    /// path during `discover_candidates`.
    pub fn take_relocated_records(&self) -> Vec<WatchFileStateRecord> {
        std::mem::take(&mut *self.relocated_records.lock())
    }

    fn record_terminal_status(
        &self,
        path: &Path,
        status: &str,
        meta_sig: Option<WatchFileSig>,
    ) -> Option<WatchFileStateRecord> {
        let dispatched = self.dispatched_meta.lock().remove(path);
        let sig = meta_sig
            .or(dispatched)
            .or_else(|| Self::file_meta_sig(path));
        let is_ingested = status == "ingested";
        let record = sig.and_then(|sig| {
            if is_ingested {
                self.ingested_files.lock().insert(path.to_path_buf(), sig);
            } else {
                self.rejected_files.lock().insert(path.to_path_buf(), sig);
            }
            self.persisted_record_for(path, status, Some(sig), &[], false)
        });
        if is_ingested {
            self.rejected_files.lock().remove(path);
        } else {
            self.ingested_files.lock().remove(path);
        }
        self.partial_containers.lock().remove(path);
        record
    }

    /// Cache `(path, len, mtime)` for a rejected/unparseable watch file so subsequent scans skip
    /// it (and avoid re-running `pre_script` every 2 scans forever) until the file is modified or
    /// replaced on disk.
    pub fn record_rejected(&self, path: &Path) -> Option<WatchFileStateRecord> {
        self.record_terminal_status(path, "rejected", None)
    }

    /// Cache `(path, len, mtime)` for a successfully ingested watch file that could not be removed
    /// (e.g. read-only watch directory) so subsequent scans skip it until modified or replaced.
    pub fn record_ingested(
        &self,
        path: &Path,
        meta_sig: Option<(u64, Option<SystemTime>)>,
    ) -> Option<WatchFileStateRecord> {
        self.record_terminal_status(path, "ingested", meta_sig)
    }

    /// Clear temporary tracking for an accepted/removed or permanently handled candidate.
    pub fn clear_candidate(&self, path: &Path) {
        self.dispatched_meta.lock().remove(path);
        self.rejected_files.lock().remove(path);
        self.ingested_files.lock().remove(path);
        self.partial_containers.lock().remove(path);
    }

    /// Clear temporary tracking for a transiently retried in-place candidate while preserving
    /// any saved partial container progress so already-enqueued entries are not duplicated.
    pub fn clear_candidate_keep_partial(&self, path: &Path) {
        self.dispatched_meta.lock().remove(path);
        self.rejected_files.lock().remove(path);
        self.ingested_files.lock().remove(path);
    }

    /// Mark an atomic claim path as actively owned by an in-process watch ingest.
    pub fn mark_claim_active(&self, path: &Path) {
        self.active_claims.lock().insert(path.to_path_buf());
    }

    /// Release ownership of an in-process atomic claim path.
    pub fn unmark_claim_active(&self, path: &Path) {
        self.active_claims.lock().remove(path);
    }

    /// Atomically restore `claim_path` back to `original_path` without overwriting a newer file
    /// that may have appeared at `original_path` while processing the claimed copy.
    ///
    /// Atomic non-clobbering guarantees by filesystem capability:
    /// 1. Tries `std::fs::hard_link(claim_path, original_path)` followed by removing `claim_path`,
    ///    which atomically fails with `AlreadyExists` when `original_path` is occupied.
    /// 2. On filesystems without hard-link support (e.g. SMB/exFAT NAS shares), tries an atomic
    ///    non-overwriting rename via `renamex_np(..., RENAME_EXCL)` on macOS or
    ///    `renameat2(..., RENAME_NOREPLACE)` on Linux.
    /// 3. Only if the OS/filesystem reports `ENOSYS`, `ENOTSUP`, `EOPNOTSUPP`, or `EINVAL`
    ///    (neither hard links nor atomic exclusive rename are supported), falls back to a
    ///    best-effort non-atomic `symlink_metadata` absence check followed by `std::fs::rename`.
    pub fn restore_claim_if_unoccupied(claim_path: &Path, original_path: &Path) -> bool {
        match std::fs::hard_link(claim_path, original_path) {
            Ok(()) => {
                if let Err(e) = std::fs::remove_file(claim_path) {
                    tracing::warn!(
                        component = "watch",
                        claim_path = %claim_path.display(),
                        error = %e,
                        "Restored claimed watch file via hard link but failed removing claim alias"
                    );
                }
                true
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::NotFound
                ) =>
            {
                false
            }
            Err(_) => match try_atomic_rename_noreplace(claim_path, original_path) {
                Ok(restored) => restored,
                Err(err) if is_unsupported_rename_noreplace_err(&err) => {
                    match std::fs::symlink_metadata(original_path) {
                        Ok(_) => false,
                        Err(meta_err) if meta_err.kind() == std::io::ErrorKind::NotFound => {
                            std::fs::rename(claim_path, original_path).is_ok()
                        }
                        Err(_) => false,
                    }
                }
                Err(_) => false,
            },
        }
    }

    /// Retrieve saved partial progress for a container file if its `(len, mtime)` still matches.
    pub fn get_partial_container_progress(
        &self,
        path: &Path,
        meta_sig: Option<(u64, Option<SystemTime>)>,
    ) -> PartialContainerProgress {
        let mut stale = false;
        let result = {
            let mut map = self.partial_containers.lock();
            let Some((saved_sig, progress)) = map.get(path) else {
                return PartialContainerProgress::default();
            };
            if let Some(sig) = meta_sig {
                if *saved_sig != sig {
                    map.remove(path);
                    stale = true;
                    PartialContainerProgress::default()
                } else {
                    progress.clone()
                }
            } else {
                progress.clone()
            }
        };
        if stale {
            self.pruned_paths.lock().push(path.to_path_buf());
        }
        result
    }

    /// Record completed entry indices for a multi-NZB container that hit a partial transient error.
    pub fn record_partial_container_progress(
        &self,
        path: &Path,
        meta_sig: Option<(u64, Option<SystemTime>)>,
        completed_indices: HashSet<usize>,
        had_enqueued: bool,
    ) -> Option<WatchFileStateRecord> {
        if completed_indices.is_empty() && !had_enqueued {
            return None;
        }
        let sig = meta_sig.or_else(|| Self::file_meta_sig(path))?;
        let (merged_indices, merged_had_enqueued) = {
            let mut map = self.partial_containers.lock();
            match map.get_mut(path) {
                Some((saved_sig, progress)) if *saved_sig == sig => {
                    progress.completed_indices.extend(completed_indices);
                    progress.had_enqueued |= had_enqueued;
                    (
                        progress
                            .completed_indices
                            .iter()
                            .copied()
                            .collect::<Vec<_>>(),
                        progress.had_enqueued,
                    )
                }
                _ => {
                    let indices_vec: Vec<usize> = completed_indices.iter().copied().collect();
                    map.insert(
                        path.to_path_buf(),
                        (
                            sig,
                            PartialContainerProgress {
                                completed_indices,
                                had_enqueued,
                            },
                        ),
                    );
                    (indices_vec, had_enqueued)
                }
            }
        };
        self.persisted_record_for(
            path,
            "partial",
            Some(sig),
            &merged_indices,
            merged_had_enqueued,
        )
    }

    /// Clear any partial container retry progress recorded for `path`.
    pub fn clear_partial_container_progress(&self, path: &Path) {
        self.partial_containers.lock().remove(path);
    }

    /// Retain a claimed file for retry on the next watch scan without clobbering a newer file
    /// that already replaced `original_path`.
    pub fn record_claimed_retry(&self, retry: WatchClaimedRetry) {
        self.claimed_retries.lock().push(retry);
    }

    /// Drain pending claimed retries for the current watch scan, atomically transferring their
    /// claim paths into `active_claims` so a concurrent scan never treats them as orphaned.
    pub fn take_claimed_retries(&self) -> Vec<WatchClaimedRetry> {
        let mut active = self.active_claims.lock();
        let retries = std::mem::take(&mut *self.claimed_retries.lock());
        for retry in &retries {
            active.insert(retry.claim_path.clone());
        }
        retries
    }

    /// Discover ready files in `watch_dir` and immediate category subdirectories.
    /// Files ending in `.part`/`.tmp`/`.crdownload` or whose size changed since last probe are skipped.
    pub fn discover_candidates(
        &self,
        watch_dir: &Path,
        require_two_pass_stability: bool,
    ) -> Result<(Vec<WatchCandidate>, Vec<PathBuf>)> {
        self.discover_stable(
            watch_dir,
            require_two_pass_stability,
            std::time::Duration::ZERO,
        )
    }

    pub(crate) fn discover_stable(
        &self,
        watch_dir: &Path,
        require_two_pass_stability: bool,
        stable: std::time::Duration,
    ) -> Result<(Vec<WatchCandidate>, Vec<PathBuf>)> {
        let mut ready = Vec::new();
        let mut in_progress = Vec::new();
        if !watch_dir.is_dir() {
            let mut hydrated_dir = self.hydrated_dir.lock();
            self.reset_unmounted_or_missing_dir(&mut hydrated_dir, watch_dir);
            return Ok((ready, in_progress));
        }

        if self
            .hydrated_dir
            .lock()
            .as_ref()
            .is_some_and(|prev| prev.dir == watch_dir && prev.failed)
        {
            return Ok((ready, in_progress));
        }

        let (cur_dev, cur_mount_root) = self.current_watch_dev_and_mount_root(watch_dir);
        let (baseline_dev, baseline_mount_root) = {
            let guard = self.hydrated_dir.lock();
            guard
                .as_ref()
                .filter(|prev| prev.dir == watch_dir)
                .map(|prev| (prev.dev, prev.mount_root.clone()))
                .unwrap_or((None, None))
        };
        let mount_boundary_unmounted = self
            .is_mount_boundary_unmounted(baseline_mount_root.as_deref(), cur_mount_root.as_deref());
        let mut raw_files: Vec<(PathBuf, Option<String>)> = Vec::new();
        for entry_res in std::fs::read_dir(watch_dir)? {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        error = %e,
                        "Skipping unreadable entry in watch directory"
                    );
                    continue;
                }
            };
            let p = entry.path();
            if p.is_file() {
                raw_files.push((p, None));
            } else if p.is_dir() {
                let cat = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.starts_with('.'));
                if let Some(sub_cat) = cat {
                    let sub_rd = match std::fs::read_dir(&p) {
                        Ok(rd) => rd,
                        Err(e) => {
                            tracing::warn!(
                                component = "watch",
                                dir = %p.display(),
                                error = %e,
                                "Skipping unreadable watch category subdirectory"
                            );
                            continue;
                        }
                    };
                    for sub_res in sub_rd {
                        let sub = match sub_res {
                            Ok(s) => s,
                            Err(e) => {
                                tracing::warn!(
                                    component = "watch",
                                    dir = %p.display(),
                                    error = %e,
                                    "Skipping unreadable entry in watch category subdirectory"
                                );
                                continue;
                            }
                        };
                        let sp = sub.path();
                        if sp.is_file() {
                            raw_files.push((sp, Some(sub_cat.clone())));
                        }
                    }
                }
            }
        }
        raw_files.sort_by(|a, b| a.0.cmp(&b.0));

        let present_paths: HashSet<PathBuf> = raw_files.iter().map(|(p, _)| p.clone()).collect();
        let has_watchable_content = raw_files.iter().any(|(p, _)| {
            p.file_name()
                .map(|s| s.to_string_lossy())
                .is_some_and(|name| Self::is_watchable_or_claim_filename(&name))
        });
        let (has_durable_state, any_durable_present) = {
            let rejected = self.rejected_files.lock();
            let ingested = self.ingested_files.lock();
            let partial = self.partial_containers.lock();
            let has_durable = !rejected.is_empty() || !ingested.is_empty() || !partial.is_empty();
            let any_present = has_durable
                && (rejected.keys().any(|p| present_paths.contains(p))
                    || ingested.keys().any(|p| present_paths.contains(p))
                    || partial.keys().any(|p| present_paths.contains(p)));
            (has_durable, any_present)
        };

        if has_durable_state
            && (mount_boundary_unmounted || (!any_durable_present && !has_watchable_content))
        {
            let mut hydrated_dir = self.hydrated_dir.lock();
            if !std::mem::replace(&mut *self.empty_mount_warned.lock(), true) {
                if mount_boundary_unmounted {
                    tracing::warn!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        mount_root = ?baseline_mount_root,
                        baseline_dev = ?baseline_dev,
                        cur_dev = ?cur_dev,
                        "Watch mount boundary is no longer mounted while durable watch state exists; preserving persisted state until remount"
                    );
                } else {
                    tracing::warn!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        cur_dev = ?cur_dev,
                        "Watch directory contains no watchable or persisted entries while durable watch state exists; preserving persisted state against unmounted mountpoint"
                    );
                }
            }
            self.reset_unmounted_or_missing_dir(&mut hydrated_dir, watch_dir);
            return Ok((ready, in_progress));
        }

        // Active state (not unmounted: either the baseline mount boundary is still mounted, or
        // `watch_dir` moved to a deeper/different mounted volume; and either durable files are
        // present, watchable/claim files exist, or no durable state exists): update the device &
        // mount-root baseline and allow normal scanning/pruning.
        {
            let mut hydrated_dir = self.hydrated_dir.lock();
            if let Some(prev) = hydrated_dir.as_mut() {
                if prev.dir == watch_dir && prev.loaded {
                    prev.dev = cur_dev;
                    prev.mount_root = cur_mount_root;
                }
            }
        }
        *self.empty_mount_warned.lock() = false;

        let mut seen = self.seen_sizes.lock();
        let mut rejected = self.rejected_files.lock();
        let mut ingested = self.ingested_files.lock();
        let mut partial = self.partial_containers.lock();
        let mut dispatched = self.dispatched_meta.lock();
        let mut pruned = self.pruned_paths.lock();
        let mut relocated = self.relocated_records.lock();
        seen.retain(|p, _| present_paths.contains(p));
        retain_present_or_prune(&mut rejected, &present_paths, &mut pruned);
        retain_present_or_prune(&mut ingested, &present_paths, &mut pruned);
        retain_present_or_prune(&mut partial, &present_paths, &mut pruned);
        dispatched.retain(|p, _| present_paths.contains(p));

        for (path, subdir_category) in raw_files {
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let lower = fname.to_ascii_lowercase();
            // Internal atomic claim files are managed directly by `scan_watch_dir`.
            // Any claim file not actively owned by this process is an orphan from an earlier
            // crash/restart and must be recovered instead of remaining permanently hidden.
            if fname.starts_with(".nzbrush_claim_") {
                let is_owned = {
                    let active = self.active_claims.lock();
                    active.contains(&path)
                        || self
                            .claimed_retries
                            .lock()
                            .iter()
                            .any(|r| r.claim_path == path)
                };
                if is_owned {
                    continue;
                }
                if let Some(&(ing_len, ing_mtime)) = ingested.get(&path) {
                    match std::fs::metadata(&path) {
                        Ok(meta) if meta.len() == ing_len && meta.modified().ok() == ing_mtime => {
                            match std::fs::remove_file(&path) {
                                Ok(()) => {
                                    ingested.remove(&path);
                                    pruned.push(path.clone());
                                    tracing::info!(
                                        component = "watch",
                                        claim = %fname,
                                        "Cleaned up previously ingested watch claim file"
                                    );
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    ingested.remove(&path);
                                    pruned.push(path.clone());
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        component = "watch",
                                        claim = %fname,
                                        error = %e,
                                        "Previously ingested watch claim file could not be removed; retaining cleanup marker"
                                    );
                                }
                            }
                            continue;
                        }
                        Ok(_) => {
                            ingested.remove(&path);
                            pruned.push(path.clone());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            ingested.remove(&path);
                            pruned.push(path.clone());
                            continue;
                        }
                        Err(_) => {
                            continue;
                        }
                    }
                }
                let Some(orig_name) = parse_orphaned_watch_claim_filename(&fname) else {
                    continue;
                };
                let original_path = path.parent().unwrap_or(watch_dir).join(&orig_name);
                if Self::restore_claim_if_unoccupied(&path, &original_path) {
                    tracing::warn!(
                        component = "watch",
                        claim = %fname,
                        restored = %orig_name,
                        "Recovered orphaned watch claim file back to original path"
                    );
                    if let Some((saved_sig, saved_progress)) = partial.remove(&path) {
                        pruned.push(path.clone());
                        let indices: Vec<usize> =
                            saved_progress.completed_indices.iter().copied().collect();
                        if let Some(rec) = self.persisted_record_for(
                            &original_path,
                            "partial",
                            Some(saved_sig),
                            &indices,
                            saved_progress.had_enqueued,
                        ) {
                            relocated.push(rec);
                        }
                        partial.insert(original_path.clone(), (saved_sig, saved_progress));
                    }
                    if let Some((len, mtime)) = Self::file_meta_sig(&original_path) {
                        if len == 0 {
                            in_progress.push(original_path);
                        } else {
                            dispatched.insert(original_path.clone(), (len, mtime));
                            ready.push(WatchCandidate {
                                path: original_path,
                                filename: orig_name,
                                subdir_category,
                            });
                        }
                    }
                } else {
                    tracing::warn!(
                        component = "watch",
                        claim = %fname,
                        original = %orig_name,
                        "Queued orphaned watch claim file for ingest without clobbering existing file"
                    );
                    self.claimed_retries.lock().push(WatchClaimedRetry {
                        claim_path: path,
                        original_path,
                        filename: orig_name,
                        subdir_category,
                    });
                }
                continue;
            }
            if ready.iter().any(|c| c.path == path) {
                continue;
            }
            // Skip dotfiles, temp/in-progress writes, and ignored .nfo files
            if fname.starts_with('.')
                || lower.ends_with(".part")
                || lower.ends_with(".tmp")
                || lower.ends_with(".crdownload")
                || lower.ends_with(".downloading")
            {
                in_progress.push(path);
                continue;
            }
            if lower.ends_with(".nfo") || !has_nzb_or_container_ext(&lower) {
                continue;
            }

            let Some((len, mtime)) = Self::file_meta_sig(&path) else {
                continue;
            };
            if len == 0 {
                seen.remove(&path);
                in_progress.push(path);
                continue;
            }
            let sig = (len, mtime);
            let skip_rejected = matches_or_prune_sig(&mut rejected, &path, sig, &mut pruned);
            let skip_ingested = matches_or_prune_sig(&mut ingested, &path, sig, &mut pruned);
            if skip_rejected || skip_ingested {
                continue;
            }

            if let Some(&(part_sig, _)) = partial.get(&path) {
                if part_sig != sig {
                    partial.remove(&path);
                    pruned.push(path.clone());
                }
            }

            if require_two_pass_stability {
                match seen.get(&path) {
                    Some(&(previous, since)) if previous == sig => {
                        if since.elapsed() < stable {
                            in_progress.push(path);
                            continue;
                        }
                        seen.remove(&path);
                    }
                    _ => {
                        seen.insert(path.clone(), (sig, std::time::Instant::now()));
                        in_progress.push(path);
                        continue;
                    }
                }
            }

            dispatched.insert(path.clone(), (len, mtime));
            ready.push(WatchCandidate {
                path,
                filename: fname,
                subdir_category,
            });
        }

        Ok((ready, in_progress))
    }
}

#[cfg(target_os = "macos")]
fn try_atomic_rename_noreplace(
    src: &Path,
    dst: &Path,
) -> std::result::Result<bool, std::io::Error> {
    use std::ffi::{c_char, c_int, c_uint, CString};
    use std::os::unix::ffi::OsStrExt;

    const RENAME_EXCL: c_uint = 0x0000_0004;
    extern "C" {
        fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
    }

    let src_cstr = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("source path contains interior NUL"))?;
    let dst_cstr = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("destination path contains interior NUL"))?;

    // SAFETY: Both CString pointers are valid, NUL-terminated byte strings that outlive the call.
    let rc = unsafe { renamex_np(src_cstr.as_ptr(), dst_cstr.as_ptr(), RENAME_EXCL) };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::AlreadyExists {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(target_os = "linux")]
fn try_atomic_rename_noreplace(
    src: &Path,
    dst: &Path,
) -> std::result::Result<bool, std::io::Error> {
    use std::ffi::{c_long, c_uint, CString};
    use std::os::unix::ffi::OsStrExt;

    #[cfg(target_arch = "x86_64")]
    const SYS_RENAMEAT2: Option<c_long> = Some(316);
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    const SYS_RENAMEAT2: Option<c_long> = Some(276);
    #[cfg(target_arch = "x86")]
    const SYS_RENAMEAT2: Option<c_long> = Some(353);
    #[cfg(target_arch = "arm")]
    const SYS_RENAMEAT2: Option<c_long> = Some(382);
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    const SYS_RENAMEAT2: Option<c_long> = Some(357);
    #[cfg(target_arch = "s390x")]
    const SYS_RENAMEAT2: Option<c_long> = Some(347);
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
    )))]
    const SYS_RENAMEAT2: Option<c_long> = None;

    const AT_FDCWD: c_long = -100;
    const RENAME_NOREPLACE: c_uint = 1;
    extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
    }

    let Some(sys_nr) = SYS_RENAMEAT2 else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "renameat2 syscall number not configured for this architecture",
        ));
    };
    let src_cstr = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("source path contains interior NUL"))?;
    let dst_cstr = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("destination path contains interior NUL"))?;

    // SAFETY: `syscall(SYS_renameat2, ...)` receives valid NUL-terminated CString pointers that
    // outlive the call along with Linux AT_FDCWD and RENAME_NOREPLACE constants.
    let rc = unsafe {
        syscall(
            sys_nr,
            AT_FDCWD,
            src_cstr.as_ptr(),
            AT_FDCWD,
            dst_cstr.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::AlreadyExists {
        Ok(false)
    } else {
        Err(err)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn try_atomic_rename_noreplace(
    _src: &Path,
    _dst: &Path,
) -> std::result::Result<bool, std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "atomic noreplace rename is only implemented on macOS and Linux",
    ))
}

fn is_unsupported_rename_noreplace_err(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::InvalidInput
    ) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        // EINVAL (22), ENOTSUP (45), ENOSYS (78), EOPNOTSUPP (102)
        matches!(err.raw_os_error(), Some(22 | 45 | 78 | 102))
    }
    #[cfg(target_os = "linux")]
    {
        // EINVAL (22), ENOSYS (38), EOPNOTSUPP/ENOTSUP (95)
        matches!(err.raw_os_error(), Some(22 | 38 | 95))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

fn retain_present_or_prune<V>(
    map: &mut HashMap<PathBuf, V>,
    present: &HashSet<PathBuf>,
    pruned: &mut Vec<PathBuf>,
) {
    map.retain(|p, _| {
        let keep = present.contains(p);
        if !keep {
            pruned.push(p.clone());
        }
        keep
    });
}

fn matches_or_prune_sig(
    map: &mut HashMap<PathBuf, WatchFileSig>,
    path: &Path,
    sig: WatchFileSig,
    pruned: &mut Vec<PathBuf>,
) -> bool {
    let Some(&saved) = map.get(path) else {
        return false;
    };
    if saved == sig {
        return true;
    }
    map.remove(path);
    pruned.push(path.to_path_buf());
    false
}

fn parse_orphaned_watch_claim_filename(claim_fname: &str) -> Option<String> {
    let rest = claim_fname.strip_prefix(".nzbrush_claim_")?;
    let (hex, orig_name) = rest.split_once('_')?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if orig_name.is_empty() || orig_name.starts_with('.') || !has_nzb_or_container_ext(orig_name) {
        return None;
    }
    Some(orig_name.to_string())
}

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;
