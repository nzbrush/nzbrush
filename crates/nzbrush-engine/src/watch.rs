use nzbrush_core::error::Result;
use nzbrush_core::state::WatchFileStateRecord;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    loaded: bool,
}

/// Watch-folder state tracking file size/mtime stability across scans to skip half-written files.
#[derive(Default)]
pub struct WatchScanner {
    hydrated_dir: Mutex<Option<HydratedWatchDir>>,
    mount_boundary_crossed: Mutex<bool>,
    empty_mount_warned: Mutex<bool>,
    seen_sizes: Mutex<HashMap<PathBuf, WatchFileSig>>,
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

    /// Ensure persisted watch state has been hydrated from SQLite for `watch_dir` before scanning.
    /// If `watch_dir` changed, switched filesystem devices (`st_dev`), or was previously reset
    /// after disappearing/unmounting (e.g. NAS unmount), in-memory state is cleared and reloaded
    /// using only records belonging to `watch_dir`.
    ///
    /// When `st_dev` changes on the same `watch_dir` path, the previously observed mounted device
    /// ID is preserved and `mount_boundary_crossed` is armed so `discover_candidates` can avoid
    /// pruning durable SQLite records across mount/unmount boundaries (even if the underlying
    /// mountpoint contains sentinel files like `NOT_MOUNTED`).
    pub fn ensure_hydrated(
        &self,
        watch_dir: &Path,
        load: impl FnOnce() -> Result<Vec<WatchFileStateRecord>>,
    ) {
        let cur_dev = Self::watch_dir_dev(watch_dir);
        let mut hydrated_dir = self.hydrated_dir.lock();
        let mut preserve_dev: Option<Option<u64>> = None;
        let mut crossed_mount = false;
        if let Some(prev) = hydrated_dir.as_ref() {
            if prev.dir == watch_dir {
                let dev_changed = prev.dev.is_some() && prev.dev != cur_dev;
                if prev.loaded && !dev_changed {
                    return;
                }
                if dev_changed {
                    preserve_dev = Some(prev.dev);
                    crossed_mount = true;
                }
                self.clear_in_memory_state();
            } else {
                // Watch directory path itself changed in config; start a fresh baseline.
                *self.mount_boundary_crossed.lock() = false;
                *self.empty_mount_warned.lock() = false;
                self.clear_in_memory_state();
                *hydrated_dir = None;
            }
        }
        if let Ok(records) = load() {
            let scoped: Vec<WatchFileStateRecord> = records
                .into_iter()
                .filter(|rec| Path::new(&rec.path).starts_with(watch_dir))
                .collect();
            self.clear_in_memory_state();
            self.hydrate_persisted_state(scoped);
            if crossed_mount {
                *self.mount_boundary_crossed.lock() = true;
            }
            *hydrated_dir = Some(HydratedWatchDir {
                dir: watch_dir.to_path_buf(),
                dev: preserve_dev.unwrap_or(cur_dev),
                loaded: true,
            });
        }
    }

    /// Clear in-memory watch tracking and re-hydrate from a fresh set of persisted records
    /// (for example after restoring a SQLite state backup).
    pub fn reset_and_hydrate(&self, records: Vec<WatchFileStateRecord>) {
        let mut hydrated_dir = self.hydrated_dir.lock();
        *self.mount_boundary_crossed.lock() = false;
        *self.empty_mount_warned.lock() = false;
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
        let (file_len, mtime) = meta_sig.or_else(|| {
            std::fs::metadata(path)
                .ok()
                .map(|m| (m.len(), m.modified().ok()))
        })?;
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

    /// Cache `(path, len, mtime)` for a rejected/unparseable watch file so subsequent scans skip
    /// it (and avoid re-running `pre_script` every 2 scans forever) until the file is modified or
    /// replaced on disk.
    pub fn record_rejected(&self, path: &Path) -> Option<WatchFileStateRecord> {
        let meta_sig = self
            .dispatched_meta
            .lock()
            .remove(path)
            .or_else(|| {
                std::fs::metadata(path)
                    .ok()
                    .map(|m| (m.len(), m.modified().ok()))
            });
        let record = meta_sig.and_then(|sig| {
            self.rejected_files.lock().insert(path.to_path_buf(), sig);
            self.persisted_record_for(path, "rejected", Some(sig), &[], false)
        });
        self.ingested_files.lock().remove(path);
        self.partial_containers.lock().remove(path);
        record
    }

    /// Cache `(path, len, mtime)` for a successfully ingested watch file that could not be removed
    /// (e.g. read-only watch directory) so subsequent scans skip it until modified or replaced.
    pub fn record_ingested(
        &self,
        path: &Path,
        meta_sig: Option<(u64, Option<SystemTime>)>,
    ) -> Option<WatchFileStateRecord> {
        let dispatched = self.dispatched_meta.lock().remove(path);
        let sig = meta_sig.or(dispatched).or_else(|| {
            std::fs::metadata(path)
                .ok()
                .map(|m| (m.len(), m.modified().ok()))
        });
        let record = sig.and_then(|sig| {
            self.ingested_files.lock().insert(path.to_path_buf(), sig);
            self.persisted_record_for(path, "ingested", Some(sig), &[], false)
        });
        self.rejected_files.lock().remove(path);
        self.partial_containers.lock().remove(path);
        record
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
        let sig = meta_sig.or_else(|| {
            std::fs::metadata(path)
                .ok()
                .map(|m| (m.len(), m.modified().ok()))
        })?;
        let (merged_indices, merged_had_enqueued) = {
            let mut map = self.partial_containers.lock();
            match map.get_mut(path) {
                Some((saved_sig, progress)) if *saved_sig == sig => {
                    progress.completed_indices.extend(completed_indices);
                    progress.had_enqueued |= had_enqueued;
                    (
                        progress.completed_indices.iter().copied().collect::<Vec<_>>(),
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
        let mut ready = Vec::new();
        let mut in_progress = Vec::new();
        if !watch_dir.is_dir() {
            let mut hydrated_dir = self.hydrated_dir.lock();
            self.clear_in_memory_state();
            *self.mount_boundary_crossed.lock() = false;
            if let Some(prev) = hydrated_dir.as_mut() {
                if prev.dir == watch_dir {
                    prev.loaded = false;
                } else {
                    *hydrated_dir = None;
                }
            }
            return Ok((ready, in_progress));
        }

        let cur_dev = Self::watch_dir_dev(watch_dir);
        let direct_dev_changed = {
            let hydrated_dir = self.hydrated_dir.lock();
            hydrated_dir.as_ref().is_some_and(|prev| {
                prev.dir == watch_dir && prev.dev.is_some() && prev.dev != cur_dev
            })
        };
        let crossed_mount_boundary =
            std::mem::replace(&mut *self.mount_boundary_crossed.lock(), false) || direct_dev_changed;

        let mut has_visible_entry = false;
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
            let entry_name = entry.file_name();
            let is_hidden = entry_name.to_string_lossy().starts_with('.');
            if !is_hidden {
                has_visible_entry = true;
            }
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

        if has_durable_state && !any_durable_present && (crossed_mount_boundary || !has_visible_entry)
        {
            let mut hydrated_dir = self.hydrated_dir.lock();
            if !std::mem::replace(&mut *self.empty_mount_warned.lock(), true) {
                if crossed_mount_boundary {
                    tracing::warn!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        cur_dev = ?cur_dev,
                        "Watch directory filesystem device changed with no persisted watch entries visible; preserving persisted watch state across mount boundary"
                    );
                } else {
                    tracing::warn!(
                        component = "watch",
                        dir = %watch_dir.display(),
                        "Watch directory has no visible entries while durable watch state exists; preserving persisted state against unmounted mountpoint"
                    );
                }
            }
            self.clear_in_memory_state();
            if let Some(prev) = hydrated_dir.as_mut() {
                if prev.dir == watch_dir {
                    prev.loaded = false;
                } else {
                    *hydrated_dir = None;
                }
            }
            return Ok((ready, in_progress));
        }

        // Normal mounted state (either durable files are visible again, or no durable state exists).
        if crossed_mount_boundary {
            let mut hydrated_dir = self.hydrated_dir.lock();
            if let Some(prev) = hydrated_dir.as_mut() {
                if prev.dir == watch_dir {
                    prev.dev = cur_dev;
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
        rejected.retain(|p, _| {
            let keep = present_paths.contains(p);
            if !keep {
                pruned.push(p.clone());
            }
            keep
        });
        ingested.retain(|p, _| {
            let keep = present_paths.contains(p);
            if !keep {
                pruned.push(p.clone());
            }
            keep
        });
        partial.retain(|p, _| {
            let keep = present_paths.contains(p);
            if !keep {
                pruned.push(p.clone());
            }
            keep
        });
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
                    if let Ok(meta) = std::fs::metadata(&original_path) {
                        let len = meta.len();
                        let mtime = meta.modified().ok();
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
            if lower.ends_with(".nfo") {
                continue;
            }
            if !is_watch_supported_ext(&lower) {
                continue;
            }

            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let len = meta.len();
            let mtime = meta.modified().ok();
            if len == 0 {
                in_progress.push(path);
                continue;
            }

            if let Some(&(rej_len, rej_mtime)) = rejected.get(&path) {
                if rej_len == len && rej_mtime == mtime {
                    continue;
                }
                rejected.remove(&path);
                pruned.push(path.clone());
            }

            if let Some(&(ing_len, ing_mtime)) = ingested.get(&path) {
                if ing_len == len && ing_mtime == mtime {
                    continue;
                }
                ingested.remove(&path);
                pruned.push(path.clone());
            }

            if let Some(&((part_len, part_mtime), _)) = partial.get(&path) {
                if part_len != len || part_mtime != mtime {
                    partial.remove(&path);
                    pruned.push(path.clone());
                }
            }

            if require_two_pass_stability {
                match seen.get(&path) {
                    Some(&(prev_len, prev_mtime)) if prev_len == len && prev_mtime == mtime => {
                        seen.remove(&path);
                    }
                    _ => {
                        seen.insert(path.clone(), (len, mtime));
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

fn parse_orphaned_watch_claim_filename(claim_fname: &str) -> Option<String> {
    let rest = claim_fname.strip_prefix(".nzbrush_claim_")?;
    let (hex, orig_name) = rest.split_once('_')?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if orig_name.is_empty()
        || orig_name.starts_with('.')
        || !is_watch_supported_ext(&orig_name.to_ascii_lowercase())
    {
        return None;
    }
    Some(orig_name.to_string())
}

fn is_watch_supported_ext(lower: &str) -> bool {
    lower.ends_with(".nzb")
        || lower.ends_with(".gz")
        || lower.ends_with(".gzip")
        || lower.ends_with(".bz2")
        || lower.ends_with(".zip")
        || lower.ends_with(".rar")
        || lower.ends_with(".7z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn watch_scanner_caches_rejected_files_until_modified() {
        let dir = tempdir().unwrap();
        let watch = dir.path();
        let bad_nzb = watch.join("rejected.nzb");
        std::fs::write(&bad_nzb, b"<nzb>bad1</nzb>").unwrap();

        let scanner = WatchScanner::new();
        // Pass 1 records initial size/mtime as in-progress
        let (ready1, skipped1) = scanner.discover_candidates(watch, true).unwrap();
        assert!(ready1.is_empty());
        assert_eq!(skipped1, vec![bad_nzb.clone()]);

        // Pass 2 yields the stabilized candidate
        let (ready2, _) = scanner.discover_candidates(watch, true).unwrap();
        assert_eq!(ready2.len(), 1);
        scanner.record_rejected(&bad_nzb);

        // Subsequent passes must NOT re-emit the rejected file while its size & mtime stay identical
        for _ in 0..4 {
            let (ready, skipped) = scanner.discover_candidates(watch, true).unwrap();
            assert!(ready.is_empty());
            assert!(skipped.is_empty());
        }

        // Modifying the file on disk invalidates the rejection cache so it is scanned again
        std::fs::write(&bad_nzb, b"<nzb>updated_longer_payload</nzb>").unwrap();
        let (ready_mod1, skipped_mod1) = scanner.discover_candidates(watch, true).unwrap();
        assert!(ready_mod1.is_empty());
        assert_eq!(skipped_mod1, vec![bad_nzb.clone()]);
        let (ready_mod2, _) = scanner.discover_candidates(watch, true).unwrap();
        assert_eq!(ready_mod2.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn watch_scanner_continues_past_unreadable_subdirectory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let watch = dir.path();
        let blocked_dir = watch.join("aa_blocked");
        let movies_dir = watch.join("zz_movies");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        std::fs::create_dir_all(&movies_dir).unwrap();
        std::fs::write(movies_dir.join("good.nzb"), b"<nzb/>").unwrap();

        std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let scanner = WatchScanner::new();
        let res = scanner.discover_candidates(watch, false);
        // Restore permissions before asserting so tempdir cleanup always succeeds
        let _ = std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o755));

        let (ready, _) = res.unwrap();
        // If running as non-root, aa_blocked failed read_dir and zz_movies still succeeded.
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].filename, "good.nzb");
        assert_eq!(ready[0].subdir_category.as_deref(), Some("zz_movies"));
    }

    #[test]
    fn watch_scanner_orphan_claim_parsing_active_skip_and_keep_partial() {
        assert_eq!(
            parse_orphaned_watch_claim_filename(
                ".nzbrush_claim_0123456789abcdef0123456789abcdef_show.nzb.gz"
            ),
            Some("show.nzb.gz".into())
        );
        assert_eq!(
            parse_orphaned_watch_claim_filename(".nzbrush_claim_short_show.nzb"),
            None
        );
        assert_eq!(
            parse_orphaned_watch_claim_filename(
                ".nzbrush_claim_0123456789abcdef0123456789abcdef_notes.txt"
            ),
            None
        );

        let dir = tempdir().unwrap();
        let watch = dir.path();
        let active_claim =
            watch.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_in_flight.nzb");
        std::fs::write(&active_claim, b"<nzb/>").unwrap();

        let scanner = WatchScanner::new();
        scanner.mark_claim_active(&active_claim);
        let (ready, _) = scanner.discover_candidates(watch, true).unwrap();
        assert!(ready.is_empty());
        assert!(scanner.take_claimed_retries().is_empty());
        assert!(active_claim.exists());
        scanner.unmark_claim_active(&active_claim);

        // Once unmarked, discover_candidates recovers it back to original path immediately.
        let (ready2, _) = scanner.discover_candidates(watch, true).unwrap();
        assert_eq!(ready2.len(), 1);
        assert_eq!(ready2[0].filename, "in_flight.nzb");
        assert!(!active_claim.exists());
        assert!(watch.join("in_flight.nzb").exists());

        // clear_candidate_keep_partial preserves partial_containers across transient in-place errors.
        let zip = watch.join("batch.zip");
        std::fs::write(&zip, b"zipdata").unwrap();
        let meta = std::fs::metadata(&zip).ok().map(|m| (m.len(), m.modified().ok()));
        scanner.record_partial_container_progress(&zip, meta, HashSet::from([0usize]), true);
        scanner.clear_candidate_keep_partial(&zip);
        let preserved = scanner.get_partial_container_progress(&zip, meta);
        assert!(preserved.completed_indices.contains(&0));
        assert!(preserved.had_enqueued);
    }

    #[test]
    fn watch_scanner_persisted_state_hydration_pruning_and_orphan_relocation() {
        // Round-trip SystemTime <-> Unix parts across positive, epoch, negative, and None.
        let samples = [
            Some(UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789)),
            Some(UNIX_EPOCH),
            Some(UNIX_EPOCH - Duration::new(1, 200_000_000)),
            Some(UNIX_EPOCH - Duration::new(5, 0)),
            None,
        ];
        for sample in samples {
            let (sec, nsec) = WatchScanner::system_time_to_unix_parts(sample);
            assert_eq!(WatchScanner::unix_parts_to_system_time(sec, nsec), sample);
        }

        let dir = tempdir().unwrap();
        let watch = dir.path();
        let claim = watch.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_batch.zip");
        let original = watch.join("batch.zip");
        let vanished = watch.join("vanished.nzb");
        std::fs::write(&claim, b"zip-content").unwrap();
        let claim_meta = std::fs::metadata(&claim)
            .ok()
            .map(|m| (m.len(), m.modified().ok()));

        let scanner = WatchScanner::new();
        let partial_rec = scanner
            .persisted_record_for(&claim, "partial", claim_meta, &[2, 0, 2], true)
            .unwrap();
        assert_eq!(partial_rec.completed_indices, vec![0, 2]);
        let vanished_rec = WatchFileStateRecord {
            path: vanished.to_string_lossy().into_owned(),
            file_len: 10,
            mtime_sec: Some(1_700_000_000),
            mtime_nsec: Some(0),
            status: "ingested".into(),
            completed_indices: vec![],
            had_enqueued: false,
        };
        scanner.hydrate_persisted_state(vec![partial_rec, vanished_rec]);

        // discover_candidates prunes vanished.nzb and relocates partial progress from claim -> original.
        let (ready, _) = scanner.discover_candidates(watch, true).unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].path, original);
        assert!(!claim.exists());
        assert!(original.exists());

        let pruned = scanner.take_pruned_paths();
        assert!(pruned.contains(&vanished), "pruned={pruned:?}");
        assert!(pruned.contains(&claim), "pruned={pruned:?}");

        let relocated = scanner.take_relocated_records();
        assert_eq!(relocated.len(), 1);
        assert_eq!(relocated[0].path, original.to_string_lossy());
        assert_eq!(relocated[0].status, "partial");
        assert_eq!(relocated[0].completed_indices, vec![0, 2]);
        assert!(relocated[0].had_enqueued);

        let orig_meta = std::fs::metadata(&original)
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        let progress = scanner.get_partial_container_progress(&original, orig_meta);
        assert!(progress.completed_indices.contains(&0));
        assert!(progress.completed_indices.contains(&2));
        assert!(progress.had_enqueued);
    }

    #[cfg(unix)]
    #[test]
    fn watch_scanner_ingested_claim_cleanup_only_never_restores_or_reingests() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let watch = dir.path();
        let claim = watch.join(".nzbrush_claim_0123456789abcdef0123456789abcdef_done.nzb");
        let original = watch.join("done.nzb");
        std::fs::write(&claim, b"<nzb/>").unwrap();
        let meta = WatchScanner::file_meta_sig(&claim);

        let scanner = WatchScanner::new();
        let rec = scanner.record_ingested(&claim, meta).unwrap();
        assert_eq!(rec.status, "ingested");

        // While watch dir is read-only, cleanup fails silently without restoring or emitting candidate.
        std::fs::set_permissions(watch, std::fs::Permissions::from_mode(0o555)).unwrap();
        let (ready_ro, skipped_ro) = scanner.discover_candidates(watch, true).unwrap();
        std::fs::set_permissions(watch, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ready_ro.is_empty());
        assert!(skipped_ro.is_empty());
        assert!(claim.exists());
        assert!(!original.exists());
        assert!(scanner.take_claimed_retries().is_empty());
        assert!(scanner.take_pruned_paths().is_empty());

        // Once writable again, discover_candidates deletes the claim file and prunes its DB state.
        let (ready_rw, skipped_rw) = scanner.discover_candidates(watch, true).unwrap();
        assert!(ready_rw.is_empty());
        assert!(skipped_rw.is_empty());
        assert!(!claim.exists());
        assert!(!original.exists());
        assert!(scanner.take_claimed_retries().is_empty());
        assert_eq!(scanner.take_pruned_paths(), vec![claim]);
    }

    #[cfg(unix)]
    struct RestoreDirModeOnDrop(PathBuf);

    #[cfg(unix)]
    impl Drop for RestoreDirModeOnDrop {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    #[cfg(unix)]
    fn make_watch_test_nzb(title: &str, seg_id: &str) -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <head><meta type=\"title\">{title}</meta></head>\n\
               <file poster=\"p@test\" date=\"1700000000\" subject='\"{title}.bin\" yEnc (1/1)'>\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"512\" number=\"1\">{seg_id}@watch.test</segment></segments>\n\
               </file>\n\
             </nzb>"
        )
        .into_bytes()
    }

    #[cfg(unix)]
    fn build_watch_test_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip_bytes = Vec::new();
        let mut central_dir = Vec::new();

        for (name, data) in entries {
            let name_bytes = name.as_bytes();
            let crc = crc32fast::hash(data);
            let size = data.len() as u32;
            let name_len = name_bytes.len() as u16;
            let local_offset = zip_bytes.len() as u32;

            zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            zip_bytes.extend_from_slice(&20u16.to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(&crc.to_le_bytes());
            zip_bytes.extend_from_slice(&size.to_le_bytes());
            zip_bytes.extend_from_slice(&size.to_le_bytes());
            zip_bytes.extend_from_slice(&name_len.to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(name_bytes);
            zip_bytes.extend_from_slice(data);

            central_dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&crc.to_le_bytes());
            central_dir.extend_from_slice(&size.to_le_bytes());
            central_dir.extend_from_slice(&size.to_le_bytes());
            central_dir.extend_from_slice(&name_len.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = zip_bytes.len() as u32;
        let cd_size = central_dir.len() as u32;
        let count = entries.len() as u16;
        zip_bytes.extend_from_slice(&central_dir);

        zip_bytes.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&count.to_le_bytes());
        zip_bytes.extend_from_slice(&count.to_le_bytes());
        zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
        zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watch_scan_rehydrates_persisted_state_after_unmount_and_dir_switch() {
        use crate::engine::NzbEngine;
        use nzbrush_core::config::Config;
        use nzbrush_core::state::StateStore;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir().unwrap();
        let watch_dir_a = tmp.path().join("watch_mount_a");
        let watch_dir_b = tmp.path().join("watch_mount_b");
        let unmounted_backup = tmp.path().join("watch_mount_a_unmounted");
        let script_dir = tmp.path().join("scripts");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&watch_dir_a).unwrap();
        std::fs::create_dir_all(&watch_dir_b).unwrap();
        std::fs::create_dir_all(&script_dir).unwrap();

        let mut cfg = Config::with_base_dir(&data_dir);
        let download_dir = cfg.download_dir.clone();
        std::fs::create_dir_all(&download_dir).unwrap();
        let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());
        let _wa_guard = RestoreDirModeOnDrop(watch_dir_a.clone());
        let _wb_guard = RestoreDirModeOnDrop(unmounted_backup.clone());

        let step_file = tmp.path().join("pre_script_step");
        let script_path = script_dir.join("unmount_test_pre.sh");
        // Call 1 (done.nzb): chmod watch_dir_a 0555 so claim file cannot be removed after ingest.
        // Call 2 (batch.zip -> a.nzb): succeed.
        // Call 3 (batch.zip -> b.nzb): chmod download_dir 0555 to force transient error on entry 1.
        // Call 4+ (remounted batch.zip -> b.nzb): succeed.
        let script_body = format!(
            "#!/bin/sh\n\
             n=0\n\
             if [ -f \"{step}\" ]; then n=$(cat \"{step}\"); fi\n\
             n=$((n + 1))\n\
             echo \"$n\" > \"{step}\"\n\
             if [ \"$n\" -eq 1 ]; then\n\
               chmod 0555 \"{wa}\"\n\
             elif [ \"$n\" -eq 3 ]; then\n\
               chmod 0555 \"{dl}\"\n\
             fi\n\
             echo 1\n",
            step = step_file.display(),
            wa = watch_dir_a.display(),
            dl = download_dir.display(),
        );
        std::fs::write(&script_path, script_body).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        cfg.watch_dir = Some(watch_dir_a.clone());
        cfg.script_dir = Some(script_dir);
        cfg.pre_script = Some("unmount_test_pre.sh".into());

        let engine = NzbEngine::new(cfg).unwrap();
        let store = StateStore::open(engine.state_db_path()).unwrap();

        // Phase 1: ingest done.nzb with watch_dir_a turning read-only mid-ingest so a cleanup-only
        // `.nzbrush_claim_*_done.nzb` file and `"ingested"` SQLite row persist.
        let done_nzb = watch_dir_a.join("done.nzb");
        std::fs::write(&done_nzb, make_watch_test_nzb("AlreadyDone", "done-seg-1")).unwrap();
        let scan1 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan1.skipped_in_progress, vec![done_nzb.clone()]);
        let scan2 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2={scan2:?}");
        assert!(scan2.removed_files.is_empty(), "scan2={scan2:?}");

        let claim_after_done: PathBuf = std::fs::read_dir(&watch_dir_a)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".nzbrush_claim_") && n.ends_with("_done.nzb"))
            })
            .expect("cleanup-only ingested claim file must remain on disk");

        // Phase 2: place batch.zip into watch_dir_a while keeping watch_dir_a read-only during scan
        // so claim_after_done remains in cleanup-only state and batch.zip records partial progress.
        std::fs::set_permissions(&watch_dir_a, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nzb_a = make_watch_test_nzb("UnmountAlpha", "unmount-seg-a");
        let nzb_b = make_watch_test_nzb("UnmountBeta", "unmount-seg-b");
        let batch_zip = watch_dir_a.join("batch.zip");
        std::fs::write(
            &batch_zip,
            build_watch_test_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
        )
        .unwrap();
        std::fs::set_permissions(&watch_dir_a, std::fs::Permissions::from_mode(0o555)).unwrap();

        let scan3 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);
        let scan4 = engine.scan_watch_dir(true).await.unwrap();
        std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&watch_dir_a, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4={scan4:?}");
        assert_eq!(scan4.failed_files.len(), 1, "scan4={scan4:?}");
        assert!(batch_zip.exists());
        assert!(claim_after_done.exists());

        let persisted_before = store.list_watch_file_states().unwrap();
        assert_eq!(
            persisted_before.len(),
            2,
            "expected partial + ingested rows before unmount: {persisted_before:?}"
        );
        assert!(persisted_before
            .iter()
            .any(|r| r.path == batch_zip.to_string_lossy()
                && r.status == "partial"
                && r.completed_indices == vec![0]
                && r.had_enqueued));
        assert!(persisted_before
            .iter()
            .any(|r| r.path == claim_after_done.to_string_lossy() && r.status == "ingested"));

        // Phase 3: simulate NAS unmount (watch_dir_a disappears) and scan while unmounted.
        std::fs::rename(&watch_dir_a, &unmounted_backup).unwrap();
        assert!(!watch_dir_a.exists());
        let scan_unmounted = engine.scan_watch_dir(true).await.unwrap();
        assert!(scan_unmounted.enqueued_jobs.is_empty());
        assert!(scan_unmounted.failed_files.is_empty());
        assert_eq!(
            store.list_watch_file_states().unwrap().len(),
            2,
            "SQLite watch_file_state rows must survive temporary watch_dir unmount"
        );

        // Phase 4: switching config watch_dir to another directory must NOT prune watch_dir_a's
        // persisted rows or leak stale entries into watch_dir_b.
        engine.update_config(|c| c.watch_dir = Some(watch_dir_b.clone()));
        let scan_other_dir = engine.scan_watch_dir(true).await.unwrap();
        assert!(scan_other_dir.enqueued_jobs.is_empty());
        assert!(scan_other_dir.failed_files.is_empty());
        assert_eq!(
            store.list_watch_file_states().unwrap().len(),
            2,
            "scanning watch_dir_b must not prune watch_dir_a's persisted rows"
        );
        engine.update_config(|c| c.watch_dir = Some(watch_dir_a.clone()));

        // Phase 5: simulate NAS remount (same container + cleanup-only claim reappear).
        std::fs::rename(&unmounted_backup, &watch_dir_a).unwrap();
        let scan_remount1 = engine.scan_watch_dir(true).await.unwrap();
        assert!(
            scan_remount1.enqueued_jobs.is_empty(),
            "cleanup-only claim must not re-import after remount: {scan_remount1:?}"
        );
        assert!(
            !claim_after_done.exists(),
            "cleanup-only ingested claim must be deleted after remount"
        );
        assert!(!done_nzb.exists(), "cleanup-only claim must not be restored");
        assert_eq!(scan_remount1.skipped_in_progress, vec![batch_zip.clone()]);

        let scan_remount2 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(
            scan_remount2.enqueued_jobs.len(),
            1,
            "remount must preserve partial progress and enqueue only b.nzb: {scan_remount2:?}"
        );
        assert!(scan_remount2.failed_files.is_empty(), "{scan_remount2:?}");
        assert_eq!(scan_remount2.removed_files, vec![batch_zip.clone()]);
        assert!(!batch_zip.exists());

        let mut names: Vec<String> = engine
            .list_active_jobs()
            .unwrap()
            .into_iter()
            .map(|j| j.name)
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "AlreadyDone".to_string(),
                "UnmountAlpha".to_string(),
                "UnmountBeta".to_string(),
            ],
            "neither AlreadyDone nor UnmountAlpha may be duplicated after unmount/remount"
        );
        assert!(
            store.list_watch_file_states().unwrap().is_empty(),
            "watch_file_state must be empty after remount recovery completes"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_scan_serializes_concurrent_scans_preserving_partial_progress() {
        use crate::engine::NzbEngine;
        use nzbrush_core::config::Config;
        use nzbrush_core::state::StateStore;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        use tokio::sync::Barrier;

        let tmp = tempdir().unwrap();
        let watch_dir = tmp.path().join("watch_concurrent");
        let script_dir = tmp.path().join("scripts");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&watch_dir).unwrap();
        std::fs::create_dir_all(&script_dir).unwrap();

        let mut cfg = Config::with_base_dir(&data_dir);
        let download_dir = cfg.download_dir.clone();
        std::fs::create_dir_all(&download_dir).unwrap();
        let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());

        let step_file = tmp.path().join("conc_step");
        let script_path = script_dir.join("conc_pre.sh");
        // Call 1 (a.nzb): succeed.
        // Call 2 (b.nzb): chmod download_dir 0555 to create partial progress in SQLite.
        // Call 3 (b.nzb during concurrent scans): brief sleep while holding watch_scan_lock.
        let script_body = format!(
            "#!/bin/sh\n\
             n=0\n\
             if [ -f \"{step}\" ]; then n=$(cat \"{step}\"); fi\n\
             n=$((n + 1))\n\
             echo \"$n\" > \"{step}\"\n\
             if [ \"$n\" -eq 2 ]; then\n\
               chmod 0555 \"{dl}\"\n\
             elif [ \"$n\" -eq 3 ]; then\n\
               sleep 0.05\n\
             fi\n\
             echo 1\n",
            step = step_file.display(),
            dl = download_dir.display(),
        );
        std::fs::write(&script_path, script_body).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        cfg.watch_dir = Some(watch_dir.clone());
        cfg.script_dir = Some(script_dir);
        cfg.pre_script = Some("conc_pre.sh".into());

        let engine = Arc::new(NzbEngine::new(cfg).unwrap());
        let store = StateStore::open(engine.state_db_path()).unwrap();

        let nzb_a = make_watch_test_nzb("ConcAlpha", "conc-seg-a");
        let nzb_b = make_watch_test_nzb("ConcBeta", "conc-seg-b");
        let batch_zip = watch_dir.join("batch.zip");
        std::fs::write(
            &batch_zip,
            build_watch_test_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
        )
        .unwrap();

        // Establish partial progress (entry 0 completed, entry 1 transiently failed).
        let setup_scan = engine.scan_watch_dir(false).await.unwrap();
        std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(setup_scan.enqueued_jobs.len(), 1, "setup={setup_scan:?}");
        assert_eq!(setup_scan.failed_files.len(), 1, "setup={setup_scan:?}");
        assert!(batch_zip.exists());

        // Launch two concurrent scans against the same partially-ingested container.
        let barrier = Arc::new(Barrier::new(2));
        let e1 = Arc::clone(&engine);
        let b1 = Arc::clone(&barrier);
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            e1.scan_watch_dir(false).await.unwrap()
        });
        let e2 = Arc::clone(&engine);
        let b2 = Arc::clone(&barrier);
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            e2.scan_watch_dir(false).await.unwrap()
        });
        let (r1, r2) = tokio::join!(t1, t2);
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();

        let total_enqueued = r1.enqueued_jobs.len() + r2.enqueued_jobs.len();
        assert_eq!(
            total_enqueued, 1,
            "serialized concurrent scans must enqueue only b.nzb once: r1={r1:?} r2={r2:?}"
        );
        assert!(r1.failed_files.is_empty() && r2.failed_files.is_empty());
        assert!(!batch_zip.exists());

        let mut names: Vec<String> = engine
            .list_active_jobs()
            .unwrap()
            .into_iter()
            .map(|j| j.name)
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["ConcAlpha".to_string(), "ConcBeta".to_string()],
            "each container entry must be enqueued at most once under concurrent scans"
        );
        assert!(store.list_watch_file_states().unwrap().is_empty());
    }

    #[test]
    fn watch_restore_claim_if_unoccupied_and_atomic_noreplace_helper() {
        let dir = tempdir().unwrap();

        // Direct test of the OS atomic non-overwriting rename helper (renamex_np / renameat2).
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let src_free = dir.path().join("atomic_src_free.nzb");
            let dst_free = dir.path().join("atomic_dst_free.nzb");
            std::fs::write(&src_free, b"claimed-payload").unwrap();

            let moved = try_atomic_rename_noreplace(&src_free, &dst_free).unwrap();
            assert!(moved, "expected Ok(true) when dst does not exist");
            assert!(!src_free.exists());
            assert_eq!(std::fs::read(&dst_free).unwrap(), b"claimed-payload");

            let src_busy = dir.path().join("atomic_src_busy.nzb");
            let dst_busy = dir.path().join("atomic_dst_busy.nzb");
            std::fs::write(&src_busy, b"older-claim").unwrap();
            std::fs::write(&dst_busy, b"newer-external-file").unwrap();

            let moved_busy = try_atomic_rename_noreplace(&src_busy, &dst_busy).unwrap();
            assert!(!moved_busy, "expected Ok(false) when dst already exists");
            assert_eq!(
                std::fs::read(&dst_busy).unwrap(),
                b"newer-external-file",
                "existing dst must remain intact"
            );
            assert_eq!(
                std::fs::read(&src_busy).unwrap(),
                b"older-claim",
                "src must remain untouched when dst exists"
            );
        }

        // End-to-end test of restore_claim_if_unoccupied.
        let claim_free = dir.path().join(".nzbrush_claim_free.nzb");
        let orig_free = dir.path().join("orig_free.nzb");
        std::fs::write(&claim_free, b"restored-body").unwrap();
        assert!(WatchScanner::restore_claim_if_unoccupied(
            &claim_free,
            &orig_free
        ));
        assert!(!claim_free.exists());
        assert_eq!(std::fs::read(&orig_free).unwrap(), b"restored-body");

        let claim_busy = dir.path().join(".nzbrush_claim_busy.nzb");
        let orig_busy = dir.path().join("orig_busy.nzb");
        std::fs::write(&claim_busy, b"stale-claim-body").unwrap();
        std::fs::write(&orig_busy, b"fresh-replacement").unwrap();
        assert!(!WatchScanner::restore_claim_if_unoccupied(
            &claim_busy,
            &orig_busy
        ));
        assert_eq!(std::fs::read(&orig_busy).unwrap(), b"fresh-replacement");
        assert_eq!(std::fs::read(&claim_busy).unwrap(), b"stale-claim-body");

        // Error classification: only unsupported/invalid-arg errors allow last-resort fallback.
        assert!(is_unsupported_rename_noreplace_err(&std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "enotsup"
        )));
        assert!(is_unsupported_rename_noreplace_err(&std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "einval"
        )));
        assert!(!is_unsupported_rename_noreplace_err(&std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "eexist"
        )));
        assert!(!is_unsupported_rename_noreplace_err(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "eacces"
        )));
        assert!(!is_unsupported_rename_noreplace_err(&std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "enoent"
        )));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watch_scan_preserves_persisted_state_when_mountpoint_dir_becomes_empty_and_remounts() {
        use crate::engine::NzbEngine;
        use nzbrush_core::config::Config;
        use nzbrush_core::state::StateStore;
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir().unwrap();
        let watch_dir = tmp.path().join("watch_mountpoint");
        let unmounted_staging = tmp.path().join("unmounted_staging");
        let script_dir = tmp.path().join("scripts");
        let data_dir = tmp.path().join("data");
        std::fs::create_dir_all(&watch_dir).unwrap();
        std::fs::create_dir_all(&unmounted_staging).unwrap();
        std::fs::create_dir_all(&script_dir).unwrap();

        let mut cfg = Config::with_base_dir(&data_dir);
        let download_dir = cfg.download_dir.clone();
        std::fs::create_dir_all(&download_dir).unwrap();
        let _dl_guard = RestoreDirModeOnDrop(download_dir.clone());
        let _wd_guard = RestoreDirModeOnDrop(watch_dir.clone());

        let step_file = tmp.path().join("empty_mount_step");
        let script_path = script_dir.join("empty_mount_pre.sh");
        let script_body = format!(
            "#!/bin/sh\n\
             n=0\n\
             if [ -f \"{step}\" ]; then n=$(cat \"{step}\"); fi\n\
             n=$((n + 1))\n\
             echo \"$n\" > \"{step}\"\n\
             if [ \"$n\" -eq 1 ]; then\n\
               chmod 0555 \"{wd}\"\n\
             elif [ \"$n\" -eq 3 ]; then\n\
               chmod 0555 \"{dl}\"\n\
             fi\n\
             echo 1\n",
            step = step_file.display(),
            wd = watch_dir.display(),
            dl = download_dir.display(),
        );
        std::fs::write(&script_path, script_body).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        cfg.watch_dir = Some(watch_dir.clone());
        cfg.script_dir = Some(script_dir);
        cfg.pre_script = Some("empty_mount_pre.sh".into());

        let engine = NzbEngine::new(cfg).unwrap();
        let store = StateStore::open(engine.state_db_path()).unwrap();

        // Phase 1: ingest done.nzb while watch_dir turns 0555 -> cleanup-only claim + "ingested" row.
        let done_nzb = watch_dir.join("done.nzb");
        std::fs::write(&done_nzb, make_watch_test_nzb("AlreadyDone", "empty-done-1")).unwrap();
        let scan1 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan1.skipped_in_progress, vec![done_nzb.clone()]);
        let scan2 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan2.enqueued_jobs.len(), 1, "scan2={scan2:?}");
        assert!(scan2.removed_files.is_empty(), "scan2={scan2:?}");

        let claim_after_done: PathBuf = std::fs::read_dir(&watch_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".nzbrush_claim_") && n.ends_with("_done.nzb"))
            })
            .expect("cleanup-only ingested claim must remain on disk");
        let claim_name = claim_after_done.file_name().unwrap().to_os_string();

        // Phase 2: add batch.zip and hit transient failure on entry 1 -> "partial" row persists.
        std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let nzb_a = make_watch_test_nzb("EmptyMountAlpha", "empty-seg-a");
        let nzb_b = make_watch_test_nzb("EmptyMountBeta", "empty-seg-b");
        let batch_zip = watch_dir.join("batch.zip");
        std::fs::write(
            &batch_zip,
            build_watch_test_stored_zip(&[("a.nzb", &nzb_a), ("b.nzb", &nzb_b)]),
        )
        .unwrap();
        std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let scan3 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(scan3.skipped_in_progress, vec![batch_zip.clone()]);
        let scan4 = engine.scan_watch_dir(true).await.unwrap();
        std::fs::set_permissions(&download_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&watch_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(scan4.enqueued_jobs.len(), 1, "scan4={scan4:?}");
        assert_eq!(scan4.failed_files.len(), 1, "scan4={scan4:?}");

        let persisted_before = store.list_watch_file_states().unwrap();
        assert_eq!(persisted_before.len(), 2, "before={persisted_before:?}");

        // Phase 3: simulate NFS/SMB/Docker unmount where watch_dir STILL EXISTS as an empty dir.
        let staged_zip = unmounted_staging.join("batch.zip");
        let staged_claim = unmounted_staging.join(&claim_name);
        std::fs::rename(&batch_zip, &staged_zip).unwrap();
        std::fs::rename(&claim_after_done, &staged_claim).unwrap();
        assert!(watch_dir.is_dir());
        assert!(std::fs::read_dir(&watch_dir).unwrap().next().is_none());

        // Direct unit verification:
        // 1) Completely empty dir must not prune persisted rows.
        // 2) Hidden-only dir (.DS_Store) must not prune persisted rows.
        // 3) Engine scan order (ensure_hydrated -> discover_candidates) across st_dev change
        //    with a non-empty sentinel file (NOT_MOUNTED) must preserve persisted rows across
        //    repeated ticks without dropping the mounted device baseline.
        let direct = WatchScanner::new();
        direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
        let (d_ready, d_skip) = direct.discover_candidates(&watch_dir, true).unwrap();
        assert!(d_ready.is_empty() && d_skip.is_empty());
        assert!(
            direct.take_pruned_paths().is_empty(),
            "empty mountpoint dir must not prune persisted rows"
        );

        let ds_store = watch_dir.join(".DS_Store");
        std::fs::write(&ds_store, b"finder").unwrap();
        direct.ensure_hydrated(&watch_dir, || Ok(persisted_before.clone()));
        let (ds_ready, ds_skip) = direct.discover_candidates(&watch_dir, true).unwrap();
        assert!(ds_ready.is_empty() && ds_skip.is_empty());
        assert!(
            direct.take_pruned_paths().is_empty(),
            ".DS_Store-only mountpoint dir must not prune persisted rows"
        );
        std::fs::remove_file(&ds_store).unwrap();

        let not_mounted = watch_dir.join("NOT_MOUNTED");
        std::fs::write(&not_mounted, b"unmounted").unwrap();
        let cur_dev = WatchScanner::watch_dir_dev(&watch_dir).expect("unix st_dev");
        let mounted_dev = cur_dev.wrapping_add(1);
        *direct.hydrated_dir.lock() = Some(HydratedWatchDir {
            dir: watch_dir.clone(),
            dev: Some(mounted_dev),
            loaded: true,
        });
        // Run engine order (ensure_hydrated -> discover_candidates) twice while unmounted:
        for tick in 1..=2 {
            let mut rehydrated_calls = 0usize;
            direct.ensure_hydrated(&watch_dir, || {
                rehydrated_calls += 1;
                Ok(persisted_before.clone())
            });
            assert_eq!(
                rehydrated_calls, 1,
                "tick {tick}: st_dev mismatch must reload persisted state"
            );
            let (dev_ready, dev_skip) = direct.discover_candidates(&watch_dir, true).unwrap();
            assert!(dev_ready.is_empty() && dev_skip.is_empty());
            assert!(
                direct.take_pruned_paths().is_empty(),
                "tick {tick}: engine-order st_dev change with NOT_MOUNTED must not prune persisted rows"
            );
            assert_eq!(
                direct.hydrated_dir.lock().as_ref().and_then(|h| h.dev),
                Some(mounted_dev),
                "tick {tick}: mounted st_dev baseline must be preserved while unmounted"
            );
        }
        std::fs::remove_file(&not_mounted).unwrap();

        // Engine scans while unmounted (empty dir) must preserve both SQLite rows across scans.
        for _ in 0..2 {
            let scan_empty = engine.scan_watch_dir(true).await.unwrap();
            assert!(scan_empty.enqueued_jobs.is_empty(), "{scan_empty:?}");
            assert!(scan_empty.failed_files.is_empty(), "{scan_empty:?}");
            assert!(scan_empty.skipped_in_progress.is_empty(), "{scan_empty:?}");
            let persisted_empty = store.list_watch_file_states().unwrap();
            assert_eq!(
                persisted_empty.len(),
                2,
                "SQLite watch_file_state rows must survive empty-dir unmount: {persisted_empty:?}"
            );
        }

        // Phase 4: simulate remount (files reappear in watch_dir).
        std::fs::rename(&staged_zip, &batch_zip).unwrap();
        std::fs::rename(&staged_claim, &claim_after_done).unwrap();

        let scan_remount1 = engine.scan_watch_dir(true).await.unwrap();
        assert!(
            scan_remount1.enqueued_jobs.is_empty(),
            "cleanup-only claim must not re-import after remount: {scan_remount1:?}"
        );
        assert!(
            !claim_after_done.exists(),
            "cleanup-only claim must be deleted after remount"
        );
        assert!(!done_nzb.exists(), "cleanup-only claim must not be restored");
        assert_eq!(scan_remount1.skipped_in_progress, vec![batch_zip.clone()]);

        let scan_remount2 = engine.scan_watch_dir(true).await.unwrap();
        assert_eq!(
            scan_remount2.enqueued_jobs.len(),
            1,
            "remount must preserve partial progress and enqueue only b.nzb: {scan_remount2:?}"
        );
        assert!(scan_remount2.failed_files.is_empty(), "{scan_remount2:?}");
        assert_eq!(scan_remount2.removed_files, vec![batch_zip.clone()]);
        assert!(!batch_zip.exists());

        let mut names: Vec<String> = engine
            .list_active_jobs()
            .unwrap()
            .into_iter()
            .map(|j| j.name)
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "AlreadyDone".to_string(),
                "EmptyMountAlpha".to_string(),
                "EmptyMountBeta".to_string(),
            ],
            "neither AlreadyDone nor EmptyMountAlpha may be duplicated after empty-dir unmount/remount"
        );
        assert!(
            store.list_watch_file_states().unwrap().is_empty(),
            "watch_file_state must be empty after remount recovery completes"
        );
    }
}
