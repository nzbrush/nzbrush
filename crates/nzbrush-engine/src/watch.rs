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

/// Watch-folder state tracking file size/mtime stability across scans to skip half-written files.
#[derive(Default)]
pub struct WatchScanner {
    hydrated: Mutex<bool>,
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

    /// Ensure persisted watch state has been hydrated from SQLite at most once before scanning.
    pub fn ensure_hydrated(&self, load: impl FnOnce() -> Result<Vec<WatchFileStateRecord>>) {
        let mut hydrated = self.hydrated.lock();
        if *hydrated {
            return;
        }
        if let Ok(records) = load() {
            self.hydrate_persisted_state(records);
            *hydrated = true;
        }
    }

    /// Clear in-memory watch tracking and re-hydrate from a fresh set of persisted records
    /// (for example after restoring a SQLite state backup).
    pub fn reset_and_hydrate(&self, records: Vec<WatchFileStateRecord>) {
        let mut hydrated = self.hydrated.lock();
        self.seen_sizes.lock().clear();
        self.dispatched_meta.lock().clear();
        self.rejected_files.lock().clear();
        self.ingested_files.lock().clear();
        self.partial_containers.lock().clear();
        self.pruned_paths.lock().clear();
        self.relocated_records.lock().clear();
        self.claimed_retries.lock().clear();
        self.hydrate_persisted_state(records);
        *hydrated = true;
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
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(_) => {
                if original_path.exists() {
                    false
                } else {
                    std::fs::rename(claim_path, original_path).is_ok()
                }
            }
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
        if !watch_dir.exists() {
            self.seen_sizes.lock().clear();
            self.dispatched_meta.lock().clear();
            self.rejected_files.lock().clear();
            self.ingested_files.lock().clear();
            self.partial_containers.lock().clear();
            self.claimed_retries.lock().clear();
            return Ok((ready, in_progress));
        }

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
}
