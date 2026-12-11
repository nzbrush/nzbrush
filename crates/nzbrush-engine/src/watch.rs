use nzbrush_core::error::Result;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Candidate file discovered in watch directory.
#[derive(Debug, Clone)]
pub struct WatchCandidate {
    pub path: PathBuf,
    pub filename: String,
    pub subdir_category: Option<String>,
}

/// Summary of one watch-directory scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WatchScanReport {
    pub enqueued_jobs: Vec<String>,
    pub skipped_in_progress: Vec<PathBuf>,
    pub failed_files: Vec<(PathBuf, String)>,
    pub removed_files: Vec<PathBuf>,
}

/// Watch-folder state tracking file size/mtime stability across scans to skip half-written files.
#[derive(Default)]
pub struct WatchScanner {
    seen_sizes: Mutex<HashMap<PathBuf, (u64, Option<SystemTime>)>>,
    dispatched_meta: Mutex<HashMap<PathBuf, (u64, Option<SystemTime>)>>,
    rejected_files: Mutex<HashMap<PathBuf, (u64, Option<SystemTime>)>>,
}

impl WatchScanner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cache `(path, len, mtime)` for a rejected/unparseable watch file so subsequent scans skip
    /// it (and avoid re-running `pre_script` every 2 scans forever) until the file is modified or
    /// replaced on disk.
    pub fn record_rejected(&self, path: &Path) {
        let meta_sig = self
            .dispatched_meta
            .lock()
            .remove(path)
            .or_else(|| {
                std::fs::metadata(path)
                    .ok()
                    .map(|m| (m.len(), m.modified().ok()))
            });
        if let Some(sig) = meta_sig {
            self.rejected_files.lock().insert(path.to_path_buf(), sig);
        }
    }

    /// Clear temporary tracking for an accepted/removed candidate.
    pub fn clear_candidate(&self, path: &Path) {
        self.dispatched_meta.lock().remove(path);
        self.rejected_files.lock().remove(path);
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
        let mut dispatched = self.dispatched_meta.lock();
        seen.retain(|p, _| present_paths.contains(p));
        rejected.retain(|p, _| present_paths.contains(p));
        dispatched.retain(|p, _| present_paths.contains(p));

        for (path, subdir_category) in raw_files {
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let lower = fname.to_ascii_lowercase();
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
}
