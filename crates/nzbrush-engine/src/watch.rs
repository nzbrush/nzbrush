use nzbrush_core::error::Result;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
}

impl WatchScanner {
    pub fn new() -> Self {
        Self::default()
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
            return Ok((ready, in_progress));
        }

        let mut raw_files: Vec<(PathBuf, Option<String>)> = Vec::new();
        for entry in std::fs::read_dir(watch_dir)? {
            let entry = entry?;
            let p = entry.path();
            if p.is_file() {
                raw_files.push((p, None));
            } else if p.is_dir() {
                let cat = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.starts_with('.'));
                if let Some(sub_cat) = cat {
                    for sub in std::fs::read_dir(&p)? {
                        let sp = sub?.path();
                        if sp.is_file() {
                            raw_files.push((sp, Some(sub_cat.clone())));
                        }
                    }
                }
            }
        }
        raw_files.sort_by(|a, b| a.0.cmp(&b.0));

        let mut seen = self.seen_sizes.lock();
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
