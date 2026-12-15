use super::fs_ops::collect_intact_prefix_paths_with_summaries;
use nzbrush_core::error::Result;
use nzbrush_core::state::{FileSegmentSummary, JobFileRecord, StateStore};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-job cached snapshot of `job_files` and aggregated `job_segments` summaries shared across
/// post-processing stages.
///
/// Querying `StateStore::get_job_file_segment_summaries` scans every row for the job in
/// `job_segments` (150,000+ rows on large multi-volume releases) under the SQLite connection lock.
/// `JobFileSnapshot` loads lazily on first demand and reuses `Arc`-shared results across PAR2
/// intact-prefix discovery, RAR recovery record checks, SFV verification, completeness gating, and
/// final publish candidate classification.
///
/// Any post-processing mutation to `StateStore` segment/file state or repaired on-disk volumes
/// **must** immediately call [`Self::invalidate`] so subsequent stages never observe stale
/// pre-repair or pre-fetch summaries.
pub(super) struct JobFileSnapshot<'a> {
    store: &'a StateStore,
    nzo_id: String,
    files: Option<Arc<[JobFileRecord]>>,
    seg_summaries: Option<Arc<HashMap<usize, FileSegmentSummary>>>,
    generation: u64,
    files_load_count: u64,
    summaries_load_count: u64,
}

impl<'a> JobFileSnapshot<'a> {
    pub(super) fn new(store: &'a StateStore, nzo_id: impl Into<String>) -> Self {
        Self {
            store,
            nzo_id: nzo_id.into(),
            files: None,
            seg_summaries: None,
            generation: 0,
            files_load_count: 0,
            summaries_load_count: 0,
        }
    }

    /// Current invalidation generation counter (starts at `0`, incremented on every [`Self::invalidate`]).
    #[cfg(test)]
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of underlying `StateStore::get_job_files` SQLite loads performed by this snapshot.
    #[cfg(test)]
    pub(super) fn files_load_count(&self) -> u64 {
        self.files_load_count
    }

    /// Number of underlying `StateStore::get_job_file_segment_summaries` SQLite scans performed.
    #[cfg(test)]
    pub(super) fn summaries_load_count(&self) -> u64 {
        self.summaries_load_count
    }

    /// Drop cached file records and segment summaries and advance the snapshot generation.
    ///
    /// Must be called immediately after supplemental PAR2 downloads, PAR2 repairs/renames,
    /// RAR `.rev`/RR volume reconstructions, or duplicate-file cleanup mutations.
    pub(super) fn invalidate(&mut self) {
        self.files = None;
        self.seg_summaries = None;
        self.generation = self.generation.saturating_add(1);
    }

    /// Load or return the cached `job_files` slice for this job.
    pub(super) fn files(&mut self) -> Result<Arc<[JobFileRecord]>> {
        if let Some(ref cached) = self.files {
            return Ok(Arc::clone(cached));
        }
        let loaded: Arc<[JobFileRecord]> = Arc::from(self.store.get_job_files(&self.nzo_id)?);
        self.files_load_count = self.files_load_count.saturating_add(1);
        self.files = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    /// Load or return the cached `file_index -> FileSegmentSummary` map for this job.
    pub(super) fn segment_summaries(&mut self) -> Result<Arc<HashMap<usize, FileSegmentSummary>>> {
        if let Some(ref cached) = self.seg_summaries {
            return Ok(Arc::clone(cached));
        }
        let loaded = Arc::new(self.store.get_job_file_segment_summaries(&self.nzo_id)?);
        self.summaries_load_count = self.summaries_load_count.saturating_add(1);
        self.seg_summaries = Some(Arc::clone(&loaded));
        Ok(loaded)
    }

    /// Compute intact-prefix paths in `work_dir` using cached `files` and `seg_summaries`
    /// (populating the cache lazily if empty).
    pub(super) fn collect_intact_prefix_paths(
        &mut self,
        work_dir: &Path,
        allow_partial_verified_prefix: bool,
    ) -> HashSet<PathBuf> {
        let Ok(files) = self.files() else {
            return HashSet::new();
        };
        let summaries = self.segment_summaries().ok();
        collect_intact_prefix_paths_with_summaries(
            work_dir,
            &files,
            summaries.as_deref(),
            allow_partial_verified_prefix,
        )
    }
}
