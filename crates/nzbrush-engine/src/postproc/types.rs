use nzbrush_core::archive::ExtractReport;
use nzbrush_core::error::Result;
use nzbrush_core::par2::{Par2RepairReport, Par2VerifyReport};
use nzbrush_core::state::{ScriptLogRecord, StageLogEntry};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

/// Millisecond and microsecond performance breakdown collected across post-processing stages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostProcPerfSnapshot {
    pub par2_verify_ms: u64,
    pub par2_reread_bytes: u64,
    pub par2_repair_ms: u64,
    pub sfv_rar_verify_ms: u64,
    pub completeness_ms: u64,
    pub unpack_ms: u64,
    pub publish_ms: u64,
    pub publish_rename_ms: u64,
    pub cleanup_ms: u64,
    pub script_ms: u64,
    pub publish_method: Option<String>,
    pub db_commit_us: u64,
}

/// Detailed post-processing execution outcome.
#[derive(Debug, Clone)]
pub enum PostProcResult {
    Completed {
        final_dir: PathBuf,
        final_files: Vec<PathBuf>,
        par2_verify: Vec<Par2VerifyReport>,
        par2_repair: Vec<Par2RepairReport>,
        used_direct_unpack: bool,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
        perf: Box<PostProcPerfSnapshot>,
    },
    /// Partial/broken output was published because `keep_broken_archives` is enabled.
    /// Broken/truncated files are marked with `.broken`, `fail_message` is populated,
    /// and post-processing scripts received a non-zero failure status.
    CompletedPartial {
        final_dir: PathBuf,
        final_files: Vec<PathBuf>,
        par2_verify: Vec<Par2VerifyReport>,
        par2_repair: Vec<Par2RepairReport>,
        used_direct_unpack: bool,
        reason: String,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
        perf: Box<PostProcPerfSnapshot>,
    },
    /// Job paused awaiting user action (e.g. password needed or unwanted ext pause or disk full).
    Paused {
        reason: String,
        stages: Vec<StageLogEntry>,
    },
    Failed {
        reason: String,
        stages: Vec<StageLogEntry>,
        script_log: Option<ScriptLogRecord>,
    },
    /// Fast-lane worker discovered heavy work (PAR2 repair/fetch, full unpack, nested PAR2,
    /// nested archive, or custom script) and hands the job back to the standard PP worker.
    DeferToStandardLane {
        reason: String,
        updated_direct_unpack_report: Option<Box<ExtractReport>>,
    },
}

/// Summary of an on-demand PAR2 recovery volume fetch pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Par2RecoveryFetchReport {
    /// Recovery volumes finalized completely (all segments verified and assembled).
    pub complete_volumes: usize,
    /// Recovery volumes only partially written to disk (missing/430 segments).
    pub partial_volumes: usize,
    /// Recovery volumes attempted that produced no usable bytes on disk.
    pub failed_volumes: usize,
    /// Total decoded bytes written across fetched recovery volumes.
    pub bytes_downloaded: u64,
}

impl Par2RecoveryFetchReport {
    /// Returns true if at least one complete or partial recovery volume file landed on disk.
    pub fn has_disk_volumes(&self) -> bool {
        self.complete_volumes > 0 || self.partial_volumes > 0
    }

    /// Returns total recovery volumes attempted in this pass.
    pub fn attempted_volumes(&self) -> usize {
        self.complete_volumes
            .saturating_add(self.partial_volumes)
            .saturating_add(self.failed_volumes)
    }

    fn format_volume_summary(&self) -> String {
        let mut parts = vec![format!("{} complete volume(s)", self.complete_volumes)];
        if self.partial_volumes > 0 {
            parts.push(format!(
                "{} partial volume(s) on disk",
                self.partial_volumes
            ));
        }
        if self.failed_volumes > 0 {
            parts.push(format!("{} failed volume(s)", self.failed_volumes));
        }
        parts.join(", ")
    }
}

pub(crate) fn format_par2_recovery_fetch_action(
    report: &Par2RecoveryFetchReport,
    added_recovery_blocks: usize,
) -> String {
    format!(
        "PAR2 recovery fetch: {} ({} usable recovery block(s) added)",
        report.format_volume_summary(),
        added_recovery_blocks
    )
}

pub(super) fn format_par2_bootstrap_action(report: &Par2RecoveryFetchReport) -> String {
    format!(
        "PAR2 missing-index bootstrap: {}",
        report.format_volume_summary()
    )
}

pub(super) fn duration_us(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1)
    }
}

/// Callback interface allowing post-processing to request extra PAR2 recovery volumes on demand.
#[allow(async_fn_in_trait)]
pub trait Par2VolumeFetcher {
    /// Return the report index and downloaded byte count only after validating
    /// and atomically replacing a single damaged original with the set's MD5.
    async fn recover_original(
        &self,
        _set: &nzbrush_core::par2::Par2Set,
        _report: &Par2VerifyReport,
        _cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Option<(usize, u64)>> {
        Ok(None)
    }

    /// Fetch up to `needed_slices` worth of undownloaded PAR2 recovery volumes belonging to `target_set_id`.
    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport>;

    /// Fetch the smallest undownloaded `.volNN+MM.par2` recovery volume for each PAR2 stem
    /// that has no already-discovered primary PAR2 set on disk (e.g. when the base `.par2`
    /// index file was missing/430 on the news server or absent from the NZB).
    fn fetch_missing_index_volumes(
        &self,
        _discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> impl std::future::Future<Output = Result<Par2RecoveryFetchReport>> + Send {
        async { Ok(Par2RecoveryFetchReport::default()) }
    }

    /// Lightweight read-only probe checking whether [`Self::fetch_missing_index_volumes`] would
    /// need to transfer recovery volumes over NNTP, allowing fast-lane workers to defer before I/O.
    fn has_missing_index_volumes(
        &self,
        _discovered_set_ids: &HashSet<[u8; 16]>,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        async { Ok(false) }
    }
}

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
// Scoped to a single engine and future. The RAII hold outlives cancellation
// paths and can overlap nested PAR2 repair or another post-processing lane.
#[derive(Clone)]
pub(crate) struct PauseContext {
    pub(crate) holds: Arc<AtomicUsize>,
    pub(crate) stop: Arc<dyn Fn() + Send + Sync>,
    pub(crate) interrupt: Arc<tokio::sync::Notify>,
    pub(crate) queue: Arc<tokio::sync::Notify>,
}
tokio::task_local!(pub(crate) static PAUSE_CONTEXT: PauseContext);
pub(crate) struct StageHold(PauseContext);
impl Drop for StageHold {
    fn drop(&mut self) {
        if self.0.holds.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.queue.notify_waiters();
        }
    }
}
impl PauseContext {
    // Capture on the originating async task. Only take a hold once the
    // blocking worker has acquired all required I/O slots.
    pub(super) fn capture(enabled: bool) -> Option<Self> {
        if !enabled {
            return None;
        }
        PAUSE_CONTEXT.try_with(Clone::clone).ok()
    }

    pub(super) fn hold(&self) -> StageHold {
        let first = self.holds.fetch_add(1, Ordering::SeqCst) == 0;
        let hold = StageHold(self.clone());
        if first {
            (self.stop)();
            self.interrupt.notify_waiters();
        }
        hold
    }
}

pub(crate) fn hold_downloads(enabled: bool) -> Option<StageHold> {
    PauseContext::capture(enabled)
        .as_ref()
        .map(PauseContext::hold)
}
