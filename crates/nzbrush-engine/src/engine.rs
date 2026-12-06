use crate::fault::FaultInjector;
use crate::http_client::{explain_http_proxy_route, fetch_nzb_url};
use crate::indexer::{search_indexers, test_indexer, IndexerSearchResponse};
use crate::notify::{NotificationDeliveryRecord, Notifier};
use crate::postproc::{
    run_post_processing, sanitize_error_paths_for_config, Par2VolumeFetcher, PostProcResult,
};
use crate::rss::{
    evaluate_rss_rules, fetch_rss_feed_detailed, reevaluate_stored_feed_items, RssPollReport,
};
use crate::scripts::{run_end_of_queue_script, run_pre_queue_script};
use crate::watch::{WatchScanReport, WatchScanner};
use jiff::tz::Offset;
use jiff::Timestamp;
use futures::stream::{FuturesUnordered, StreamExt};
use nzbrush_core::archive::{
    is_first_rar_volume, resolve_password_candidates, DirectUnpacker, ExtractReport,
};
use nzbrush_core::category::{
    extract_filename_category_prefix, resolve_category, CategoryInputs,
};
use nzbrush_core::config::{
    redact_url_secrets, CategoryConfig, Config, DupAction, IndexerConfig, NotificationChannel,
    NotifyEvent, PostProcessLevel, Priority, RssFeedConfig, ScheduleAction, ScheduleItem,
    ServerConfig, SortingRule,
};
use nzbrush_core::sorting::assert_within_allowed_roots;
use nzbrush_nntp::client::NntpConnection;
use nzbrush_nntp::proxy::is_no_proxy;
use nzbrush_core::dedup::{check_duplicate, smart_dedup_key, DupDecision};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::nzb::{
    extract_braced_password, extract_nzbs_from_container, extract_nzbs_from_container_owned,
    parse_nzb, strip_braced_password,
};
use nzbrush_core::par2::{
    compute_par2_range_crc_fragments, count_recovery_slices_for_set, load_par2_files,
    verify_par2_range_fast, Par2FileSpec, Par2SliceCrcFragment, StreamingPar2Snapshot,
    StreamingPar2Verifier,
};
use nzbrush_core::schedule::{due_schedules_at, startup_effective_actions};
use nzbrush_core::state::{
    CleanRestartFileRecord, HistoryRecord, JobFileRecord, JobRecord, JobSegmentRecord, JobSource,
    JobStatus, QueueRepairReport, RssItemRecord, ScriptLogRecord, SegmentState, ServerStatsRecord,
    StageLogEntry, StateStore, WarningEntry,
};
use nzbrush_core::storage::{FileAssembler, ResourceLimiter};
use nzbrush_core::yenc::{decode_yenc, YencFrame};
use nzbrush_nntp::pool::{
    DynamicWorkItem, FetchStreamOptions, FetchWorkItem, FetchWorkResult, ProviderAuthFailure,
    ProviderPool, ProviderWaitScope, RequiredServerFailure, StreamControl,
    TemporaryProviderUnavailable,
};
use nzbrush_nntp::protocol::NntpError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{mpsc, Semaphore};

/// Options supplied when submitting an NZB via API/UI/Watch/RSS/Indexer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AddJobOptions {
    pub name: Option<String>,
    pub category: Option<String>,
    pub priority: Option<Priority>,
    pub pp: Option<PostProcessLevel>,
    pub script: Option<String>,
    pub password: Option<String>,
    pub rss_rule_cat: Option<String>,
    pub rss_feed_cat: Option<String>,
    pub watch_subdir_cat: Option<String>,
    pub failure_url: Option<String>,
    pub indexer_header_pw: Option<String>,
    pub source_kind: String,
    pub source_origin: String,
    pub original_filename: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddJobOutcome {
    pub accepted: bool,
    pub nzo_ids: Vec<String>,
    pub warnings: Vec<String>,
    pub rejected_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteItemReport {
    pub nzo_id: String,
    pub name: String,
    pub record_removed: bool,
    pub files_requested: bool,
    pub files_deleted: bool,
    pub target_path: Option<String>,
    pub file_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerTestResult {
    pub ok: bool,
    pub category: String,
    pub message: String,
    pub latency_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirBenchmarkResult {
    pub target: String,
    pub path: String,
    pub write_mb_s: f64,
    pub read_mb_s: f64,
    pub sample_bytes: usize,
    pub measured_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanFolderInfo {
    pub folder: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub has_nzb: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanActionResult {
    pub folder: String,
    pub action: String,
    pub ok: bool,
    pub nzo_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeLogEntry {
    pub time: i64,
    pub level: u8,
    pub level_name: String,
    pub component: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssPreviewItem {
    pub guid: String,
    pub title: String,
    pub size_bytes: u64,
    pub category: String,
    pub pub_date: i64,
    pub decision: String,
    pub matched_rule_index: Option<usize>,
    pub effective_category: Option<String>,
    pub effective_priority: Option<String>,
    pub effective_pp: Option<i32>,
    pub effective_script: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RssPreviewReport {
    pub feed_name: String,
    pub is_first_poll: bool,
    pub items: Vec<RssPreviewItem>,
    pub url_errors: Vec<(String, String)>,
}

/// Runtime diagnostic snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineDiagnostics {
    pub global_paused: bool,
    pub pp_paused: bool,
    pub paused_categories: Vec<String>,
    pub bandwidth_limit_bps: u64,
    pub active_connections: usize,
    pub total_bytes_downloaded: u64,
    pub total_retries: u64,
    pub current_cache_bytes: usize,
    pub peak_cache_bytes: usize,
    pub disk_bytes_written: u64,
    pub disk_write_ops: u64,
    pub disk_bytes_read: u64,
    pub disk_read_ops: u64,
    pub quota_paused: bool,
    pub last_pause_reason: Option<String>,
    pub pause_until_ts: Option<i64>,
    pub pause_remaining_secs: u64,
    pub current_bytes_per_sec: f64,
    pub expiry_warnings: Vec<String>,
}

/// Hand-off payload passed from Download worker to concurrent Post-Processing worker.
struct PendingPostProcData {
    streaming_par2: Arc<StreamingPar2Verifier>,
    direct_unpack_report: Option<ExtractReport>,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
}

/// In-process snapshot of a cleanly flushed partial file for zero-reread pause/resume.
struct CleanFileResumeState {
    filename: String,
    assembler: Option<FileAssembler>,
    ranges: Vec<(u64, u64)>,
    verified_segment_count: usize,
    file_len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ctime: Option<(i64, u32)>,
    #[cfg(unix)]
    dev_ino: Option<(u64, u64)>,
    total_size: Option<u64>,
    declared_crc32: Option<u32>,
    direct_write: bool,
    cache_limit_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct DiskFileSignature {
    file_len: u64,
    mtime_sec: Option<i64>,
    mtime_nsec: Option<u32>,
    ctime_sec: Option<i64>,
    ctime_nsec: Option<u32>,
    dev: Option<i64>,
    ino: Option<i64>,
}

fn system_time_to_unix_parts(st: Option<SystemTime>) -> (Option<i64>, Option<u32>) {
    let Some(t) = st else {
        return (None, None);
    };
    match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (Some(d.as_secs() as i64), Some(d.subsec_nanos())),
        Err(_) => (None, None),
    }
}

fn capture_disk_file_signature(path: &Path) -> Option<DiskFileSignature> {
    let meta = std::fs::metadata(path).ok()?;
    let (mtime_sec, mtime_nsec) = system_time_to_unix_parts(meta.modified().ok());
    #[cfg(unix)]
    let (ctime_sec, ctime_nsec, dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.ctime()),
            u32::try_from(meta.ctime_nsec()).ok(),
            Some(meta.dev() as i64),
            Some(meta.ino() as i64),
        )
    };
    #[cfg(not(unix))]
    let (ctime_sec, ctime_nsec, dev, ino) = (None, None, None, None);
    Some(DiskFileSignature {
        file_len: meta.len(),
        mtime_sec,
        mtime_nsec,
        ctime_sec,
        ctime_nsec,
        dev,
        ino,
    })
}

fn disk_signature_matches(path: &Path, rec: &CleanRestartFileRecord) -> bool {
    let Some(sig) = capture_disk_file_signature(path) else {
        return false;
    };
    let ctime_ok = match (rec.ctime_sec, rec.ctime_nsec) {
        (Some(cs), Some(cn)) => sig.ctime_sec == Some(cs) && sig.ctime_nsec == Some(cn),
        (Some(cs), None) => sig.ctime_sec == Some(cs),
        (None, _) => true,
    };
    sig.file_len == rec.file_len
        && sig.mtime_sec == rec.mtime_sec
        && sig.mtime_nsec == rec.mtime_nsec
        && ctime_ok
        && sig.dev == rec.dev
        && sig.ino == rec.ino
}

fn cached_resume_matches_disk(path: &Path, cached: &CleanFileResumeState) -> bool {
    std::fs::metadata(path)
        .map(|meta| {
            let base_ok = meta.len() == cached.file_len && meta.modified().ok() == cached.modified;
            #[cfg(unix)]
            let unix_ok = {
                use std::os::unix::fs::MetadataExt;
                let ino_ok = cached.dev_ino == Some((meta.dev(), meta.ino()));
                let ctime_ok = u32::try_from(meta.ctime_nsec())
                    .ok()
                    .map(|ns| cached.ctime == Some((meta.ctime(), ns)))
                    .unwrap_or(false);
                ino_ok && ctime_ok
            };
            #[cfg(not(unix))]
            let unix_ok = true;
            base_ok && unix_ok
        })
        .unwrap_or(false)
}

/// Active streaming download control entry registered on `NzbEngine` so pause/cancel/shutdown
/// flip `StreamControl` synchronously before returning.
struct ActiveStreamEntry {
    id: u64,
    nzo_id: String,
    category_lower: String,
    is_force: bool,
    control: StreamControl,
}

/// Handles to the 5 background daemon loops spawned by `NzbEngine::spawn_background_loops`.
pub struct BackgroundLoops {
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl BackgroundLoops {
    pub fn abort_all(&self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

impl Drop for BackgroundLoops {
    fn drop(&mut self) {
        self.abort_all();
    }
}

struct PausedDirectUnpackState {
    unpacker: DirectUnpacker,
    next_du_order: usize,
    completed_for_du: BTreeMap<usize, Option<PathBuf>>,
    flat_unpack: bool,
    unpack_dir: PathBuf,
}

#[derive(Debug, Clone)]
struct DeferredJobWait {
    server_name: String,
    until: Instant,
    server_success_epoch: u64,
}

/// Core NZBrush orchestration engine coordinating concurrent download & post-processing,
/// PAR2, Direct Unpack, watch folder, RSS, indexers, schedules, scripts, and notifications.
pub struct NzbEngine {
    pub config: Mutex<Config>,
    config_path: Option<PathBuf>,
    store: Arc<StateStore>,
    pool: Arc<ProviderPool>,
    pub limiter: Arc<ResourceLimiter>,
    pub faults: Arc<FaultInjector>,
    pub notifier: Arc<Notifier>,
    watch_scanner: WatchScanner,

    /// Real async semaphore enforcing `max_open_file_handles`.
    open_handles_sem: Arc<Semaphore>,
    /// Handoff map between Download worker and concurrent Post-Processing worker.
    pending_postproc: Mutex<HashMap<String, PendingPostProcData>>,
    /// In-flight post-processing jobs' streaming PAR2 verifiers so pre-publish shutdown can still
    /// persist clean-restart checkpoints without full-job disk re-reads.
    active_postproc_par2: Mutex<HashMap<String, Arc<StreamingPar2Verifier>>>,
    /// In-process clean pause/resume cache avoiding full-file disk re-reads on pause -> resume.
    clean_resume_cache: Mutex<HashMap<(String, usize), CleanFileResumeState>>,
    /// In-process clean pause/resume streaming PAR2 state keyed by `nzo_id`.
    clean_par2_cache: Mutex<HashMap<String, StreamingPar2Verifier>>,
    /// In-process pause/resume Direct Unpack state keyed by `nzo_id` so pausing a running
    /// download preserves extracted progress in `_UNPACK_` and resumes from the next volume
    /// without re-reading or rewriting already-unpacked volumes.
    paused_direct_unpack_cache: Mutex<HashMap<String, PausedDirectUnpackState>>,
    /// Event-driven wakeup for idle background worker loops.
    queue_notify: Arc<tokio::sync::Notify>,
    /// Jobs currently being downloaded or post-processed (prevents double-picking across concurrent workers).
    active_download_ids: Mutex<HashSet<String>>,
    active_postproc_ids: Mutex<HashSet<String>>,

    global_paused: AtomicBool,
    pp_paused: AtomicBool,
    quota_paused: AtomicBool,
    paused_categories: Mutex<HashSet<String>>,
    paused_jobs: Mutex<HashSet<String>>,
    cancelled_jobs: Mutex<HashSet<String>>,
    last_pause_reason: Mutex<Option<String>>,
    pause_until: Mutex<Option<Timestamp>>,
    provider_limit_backoff_until: Mutex<Option<Timestamp>>,
    provider_auth_paused: AtomicBool,
    last_provider_pause_key: Mutex<Option<String>>,
    recorded_provider_warnings: Mutex<HashSet<String>>,
    pp_provider_paused_jobs: Mutex<HashSet<String>>,
    /// Per-job provider-wait deferrals (`ProviderWaitScope::JobOnly`) so a job waiting on a
    /// temporarily unavailable backup provider does not pause unrelated jobs on healthy primaries.
    deferred_jobs: Mutex<HashMap<String, DeferredJobWait>>,
    /// Per-job retry wave counter `(rounds, last_wave_id, pending_at_defer)` for
    /// `ProviderWaitScope::JobOnly` so multiple jobs sharing one degraded backup provider
    /// never dilute each other's retry budget and recovery wakes do not refill budget unless
    /// the job completed at least one segment.
    deferred_job_rounds: Mutex<HashMap<String, (usize, u64, usize)>>,
    /// Runtime log level (0=Error/Warn, 1=Info, 2=Debug)
    log_level: AtomicU8,
    recent_logs: Mutex<VecDeque<RuntimeLogEntry>>,
    download_dir_bench: Mutex<Option<DirBenchmarkResult>>,
    complete_dir_bench: Mutex<Option<DirBenchmarkResult>>,
    /// Maps nzo_id -> indexer header password (not persisted in plain logs)
    indexer_passwords: Mutex<HashMap<String, String>>,
    /// Tracks whether queue was previously non-empty to fire end-of-queue script/notification exactly once
    queue_was_active: AtomicBool,
    completed_since_idle: AtomicUsize,
    processed_since_idle: AtomicUsize,
    quota_bytes_used: AtomicU64,
    restart_requested: AtomicBool,
    restart_notify: Arc<tokio::sync::Notify>,
    shutdown_requested: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    active_download_workers: AtomicUsize,
    active_postproc_workers: AtomicUsize,
    flush_done_notify: Arc<tokio::sync::Notify>,
    active_streams: Mutex<Vec<ActiveStreamEntry>>,
    next_stream_id: AtomicU64,
}

impl NzbEngine {
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        Self::new_inner(cfg, None)
    }

    /// Construct an engine bound to a TOML configuration path so runtime config mutations persist
    /// across restarts.
    pub fn with_config_path(cfg: Config, config_path: PathBuf) -> Result<Arc<Self>> {
        Self::new_inner(cfg, Some(config_path))
    }

    fn new_inner(mut cfg: Config, config_path: Option<PathBuf>) -> Result<Arc<Self>> {
        cfg.ensure_dirs()?;
        // Clean up any leftover upload temp files from an abrupt previous shutdown.
        let _ = std::fs::remove_dir_all(cfg.admin_dir.join("upload_tmp"));
        if cfg.bandwidth_limit_bps == 0 && cfg.bandwidth_max_bps > 0 {
            cfg.bandwidth_limit_bps = cfg.bandwidth_max_bps;
        }
        let db_path = cfg.admin_dir.join("nzbrush_state.db");
        let store = Arc::new(StateStore::open(db_path)?);
        let persisted_stats = store.list_server_stats().unwrap_or_default();
        let pool = Arc::new(ProviderPool::new(
            cfg.servers.clone(),
            cfg.proxy.clone(),
            cfg.articles_per_request,
            cfg.max_art_tries,
            cfg.bandwidth_limit_bps,
            &persisted_stats,
        ));
        let limiter = Arc::new(ResourceLimiter::new(
            cfg.article_cache_limit_bytes,
            cfg.max_inflight_articles,
            cfg.max_open_file_handles,
        ));

        let open_handles_sem = Arc::new(Semaphore::new(cfg.max_open_file_handles.max(4)));

        let engine = Arc::new(Self {
            config: Mutex::new(cfg),
            config_path,
            store,
            pool,
            limiter,
            faults: Arc::new(FaultInjector::new()),
            notifier: Arc::new(Notifier::new()),
            watch_scanner: WatchScanner::new(),
            open_handles_sem,
            pending_postproc: Mutex::new(HashMap::new()),
            active_postproc_par2: Mutex::new(HashMap::new()),
            clean_resume_cache: Mutex::new(HashMap::new()),
            clean_par2_cache: Mutex::new(HashMap::new()),
            paused_direct_unpack_cache: Mutex::new(HashMap::new()),
            queue_notify: Arc::new(tokio::sync::Notify::new()),
            active_download_ids: Mutex::new(HashSet::new()),
            active_postproc_ids: Mutex::new(HashSet::new()),
            global_paused: AtomicBool::new(false),
            pp_paused: AtomicBool::new(false),
            quota_paused: AtomicBool::new(false),
            paused_categories: Mutex::new(HashSet::new()),
            paused_jobs: Mutex::new(HashSet::new()),
            cancelled_jobs: Mutex::new(HashSet::new()),
            last_pause_reason: Mutex::new(None),
            pause_until: Mutex::new(None),
            provider_limit_backoff_until: Mutex::new(None),
            provider_auth_paused: AtomicBool::new(false),
            last_provider_pause_key: Mutex::new(None),
            recorded_provider_warnings: Mutex::new(HashSet::new()),
            pp_provider_paused_jobs: Mutex::new(HashSet::new()),
            deferred_jobs: Mutex::new(HashMap::new()),
            deferred_job_rounds: Mutex::new(HashMap::new()),
            log_level: AtomicU8::new(1),
            recent_logs: Mutex::new(VecDeque::with_capacity(512)),
            download_dir_bench: Mutex::new(None),
            complete_dir_bench: Mutex::new(None),
            indexer_passwords: Mutex::new(HashMap::new()),
            queue_was_active: AtomicBool::new(false),
            completed_since_idle: AtomicUsize::new(0),
            processed_since_idle: AtomicUsize::new(0),
            quota_bytes_used: AtomicU64::new(0),
            restart_requested: AtomicBool::new(false),
            restart_notify: Arc::new(tokio::sync::Notify::new()),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            active_download_workers: AtomicUsize::new(0),
            active_postproc_workers: AtomicUsize::new(0),
            flush_done_notify: Arc::new(tokio::sync::Notify::new()),
            active_streams: Mutex::new(Vec::new()),
            next_stream_id: AtomicU64::new(1),
        });

        // Apply startup schedule recomputation
        let startup_actions = {
            let c = engine.config.lock();
            startup_effective_actions(&c.schedules, Timestamp::now())
        };
        for act in startup_actions {
            engine.apply_sync_schedule_action(&act);
        }

        Ok(engine)
    }

    /// Return the bound configuration file path if explicitly set.
    pub fn config_path(&self) -> Option<PathBuf> {
        self.config_path.clone()
    }

    /// Persist the current in-memory configuration to `config_path` if configured.
    /// Runtime-only speedlimit percentage and active limit are excluded so they reset on restart,
    /// while `bandwidth_max_bps` persists in TOML.
    pub fn persist_config(&self) -> Result<()> {
        let Some(ref path) = self.config_path else {
            return Ok(());
        };
        let mut cfg = self.config.lock().clone();
        cfg.speedlimit_percent = None;
        cfg.bandwidth_limit_bps = 0;
        cfg.save_toml(path)
    }

    // ── Queue, history, warnings, RSS & state DB facade ────────────────────────

    pub fn list_active_jobs(&self) -> Result<Vec<JobRecord>> {
        self.store.list_active_jobs()
    }

    pub fn get_job(&self, nzo_id: &str) -> Result<Option<JobRecord>> {
        self.store.get_job(nzo_id)
    }

    pub fn update_job_record(&self, job: &JobRecord) -> Result<()> {
        self.store.update_job(job)
    }

    pub fn get_job_files(&self, nzo_id: &str) -> Result<Vec<JobFileRecord>> {
        self.store.get_job_files(nzo_id)
    }

    pub fn update_job_file_meta(
        &self,
        nzo_id: &str,
        file_index: usize,
        actual_total_size: Option<u64>,
        declared_crc32: Option<u32>,
        completed: bool,
    ) -> Result<()> {
        self.store.update_job_file_meta(
            nzo_id,
            file_index,
            actual_total_size,
            declared_crc32,
            completed,
        )
    }

    pub fn get_file_segments(
        &self,
        nzo_id: &str,
        file_index: usize,
    ) -> Result<Vec<JobSegmentRecord>> {
        self.store.get_file_segments(nzo_id, file_index)
    }

    pub fn mark_segments_verified_batch(
        &self,
        nzo_id: &str,
        file_index: usize,
        updates: &[(u32, u64, u64, u32)],
        delta_job_bytes: u64,
    ) -> Result<()> {
        self.store
            .mark_segments_verified_batch(nzo_id, file_index, updates, delta_job_bytes)
    }

    pub fn list_history(
        &self,
        archived: bool,
        failed_only: bool,
        category: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<HistoryRecord>> {
        self.store
            .list_history(archived, failed_only, category, search)
    }

    pub fn get_history_item(&self, nzo_id: &str) -> Result<Option<HistoryRecord>> {
        self.store.get_history_item(nzo_id)
    }

    pub fn upsert_history_record(&self, rec: &HistoryRecord) -> Result<()> {
        self.store.upsert_history(rec)
    }

    pub fn archive_history_item(&self, nzo_id: &str, archived: bool) -> Result<bool> {
        self.store.archive_history_item(nzo_id, archived)
    }

    pub fn purge_history(&self) -> Result<usize> {
        self.store.purge_history()
    }

    pub fn record_warning(&self, kind: &str, text: &str) -> Result<()> {
        self.store.record_warning(kind, text)
    }

    pub fn list_warnings(&self) -> Result<Vec<WarningEntry>> {
        self.store.list_warnings()
    }

    pub fn clear_warnings(&self) -> Result<()> {
        self.store.clear_warnings()
    }

    pub fn insert_script_log(&self, rec: &ScriptLogRecord) -> Result<()> {
        self.store.insert_script_log(rec)
    }

    pub fn get_script_logs(&self, nzo_id: &str) -> Result<Vec<ScriptLogRecord>> {
        self.store.get_script_logs(nzo_id)
    }

    pub fn get_last_script_line(&self, nzo_id: &str) -> Result<String> {
        self.store.get_last_script_line(nzo_id)
    }

    pub fn list_rss_items(&self, feed_name: &str) -> Result<Vec<RssItemRecord>> {
        self.store.list_rss_items(feed_name)
    }

    pub fn state_db_path(&self) -> &Path {
        self.store.db_path()
    }

    pub fn backup_state_db(&self, dest_path: &Path) -> Result<()> {
        self.store.backup_to(dest_path)
    }

    /// Restore the state database from a backup and invalidate in-memory resume/PAR2/unpack
    /// caches so runtime state cannot diverge from the restored database.
    pub fn restore_state_db(&self, backup_path: &Path) -> Result<()> {
        self.store.restore_from(backup_path)?;
        self.clean_resume_cache.lock().clear();
        self.clean_par2_cache.lock().clear();
        self.paused_direct_unpack_cache.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        Ok(())
    }

    // ── NNTP provider pool facade ──────────────────────────────────────────────

    pub fn server_stats(&self) -> Vec<ServerStatsRecord> {
        self.pool.all_stats()
    }

    pub fn server_runtime_metrics(&self) -> HashMap<String, (usize, usize, u64)> {
        self.pool.server_runtime_metrics()
    }

    /// Reset runtime statistics for one named server or all servers and persist the reset
    /// snapshot into the state store atomically.
    pub fn reset_server_stats(
        &self,
        server_name: Option<&str>,
        scope: &str,
    ) -> Vec<ServerStatsRecord> {
        let updated = self.pool.reset_server_stats(server_name, scope);
        for st in &updated {
            let _ = self.store.upsert_server_stats(st);
        }
        updated
    }

    pub async fn disconnect_idle_connections(&self) {
        self.pool.disconnect_idle().await;
    }

    pub fn set_connection_limit_backoff_base(&self, base: Duration) {
        self.pool.set_connection_limit_backoff_base(base);
    }

    pub fn provider_success_epoch(&self, server_name: &str) -> u64 {
        self.pool.provider_success_epoch(server_name)
    }

    pub fn clear_provider_backoff_for_server(&self, server_name: &str) {
        self.pool.clear_provider_backoff_for_server(server_name);
    }

    pub fn next_escalated_pause_for_server_name(&self, server_name: &str) -> (u64, bool, u64) {
        self.pool.next_escalated_pause_for_server_name(server_name)
    }

    pub fn config_snapshot(&self) -> Config {
        self.config.lock().clone()
    }

    pub fn update_config<F: FnOnce(&mut Config)>(&self, f: F) {
        {
            let mut cfg = self.config.lock();
            let prev_max = cfg.bandwidth_max_bps;
            f(&mut cfg);
            if cfg.bandwidth_max_bps != prev_max {
                if let Some(pct) = cfg.speedlimit_percent {
                    cfg.bandwidth_limit_bps = if pct == 0 || cfg.bandwidth_max_bps == 0 {
                        0
                    } else {
                        ((cfg.bandwidth_max_bps as u128 * pct as u128) / 100) as u64
                    };
                } else {
                    cfg.bandwidth_limit_bps = cfg.bandwidth_max_bps;
                }
            }
            self.pool
                .apply_network_config(cfg.proxy.clone(), cfg.bandwidth_limit_bps);
        }
        self.notify_queue();
        let _ = self.persist_config();
    }

    fn notify_queue(&self) {
        self.queue_notify.notify_waiters();
    }

    fn clear_clean_resume_cache_for_job(&self, nzo_id: &str) {
        self.clean_resume_cache
            .lock()
            .retain(|(id, _), _| id != nzo_id);
        self.clean_par2_cache.lock().remove(nzo_id);
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        let _ = self.store.clear_clean_restart_state(nzo_id);
    }

    fn save_paused_direct_unpack(
        &self,
        nzo_id: &str,
        direct_unpacker: &mut Option<DirectUnpacker>,
        next_du_order: usize,
        completed_for_du: BTreeMap<usize, Option<PathBuf>>,
        flat_unpack: bool,
    ) {
        if self.is_shutdown_requested() || self.cancelled_jobs.lock().contains(nzo_id) {
            drop(direct_unpacker.take());
            return;
        }
        if let Some(mut du) = direct_unpacker.take() {
            if !du.is_aborted() && du.is_started() {
                du.flush_active_files();
                let unpack_dir = du.unpack_dir().to_path_buf();
                let replaced = {
                    let mut guard = self.paused_direct_unpack_cache.lock();
                    guard
                        .insert(
                            nzo_id.to_string(),
                            PausedDirectUnpackState {
                                unpacker: du,
                                next_du_order,
                                completed_for_du,
                                flat_unpack,
                                unpack_dir,
                            },
                        )
                        .map(|mut st| {
                            st.unpacker.detach_unpack_dir();
                            st
                        })
                };
                drop(replaced);
                // Re-check after insert so a concurrent shutdown or job delete never leaves a
                // paused DirectUnpacker behind (avoiding nested mutex acquisition).
                if self.is_shutdown_requested() || self.cancelled_jobs.lock().contains(nzo_id) {
                    let dropped = {
                        let mut guard = self.paused_direct_unpack_cache.lock();
                        guard.remove(nzo_id).map(|mut st| {
                            st.unpacker.detach_unpack_dir();
                            st
                        })
                    };
                    drop(dropped);
                }
            }
        }
    }

    fn persist_clean_restart_checkpoint(
        &self,
        job: &JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        mut leftover_clean_files: HashMap<usize, CleanRestartFileRecord>,
        streaming_par2: &mut StreamingPar2Verifier,
    ) {
        let nzo_id = &job.nzo_id;
        let work_dir = &job.work_dir;
        let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();

        // 1. Flush and close every active partial file, capturing exact post-flush disk signatures.
        let keys: Vec<usize> = active_files.keys().copied().collect();
        for file_idx in keys {
            if let Some(mut af) = active_files.remove(&file_idx) {
                leftover_clean_files.remove(&file_idx);
                let flush_ok =
                    af.assembler.flush_all().is_ok() && af.assembler.cached_bytes() == 0;
                af.assembler.close_open_file();
                if !flush_ok {
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                }
                if af.verified_segment_count == 0 {
                    continue;
                }
                let Some(checkpoint) = af.assembler.resume_checkpoint() else {
                    continue;
                };
                let Some(sig) = capture_disk_file_signature(&af.fpath) else {
                    streaming_par2.clear_file_state(&af.file.filename);
                    continue;
                };
                let total_size = checkpoint.total_size.or(af.last_total_size);
                let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
                records_by_idx.insert(
                    file_idx,
                    CleanRestartFileRecord {
                        file_index: file_idx,
                        filename: af.file.filename.clone(),
                        completed: false,
                        file_len: sig.file_len,
                        mtime_sec: sig.mtime_sec,
                        mtime_nsec: sig.mtime_nsec,
                        ctime_sec: sig.ctime_sec,
                        ctime_nsec: sig.ctime_nsec,
                        dev: sig.dev,
                        ino: sig.ino,
                        verified_segment_count: af.verified_segment_count,
                        total_size,
                        declared_crc32,
                        ranges: checkpoint.ranges,
                    },
                );
            }
        }

        // 2. Preserve any unadmitted clean partial file checkpoints from an earlier clean shutdown.
        for (file_idx, rec) in leftover_clean_files {
            if !rec.completed {
                records_by_idx.entry(file_idx).or_insert(rec);
            }
        }

        // 3. Record disk signatures for already-completed data files so restart trusts their
        //    persisted PAR2 slice conclusions only if untouched on disk.
        if let Ok(job_files) = self.store.get_job_files(nzo_id) {
            for f in job_files {
                if f.deleted || !f.completed || f.is_par2 || f.is_par2_recovery {
                    continue;
                }
                if records_by_idx.contains_key(&f.file_index) {
                    continue;
                }
                let fpath = work_dir.join(&f.filename);
                if let Some(sig) = capture_disk_file_signature(&fpath) {
                    records_by_idx.insert(
                        f.file_index,
                        CleanRestartFileRecord {
                            file_index: f.file_index,
                            filename: f.filename,
                            completed: true,
                            file_len: sig.file_len,
                            mtime_sec: sig.mtime_sec,
                            mtime_nsec: sig.mtime_nsec,
                            ctime_sec: sig.ctime_sec,
                            ctime_nsec: sig.ctime_nsec,
                            dev: sig.dev,
                            ino: sig.ino,
                            verified_segment_count: 0,
                            total_size: f.actual_total_size,
                            declared_crc32: f.declared_crc32,
                            ranges: Vec::new(),
                        },
                    );
                } else {
                    streaming_par2.clear_file_state(&f.filename);
                }
            }
        }

        let records: Vec<CleanRestartFileRecord> = records_by_idx.into_values().collect();
        let snap_json = if cfg.par2_streaming_verify {
            let snap = streaming_par2.export_snapshot(cfg.par2_full_md5_verify);
            if snap.is_empty() {
                None
            } else {
                serde_json::to_string(&snap).ok()
            }
        } else {
            None
        };

        if !records.is_empty() || snap_json.is_some() {
            let _ = self
                .store
                .save_clean_restart_state(nzo_id, &records, snap_json.as_deref());
        }
    }

    fn save_clean_resume_state_for_file(
        &self,
        nzo_id: &str,
        file_idx: usize,
        mut af: ActiveFileState,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        const MAX_CACHED_ASSEMBLERS: usize = 16;
        if af.assembler.flush_all().is_err() || af.assembler.cached_bytes() != 0 {
            return;
        }
        if af.verified_segment_count == 0 {
            return;
        }
        let Some(checkpoint) = af.assembler.resume_checkpoint() else {
            return;
        };
        let Ok(meta) = std::fs::metadata(&af.fpath) else {
            return;
        };
        let total_size = checkpoint.total_size.or(af.last_total_size);
        let declared_crc32 = checkpoint.declared_crc32.or(af.last_declared_crc32);
        let mut cache = self.clean_resume_cache.lock();
        let open_assemblers = cache.values().filter(|v| v.assembler.is_some()).count();
        let keep_assembler = if open_assemblers < MAX_CACHED_ASSEMBLERS {
            Some(af.assembler)
        } else {
            None
        };
        cache.insert(
            (nzo_id.to_string(), file_idx),
            CleanFileResumeState {
                filename: af.file.filename.clone(),
                assembler: keep_assembler,
                ranges: checkpoint.ranges,
                verified_segment_count: af.verified_segment_count,
                file_len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                ctime: {
                    use std::os::unix::fs::MetadataExt;
                    u32::try_from(meta.ctime_nsec())
                        .ok()
                        .map(|ns| (meta.ctime(), ns))
                },
                #[cfg(unix)]
                dev_ino: {
                    use std::os::unix::fs::MetadataExt;
                    Some((meta.dev(), meta.ino()))
                },
                total_size,
                declared_crc32,
                direct_write,
                cache_limit_bytes,
            },
        );
    }

    fn save_clean_resume_state(
        &self,
        nzo_id: &str,
        active_files: &mut HashMap<usize, ActiveFileState>,
        streaming_par2: StreamingPar2Verifier,
        direct_write: bool,
        cache_limit_bytes: usize,
    ) {
        let keys: Vec<usize> = active_files.keys().copied().collect();
        for file_idx in keys {
            if let Some(af) = active_files.remove(&file_idx) {
                self.save_clean_resume_state_for_file(
                    nzo_id,
                    file_idx,
                    af,
                    direct_write,
                    cache_limit_bytes,
                );
            }
        }
        self.clean_par2_cache
            .lock()
            .insert(nzo_id.to_string(), streaming_par2);
    }

    pub fn diagnostics(&self) -> EngineDiagnostics {
        self.check_timed_pause_expiry();
        let m = &self.limiter.metrics;
        let expiry_warnings: Vec<String> = self
            .pool
            .check_expiry_alerts()
            .into_iter()
            .map(|(_, msg)| msg)
            .collect();
        let now_s = Timestamp::now().as_second();
        let pause_until_ts = self.pause_until.lock().map(|t| t.as_second());
        let pause_remaining_secs = pause_until_ts
            .map(|u| u.saturating_sub(now_s).max(0) as u64)
            .unwrap_or(0);
        EngineDiagnostics {
            global_paused: self.global_paused.load(Ordering::Relaxed),
            pp_paused: self.pp_paused.load(Ordering::Relaxed),
            paused_categories: self.paused_categories.lock().iter().cloned().collect(),
            bandwidth_limit_bps: self.pool.speed_limit_bps(),
            active_connections: self.pool.active_connection_count(),
            total_bytes_downloaded: self.pool.total_bytes_downloaded.load(Ordering::Relaxed),
            total_retries: self.pool.total_retries.load(Ordering::Relaxed),
            current_cache_bytes: m.current_cache_bytes.load(Ordering::Relaxed),
            peak_cache_bytes: m.peak_cache_bytes.load(Ordering::Relaxed),
            disk_bytes_written: m.total_bytes_written.load(Ordering::Relaxed),
            disk_write_ops: m.total_write_ops.load(Ordering::Relaxed),
            disk_bytes_read: m.total_bytes_read.load(Ordering::Relaxed),
            disk_read_ops: m.total_read_ops.load(Ordering::Relaxed),
            quota_paused: self.quota_paused.load(Ordering::Relaxed),
            last_pause_reason: self.last_pause_reason.lock().clone(),
            pause_until_ts,
            pause_remaining_secs,
            current_bytes_per_sec: self.pool.current_bytes_per_sec(),
            expiry_warnings,
        }
    }

    pub fn current_bytes_per_sec(&self) -> f64 {
        self.pool.current_bytes_per_sec()
    }

    /// Format remaining bytes into `HH:MM:SS` ETA string using live download speed.
    pub fn format_timeleft(&self, bytes_left: u64) -> String {
        let bps = self.pool.current_bytes_per_sec();
        if bytes_left == 0 || bps < 1.0 {
            return "0:00:00".to_string();
        }
        let secs = ((bytes_left as f64) / bps).ceil() as u64;
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h}:{m:02}:{s:02}")
    }

    /// Dispatch warning notifications for any expired or soon-expiring NNTP servers.
    pub async fn check_and_notify_server_expiries(&self) -> Vec<String> {
        let alerts = self.pool.check_expiry_alerts();
        let cfg = self.config_snapshot();
        let mut msgs = Vec::new();
        for (srv, msg) in alerts {
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::Warning,
                    &format!("Provider Expiry Warning: {srv}"),
                    &msg,
                    None,
                    None,
                )
                .await;
            msgs.push(msg);
        }
        msgs
    }

    /// Live server add/update (updates both `Config` and active `ProviderPool`, and persists config).
    pub fn upsert_server(&self, server: ServerConfig) {
        {
            let mut cfg = self.config.lock();
            if let Some(pos) = cfg.servers.iter().position(|s| s.name == server.name) {
                cfg.servers[pos] = server.clone();
            } else {
                cfg.servers.push(server.clone());
            }
        }
        self.pool.upsert_server(server);
        self.provider_auth_paused.store(false, Ordering::SeqCst);
        *self.provider_limit_backoff_until.lock() = None;
        *self.last_provider_pause_key.lock() = None;
        self.recorded_provider_warnings.lock().clear();
        self.pp_provider_paused_jobs.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        self.notify_queue();
        let _ = self.persist_config();
    }

    /// Live server removal.
    pub fn remove_server(&self, name: &str) -> bool {
        let mut cfg = self.config.lock();
        let before = cfg.servers.len();
        cfg.servers.retain(|s| s.name != name);
        let removed = cfg.servers.len() != before;
        drop(cfg);
        let out = self.pool.remove_server(name) || removed;
        if out {
            let _ = self.persist_config();
        }
        out
    }

    /// Live category add/update.
    pub fn upsert_category(&self, cat: CategoryConfig) {
        {
            let mut cfg = self.config.lock();
            if let Some(pos) = cfg
                .categories
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(&cat.name))
            {
                cfg.categories[pos] = cat;
            } else {
                cfg.categories.push(cat);
            }
        }
        let _ = self.persist_config();
    }

    /// Live category removal (cannot remove default `*`).
    pub fn remove_category(&self, name: &str) -> bool {
        if name == "*" {
            return false;
        }
        let removed = {
            let mut cfg = self.config.lock();
            let before = cfg.categories.len();
            cfg.categories
                .retain(|c| !c.name.eq_ignore_ascii_case(name));
            cfg.categories.len() != before
        };
        if removed {
            let _ = self.persist_config();
        }
        removed
    }

    /// Parse an `nzf_id` (either `"<nzo_id>_<idx>"` or raw numeric `"<idx>"`) into `file_index`.
    pub fn parse_nzf_index(nzo_id: &str, token: &str) -> Option<usize> {
        let t = token.trim();
        if let Ok(idx) = t.parse::<usize>() {
            return Some(idx);
        }
        let prefix = format!("{nzo_id}_");
        if let Some(rest) = t.strip_prefix(&prefix) {
            return rest.parse::<usize>().ok();
        }
        // Fallback: take suffix after last `_`
        t.rsplit_once('_').and_then(|(_, s)| s.parse::<usize>().ok())
    }

    /// Delete one or more job files by numeric index or `nzf_id` (supports comma-separated list).
    pub fn delete_job_files_by_nzf_ids(&self, nzo_id: &str, tokens_csv: &str) -> Result<bool> {
        let mut deleted_any = false;
        for tok in tokens_csv.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if let Some(idx) = Self::parse_nzf_index(nzo_id, tok) {
                if self.delete_job_file(nzo_id, idx)? {
                    deleted_any = true;
                }
            }
        }
        Ok(deleted_any)
    }

    /// Bulk-reorder files inside a job (`move_nzf_bulk`).
    pub fn move_job_files_bulk(
        &self,
        nzo_id: &str,
        nzf_ids_csv: &str,
        target_pos: usize,
    ) -> Result<bool> {
        let indices: Vec<usize> = nzf_ids_csv
            .split(',')
            .filter_map(|t| Self::parse_nzf_index(nzo_id, t))
            .collect();
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        self.store.reorder_job_files(nzo_id, &indices, target_pos)
    }

    /// Bulk-reorder files inside a job by direction (`top`, `bottom`, `up`, `down`, or 0-based index) and step `size`.
    pub fn move_job_files_direction(
        &self,
        nzo_id: &str,
        nzf_ids_csv: &str,
        direction: &str,
        size: usize,
    ) -> Result<bool> {
        let indices: Vec<usize> = nzf_ids_csv
            .split(',')
            .filter_map(|t| Self::parse_nzf_index(nzo_id, t))
            .collect();
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        self.store
            .move_job_files_direction(nzo_id, &indices, direction, size)
    }

    /// Sort active queue jobs by field and direction.
    pub fn sort_queue(&self, sort_by: &str, ascending: bool) -> Result<bool> {
        let ok = self.store.sort_active_jobs(sort_by, ascending)?;
        if ok {
            self.notify_queue();
        }
        Ok(ok)
    }

    /// Spawn all 5 background daemon loops:
    /// 1. Concurrent download worker
    /// 2. Concurrent post-processing worker (runs in parallel while next job downloads!)
    /// 3. Periodic watch-folder scanner
    /// 4. Periodic RSS poller (honors `rss_rate_secs` or `rss_rate_mins`)
    /// 5. Periodic schedule ticker (fires due schedules promptly when crossing minute boundaries)
    pub fn spawn_background_loops(self: &Arc<Self>) -> BackgroundLoops {
        // Resume or finalize any URL fetch placeholders left in `Fetching` state across restarts.
        self.recover_pending_fetches();

        let mut handles = Vec::new();

        // 1. Download worker loop (event-driven idle wait with 1s safety fallback)
        let dl_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if dl_eng.is_shutdown_requested() {
                    break;
                }
                dl_eng.check_timed_pause_expiry();
                let notified = dl_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match dl_eng.download_next_job().await {
                    Ok(true) => continue,
                    Ok(false) => {
                        let shutdown = dl_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if dl_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = notified => {}
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                    Err(_) => {
                        let shutdown = dl_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if dl_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
            }
        }));

        // 2. Concurrent Post-Processing worker loop (event-driven idle wait with 1s safety fallback)
        let pp_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if pp_eng.is_shutdown_requested() {
                    break;
                }
                pp_eng.check_timed_pause_expiry();
                let notified = pp_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match pp_eng.postproc_next_job().await {
                    Ok(true) => continue,
                    Ok(false) => {
                        let shutdown = pp_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if pp_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = notified => {}
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        }
                    }
                    Err(_) => {
                        let shutdown = pp_eng.shutdown_notify.notified();
                        tokio::pin!(shutdown);
                        shutdown.as_mut().enable();
                        if pp_eng.is_shutdown_requested() {
                            break;
                        }
                        tokio::select! {
                            _ = shutdown => break,
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                        }
                    }
                }
            }
        }));

        // 3. Watch-folder loop
        let w_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if w_eng.is_shutdown_requested() {
                    break;
                }
                let notified = w_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (has_watch, secs) = {
                    let c = w_eng.config.lock();
                    (c.watch_dir.is_some(), c.watch_dir_scan_secs.max(1))
                };
                if has_watch {
                    let _ = w_eng.scan_watch_dir(true).await;
                    let shutdown = w_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if w_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                    }
                } else {
                    let shutdown = w_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if w_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = notified => {}
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
        }));

        // 4. Periodic RSS polling loop
        // When an enabled schedule has `ScheduleAction::ReadRss`, scheduled execution owns
        // automatic RSS reads and regular periodic polling is paused (manual `rss_now` still works).
        let rss_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if rss_eng.is_shutdown_requested() {
                    break;
                }
                let interval_secs = {
                    let c = rss_eng.config.lock();
                    c.rss_rate_secs
                        .unwrap_or_else(|| c.rss_rate_mins.max(1) * 60)
                        .max(1)
                };
                let shutdown = rss_eng.shutdown_notify.notified();
                tokio::pin!(shutdown);
                shutdown.as_mut().enable();
                if rss_eng.is_shutdown_requested() {
                    break;
                }
                tokio::select! {
                    _ = shutdown => break,
                    _ = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
                }
                let should_poll = {
                    let c = rss_eng.config.lock();
                    let schedule_owns_rss = c
                        .schedules
                        .iter()
                        .any(|s| s.enabled && matches!(s.action, ScheduleAction::ReadRss));
                    !schedule_owns_rss && !c.rss_feeds.is_empty()
                };
                if should_poll {
                    let _ = rss_eng.poll_rss(false).await;
                }
            }
        }));

        // 5. Periodic Schedule ticker loop (event-driven sleep when idle, minute-boundary ticker when configured)
        let sch_eng = self.clone();
        handles.push(tokio::spawn(async move {
            let mut last_fired_key: Option<(i16, i16, i8, i8)> = None;
            loop {
                if sch_eng.is_shutdown_requested() {
                    break;
                }
                let notified = sch_eng.queue_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let (has_schedules, poll_ms) = {
                    let c = sch_eng.config.lock();
                    (!c.schedules.is_empty(), c.schedule_poll_ms.clamp(50, 5000))
                };
                if has_schedules {
                    let now = Timestamp::now();
                    let zdt = Offset::UTC.to_datetime(now);
                    let key = (zdt.year(), zdt.day_of_year(), zdt.hour(), zdt.minute());
                    if last_fired_key != Some(key) {
                        last_fired_key = Some(key);
                        let _ = sch_eng.run_schedules_at(now).await;
                    }
                    let shutdown = sch_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if sch_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_millis(poll_ms)) => {}
                    }
                } else {
                    let shutdown = sch_eng.shutdown_notify.notified();
                    tokio::pin!(shutdown);
                    shutdown.as_mut().enable();
                    if sch_eng.is_shutdown_requested() {
                        break;
                    }
                    tokio::select! {
                        _ = notified => {}
                        _ = shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                }
            }
        }));

        BackgroundLoops { handles }
    }

    // =========================================================================
    // Queue & Control Operations
    // =========================================================================

    fn stop_active_streams_global(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if !entry.is_force {
                entry.control.request_stop_sending();
            }
        }
    }

    fn stop_active_streams_for_category(&self, cat: &str) {
        let cat_lower = cat.to_ascii_lowercase();
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if !entry.is_force && entry.category_lower == cat_lower {
                entry.control.request_stop_sending();
            }
        }
    }

    fn stop_active_streams_for_job(&self, nzo_id: &str) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if entry.nzo_id == nzo_id {
                entry.control.request_stop_sending();
            }
        }
    }

    fn abort_active_streams_for_job(&self, nzo_id: &str) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            if entry.nzo_id == nzo_id {
                entry.control.request_abort();
            }
        }
    }

    fn stop_all_active_streams(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            entry.control.request_stop_sending();
        }
    }

    fn abort_all_active_streams(&self) {
        let streams = self.active_streams.lock();
        for entry in streams.iter() {
            entry.control.request_abort();
        }
    }

    pub async fn pause_global(&self, reason: Option<String>) {
        self.pause_global_inner(reason, true).await;
    }

    async fn pause_global_inner(&self, reason: Option<String>, emit_notification: bool) {
        self.global_paused.store(true, Ordering::SeqCst);
        *self.pause_until.lock() = None;
        self.stop_active_streams_global();
        *self.last_pause_reason.lock() = reason.clone();
        self.record_log(
            1,
            "queue",
            reason.as_deref().unwrap_or("Global download queue paused"),
        );
        self.pool.disconnect_idle().await;
        if emit_notification {
            let cfg = self.config_snapshot();
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::PauseResume,
                    "Queue Paused",
                    reason.as_deref().unwrap_or("Global download queue paused"),
                    None,
                    None,
                )
                .await;
        }
    }

    /// Pause global downloads for `duration_secs` seconds, automatically resuming when expired.
    pub async fn pause_global_for(&self, duration_secs: u64, reason: Option<String>) {
        self.pause_global_for_inner(duration_secs, reason, true, false)
            .await;
    }

    async fn pause_global_for_inner(
        &self,
        duration_secs: u64,
        reason: Option<String>,
        emit_notification: bool,
        respect_existing_longer: bool,
    ) {
        if duration_secs == 0 {
            self.resume_global().await;
            return;
        }
        let until = Timestamp::now() + jiff::SignedDuration::from_secs(duration_secs as i64);
        let eff_reason = reason.unwrap_or_else(|| format_timed_pause_reason(duration_secs));
        let preserved_existing = if respect_existing_longer
            && self.global_paused.load(Ordering::SeqCst)
        {
            let guard = self.pause_until.lock();
            match *guard {
                None => true,
                Some(existing) if existing >= until => true,
                Some(_) => false,
            }
        } else {
            false
        };
        if !preserved_existing {
            self.global_paused.store(true, Ordering::SeqCst);
            *self.pause_until.lock() = Some(until);
            *self.last_pause_reason.lock() = Some(eff_reason.clone());
        }
        self.stop_active_streams_global();
        self.record_log(1, "queue", &eff_reason);
        self.pool.disconnect_idle().await;
        if emit_notification && !preserved_existing {
            let cfg = self.config_snapshot();
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::PauseResume,
                    "Queue Paused",
                    &eff_reason,
                    None,
                    None,
                )
                .await;
        }
    }

    fn record_provider_warnings_for_job(&self, job: &mut JobRecord, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        for w in warnings {
            if !job.warnings.iter().any(|existing| existing == w) {
                job.warnings.push(w.clone());
                let _ = self.store.record_warning("WARNING", w);
                self.record_log(0, "nntp", w);
                self.recorded_provider_warnings.lock().insert(w.clone());
            }
        }
    }

    fn record_provider_warnings(&self, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        let mut seen = self.recorded_provider_warnings.lock();
        for w in warnings {
            if seen.insert(w.clone()) {
                let _ = self.store.record_warning("WARNING", w);
                self.record_log(0, "nntp", w);
            }
        }
    }

    fn clear_transient_provider_job_warnings(job: &mut JobRecord) {
        if job.fail_message.starts_with("Temporarily paused")
            || job.fail_message.starts_with("Paused after repeated provider limits")
            || job.fail_message.starts_with("Waiting for provider '")
            || job.fail_message.starts_with("Provider '")
        {
            job.fail_message.clear();
        }
        job.warnings.retain(|w| {
            !w.starts_with("Temporarily paused")
                && !w.starts_with("Paused after repeated provider limits")
                && !w.starts_with("Waiting for provider '")
                && !w.starts_with("Provider '")
        });
    }

    /// Immediately wake any deferred jobs whose waited-on provider has since succeeded on a
    /// connection or article fetch (`provider_success_epoch` advanced).
    fn wake_deferred_jobs_for_recovered_providers(&self) -> bool {
        let woke_any = {
            let mut deferred = self.deferred_jobs.lock();
            let before = deferred.len();
            deferred.retain(|_, wait| {
                self.pool.provider_success_epoch(&wait.server_name) <= wait.server_success_epoch
            });
            deferred.len() < before
        };
        if woke_any {
            self.notify_queue();
            true
        } else {
            false
        }
    }

    fn count_pending_segments_for_job(&self, nzo_id: &str) -> usize {
        let Ok(files) = self.store.get_job_files(nzo_id) else {
            return 0;
        };
        let mut pending = 0usize;
        for f in files.iter().filter(|f| !f.deleted) {
            if let Ok(segs) = self.store.get_file_segments(nzo_id, f.file_index) {
                pending += segs
                    .iter()
                    .filter(|s| s.state == SegmentState::Pending)
                    .count();
            }
        }
        pending
    }

    /// Returns `true` if `nzo_id` is currently waiting on a per-job provider backoff deferral.
    pub fn is_job_provider_deferred(&self, nzo_id: &str) -> bool {
        self.wake_deferred_jobs_for_recovered_providers();
        let now = Instant::now();
        self.deferred_jobs
            .lock()
            .get(nzo_id)
            .is_some_and(|w| now < w.until)
    }

    /// Returns the number of jobs currently waiting on per-job provider backoff deferrals.
    pub fn deferred_job_count(&self) -> usize {
        self.wake_deferred_jobs_for_recovered_providers();
        let now = Instant::now();
        self.deferred_jobs
            .lock()
            .values()
            .filter(|w| now < w.until)
            .count()
    }

    /// Test-only helper that forces all active per-job provider-wait deferrals to expire
    /// immediately through the normal auto-retry path (not for production callers).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn expire_provider_waits_for_auto_retry(&self) -> bool {
        let now = Instant::now();
        {
            let mut deferred = self.deferred_jobs.lock();
            for wait in deferred.values_mut() {
                wait.until = now;
            }
        }
        self.check_timed_pause_expiry()
    }

    /// Apply a temporary provider unavailability outcome (`GlobalQueue` or `JobOnly`).
    /// Returns `Ok(true)` if the job was finalized as `Failed` (bounded `JobOnly` retries
    /// exhausted), or `Ok(false)` if the job was paused/deferred for retry.
    async fn apply_provider_limit_pause(
        &self,
        job: &mut JobRecord,
        tu: TemporaryProviderUnavailable,
        restore_status: JobStatus,
        download_time: u64,
    ) -> Result<bool> {
        let retry_secs = tu.retry_after_secs.max(1);
        if tu.scope == ProviderWaitScope::JobOnly {
            let current_pending = self.count_pending_segments_for_job(&job.nzo_id);
            let job_rounds = {
                let mut map = self.deferred_job_rounds.lock();
                match map.get_mut(&job.nzo_id) {
                    Some(entry) => {
                        if current_pending < entry.2 {
                            entry.0 = 1;
                            entry.1 = tu.wave_id;
                            entry.2 = current_pending;
                        } else {
                            if tu.wave_id == 0 || entry.1 != tu.wave_id {
                                entry.0 += 1;
                                entry.1 = tu.wave_id;
                            }
                            entry.2 = current_pending.min(entry.2);
                        }
                        entry.0
                    }
                    None => {
                        map.insert(job.nzo_id.clone(), (1, tu.wave_id, current_pending));
                        1
                    }
                }
            };
            if job_rounds > ProviderPool::MAX_AUTO_RETRY_ROUNDS {
                self.deferred_jobs.lock().remove(&job.nzo_id);
                self.deferred_job_rounds.lock().remove(&job.nzo_id);
                self.pending_postproc.lock().remove(&job.nzo_id);
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                let fail_msg = format!(
                    "Download failed - Provider '{}' temporarily unavailable after repeated retries: {}",
                    tu.server_name, tu.reason
                );
                self.finalize_failed_job(job, fail_msg, download_time, 0)
                    .await?;
                return Ok(true);
            }
            let msg = format!(
                "Waiting for provider '{}' (auto-retry): {}",
                tu.server_name, tu.reason
            );
            job.status = restore_status;
            job.paused = false;
            job.fail_message = msg.clone();
            if !job.warnings.iter().any(|w| w == &msg) {
                job.warnings.push(msg.clone());
            }
            self.store.update_job(job)?;
            if self.recorded_provider_warnings.lock().insert(msg.clone()) {
                let _ = self.store.record_warning("WARNING", &msg);
            }
            let until = self
                .pool
                .provider_backoff_until(&tu.server_name)
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(retry_secs));
            let server_name = tu.server_name;
            let server_success_epoch = tu.success_epoch_at_failure;
            self.deferred_jobs.lock().insert(
                job.nzo_id.clone(),
                DeferredJobWait {
                    server_name: server_name.clone(),
                    until,
                    server_success_epoch,
                },
            );
            if self.pool.provider_success_epoch(&server_name) > server_success_epoch {
                self.deferred_jobs.lock().remove(&job.nzo_id);
            }
            self.notify_queue();
            return Ok(false);
        }

        let msg = if tu.manual_resume_required {
            format!(
                "Paused after repeated provider limits (manual resume required) - provider '{}': {}",
                tu.server_name, tu.reason
            )
        } else if tu.single_retry_only {
            format!(
                "Temporarily paused (auto-retry once) - provider '{}': {}",
                tu.server_name, tu.reason
            )
        } else {
            format!(
                "Temporarily paused (auto-retry) - provider '{}': {}",
                tu.server_name, tu.reason
            )
        };
        let dedup_key = format!(
            "limit|{}|{}|{}",
            tu.server_name, tu.reason, tu.manual_resume_required
        );
        let is_new_event = {
            let mut key_guard = self.last_provider_pause_key.lock();
            if key_guard.as_deref() == Some(dedup_key.as_str()) {
                false
            } else {
                *key_guard = Some(dedup_key);
                true
            }
        };
        job.status = restore_status;
        job.paused = false;
        job.fail_message = msg.clone();
        if !job.warnings.iter().any(|w| w == &msg) {
            job.warnings.push(msg.clone());
        }
        self.store.update_job(job)?;
        if is_new_event {
            let _ = self.store.record_warning("WARNING", &msg);
        }
        if tu.manual_resume_required {
            *self.provider_limit_backoff_until.lock() = None;
            self.provider_auth_paused.store(true, Ordering::SeqCst);
            self.pause_global_inner(Some(msg), is_new_event).await;
        } else {
            *self.provider_limit_backoff_until.lock() =
                Some(Timestamp::now() + jiff::SignedDuration::from_secs(retry_secs as i64));
            self.pause_global_for_inner(retry_secs, Some(msg), is_new_event, true)
                .await;
        }
        Ok(false)
    }

    async fn apply_provider_auth_pause(
        &self,
        job: &mut JobRecord,
        af: ProviderAuthFailure,
        restore_status: JobStatus,
    ) -> Result<()> {
        let msg = format!(
            "Provider '{}' authentication failed: {}",
            af.server_name, af.reason
        );
        let dedup_key = format!("auth|{}|{}", af.server_name, af.reason);
        let is_new_event = {
            let mut key_guard = self.last_provider_pause_key.lock();
            if key_guard.as_deref() == Some(dedup_key.as_str()) {
                false
            } else {
                *key_guard = Some(dedup_key);
                true
            }
        };
        job.status = restore_status;
        job.paused = false;
        job.fail_message = msg.clone();
        if !job.warnings.iter().any(|w| w == &msg) {
            job.warnings.push(msg.clone());
        }
        self.store.update_job(job)?;
        if is_new_event && self.recorded_provider_warnings.lock().insert(msg.clone()) {
            let _ = self.store.record_warning("WARNING", &msg);
        }
        self.provider_auth_paused.store(true, Ordering::SeqCst);
        self.pause_global_inner(Some(msg), is_new_event).await;
        Ok(())
    }

    fn is_provider_fetch_paused(&self) -> bool {
        if self.provider_auth_paused.load(Ordering::SeqCst) {
            return true;
        }
        let mut limit_until = self.provider_limit_backoff_until.lock();
        if let Some(until) = *limit_until {
            if Timestamp::now() < until {
                return true;
            }
            *limit_until = None;
        }
        self.global_paused.load(Ordering::SeqCst)
    }

    /// Cancel any active timed-pause expiry timer while leaving the queue paused (or resumed if not paused).
    pub fn cancel_timed_pause(&self) {
        *self.pause_until.lock() = None;
        if self.global_paused.load(Ordering::SeqCst) {
            *self.last_pause_reason.lock() = Some("Manual pause (timer cancelled)".into());
        }
    }

    /// If a timed global pause or any per-job provider deferral has expired, resume immediately
    /// and return `true`.
    pub fn check_timed_pause_expiry(&self) -> bool {
        let global_expired = {
            let mut guard = self.pause_until.lock();
            if let Some(until) = *guard {
                if Timestamp::now() >= until {
                    *guard = None;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if global_expired {
            self.global_paused.store(false, Ordering::SeqCst);
            *self.last_pause_reason.lock() = None;
            *self.provider_limit_backoff_until.lock() = None;
            self.pp_provider_paused_jobs.lock().clear();
            self.pool.clear_provider_backoffs_for_auto_retry();
            self.record_log(1, "queue", "Timed pause expired; global download resumed");
        }

        let expired_servers: Vec<String> = {
            let now = Instant::now();
            let mut deferred = self.deferred_jobs.lock();
            let mut srvs = Vec::new();
            deferred.retain(|_, wait| {
                if now >= wait.until {
                    if !srvs.contains(&wait.server_name) {
                        srvs.push(wait.server_name.clone());
                    }
                    false
                } else {
                    true
                }
            });
            srvs
        };
        let deferred_expired = !expired_servers.is_empty();
        if deferred_expired {
            for srv in &expired_servers {
                self.pool.clear_provider_backoff_for_server(srv);
            }
            self.record_log(
                1,
                "queue",
                &format!(
                    "Deferred provider wait expired for {}; retrying queued job(s)",
                    expired_servers.join(", ")
                ),
            );
        }

        let recovered_woken = self.wake_deferred_jobs_for_recovered_providers();
        if global_expired || deferred_expired || recovered_woken {
            self.notify_queue();
            true
        } else {
            false
        }
    }

    pub async fn resume_global(&self) {
        self.global_paused.store(false, Ordering::SeqCst);
        self.quota_paused.store(false, Ordering::SeqCst);
        self.provider_auth_paused.store(false, Ordering::SeqCst);
        *self.pause_until.lock() = None;
        *self.last_pause_reason.lock() = None;
        *self.provider_limit_backoff_until.lock() = None;
        *self.last_provider_pause_key.lock() = None;
        self.recorded_provider_warnings.lock().clear();
        self.pp_provider_paused_jobs.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        self.pool.reset_provider_failures_on_manual_resume();
        self.record_log(1, "queue", "Global download queue resumed");
        self.notify_queue();
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::PauseResume,
                "Queue Resumed",
                "Global download queue resumed",
                None,
                None,
            )
            .await;
    }

    pub fn is_global_paused(&self) -> bool {
        self.global_paused.load(Ordering::SeqCst)
    }

    pub fn pause_pp(&self) {
        self.pp_paused.store(true, Ordering::SeqCst);
    }

    pub fn resume_pp(&self) {
        self.pp_paused.store(false, Ordering::SeqCst);
        self.notify_queue();
    }

    pub fn is_pp_paused(&self) -> bool {
        self.pp_paused.load(Ordering::SeqCst)
    }

    pub fn pause_category(&self, cat: &str) {
        self.paused_categories
            .lock()
            .insert(cat.to_ascii_lowercase());
        self.stop_active_streams_for_category(cat);
    }

    pub fn resume_category(&self, cat: &str) {
        self.paused_categories
            .lock()
            .remove(&cat.to_ascii_lowercase());
        self.notify_queue();
    }

    /// Update active download speed limit in memory only (runtime-only; resets on restart).
    pub fn set_speed_limit(&self, bps: u64) {
        let mut cfg = self.config.lock();
        cfg.bandwidth_limit_bps = bps;
        cfg.speedlimit_percent = None;
        self.pool.set_speed_limit(bps);
    }

    /// Update runtime speed limit with optional percentage metadata (runtime-only; resets on restart).
    pub fn set_speed_limit_spec(&self, bps: u64, percent: Option<u8>) {
        let mut cfg = self.config.lock();
        let effective = match percent {
            Some(0) => 0,
            Some(pct) if bps == 0 && cfg.bandwidth_max_bps > 0 => {
                ((cfg.bandwidth_max_bps as u128 * pct.min(100) as u128) / 100) as u64
            }
            _ => bps,
        };
        cfg.bandwidth_limit_bps = effective;
        cfg.speedlimit_percent = percent;
        self.pool.set_speed_limit(effective);
    }

    /// Update configured max line bandwidth and recompute active limit immediately
    /// (applying percentage override if active, or 100% of `max_bps` otherwise).
    pub fn set_bandwidth_max(&self, max_bps: u64) {
        {
            let mut cfg = self.config.lock();
            cfg.bandwidth_max_bps = max_bps;
            let eff = match cfg.speedlimit_percent {
                Some(pct) => {
                    if pct == 0 || max_bps == 0 {
                        0
                    } else {
                        ((max_bps as u128 * pct as u128) / 100) as u64
                    }
                }
                None => max_bps,
            };
            cfg.bandwidth_limit_bps = eff;
            self.pool.set_speed_limit(eff);
        }
        let _ = self.persist_config();
    }

    pub fn reset_quota(&self) {
        self.quota_bytes_used.store(0, Ordering::SeqCst);
        self.pool.reset_quotas();
        let auto_resume = self.config.lock().quota_resume;
        if self.quota_paused.swap(false, Ordering::SeqCst) && auto_resume {
            self.global_paused.store(false, Ordering::SeqCst);
            self.notify_queue();
        }
    }

    pub fn pause_job(&self, nzo_id: &str) -> Result<bool> {
        self.paused_jobs.lock().insert(nzo_id.to_string());
        self.stop_active_streams_for_job(nzo_id);
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        job.paused = true;
        if job.status == JobStatus::Queued || job.status == JobStatus::Downloading {
            job.status = JobStatus::Paused;
        }
        self.store.update_job(&job)?;
        Ok(true)
    }

    pub fn resume_job(&self, nzo_id: &str) -> Result<bool> {
        self.paused_jobs.lock().remove(nzo_id);
        self.deferred_job_rounds.lock().remove(nzo_id);
        if let Some(wait) = self.deferred_jobs.lock().remove(nzo_id) {
            self.pool.clear_provider_backoff_for_server(&wait.server_name);
        }
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        job.paused = false;
        if job.status == JobStatus::Paused {
            job.status = JobStatus::Queued;
        }
        self.store.update_job(&job)?;
        self.notify_queue();
        Ok(true)
    }

    fn should_pause_download(&self, job: &JobRecord) -> bool {
        if self.paused_jobs.lock().contains(&job.nzo_id) {
            return true;
        }
        if job.priority != Priority::Force {
            if self.global_paused.load(Ordering::SeqCst) {
                return true;
            }
            if self
                .paused_categories
                .lock()
                .contains(&job.category.to_ascii_lowercase())
            {
                return true;
            }
        }
        false
    }

    pub fn change_job_category(&self, nzo_id: &str, new_cat: &str) -> Result<bool> {
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        let cfg = self.config_snapshot();
        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: Some(new_cat),
                ..Default::default()
            },
            None,
            None,
            None,
        );
        job.category = resolved.category;
        job.pp_level = resolved.pp_level;
        job.priority = resolved.priority;
        job.script = resolved.script;
        self.store.update_job(&job)?;
        self.notify_queue();
        Ok(true)
    }

    pub fn change_job_priority(&self, nzo_id: &str, priority: Priority) -> Result<bool> {
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        job.priority = priority;
        if priority == Priority::Paused {
            job.paused = true;
            self.paused_jobs.lock().insert(nzo_id.to_string());
            self.stop_active_streams_for_job(nzo_id);
            if job.status == JobStatus::Queued {
                job.status = JobStatus::Paused;
            }
        } else if priority == Priority::Force {
            job.paused = false;
            self.paused_jobs.lock().remove(nzo_id);
            if job.status == JobStatus::Paused {
                job.status = JobStatus::Queued;
            }
        }
        self.store.update_job(&job)?;
        if priority != Priority::Paused {
            self.notify_queue();
        }
        Ok(true)
    }

    pub fn change_job_options(
        &self,
        nzo_id: &str,
        name: Option<String>,
        pp: Option<PostProcessLevel>,
        script: Option<String>,
        password: Option<String>,
    ) -> Result<bool> {
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        if let Some(n) = name {
            job.name = n;
        }
        if let Some(p) = pp {
            job.pp_level = p;
        }
        if let Some(s) = script {
            job.script = s;
        }
        if let Some(pw) = password {
            job.password = Some(pw);
        }
        self.store.update_job(&job)?;
        Ok(true)
    }

    pub fn delete_job(&self, nzo_id: &str, del_files: bool) -> Result<bool> {
        let rep = self.delete_job_detailed(nzo_id, del_files)?;
        Ok(rep.record_removed)
    }

    /// Delete an active job from the queue and optionally delete its working directory,
    /// explicitly reporting filesystem deletion failures instead of ignoring them.
    pub fn delete_job_detailed(&self, nzo_id: &str, del_files: bool) -> Result<DeleteItemReport> {
        self.cancelled_jobs.lock().insert(nzo_id.to_string());
        self.abort_active_streams_for_job(nzo_id);
        self.deferred_jobs.lock().remove(nzo_id);
        self.deferred_job_rounds.lock().remove(nzo_id);
        self.pending_postproc.lock().remove(nzo_id);
        self.clear_clean_resume_cache_for_job(nzo_id);
        let Some(job) = self.store.get_job(nzo_id)? else {
            return Ok(DeleteItemReport {
                nzo_id: nzo_id.to_string(),
                name: String::new(),
                record_removed: false,
                files_requested: del_files,
                files_deleted: false,
                target_path: None,
                file_error: Some("Job not found in queue".to_string()),
            });
        };
        let existed = self.store.delete_job(nzo_id)?;
        let work_dir = job.work_dir.clone();
        let target_path = Some(work_dir.to_string_lossy().into_owned());
        let mut files_deleted = false;
        let mut file_error = None;

        if del_files {
            let cfg = self.config_snapshot();
            let deletable_roots = deletable_roots_for_config(&cfg);
            let canon_admin = canonical_or_normalized(&cfg.admin_dir);
            let canon_work = canonical_or_normalized(&work_dir);
            let is_protected = is_protected_root_dir(&canon_work, &cfg)
                || canon_work.starts_with(&canon_admin);
            if is_protected {
                file_error = Some("Refused to delete protected root or admin directory".into());
            } else if !work_dir.exists() {
                files_deleted = true;
            } else if let Err(e) = assert_within_allowed_roots(&work_dir, &deletable_roots) {
                file_error = Some(format!("Path safety check failed: {e}"));
            } else {
                match std::fs::remove_dir_all(&work_dir) {
                    Ok(()) => files_deleted = true,
                    Err(e) => {
                        file_error = Some(format!(
                            "Failed to remove working directory '{}': {e}",
                            work_dir.display()
                        ));
                    }
                }
            }
        }

        if let Some(ref err) = file_error {
            self.record_log(0, "queue", err);
        } else {
            self.record_log(
                1,
                "queue",
                &format!("Deleted job '{}' (del_files={del_files})", job.name),
            );
        }

        Ok(DeleteItemReport {
            nzo_id: nzo_id.to_string(),
            name: job.name,
            record_removed: existed,
            files_requested: del_files,
            files_deleted,
            target_path,
            file_error,
        })
    }

    /// Delete a history record and optionally remove its output file or directory safely
    /// within allowed roots, reporting exact filesystem errors when removal fails.
    pub fn delete_history_item_detailed(
        &self,
        nzo_id: &str,
        del_files: bool,
    ) -> Result<DeleteItemReport> {
        let Some(rec) = self.store.get_history_item(nzo_id)? else {
            return Ok(DeleteItemReport {
                nzo_id: nzo_id.to_string(),
                name: String::new(),
                record_removed: false,
                files_requested: del_files,
                files_deleted: false,
                target_path: None,
                file_error: Some("History entry not found".to_string()),
            });
        };
        let removed = self.store.delete_history_item(nzo_id)?;
        let raw_target = if !rec.storage.trim().is_empty() {
            Some(PathBuf::from(&rec.storage))
        } else if !rec.path.trim().is_empty() {
            Some(PathBuf::from(&rec.path))
        } else {
            None
        };
        let target_path = raw_target
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let mut files_deleted = false;
        let mut file_error = None;

        if del_files {
            let cfg = self.config_snapshot();
            let deletable_roots = deletable_roots_for_config(&cfg);
            let canon_admin = canonical_or_normalized(&cfg.admin_dir);
            match raw_target {
                None => {
                    files_deleted = true;
                }
                Some(ref p) => {
                    let canon_p = canonical_or_normalized(p);
                    let is_protected = is_protected_root_dir(&canon_p, &cfg)
                        || canon_p.starts_with(&canon_admin);
                    if is_protected {
                        file_error = Some(format!(
                            "Refused to delete protected root/category/admin directory '{}'",
                            p.display()
                        ));
                    } else if !p.exists() {
                        files_deleted = true;
                    } else if let Err(e) = assert_within_allowed_roots(p, &deletable_roots) {
                        file_error = Some(format!("Path safety check failed: {e}"));
                    } else if p.is_dir() {
                        // Refuse recursive removal if directory is shared with any other job/history entry
                        // OR does not correspond to a job-owned subdirectory (e.g. omit_subdir `*` category dir).
                        let shared_with_other = self.is_dir_shared_with_other_records(&canon_p, nzo_id);
                        let job_owned_name = is_job_owned_directory(&canon_p, &rec.name, nzo_id, &cfg);
                        if shared_with_other || !job_owned_name {
                            file_error = Some(format!(
                                "Refused to recursively delete shared or non-job-specific directory '{}'",
                                p.display()
                            ));
                        } else {
                            match std::fs::remove_dir_all(p) {
                                Ok(()) => files_deleted = true,
                                Err(e) => {
                                    file_error = Some(format!(
                                        "Failed to delete '{}': {e}",
                                        p.display()
                                    ));
                                }
                            }
                        }
                    } else {
                        match std::fs::remove_file(p) {
                            Ok(()) => files_deleted = true,
                            Err(e) => {
                                file_error = Some(format!(
                                    "Failed to delete '{}': {e}",
                                    p.display()
                                ));
                            }
                        }
                    }
                }
            }
        }

        if let Some(ref err) = file_error {
            self.record_log(0, "history", err);
        }

        Ok(DeleteItemReport {
            nzo_id: nzo_id.to_string(),
            name: rec.name,
            record_removed: removed,
            files_requested: del_files,
            files_deleted,
            target_path,
            file_error,
        })
    }

    /// Returns true if any other history record (archived or active) or active queue job
    /// references `canon_dir` or a path inside `canon_dir`.
    fn is_dir_shared_with_other_records(&self, canon_dir: &Path, excluding_nzo_id: &str) -> bool {
        let mut all_hist = self
            .store
            .list_history(false, false, None, None)
            .unwrap_or_default();
        all_hist.extend(
            self.store
                .list_history(true, false, None, None)
                .unwrap_or_default(),
        );
        for h in all_hist {
            if h.nzo_id == excluding_nzo_id {
                continue;
            }
            for raw in [&h.storage, &h.path] {
                let t = raw.trim();
                if t.is_empty() {
                    continue;
                }
                let cp = canonical_or_normalized(Path::new(t));
                if cp == canon_dir || cp.starts_with(canon_dir) {
                    return true;
                }
            }
        }
        for j in self.store.list_active_jobs().unwrap_or_default() {
            if j.nzo_id == excluding_nzo_id {
                continue;
            }
            let cp = canonical_or_normalized(&j.work_dir);
            if cp == canon_dir || cp.starts_with(canon_dir) {
                return true;
            }
        }
        false
    }

    /// Test an NNTP provider configuration without mutating saved configuration.
    pub async fn test_server_connection(&self, candidate: &ServerConfig) -> ServerTestResult {
        let cfg = self.config_snapshot();
        let started = Instant::now();
        let timeout = Duration::from_secs(candidate.timeout_secs.clamp(2, 15));
        let mut test_cfg = candidate.clone();
        test_cfg.timeout_secs = timeout.as_secs();
        match tokio::time::timeout(timeout + Duration::from_secs(1), NntpConnection::connect(&test_cfg, &cfg.proxy)).await {
            Ok(Ok(conn)) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                conn.quit().await;
                self.record_log(
                    1,
                    "servers",
                    &format!(
                        "Connection test succeeded for '{}' ({}:{}) in {} ms",
                        test_cfg.name, test_cfg.host, test_cfg.port, latency_ms
                    ),
                );
                ServerTestResult {
                    ok: true,
                    category: "ok".into(),
                    message: format!(
                        "Connected to {}:{} ({}) in {} ms",
                        test_cfg.host,
                        test_cfg.port,
                        if test_cfg.ssl { "TLS" } else { "Plain" },
                        latency_ms
                    ),
                    latency_ms,
                }
            }
            Ok(Err(err)) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let msg = err.to_string();
                let lower = msg.to_ascii_lowercase();
                let category = match &err {
                    NntpError::AuthFailed(_) => "auth_failed",
                    NntpError::ConnectionLimit(_) => "connection_limit",
                    NntpError::TemporaryAuthUnavailable(_) | NntpError::ProviderDeferred(_) => {
                        "service_unavailable"
                    }
                    NntpError::QuotaExceeded(_) => "quota_exceeded",
                    NntpError::Tls(_) => "tls_error",
                    NntpError::Timeout => "timeout",
                    _ if lower.contains("tls")
                        || lower.contains("certificate")
                        || lower.contains("handshake")
                        || lower.contains("cert") =>
                    {
                        "tls_error"
                    }
                    _ if lower.contains("auth") || lower.contains("481") || lower.contains("482") => {
                        "auth_failed"
                    }
                    _ if lower.contains("timed out") || lower.contains("timeout") => "timeout",
                    _ => "connect_error",
                };
                self.record_log(
                    0,
                    "servers",
                    &format!(
                        "Connection test failed for '{}' ({}): {}",
                        test_cfg.name, category, msg
                    ),
                );
                ServerTestResult {
                    ok: false,
                    category: category.into(),
                    message: msg,
                    latency_ms,
                }
            }
            Err(_) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                ServerTestResult {
                    ok: false,
                    category: "timeout".into(),
                    message: format!(
                        "Connection to {}:{} timed out after {}s",
                        test_cfg.host,
                        test_cfg.port,
                        timeout.as_secs()
                    ),
                    latency_ms,
                }
            }
        }
    }

    pub fn log_level(&self) -> u8 {
        self.log_level.load(Ordering::Relaxed)
    }

    pub fn set_log_level(&self, level: u8) {
        let clamped = level.min(2);
        self.log_level.store(clamped, Ordering::Relaxed);
        self.record_log(
            1,
            "logging",
            &format!("Runtime log level changed to {}", log_level_name(clamped)),
        );
    }

    pub fn record_log(&self, level: u8, component: &str, message: &str) {
        if level > self.log_level.load(Ordering::Relaxed) {
            return;
        }
        let mut logs = self.recent_logs.lock();
        if logs.len() >= 500 {
            logs.pop_front();
        }
        logs.push_back(RuntimeLogEntry {
            time: Timestamp::now().as_second(),
            level,
            level_name: log_level_name(level).to_string(),
            component: component.to_string(),
            message: redact_url_secrets_in_log(message),
        });
    }

    pub fn recent_logs(&self, min_level: u8, limit: usize) -> Vec<RuntimeLogEntry> {
        let logs = self.recent_logs.lock();
        let max_items = limit.clamp(1, 500);
        logs.iter()
            .rev()
            .filter(|e| e.level <= min_level)
            .take(max_items)
            .cloned()
            .collect()
    }

    /// List orphan folders inside `download_dir` that do not correspond to any active job.
    pub fn list_orphans(&self) -> Result<Vec<OrphanFolderInfo>> {
        let cfg = self.config_snapshot();
        let active_jobs = self.store.list_active_jobs()?;
        let active_dirs: HashSet<PathBuf> = active_jobs
            .iter()
            .map(|j| j.work_dir.clone())
            .collect();
        let mut out = Vec::new();
        if !cfg.download_dir.exists() {
            return Ok(out);
        }
        for entry in std::fs::read_dir(&cfg.download_dir)?.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("_UNPACK_") || name.starts_with('.') {
                continue;
            }
            if active_dirs.contains(&path) {
                continue;
            }
            let mut size_bytes = 0u64;
            let mut file_count = 0usize;
            let mut has_nzb = false;
            if let Ok(rd) = std::fs::read_dir(&path) {
                for sub in rd.flatten() {
                    let sp = sub.path();
                    if sp.is_file() {
                        file_count += 1;
                        size_bytes = size_bytes.saturating_add(
                            sub.metadata().map(|m| m.len()).unwrap_or(0),
                        );
                        let fname = sub.file_name().to_string_lossy().to_ascii_lowercase();
                        if fname.ends_with(".nzb") {
                            has_nzb = true;
                        }
                    }
                }
            }
            out.push(OrphanFolderInfo {
                folder: name,
                path: path.to_string_lossy().into_owned(),
                size_bytes,
                file_count,
                has_nzb,
            });
        }
        out.sort_by(|a, b| a.folder.cmp(&b.folder));
        Ok(out)
    }

    /// Execute an explicit user action (`"delete"` or `"add"`) on a named orphan folder in `download_dir`.
    pub async fn handle_orphan(&self, folder: &str, action: &str) -> Result<OrphanActionResult> {
        let cleaned = folder.trim();
        if cleaned.is_empty()
            || cleaned.contains('/')
            || cleaned.contains('\\')
            || cleaned == "."
            || cleaned == ".."
        {
            return Ok(OrphanActionResult {
                folder: folder.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: "Invalid orphan folder name".into(),
            });
        }
        let cfg = self.config_snapshot();
        let target = cfg.download_dir.join(cleaned);
        if !target.exists() || !target.is_dir() {
            return Ok(OrphanActionResult {
                folder: cleaned.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: "Orphan folder does not exist".into(),
            });
        }
        let active_jobs = self.store.list_active_jobs()?;
        if active_jobs.iter().any(|j| j.work_dir == target) {
            return Ok(OrphanActionResult {
                folder: cleaned.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: "Folder belongs to an active queue job".into(),
            });
        }
        assert_within_allowed_roots(&target, &cfg.effective_root_dirs())?;

        match action {
            "delete" => {
                std::fs::remove_dir_all(&target)?;
                self.record_log(1, "orphans", &format!("Deleted orphan folder '{cleaned}'"));
                Ok(OrphanActionResult {
                    folder: cleaned.to_string(),
                    action: "delete".into(),
                    ok: true,
                    nzo_id: None,
                    message: format!("Deleted orphan folder '{cleaned}'"),
                })
            }
            "add" => {
                let mut nzb_candidates: Vec<PathBuf> = std::fs::read_dir(&target)?
                    .flatten()
                    .map(|e| e.path())
                    .filter(|sp| {
                        sp.is_file()
                            && sp
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("nzb"))
                    })
                    .collect();
                nzb_candidates.sort();
                // Deterministically prefer a user-named `.nzb` over internal `__nzbrush_job.nzb`.
                let found_nzb = nzb_candidates
                    .iter()
                    .find(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| !nzbrush_core::nzb::is_internal_saved_nzb_filename(n))
                    })
                    .cloned()
                    .or_else(|| nzb_candidates.into_iter().next());
                let Some(nzb_path) = found_nzb else {
                    return Ok(OrphanActionResult {
                        folder: cleaned.to_string(),
                        action: "add".into(),
                        ok: false,
                        nzo_id: None,
                        message: "No .nzb file found inside orphan folder".into(),
                    });
                };
                let bytes = std::fs::read(&nzb_path)?;
                let fname = nzb_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("{cleaned}.nzb"));
                let (resolved_name, resolved_orig_filename) =
                    match parse_nzb(&bytes, cfg.allow_incomplete_nzb) {
                        Ok(report) => {
                            let resolved = self.store.resolve_orphan_metadata(
                                &target,
                                &nzb_path,
                                &report.document,
                            )?;
                            (resolved.name, resolved.original_filename)
                        }
                        Err(_) => (cleaned.to_string(), Some(fname.clone())),
                    };
                let opts = AddJobOptions {
                    name: Some(resolved_name),
                    source_kind: "orphan".into(),
                    source_origin: nzb_path.to_string_lossy().into_owned(),
                    original_filename: resolved_orig_filename,
                    ..Default::default()
                };
                // Always pass the actual on-disk filename (`fname`, e.g. `__nzbrush_job.nzb`)
                // to `add_nzb_bytes` so plain XML bytes are never misrouted through gzip/bzip2/zip
                // container decompression when the original upload had a `.gz`/`.bz2`/`.zip` suffix.
                let outcome = self.add_nzb_bytes(&fname, &bytes, opts).await?;
                if outcome.accepted {
                    let first_id = outcome.nzo_ids.first().cloned();
                    self.record_log(
                        1,
                        "orphans",
                        &format!("Re-added orphan folder '{cleaned}' as {:?}", first_id),
                    );
                    Ok(OrphanActionResult {
                        folder: cleaned.to_string(),
                        action: "add".into(),
                        ok: true,
                        nzo_id: first_id,
                        message: format!("Re-queued orphan folder '{cleaned}'"),
                    })
                } else {
                    Ok(OrphanActionResult {
                        folder: cleaned.to_string(),
                        action: "add".into(),
                        ok: false,
                        nzo_id: None,
                        message: outcome
                            .rejected_reason
                            .unwrap_or_else(|| "Rejected while re-adding orphan NZB".into()),
                    })
                }
            }
            _ => Ok(OrphanActionResult {
                folder: cleaned.to_string(),
                action: action.to_string(),
                ok: false,
                nzo_id: None,
                message: format!("Unsupported orphan action '{action}'"),
            }),
        }
    }

    /// Explicitly run a bounded sequential write+read benchmark (8 MiB) on `download` or `complete` directory.
    pub fn benchmark_directory(&self, target: &str) -> Result<DirBenchmarkResult> {
        let cfg = self.config_snapshot();
        let (canonical_target, dir) = match target {
            "complete" => ("complete", cfg.complete_dir.clone()),
            _ => ("download", cfg.download_dir.clone()),
        };
        std::fs::create_dir_all(&dir)?;
        let sample_bytes = 8 * 1024 * 1024usize;
        let tmp_path = dir.join(format!(
            ".nzbrush_bench_{}_{}.tmp",
            std::process::id(),
            Timestamp::now().as_millisecond()
        ));
        let buf = vec![0xA5u8; 256 * 1024];
        let write_start = Instant::now();
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp_path)?;
            let mut remaining = sample_bytes;
            while remaining > 0 {
                let n = remaining.min(buf.len());
                f.write_all(&buf[..n])?;
                remaining -= n;
            }
            f.sync_all()?;
        }
        let write_secs = write_start.elapsed().as_secs_f64().max(0.0001);

        let read_start = Instant::now();
        {
            use std::io::Read;
            let mut f = std::fs::File::open(&tmp_path)?;
            let mut rbuf = vec![0u8; 256 * 1024];
            let mut total_read = 0usize;
            loop {
                let n = f.read(&mut rbuf)?;
                if n == 0 {
                    break;
                }
                total_read += n;
            }
            std::hint::black_box(total_read);
        }
        let read_secs = read_start.elapsed().as_secs_f64().max(0.0001);
        let _ = std::fs::remove_file(&tmp_path);

        let mb = sample_bytes as f64 / (1024.0 * 1024.0);
        let res = DirBenchmarkResult {
            target: canonical_target.to_string(),
            path: dir.to_string_lossy().into_owned(),
            write_mb_s: ((mb / write_secs) * 10.0).round() / 10.0,
            read_mb_s: ((mb / read_secs) * 10.0).round() / 10.0,
            sample_bytes,
            measured_at: Timestamp::now().as_second(),
        };
        if canonical_target == "complete" {
            *self.complete_dir_bench.lock() = Some(res.clone());
        } else {
            *self.download_dir_bench.lock() = Some(res.clone());
        }
        self.record_log(
            1,
            "diagnostics",
            &format!(
                "Directory benchmark ({canonical_target}): write {:.1} MiB/s, read {:.1} MiB/s",
                res.write_mb_s, res.read_mb_s
            ),
        );
        Ok(res)
    }

    pub fn last_benchmarks(&self) -> (Option<DirBenchmarkResult>, Option<DirBenchmarkResult>) {
        (
            self.download_dir_bench.lock().clone(),
            self.complete_dir_bench.lock().clone(),
        )
    }

    /// Preview RSS rule evaluation against live fetched feed items without enqueueing anything.
    pub async fn preview_rss_feed(&self, feed: &RssFeedConfig) -> Result<RssPreviewReport> {
        let cfg = self.config_snapshot();
        let (entries, url_errors) = fetch_rss_feed_detailed(&cfg, feed).await;
        let existing = self.store.list_rss_items(&feed.name)?;
        let is_first_poll = existing.is_empty();
        let existing_by_guid: HashMap<String, String> = existing
            .iter()
            .map(|i| (i.guid.clone(), i.status.clone()))
            .collect();
        let existing_by_url: HashMap<String, String> = existing
            .iter()
            .map(|i| (i.url.clone(), i.status.clone()))
            .collect();
        let now = Timestamp::now().as_second();

        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let prev_status = existing_by_guid
                .get(&entry.guid)
                .or_else(|| existing_by_url.get(&entry.url))
                .cloned();
            let eval = if feed.is_cart && feed.filters.is_empty() {
                crate::rss::RssEvalOutcome {
                    accepted: true,
                    matched_rule_index: None,
                    category: None,
                    pp: None,
                    script: None,
                    priority: None,
                    warnings: Vec::new(),
                }
            } else {
                evaluate_rss_rules(&entry, &feed.filters, now)
            };
            let decision = if prev_status.as_deref() == Some("downloaded") && !feed.allow_duplicates {
                "downloaded"
            } else if prev_status.is_some() && !feed.allow_duplicates {
                "seen"
            } else if is_first_poll && !feed.is_cart {
                if eval.accepted {
                    "initial_skip_matched"
                } else {
                    "initial_skip_rejected"
                }
            } else if eval.accepted {
                "matched"
            } else {
                "rejected"
            };
            items.push(RssPreviewItem {
                guid: entry.guid,
                title: entry.title,
                size_bytes: entry.size_bytes,
                category: entry.category,
                pub_date: entry.pub_date,
                decision: decision.to_string(),
                matched_rule_index: eval.matched_rule_index,
                effective_category: eval.category.or_else(|| feed.category.clone()),
                effective_priority: eval
                    .priority
                    .or(feed.priority)
                    .map(|p| p.label().to_string()),
                effective_pp: eval.pp.or(feed.pp).map(|p| p.as_i32()),
                effective_script: eval.script.or_else(|| feed.script.clone()),
                warnings: eval.warnings,
            });
        }

        Ok(RssPreviewReport {
            feed_name: feed.name.clone(),
            is_first_poll,
            items,
            url_errors,
        })
    }

    /// Poll a single named RSS feed (optionally forcing download of matched items).
    pub async fn poll_single_rss_feed(
        &self,
        feed_name: &str,
        force_download: bool,
    ) -> Result<RssPollReport> {
        let cfg = self.config_snapshot();
        let Some(feed) = cfg
            .rss_feeds
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(feed_name))
            .cloned()
        else {
            return Err(NzbError::Config(format!("RSS feed '{feed_name}' not found")));
        };
        self.poll_rss_feeds_list(&cfg, &[feed], force_download).await
    }

    /// Clear stored downloaded/seen markers for an RSS feed so entries can be re-evaluated.
    pub fn clear_rss_feed_history(&self, feed_name: &str) -> Result<usize> {
        let prev = self.store.list_rss_items(feed_name)?.len();
        self.store.clear_rss_items(feed_name)?;
        self.record_log(
            1,
            "rss",
            &format!("Cleared {prev} stored RSS item marker(s) for feed '{feed_name}'"),
        );
        Ok(prev)
    }

    /// Dispatch a test notification against a saved or draft channel without mutating config.
    pub async fn test_notification(
        &self,
        channel: &NotificationChannel,
    ) -> NotificationDeliveryRecord {
        let mut cfg = self.config_snapshot();
        let mut test_ch = channel.clone();
        test_ch.enabled = true;
        test_ch.events = Vec::new();
        test_ch.categories = Vec::new();
        cfg.notifications = vec![test_ch];
        let before = self.notifier.records().len();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Other,
                "NZBrush Test Notification",
                &format!("Test message for channel '{}'", channel.name),
                None,
                None,
            )
            .await;
        let records = self.notifier.records();
        records.get(before).cloned().unwrap_or(NotificationDeliveryRecord {
            event: NotifyEvent::Other,
            channel: channel.name.clone(),
            category: "*".into(),
            nzo_id: None,
            title: "NZBrush Test Notification".into(),
            message: "Test notification completed".into(),
            success: false,
            error: Some("No delivery record produced".into()),
            timestamp: Timestamp::now().as_second(),
        })
    }

    /// Explain effective proxy routing for HTTP subsystems and NNTP using real routing logic.
    pub fn explain_proxy_routes(
        &self,
        target_url: &str,
        nntp_host: &str,
        nntp_port: u16,
    ) -> serde_json::Value {
        let cfg = self.config_snapshot();
        let http_route = explain_http_proxy_route(&cfg.proxy, target_url);
        let nntp_bypassed = !nntp_host.is_empty() && is_no_proxy(nntp_host, &cfg.proxy.no_proxy);
        let nntp_route = if nntp_bypassed {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "direct",
                "proxy_url": serde_json::Value::Null,
                "bypassed": true,
                "reason": "Matched configured no_proxy bypass rule"
            })
        } else if let Some(socks) = cfg.proxy.socks5_url.as_deref().filter(|s| !s.trim().is_empty()) {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "socks5",
                "proxy_url": redact_url_secrets(socks),
                "bypassed": false,
                "reason": "Explicit SOCKS5 proxy (remote DNS)"
            })
        } else if cfg.proxy.nntp_over_http_connect {
            let hp = cfg
                .proxy
                .https_proxy
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| cfg.proxy.http_proxy.as_deref().filter(|s| !s.trim().is_empty()));
            if let Some(pu) = hp {
                serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "http_connect",
                    "proxy_url": redact_url_secrets(pu),
                    "bypassed": false,
                    "reason": "nntp_over_http_connect enabled via HTTP/HTTPS proxy"
                })
            } else {
                serde_json::json!({
                    "target": format!("{nntp_host}:{nntp_port}"),
                    "mode": "direct",
                    "proxy_url": serde_json::Value::Null,
                    "bypassed": false,
                    "reason": "nntp_over_http_connect enabled but no HTTP/HTTPS proxy URL configured"
                })
            }
        } else {
            serde_json::json!({
                "target": format!("{nntp_host}:{nntp_port}"),
                "mode": "direct",
                "proxy_url": serde_json::Value::Null,
                "bypassed": false,
                "reason": "Direct NNTP TCP/TLS (SOCKS5 unset and nntp_over_http_connect disabled)"
            })
        };

        serde_json::json!({
            "saved_rules": {
                "socks5_url": cfg.proxy.socks5_url.as_deref().map(redact_url_secrets),
                "http_proxy": cfg.proxy.http_proxy.as_deref().map(redact_url_secrets),
                "https_proxy": cfg.proxy.https_proxy.as_deref().map(redact_url_secrets),
                "no_proxy": cfg.proxy.no_proxy,
                "nntp_over_http_connect": cfg.proxy.nntp_over_http_connect,
            },
            "routes": {
                "nntp": nntp_route,
                "nzb_fetch": http_route,
                "rss": http_route,
                "indexers": http_route,
            }
        })
    }

    /// Test an indexer configuration without mutating saved config.
    pub async fn test_indexer_config(&self, idx: &IndexerConfig) -> std::result::Result<(usize, u64), String> {
        let cfg = self.config_snapshot();
        test_indexer(&cfg, idx).await
    }

    pub fn upsert_sorting_rule(&self, rule: SortingRule) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .sorting
                .iter_mut()
                .find(|r| r.name.eq_ignore_ascii_case(&rule.name))
            {
                *existing = rule;
            } else {
                cfg.sorting.push(rule);
            }
        });
    }

    pub fn remove_sorting_rule(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.sorting.len();
            cfg.sorting.retain(|r| !r.name.eq_ignore_ascii_case(name));
            removed = cfg.sorting.len() != before;
        });
        removed
    }

    pub fn reorder_sorting_rules(&self, ordered_names: &[String]) {
        self.update_config(|cfg| {
            let mut remaining = std::mem::take(&mut cfg.sorting);
            let mut next = Vec::with_capacity(remaining.len());
            for name in ordered_names {
                if let Some(pos) = remaining
                    .iter()
                    .position(|r| r.name.eq_ignore_ascii_case(name))
                {
                    next.push(remaining.remove(pos));
                }
            }
            next.extend(remaining);
            cfg.sorting = next;
        });
    }

    pub fn upsert_notification(&self, ch: NotificationChannel) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .notifications
                .iter_mut()
                .find(|c| c.name.eq_ignore_ascii_case(&ch.name))
            {
                *existing = ch;
            } else {
                cfg.notifications.push(ch);
            }
        });
    }

    pub fn remove_notification(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.notifications.len();
            cfg.notifications
                .retain(|c| !c.name.eq_ignore_ascii_case(name));
            removed = cfg.notifications.len() != before;
        });
        removed
    }

    pub fn upsert_schedule(&self, item: ScheduleItem) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg.schedules.iter_mut().find(|s| s.id == item.id) {
                *existing = item;
            } else {
                cfg.schedules.push(item);
            }
        });
    }

    pub fn remove_schedule(&self, id: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.schedules.len();
            cfg.schedules.retain(|s| s.id != id);
            removed = cfg.schedules.len() != before;
        });
        removed
    }

    pub fn upsert_rss_feed(&self, feed: RssFeedConfig) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .rss_feeds
                .iter_mut()
                .find(|f| f.name.eq_ignore_ascii_case(&feed.name))
            {
                *existing = feed;
            } else {
                cfg.rss_feeds.push(feed);
            }
        });
    }

    pub fn remove_rss_feed(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.rss_feeds.len();
            cfg.rss_feeds
                .retain(|f| !f.name.eq_ignore_ascii_case(name));
            removed = cfg.rss_feeds.len() != before;
        });
        removed
    }

    pub fn upsert_indexer(&self, idx: IndexerConfig) {
        self.update_config(|cfg| {
            if let Some(existing) = cfg
                .indexers
                .iter_mut()
                .find(|i| i.name.eq_ignore_ascii_case(&idx.name))
            {
                *existing = idx;
            } else {
                cfg.indexers.push(idx);
            }
        });
    }

    pub fn remove_indexer(&self, name: &str) -> bool {
        let mut removed = false;
        self.update_config(|cfg| {
            let before = cfg.indexers.len();
            cfg.indexers
                .retain(|i| !i.name.eq_ignore_ascii_case(name));
            removed = cfg.indexers.len() != before;
        });
        removed
    }

    pub fn delete_job_file(&self, nzo_id: &str, file_index: usize) -> Result<bool> {
        self.clean_resume_cache
            .lock()
            .remove(&(nzo_id.to_string(), file_index));
        self.clean_par2_cache.lock().remove(nzo_id);
        let dropped_du = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            guard.remove(nzo_id).map(|mut st| {
                st.unpacker.detach_unpack_dir();
                st
            })
        };
        drop(dropped_du);
        let files = self.store.get_job_files(nzo_id)?;
        if let Some(f) = files.into_iter().find(|f| f.file_index == file_index) {
            self.store.mark_job_file_deleted(nzo_id, file_index)?;
            if let Some(job) = self.store.get_job(nzo_id)? {
                let p = job.work_dir.join(&f.filename);
                if p.exists() {
                    let _ = std::fs::remove_file(p);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Reorder job in queue (`switch` API: move `nzo_id` to 0-based `target_index`).
    pub fn switch_job_position(&self, nzo_id: &str, target_index: usize) -> Result<bool> {
        let mut jobs = self.store.list_active_jobs()?;
        let Some(cur_pos) = jobs.iter().position(|j| j.nzo_id == nzo_id) else {
            return Ok(false);
        };
        let item = jobs.remove(cur_pos);
        let insert_at = target_index.min(jobs.len());
        jobs.insert(insert_at, item);
        for (idx, mut j) in jobs.into_iter().enumerate() {
            j.queue_order = (idx + 1) as i64;
            self.store.update_job(&j)?;
        }
        self.notify_queue();
        Ok(true)
    }

    /// Reorder job in queue accepting EITHER a numeric 0-based target index OR another `nzo_id`.
    /// Returns `Ok(Some((new_position, priority_i32)))` when moved, or `Ok(None)` if not found.
    pub fn switch_job_by_target(&self, nzo_id: &str, target: &str) -> Result<Option<(usize, i32)>> {
        let mut jobs = self.store.list_active_jobs()?;
        let Some(cur_pos) = jobs.iter().position(|j| j.nzo_id == nzo_id) else {
            return Ok(None);
        };
        let target_index = if let Ok(idx) = target.trim().parse::<usize>() {
            idx
        } else if let Some(other_pos) = jobs.iter().position(|j| j.nzo_id == target.trim()) {
            other_pos
        } else {
            return Ok(None);
        };
        let item = jobs.remove(cur_pos);
        let prio = item.priority.as_i32();
        let insert_at = target_index.min(jobs.len());
        jobs.insert(insert_at, item);
        for (idx, mut j) in jobs.into_iter().enumerate() {
            j.queue_order = (idx + 1) as i64;
            self.store.update_job(&j)?;
        }
        self.notify_queue();
        Ok(Some((insert_at, prio)))
    }

    /// Retry a failed/incomplete job from history: re-fetches ONLY missing segments,
    /// optionally merging a supplemental NZB or updating password.
    pub fn retry_job(
        &self,
        nzo_id: &str,
        supplemental_nzb: Option<&[u8]>,
        new_password: Option<String>,
    ) -> Result<bool> {
        self.pending_postproc.lock().remove(nzo_id);
        self.clear_clean_resume_cache_for_job(nzo_id);
        let Some(_job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        if let Some(raw) = supplemental_nzb {
            let allow_inc = self.config.lock().allow_incomplete_nzb;
            let parsed = parse_nzb(raw, allow_inc)?;
            self.store.merge_retry_nzb(nzo_id, &parsed.document)?;
            if let Some(pw) = new_password {
                self.change_job_options(nzo_id, None, None, None, Some(pw))?;
            }
            let _ = self.store.delete_history_item(nzo_id);
        } else {
            self.store
                .reset_missing_segments_for_retry(nzo_id, new_password)?;
        }
        self.queue_was_active.store(true, Ordering::SeqCst);
        self.notify_queue();
        Ok(true)
    }

    pub fn retry_all_failed(&self) -> Result<Vec<String>> {
        let failed = self.store.list_history(false, true, None, None)?;
        let mut retried = Vec::new();
        for h in failed {
            if self.retry_job(&h.nzo_id, None, None)? {
                retried.push(h.nzo_id);
            }
        }
        Ok(retried)
    }

    pub fn queue_repair(&self) -> Result<QueueRepairReport> {
        let dl_dir = self.config.lock().download_dir.clone();
        let report = self.store.queue_repair(&dl_dir)?;
        for nzo_id in &report.finalized_published_ids {
            self.clear_clean_resume_cache_for_job(nzo_id);
            if let Ok(Some(job)) = self.store.get_job(nzo_id) {
                let _ = self.record_history_entry(&job, 0, 0);
            }
        }
        self.notify_queue();
        Ok(report)
    }

    pub fn request_restart(&self) {
        self.restart_requested.store(true, Ordering::SeqCst);
        self.request_shutdown();
        self.restart_notify.notify_waiters();
    }

    pub fn restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
    }

    pub async fn wait_for_restart(&self) {
        let notified = self.restart_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.restart_requested.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
    }

    pub async fn wait_restart_requested(&self) {
        self.wait_for_restart().await;
    }

    /// Persist in-memory clean-resume caches and pending/in-flight pre-publish post-processing
    /// streaming PAR2 state to SQLite during graceful shutdown so restarts avoid full-job disk re-reads.
    fn persist_in_memory_clean_caches(&self) {
        // Detach and drop any paused in-process DirectUnpacker instances outside the cache lock
        // during graceful shutdown so their `Drop` impl deletes unfinished `_UNPACK_` staging
        // directories without blocking or racing with other operations.
        let paused_du: HashMap<String, PausedDirectUnpackState> = {
            let mut guard = self.paused_direct_unpack_cache.lock();
            let mut taken = std::mem::take(&mut *guard);
            for st in taken.values_mut() {
                st.unpacker.detach_unpack_dir();
            }
            taken
        };
        drop(paused_du);
        let paused_files = std::mem::take(&mut *self.clean_resume_cache.lock());
        let mut paused_par2: HashMap<String, Arc<StreamingPar2Verifier>> =
            std::mem::take(&mut *self.clean_par2_cache.lock())
                .into_iter()
                .map(|(k, v)| (k, Arc::new(v)))
                .collect();
        for (nzo_id, pending) in std::mem::take(&mut *self.pending_postproc.lock()) {
            paused_par2.entry(nzo_id).or_insert(pending.streaming_par2);
        }
        for (nzo_id, sv) in self.active_postproc_par2.lock().iter() {
            paused_par2
                .entry(nzo_id.clone())
                .or_insert_with(|| Arc::clone(sv));
        }
        if paused_files.is_empty() && paused_par2.is_empty() {
            return;
        }
        let (par2_streaming_verify, full_md5_verify) = {
            let cfg = self.config.lock();
            (cfg.par2_streaming_verify, cfg.par2_full_md5_verify)
        };
        let mut per_job: HashMap<String, Vec<(usize, CleanFileResumeState)>> = HashMap::new();
        for ((nzo_id, file_idx), st) in paused_files {
            per_job.entry(nzo_id).or_default().push((file_idx, st));
        }
        for nzo_id in paused_par2.keys().cloned().collect::<Vec<_>>() {
            per_job.entry(nzo_id).or_default();
        }
        for (nzo_id, entries) in per_job {
            let Ok(Some(job)) = self.store.get_job(&nzo_id) else {
                continue;
            };
            if job.published {
                continue;
            }
            let sv_opt = paused_par2.remove(&nzo_id);
            let mut cleared_files: HashSet<String> = HashSet::new();
            let mut records_by_idx: HashMap<usize, CleanRestartFileRecord> = HashMap::new();
            for (file_idx, mut st) in entries {
                if let Some(mut asm) = st.assembler.take() {
                    let _ = asm.flush_all();
                    asm.close_open_file();
                }
                let fpath = job.work_dir.join(&st.filename);
                // Verify file was not modified on disk while paused before trusting cached state.
                if !cached_resume_matches_disk(&fpath, &st) {
                    cleared_files.insert(st.filename);
                    continue;
                }
                let Some(sig) = capture_disk_file_signature(&fpath) else {
                    cleared_files.insert(st.filename);
                    continue;
                };
                records_by_idx.insert(
                    file_idx,
                    CleanRestartFileRecord {
                        file_index: file_idx,
                        filename: st.filename,
                        completed: false,
                        file_len: sig.file_len,
                        mtime_sec: sig.mtime_sec,
                        mtime_nsec: sig.mtime_nsec,
                        ctime_sec: sig.ctime_sec,
                        ctime_nsec: sig.ctime_nsec,
                        dev: sig.dev,
                        ino: sig.ino,
                        verified_segment_count: st.verified_segment_count,
                        total_size: st.total_size,
                        declared_crc32: st.declared_crc32,
                        ranges: st.ranges,
                    },
                );
            }
            if let Ok(job_files) = self.store.get_job_files(&nzo_id) {
                for f in job_files {
                    if f.deleted || !f.completed || f.is_par2 || f.is_par2_recovery {
                        continue;
                    }
                    if records_by_idx.contains_key(&f.file_index) {
                        continue;
                    }
                    let fpath = job.work_dir.join(&f.filename);
                    if let Some(sig) = capture_disk_file_signature(&fpath) {
                        records_by_idx.insert(
                            f.file_index,
                            CleanRestartFileRecord {
                                file_index: f.file_index,
                                filename: f.filename,
                                completed: true,
                                file_len: sig.file_len,
                                mtime_sec: sig.mtime_sec,
                                mtime_nsec: sig.mtime_nsec,
                                ctime_sec: sig.ctime_sec,
                                ctime_nsec: sig.ctime_nsec,
                                dev: sig.dev,
                                ino: sig.ino,
                                verified_segment_count: 0,
                                total_size: f.actual_total_size,
                                declared_crc32: f.declared_crc32,
                                ranges: Vec::new(),
                            },
                        );
                    } else {
                        cleared_files.insert(f.filename);
                    }
                }
            }
            let records: Vec<CleanRestartFileRecord> = records_by_idx.into_values().collect();
            let snap_json = if par2_streaming_verify {
                sv_opt.and_then(|sv| {
                    let mut snap = sv.export_snapshot(full_md5_verify);
                    for fname in &cleared_files {
                        snap.verified.remove(fname);
                        snap.partial_runs.remove(fname);
                        snap.uncombinable.remove(fname);
                    }
                    if snap.is_empty() {
                        None
                    } else {
                        serde_json::to_string(&snap).ok()
                    }
                })
            } else {
                None
            };
            if !records.is_empty() || snap_json.is_some() {
                let _ = self
                    .store
                    .save_clean_restart_state(&nzo_id, &records, snap_json.as_deref());
            }
        }
    }

    /// Signal all active download and post-processing workers to stop starting new work,
    /// flush their in-memory article cache to disk, commit pending SQLite updates, and exit cleanly.
    pub fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        self.stop_all_active_streams();
        self.persist_in_memory_clean_caches();
        self.shutdown_notify.notify_waiters();
    }

    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    fn has_active_workers(&self) -> bool {
        self.active_download_workers.load(Ordering::SeqCst) > 0
            || self.active_postproc_workers.load(Ordering::SeqCst) > 0
    }

    /// Wait up to `timeout` for all active download AND post-processing workers to finish
    /// flushing article cache, completing in-flight post-processing, and committing SQLite state
    /// after `request_shutdown()`.
    pub async fn wait_for_active_flush(&self, timeout: Duration) {
        let start = Instant::now();
        let deadline = start + timeout;
        let abort_after = (timeout / 2).max(Duration::from_millis(250));
        let mut escalated_abort = false;

        while self.has_active_workers() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if !escalated_abort
                && self.active_download_workers.load(Ordering::SeqCst) > 0
                && now.duration_since(start) >= abort_after
            {
                escalated_abort = true;
                self.abort_all_active_streams();
            }
            let remaining = deadline.saturating_duration_since(now);
            let notified = self.flush_done_notify.notified();
            if !self.has_active_workers() {
                break;
            }
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(50)), notified).await;
        }
        // Persist any jobs that finished downloading into `pending_postproc` while shutting down.
        self.persist_in_memory_clean_caches();
    }

    /// Dispatch a daemon startup notification across configured channels.
    pub async fn notify_startup(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Startup,
                "NZBrush Started",
                "NZBrush daemon started",
                None,
                None,
            )
            .await;
    }

    /// Dispatch the initial daemon shutdown notification (before flushing active workers).
    pub async fn notify_shutting_down(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Shutdown,
                "NZBrush: Startup/Shutdown",
                "Shutting down",
                None,
                None,
            )
            .await;
    }

    /// Dispatch the final daemon shutdown notification (after active workers flush cleanly).
    pub async fn notify_shutdown(&self) {
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Shutdown,
                "NZBrush: Startup/Shutdown",
                "NZBrush shutdown finished",
                None,
                None,
            )
            .await;
    }

    // =========================================================================
    // Ingestion Entrypoints
    // =========================================================================

    /// Add one or more NZBs from raw bytes (raw `.nzb` or compressed container `.gz/.bz2/.zip/.rar/.7z`).
    pub async fn add_nzb_bytes(
        &self,
        filename: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let entries = extract_nzbs_from_container(filename, raw)?;
        self.ingest_extracted_nzb_entries(entries, opts).await
    }

    /// Owned variant of [`Self::add_nzb_bytes`] avoiding an extra full-buffer copy on plain `.nzb` uploads.
    pub async fn add_nzb_bytes_owned(
        &self,
        filename: &str,
        raw: Vec<u8>,
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let entries = extract_nzbs_from_container_owned(filename, raw)?;
        self.ingest_extracted_nzb_entries(entries, opts).await
    }

    async fn ingest_extracted_nzb_entries(
        &self,
        entries: Vec<nzbrush_core::nzb::ExtractedNzbEntry>,
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let mut all_ids = Vec::new();
        let mut all_warnings = Vec::new();
        let mut last_rejection = None;

        for entry in entries {
            let mut single_opts = opts.clone();
            if single_opts.original_filename.is_none() {
                single_opts.original_filename = Some(entry.name.clone());
            }
            match self
                .ingest_single_nzb(&entry.name, &entry.bytes, single_opts)
                .await
            {
                Ok(out) => {
                    all_ids.extend(out.nzo_ids);
                    all_warnings.extend(out.warnings);
                    if let Some(rej) = out.rejected_reason {
                        last_rejection = Some(rej);
                    }
                }
                Err(e) => {
                    if entries_count_is_one(&all_ids, &all_warnings) {
                        return Err(e);
                    }
                    all_warnings.push(format!("Skipped '{}': {e}", entry.name));
                }
            }
        }

        Ok(AddJobOutcome {
            accepted: !all_ids.is_empty(),
            nzo_ids: all_ids,
            warnings: all_warnings,
            rejected_reason: if last_rejection.is_some() {
                last_rejection
            } else {
                None
            },
        })
    }

    /// Add NZB from a local filesystem path.
    pub async fn add_local_file(
        &self,
        path: &Path,
        mut opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        let raw = std::fs::read(path)?;
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "local.nzb".into());
        if opts.source_kind.is_empty() {
            opts.source_kind = "local".into();
        }
        if opts.source_origin.is_empty() {
            opts.source_origin = path.to_string_lossy().into_owned();
        }
        opts.original_filename = Some(fname.clone());
        self.add_nzb_bytes(&fname, &raw, opts).await
    }

    /// Fetch and add an NZB from a URL (handling gzip, retries, and `X-DNZB-*` headers).
    pub async fn add_nzb_url(&self, url: &str, mut opts: AddJobOptions) -> Result<AddJobOutcome> {
        let proxy = self.config.lock().proxy.clone();
        let fetched = fetch_nzb_url(url, &proxy, 3, 50).await?;

        let fname = fetched
            .filename
            .clone()
            .unwrap_or_else(|| "download.nzb".into());
        if opts.name.is_none() {
            opts.name = fetched.dnzb_name.clone();
        }
        if opts.category.is_none() && fetched.dnzb_category.is_some() {
            opts.category = fetched.dnzb_category.clone();
        }
        if opts.failure_url.is_none() {
            opts.failure_url = fetched.dnzb_failure_url.clone();
        }
        if opts.indexer_header_pw.is_none() {
            opts.indexer_header_pw = fetched.dnzb_password.clone();
        }
        if opts.source_kind.is_empty() {
            opts.source_kind = "url".into();
        }
        opts.source_origin = url.to_string();
        opts.original_filename = Some(fname.clone());

        self.add_nzb_bytes(&fname, &fetched.bytes, opts).await
    }

    /// Enqueue a URL fetch asynchronously: immediately inserts a `Fetching` placeholder job
    /// into SQLite and returns its `nzo_id`, then fetches and parses the NZB in a background task.
    pub fn enqueue_add_url_async(
        self: &Arc<Self>,
        url: String,
        opts: AddJobOptions,
    ) -> Result<String> {
        let cfg = self.config_snapshot();
        let nzo_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
        let safe_url = redact_url_secrets(&url);
        let url_filename = url::Url::parse(&safe_url)
            .ok()
            .and_then(|u| u.path_segments()?.next_back().map(String::from))
            .filter(|s| !s.is_empty());

        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: opts.original_filename.as_deref().or(url_filename.as_deref()),
                nzb: None,
            },
            opts.pp,
            opts.priority,
            opts.script.as_deref(),
        );

        let placeholder_name = opts
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("Trying to fetch NZB from {safe_url}"));

        let order = self.store.next_queue_order()?;
        let placeholder = JobRecord {
            nzo_id: nzo_id.clone(),
            name: placeholder_name,
            source: JobSource {
                kind: if opts.source_kind.is_empty() {
                    "url".into()
                } else {
                    opts.source_kind.clone()
                },
                origin: safe_url.clone(),
                original_filename: opts.original_filename.clone().or(url_filename),
            },
            category: resolved.category,
            priority: resolved.priority,
            pp_level: resolved.pp_level,
            script: resolved.script,
            password: opts.password.clone(),
            status: JobStatus::Fetching,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: String::new(),
            failure_url: opts.failure_url.clone(),
            work_dir: cfg.download_dir.join(&nzo_id),
            final_dir: None,
            queue_order: order,
            created_at: Timestamp::now().as_second(),
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };

        let opts_json = serde_json::to_string(&opts).unwrap_or_else(|_| "{}".into());
        self.store
            .insert_placeholder_job_with_fetch(&placeholder, &url, &opts_json)?;

        self.spawn_url_fetch_task(nzo_id.clone(), url, opts);

        Ok(nzo_id)
    }

    /// Scan for any `Fetching` placeholder jobs persisted before a restart/crash and either
    /// re-spawn their background URL fetch (preserving `nzo_id`, metadata, and pause state) or
    /// transition legacy placeholders without a stored raw URL into a `Failed` history entry.
    pub fn recover_pending_fetches(self: &Arc<Self>) {
        let Ok(fetching_jobs) = self.store.list_fetching_jobs_with_urls() else {
            return;
        };
        for (job, pending) in fetching_jobs {
            if let Some(pf) = pending {
                let mut opts: AddJobOptions =
                    serde_json::from_str(&pf.opts_json).unwrap_or_default();
                if opts.name.is_none()
                    && !job.name.is_empty()
                    && !job.name.starts_with("Trying to fetch NZB from ")
                {
                    opts.name = Some(job.name.clone());
                }
                if !job.category.is_empty() && job.category != "*" {
                    opts.category = Some(job.category.clone());
                }
                opts.priority = Some(job.priority);
                opts.pp = Some(job.pp_level);
                if !job.script.is_empty() {
                    opts.script = Some(job.script.clone());
                }
                if opts.password.is_none() && job.password.is_some() {
                    opts.password = job.password.clone();
                }
                if opts.failure_url.is_none() && job.failure_url.is_some() {
                    opts.failure_url = job.failure_url.clone();
                }
                self.spawn_url_fetch_task(job.nzo_id, pf.raw_url, opts);
            } else {
                let eng = Arc::clone(self);
                let nzo_id = job.nzo_id;
                let safe_url = job.source.origin;
                tokio::spawn(async move {
                    eng.fail_url_placeholder(
                        &nzo_id,
                        &safe_url,
                        &safe_url,
                        "interrupted by restart",
                        None,
                    )
                    .await;
                });
            }
        }
    }

    fn spawn_url_fetch_task(
        self: &Arc<Self>,
        bg_nzo_id: String,
        url: String,
        mut bg_opts: AddJobOptions,
    ) {
        let eng = Arc::clone(self);
        let safe_url = redact_url_secrets(&url);
        tokio::spawn(async move {
            let proxy = eng.config.lock().proxy.clone();
            let fetch_res = {
                let shutdown = eng.shutdown_notify.notified();
                tokio::pin!(shutdown);
                shutdown.as_mut().enable();
                if eng.is_shutdown_requested() {
                    return;
                }
                tokio::select! {
                    res = fetch_nzb_url(&url, &proxy, 3, 50) => res,
                    _ = shutdown => return,
                }
            };

            if eng.is_shutdown_requested() || eng.cancelled_jobs.lock().contains(&bg_nzo_id) {
                return;
            }

            let current_placeholder = match eng.store.get_job(&bg_nzo_id) {
                Ok(Some(j)) if j.status == JobStatus::Fetching => j,
                _ => return,
            };

            match fetch_res {
                Ok(fetched) => {
                    let fname = fetched
                        .filename
                        .clone()
                        .unwrap_or_else(|| "download.nzb".into());
                    let safe_fname = redact_urls_in_text(&fname.replace(&url, &safe_url));
                    if bg_opts.name.is_none() {
                        bg_opts.name = fetched.dnzb_name.clone();
                    }
                    if bg_opts.category.is_none() && fetched.dnzb_category.is_some() {
                        bg_opts.category = fetched.dnzb_category.clone();
                    }
                    if bg_opts.failure_url.is_none() {
                        bg_opts.failure_url = fetched.dnzb_failure_url.clone();
                    }
                    if bg_opts.indexer_header_pw.is_none() {
                        bg_opts.indexer_header_pw = fetched.dnzb_password.clone();
                    }
                    if bg_opts.source_kind.is_empty() {
                        bg_opts.source_kind = "url".into();
                    }
                    bg_opts.source_origin = safe_url.clone();
                    bg_opts.original_filename = Some(fname.clone());

                    let entries = match extract_nzbs_from_container(&fname, &fetched.bytes) {
                        Ok(e) if !e.is_empty() => e,
                        Ok(_) => {
                            eng.fail_url_placeholder(
                                &bg_nzo_id,
                                &url,
                                &safe_url,
                                &format!("Empty NZB file {safe_fname}"),
                                None,
                            )
                            .await;
                            return;
                        }
                        Err(e) => {
                            let err_s = e.to_string();
                            eng.fail_url_placeholder(
                                &bg_nzo_id,
                                &url,
                                &safe_url,
                                &format!("Empty NZB file {safe_fname}"),
                                Some(&err_s),
                            )
                            .await;
                            return;
                        }
                    };

                    let mut replaced_placeholder = false;
                    let mut last_parse_err: Option<String> = None;
                    let mut last_rejection: Option<String> = None;

                    for entry in entries {
                        let mut single_opts = bg_opts.clone();
                        if single_opts.original_filename.is_none() {
                            single_opts.original_filename = Some(entry.name.clone());
                        }
                        if !replaced_placeholder {
                            match eng
                                .ingest_single_nzb_inner(
                                    &entry.name,
                                    &entry.bytes,
                                    single_opts,
                                    Some(&current_placeholder),
                                )
                                .await
                            {
                                Ok(out) if out.accepted => {
                                    replaced_placeholder = true;
                                }
                                Ok(out) => {
                                    if let Some(rej) = out.rejected_reason {
                                        last_rejection = Some(rej);
                                    }
                                }
                                Err(e) => {
                                    last_parse_err = Some(e.to_string());
                                }
                            }
                        } else {
                            let _ = eng
                                .ingest_single_nzb_inner(&entry.name, &entry.bytes, single_opts, None)
                                .await;
                        }
                    }

                    if !replaced_placeholder {
                        if let Some(rej) = last_rejection.filter(|_| last_parse_err.is_none()) {
                            if let Ok(Some(_)) = eng.store.take_fetching_placeholder_job(&bg_nzo_id) {
                                let safe_rej = redact_urls_in_text(&rej.replace(&url, &safe_url));
                                let _ = eng.store.record_warning("WARNING", &safe_rej);
                            }
                        } else {
                            eng.fail_url_placeholder(
                                &bg_nzo_id,
                                &url,
                                &safe_url,
                                &format!("Empty NZB file {safe_fname}"),
                                last_parse_err.as_deref(),
                            )
                            .await;
                        }
                    }
                }
                Err(e) => {
                    let raw_err = e.to_string();
                    let redacted_e = redact_urls_in_text(&raw_err.replace(&url, &safe_url));
                    eng.fail_url_placeholder(&bg_nzo_id, &url, &safe_url, &redacted_e, None)
                        .await;
                }
            }
        });
    }

    async fn fail_url_placeholder(
        &self,
        nzo_id: &str,
        raw_url: &str,
        safe_url: &str,
        reason_suffix: &str,
        extra_detail: Option<&str>,
    ) {
        if self.cancelled_jobs.lock().contains(nzo_id) {
            return;
        }
        let Ok(Some(mut placeholder)) = self.store.take_fetching_placeholder_job(nzo_id) else {
            return;
        };
        let cfg = self.config_snapshot();
        let clean_suffix = redact_urls_in_text(&reason_suffix.replace(raw_url, safe_url));
        let fail_msg = sanitize_error_paths_for_config(
            &format!("URL Fetching failed; {clean_suffix}"),
            &cfg,
        );
        let mut actions = vec![fail_msg.clone()];
        if let Some(detail) = extra_detail {
            let clean_detail = sanitize_error_paths_for_config(
                &redact_urls_in_text(&detail.replace(raw_url, safe_url)),
                &cfg,
            );
            if !clean_detail.is_empty() && clean_detail != fail_msg {
                actions.push(clean_detail);
            }
        }
        placeholder.status = JobStatus::Failed;
        placeholder.fail_message = fail_msg.clone();
        placeholder.completed_at = Some(Timestamp::now().as_second());
        placeholder.stage_log.push(StageLogEntry {
            name: "Source".into(),
            actions: vec![safe_url.to_string()],
        });
        placeholder.stage_log.push(StageLogEntry {
            name: "Fetch".into(),
            actions,
        });
        let _ = self.record_history_entry(&placeholder, 0, 0);
        let _ = self.store.record_warning("WARNING", &fail_msg);
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Failed,
                &format!("Failed: {}", placeholder.name),
                &fail_msg,
                Some(&placeholder.category),
                Some(&placeholder.nzo_id),
            )
            .await;
    }

    async fn ingest_single_nzb(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
    ) -> Result<AddJobOutcome> {
        self.ingest_single_nzb_inner(entry_name, raw, opts, None)
            .await
    }

    async fn ingest_single_nzb_inner(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
        placeholder: Option<&JobRecord>,
    ) -> Result<AddJobOutcome> {
        let cfg = self.config_snapshot();
        let report = parse_nzb(raw, cfg.allow_incomplete_nzb)?;
        let nzb = report.document;

        // Derive base display name (stripping `.nzb` and `{{cat}}` prefix / `{{pw}}`)
        let raw_base_name = opts
            .name
            .clone()
            .or_else(|| nzb.meta.title.clone())
            .unwrap_or_else(|| {
                entry_name
                    .strip_suffix(".nzb")
                    .or_else(|| entry_name.strip_suffix(".NZB"))
                    .unwrap_or(entry_name)
                    .to_string()
            });

        let (pref_stripped_name, filename_pw) = {
            let without_cat = extract_filename_category_prefix(&raw_base_name)
                .map(|(_, rest)| if rest.is_empty() { raw_base_name.clone() } else { rest })
                .unwrap_or_else(|| raw_base_name.clone());
            let pw = extract_braced_password(&raw_base_name)
                .or_else(|| extract_braced_password(entry_name))
                .or_else(|| report.filename_password.clone());
            (strip_braced_password(&without_cat), pw)
        };

        let mut job_name = if pref_stripped_name.is_empty() {
            "unnamed_job".to_string()
        } else {
            pref_stripped_name
        };

        // Resolve category & inherited options
        let resolved = resolve_category(
            &cfg,
            &CategoryInputs {
                explicit_api_cat: opts.category.as_deref(),
                rss_rule_cat: opts.rss_rule_cat.as_deref(),
                rss_feed_cat: opts.rss_feed_cat.as_deref(),
                watch_subdir_cat: opts.watch_subdir_cat.as_deref(),
                filename: Some(entry_name),
                nzb: Some(&nzb),
            },
            opts.pp,
            opts.priority,
            opts.script.as_deref(),
        );

        let mut category = resolved.category;
        let mut pp_level = resolved.pp_level;
        let mut priority = resolved.priority;
        let mut script = resolved.script;
        let mut fail_immediately: Option<String> = None;

        // Pre-Queue Script hook via `NZBRUSH_*` env vars
        if let Some(ref pre_script) = cfg.pre_script {
            if !pre_script.trim().is_empty() && !pre_script.eq_ignore_ascii_case("none") {
                let groups: Vec<String> = nzb
                    .files
                    .iter()
                    .flat_map(|f| f.groups.iter().cloned())
                    .collect();
                let pre_res = run_pre_queue_script(
                    &cfg,
                    pre_script,
                    &job_name,
                    pp_level,
                    &category,
                    &script,
                    priority,
                    nzb.total_declared_bytes(),
                    &groups,
                    &opts.source_origin,
                    &[&cfg.api_key, &cfg.nzb_key],
                )
                .await?;

                match pre_res.accept_code {
                    0 => {
                        return Ok(AddJobOutcome {
                            accepted: false,
                            nzo_ids: Vec::new(),
                            warnings: report.warnings,
                            rejected_reason: Some(format!(
                                "Rejected by pre-queue script '{pre_script}'"
                            )),
                        });
                    }
                    2 => {
                        fail_immediately = Some(format!(
                            "Marked failed by pre-queue script '{pre_script}'"
                        ));
                    }
                    _ => {}
                }

                if let Some(n) = pre_res.override_name {
                    job_name = n;
                }
                if let Some(c) = pre_res.override_category {
                    // Re-resolve inherited defaults if category changed unless script also overrode them
                    let re = resolve_category(
                        &cfg,
                        &CategoryInputs {
                            explicit_api_cat: Some(&c),
                            ..Default::default()
                        },
                        pre_res.override_pp,
                        pre_res.override_priority,
                        pre_res.override_script.as_deref(),
                    );
                    category = re.category;
                    pp_level = pre_res.override_pp.unwrap_or(re.pp_level);
                    priority = pre_res.override_priority.unwrap_or(re.priority);
                    script = pre_res.override_script.unwrap_or(re.script);
                } else {
                    if let Some(p) = pre_res.override_pp {
                        pp_level = p;
                    }
                    if let Some(s) = pre_res.override_script {
                        script = s;
                    }
                    if let Some(pr) = pre_res.override_priority {
                        priority = pr;
                    }
                }
            }
        }

        // Duplicate detection
        let mut paused = report.recovered_incomplete
            || priority == Priority::Paused
            || placeholder.map(|ph| ph.paused).unwrap_or(false);
        let mut duplicate_of: Option<String> = None;
        if fail_immediately.is_none() {
            let mut dup_decision =
                check_duplicate(&self.store, &cfg, &job_name, &nzb.content_hash)?;
            // If smart-dedup matched the placeholder being replaced, re-check ignoring it.
            if let (
                Some(ph),
                DupDecision::Duplicate {
                    matched_nzo_id, ..
                },
            ) = (placeholder, &dup_decision)
            {
                if matched_nzo_id == &ph.nzo_id {
                    let smart_action = if cfg.no_smart_dupes != DupAction::Off {
                        cfg.no_smart_dupes
                    } else {
                        cfg.no_series_dupes
                    };
                    let mut fallback = DupDecision::Unique;
                    if smart_action != DupAction::Off {
                        if let Some(new_key) = smart_dedup_key(&job_name) {
                            for j in self.store.list_active_jobs()? {
                                if j.nzo_id != ph.nzo_id
                                    && j.status != JobStatus::Fetching
                                    && smart_dedup_key(&j.name).as_deref() == Some(new_key.as_str())
                                {
                                    fallback = DupDecision::Duplicate {
                                        action: smart_action,
                                        matched_nzo_id: j.nzo_id,
                                        reason: format!(
                                            "Smart duplicate match ({new_key}) in queue"
                                        ),
                                    };
                                    break;
                                }
                            }
                            if matches!(fallback, DupDecision::Unique) {
                                for h in self.store.list_history(false, false, None, None)? {
                                    if h.status == "Completed"
                                        && smart_dedup_key(&h.name).as_deref()
                                            == Some(new_key.as_str())
                                    {
                                        fallback = DupDecision::Duplicate {
                                            action: smart_action,
                                            matched_nzo_id: h.nzo_id,
                                            reason: format!(
                                                "Smart duplicate match ({new_key}) in history"
                                            ),
                                        };
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    dup_decision = fallback;
                }
            }
            match dup_decision {
                DupDecision::Unique => {}
                DupDecision::Duplicate {
                    action,
                    matched_nzo_id,
                    reason,
                } => match action {
                    DupAction::Off => {}
                    DupAction::Ignore => {
                        return Ok(AddJobOutcome {
                            accepted: false,
                            nzo_ids: Vec::new(),
                            warnings: report.warnings,
                            rejected_reason: Some(format!("Duplicate ignored: {reason}")),
                        });
                    }
                    DupAction::Pause => {
                        paused = true;
                        priority = Priority::Duplicate;
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Fail => {
                        fail_immediately = Some(format!("Duplicate rejected: {reason}"));
                        duplicate_of = Some(matched_nzo_id);
                    }
                    DupAction::Tag => {
                        job_name = format!("DUPLICATE {job_name}");
                        duplicate_of = Some(matched_nzo_id);
                    }
                },
            }
        }

        // Resolve initial password (manual > filename > nzb meta > indexer header)
        let effective_pw = opts
            .password
            .clone()
            .or(filename_pw)
            .or_else(|| nzb.meta.password.clone())
            .or_else(|| opts.indexer_header_pw.clone());

        let (nzo_id, work_dir, order, created_at) = match placeholder {
            Some(ph) => (
                ph.nzo_id.clone(),
                ph.work_dir.clone(),
                ph.queue_order,
                ph.created_at,
            ),
            None => {
                let id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
                let wd = cfg.download_dir.join(&id);
                let ord = self.store.next_queue_order()?;
                (id, wd, ord, Timestamp::now().as_second())
            }
        };

        let initial_status = if fail_immediately.is_some() {
            JobStatus::Failed
        } else if paused {
            JobStatus::Paused
        } else {
            JobStatus::Queued
        };

        let job = JobRecord {
            nzo_id: nzo_id.clone(),
            name: job_name.clone(),
            source: JobSource {
                kind: if opts.source_kind.is_empty() {
                    "upload".into()
                } else {
                    opts.source_kind
                },
                origin: opts.source_origin,
                original_filename: opts.original_filename.or_else(|| Some(entry_name.to_string())),
            },
            category: category.clone(),
            priority,
            pp_level,
            script,
            password: effective_pw,
            status: initial_status,
            paused,
            fail_message: fail_immediately.clone().unwrap_or_default(),
            recovered_incomplete: report.recovered_incomplete,
            recovered_files: report.recovered_files,
            recovered_segments: report.recovered_segments,
            warnings: report.warnings.clone(),
            content_hash: nzb.content_hash.clone(),
            failure_url: opts.failure_url,
            work_dir: work_dir.clone(),
            final_dir: None,
            queue_order: order,
            created_at,
            completed_at: if fail_immediately.is_some() {
                Some(Timestamp::now().as_second())
            } else {
                None
            },
            bytes_total: nzb.total_declared_bytes(),
            bytes_downloaded: 0,
            post_date: nzb.oldest_post_date(),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of,
            published: false,
            stage_log: Vec::new(),
        };

        if placeholder.is_some() {
            let replaced = self.store.replace_placeholder_job_with_nzb(&job, &nzb)?;
            if !replaced {
                return Ok(AddJobOutcome {
                    accepted: false,
                    nzo_ids: Vec::new(),
                    warnings: report.warnings,
                    rejected_reason: Some("Placeholder job was removed before fetch finished".into()),
                });
            }
        }

        std::fs::create_dir_all(&work_dir)?;
        // Persist original NZB into work_dir & nzb_backup_dir for orphan recovery
        let nzb_xml = nzb.to_xml();
        let _ = std::fs::write(work_dir.join("__nzbrush_job.nzb"), &nzb_xml);
        if let Some(ref bdir) = cfg.nzb_backup_dir {
            let _ = std::fs::create_dir_all(bdir);
            let _ = std::fs::write(bdir.join(format!("{nzo_id}.nzb")), &nzb_xml);
        }

        if let Some(hpw) = opts.indexer_header_pw {
            self.indexer_passwords.lock().insert(nzo_id.clone(), hpw);
        }

        if placeholder.is_none() {
            self.store.insert_job(&job, &nzb)?;
        }

        if let Some(fail_reason) = fail_immediately {
            self.record_history_entry(&job, 0, 0)?;
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::Failed,
                    &format!("Job Failed: {job_name}"),
                    &fail_reason,
                    Some(&category),
                    Some(&nzo_id),
                )
                .await;
        } else {
            self.queue_was_active.store(true, Ordering::SeqCst);
            self.notify_queue();
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::NzbAdded,
                    &format!("Added: {job_name}"),
                    &format!("Category: {category}"),
                    Some(&category),
                    Some(&nzo_id),
                )
                .await;
        }

        Ok(AddJobOutcome {
            accepted: true,
            nzo_ids: vec![nzo_id],
            warnings: report.warnings,
            rejected_reason: None,
        })
    }

    // =========================================================================
    // Watch Folder, RSS, Indexers, Schedules
    // =========================================================================

    /// Scan configured `watch_dir` once (manual or periodic trigger).
    pub async fn scan_watch_dir(&self, require_two_pass_stability: bool) -> Result<WatchScanReport> {
        let mut report = WatchScanReport::default();
        let Some(watch_dir) = self.config.lock().watch_dir.clone() else {
            return Ok(report);
        };
        let (candidates, skipped) = self
            .watch_scanner
            .discover_candidates(&watch_dir, require_two_pass_stability)?;
        report.skipped_in_progress = skipped;

        for cand in candidates {
            let raw = match std::fs::read(&cand.path) {
                Ok(b) => b,
                Err(e) => {
                    report.failed_files.push((cand.path, e.to_string()));
                    continue;
                }
            };
            let opts = AddJobOptions {
                watch_subdir_cat: cand.subdir_category.clone(),
                source_kind: "watch".into(),
                source_origin: cand.path.to_string_lossy().into_owned(),
                original_filename: Some(cand.filename.clone()),
                ..Default::default()
            };
            match self.add_nzb_bytes(&cand.filename, &raw, opts).await {
                Ok(out) if out.accepted => {
                    report.enqueued_jobs.extend(out.nzo_ids);
                    if std::fs::remove_file(&cand.path).is_ok() {
                        report.removed_files.push(cand.path);
                    }
                }
                Ok(out) => {
                    report.failed_files.push((
                        cand.path,
                        out.rejected_reason.unwrap_or_else(|| "Rejected".into()),
                    ));
                }
                Err(e) => {
                    report.failed_files.push((cand.path, e.to_string()));
                }
            }
        }

        Ok(report)
    }

    /// Poll all enabled RSS feeds with per-feed and per-URL failure isolation.
    pub async fn poll_rss(&self, force_download_initial: bool) -> Result<RssPollReport> {
        let cfg = self.config_snapshot();
        let enabled: Vec<RssFeedConfig> = cfg
            .rss_feeds
            .iter()
            .filter(|f| f.enabled)
            .cloned()
            .collect();
        self.poll_rss_feeds_list(&cfg, &enabled, force_download_initial)
            .await
    }

    async fn poll_rss_feeds_list(
        &self,
        cfg: &Config,
        feeds: &[RssFeedConfig],
        force_download_initial: bool,
    ) -> Result<RssPollReport> {
        let mut report = RssPollReport::default();
        let now = Timestamp::now().as_second();

        for feed in feeds {
            report.feeds_polled += 1;
            let (entries, url_errors) = fetch_rss_feed_detailed(cfg, feed).await;
            for (bad_url, err_msg) in &url_errors {
                report.warnings.push(format!(
                    "RSS feed '{}' URL '{}' failed: {err_msg}",
                    feed.name, bad_url
                ));
            }
            if entries.is_empty() && !url_errors.is_empty() {
                let joined = url_errors
                    .into_iter()
                    .map(|(_, e)| e)
                    .collect::<Vec<_>>()
                    .join("; ");
                report.feeds_failed.push((feed.name.clone(), joined));
                continue;
            }

            let existing = self.store.list_rss_items(&feed.name)?;
            let is_first_poll = existing.is_empty();
            let existing_guids: HashSet<String> =
                existing.iter().map(|i| i.guid.clone()).collect();
            let existing_urls: HashSet<String> =
                existing.iter().map(|i| i.url.clone()).collect();

            for entry in entries {
                report.items_seen += 1;
                let already_seen =
                    existing_guids.contains(&entry.guid) || existing_urls.contains(&entry.url);

                if already_seen && !feed.allow_duplicates {
                    continue;
                }

                // First-poll safety: seed items as "seen" without auto-downloading all history,
                // unless this is a cart feed or force_download_initial is set.
                if is_first_poll && !feed.is_cart && !force_download_initial {
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: entry.guid.clone(),
                        title: entry.title.clone(),
                        url: entry.url.clone(),
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: entry.category.clone(),
                        status: "seen".into(),
                        nzo_id: None,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    continue;
                }

                let eval = if feed.is_cart && feed.filters.is_empty() {
                    crate::rss::RssEvalOutcome {
                        accepted: true,
                        matched_rule_index: None,
                        category: None,
                        pp: None,
                        script: None,
                        priority: None,
                        warnings: Vec::new(),
                    }
                } else {
                    evaluate_rss_rules(&entry, &feed.filters, now)
                };
                report.warnings.extend(eval.warnings.clone());

                if !eval.accepted {
                    report.items_rejected += 1;
                    let rec = RssItemRecord {
                        feed_name: feed.name.clone(),
                        guid: entry.guid.clone(),
                        title: entry.title.clone(),
                        url: entry.url.clone(),
                        pub_date: entry.pub_date,
                        size_bytes: entry.size_bytes,
                        category: entry.category.clone(),
                        status: "rejected".into(),
                        nzo_id: None,
                    };
                    self.store.upsert_rss_item(&rec)?;
                    continue;
                }

                let opts = AddJobOptions {
                    name: Some(entry.title.clone()),
                    rss_rule_cat: eval.category.clone(),
                    rss_feed_cat: feed.category.clone(),
                    pp: eval.pp.or(feed.pp),
                    script: eval.script.clone().or_else(|| feed.script.clone()),
                    priority: eval.priority.or(feed.priority),
                    source_kind: "rss".into(),
                    source_origin: format!("{}:{}", feed.name, entry.url),
                    ..Default::default()
                };

                match self.add_nzb_url(&entry.url, opts).await {
                    Ok(add_out) if add_out.accepted => {
                        let first_id = add_out.nzo_ids.first().cloned();
                        if let Some(ref id) = first_id {
                            report.items_enqueued.push((
                                feed.name.clone(),
                                entry.title.clone(),
                                id.clone(),
                            ));
                        }
                        if !feed.is_cart {
                            let rec = RssItemRecord {
                                feed_name: feed.name.clone(),
                                guid: entry.guid.clone(),
                                title: entry.title.clone(),
                                url: entry.url.clone(),
                                pub_date: entry.pub_date,
                                size_bytes: entry.size_bytes,
                                category: entry.category.clone(),
                                status: "downloaded".into(),
                                nzo_id: first_id,
                            };
                            self.store.upsert_rss_item(&rec)?;
                        }
                    }
                    Ok(_) => {
                        report.items_rejected += 1;
                    }
                    Err(e) => {
                        report.warnings.push(format!(
                            "RSS item '{}' fetch failed: {e}",
                            entry.title
                        ));
                    }
                }
            }

            if feed.is_cart {
                self.store.clear_rss_items(&feed.name)?;
            }
        }

        Ok(report)
    }

    /// Re-evaluate stored RSS items for a feed after its filter rules changed.
    pub async fn reevaluate_rss_feed(&self, feed_name: &str) -> Result<Vec<String>> {
        let cfg = self.config_snapshot();
        let Some(feed) = cfg.rss_feeds.iter().find(|f| f.name == feed_name).cloned() else {
            return Ok(Vec::new());
        };
        let matched = reevaluate_stored_feed_items(&self.store, &feed)?;
        let mut added = Vec::new();
        for (mut item, eval) in matched {
            let opts = AddJobOptions {
                name: Some(item.title.clone()),
                rss_rule_cat: eval.category.clone(),
                rss_feed_cat: feed.category.clone(),
                pp: eval.pp.or(feed.pp),
                script: eval.script.clone().or_else(|| feed.script.clone()),
                priority: eval.priority.or(feed.priority),
                source_kind: "rss".into(),
                source_origin: format!("{}:{}", feed.name, item.url),
                ..Default::default()
            };
            if let Ok(out) = self.add_nzb_url(&item.url, opts).await {
                if let Some(id) = out.nzo_ids.first().cloned() {
                    item.status = "downloaded".into();
                    item.nzo_id = Some(id.clone());
                    self.store.upsert_rss_item(&item)?;
                    added.push(id);
                }
            }
        }
        Ok(added)
    }

    /// Search configured Newznab indexers.
    pub async fn search_indexers(
        &self,
        query: &str,
        category: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> IndexerSearchResponse {
        let cfg = self.config_snapshot();
        search_indexers(&cfg, query, category, offset, limit).await
    }

    /// Execute any schedule rules due at `now`.
    pub async fn run_schedules_at(&self, now: Timestamp) -> Result<usize> {
        let items = self.config.lock().schedules.clone();
        let due = due_schedules_at(&items, now);
        let count = due.len();
        for item in due {
            match &item.action {
                ScheduleAction::PauseDownload => {
                    self.pause_global(Some(format!("Schedule {}", item.id))).await;
                }
                ScheduleAction::ResumeDownload => self.resume_global().await,
                ScheduleAction::ScanWatchDir => {
                    let _ = self.scan_watch_dir(false).await;
                }
                ScheduleAction::ReadRss => {
                    let _ = self.poll_rss(false).await;
                }
                ScheduleAction::Backup => {
                    let bpath = self
                        .config
                        .lock()
                        .admin_dir
                        .join(format!("backup_{}.db", now.as_second()));
                    let _ = self.store.backup_to(&bpath);
                }
                ScheduleAction::PurgeHistory => {
                    let _ = self.store.purge_history();
                }
                ScheduleAction::ResetQuota => {
                    self.reset_quota();
                }
                other => self.apply_sync_schedule_action(other),
            }
        }
        Ok(count)
    }

    fn apply_sync_schedule_action(&self, action: &ScheduleAction) {
        match action {
            ScheduleAction::PauseDownload => self.global_paused.store(true, Ordering::SeqCst),
            ScheduleAction::ResumeDownload => {
                self.global_paused.store(false, Ordering::SeqCst);
                self.notify_queue();
            }
            ScheduleAction::PausePostProc => self.pp_paused.store(true, Ordering::SeqCst),
            ScheduleAction::ResumePostProc => {
                self.pp_paused.store(false, Ordering::SeqCst);
                self.notify_queue();
            }
            ScheduleAction::SpeedLimit { bps } => self.set_speed_limit(*bps),
            ScheduleAction::EnableServer { server } => {
                self.pool.set_server_enabled(server, true);
                self.provider_auth_paused.store(false, Ordering::SeqCst);
                *self.provider_limit_backoff_until.lock() = None;
                *self.last_provider_pause_key.lock() = None;
                self.recorded_provider_warnings.lock().clear();
                self.pp_provider_paused_jobs.lock().clear();
                self.deferred_jobs.lock().clear();
                self.deferred_job_rounds.lock().clear();
                self.notify_queue();
            }
            ScheduleAction::DisableServer { server } => {
                self.pool.set_server_enabled(server, false);
            }
            ScheduleAction::PauseCategory { category } => self.pause_category(category),
            ScheduleAction::ResumeCategory { category } => self.resume_category(category),
            ScheduleAction::SetPriority { category, priority } => {
                if let Ok(jobs) = self.store.list_active_jobs() {
                    for j in jobs {
                        if j.category.eq_ignore_ascii_case(category) {
                            let _ = self.change_job_priority(&j.nzo_id, *priority);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // =========================================================================
    // Concurrent Download & Post-Processing Scheduler Loops
    // =========================================================================

    /// Pick the next downloadable job respecting global pause, category pause, item pause,
    /// `Force` priority bypass, propagation delay, `top_only`, and jobs already in PP/active download.
    fn select_next_downloadable_job(&self) -> Result<Option<JobRecord>> {
        if self.is_shutdown_requested() {
            return Ok(None);
        }
        if self.provider_auth_paused.load(Ordering::SeqCst) {
            return Ok(None);
        }
        {
            let mut limit_until = self.provider_limit_backoff_until.lock();
            if let Some(until) = *limit_until {
                if Timestamp::now() < until {
                    return Ok(None);
                }
                *limit_until = None;
            }
        }
        let jobs = self.store.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(None);
        }

        let cfg = self.config_snapshot();
        let global_paused = self.global_paused.load(Ordering::SeqCst);
        let paused_cats = self.paused_categories.lock().clone();
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();
        let now = Timestamp::now().as_second();

        let mut seen_non_pp = 0usize;
        for job in jobs {
            // Skip jobs that are still fetching an NZB URL, already downloading,
            // or finished downloading and in/awaiting post-processing.
            if matches!(
                job.status,
                JobStatus::Fetching
                    | JobStatus::Downloading
                    | JobStatus::Verifying
                    | JobStatus::Repairing
                    | JobStatus::Unpacking
                    | JobStatus::RunningScript
                    | JobStatus::Moving
            ) {
                continue;
            }
            if active_dl.contains(&job.nzo_id)
                || active_pp.contains(&job.nzo_id)
                || self.is_job_provider_deferred(&job.nzo_id)
            {
                continue;
            }

            let is_top = seen_non_pp == 0;
            seen_non_pp += 1;

            let is_force = job.priority == Priority::Force;

            if job.paused || job.status != JobStatus::Queued || job.priority == Priority::Paused {
                continue;
            }

            if !is_force {
                if global_paused {
                    continue;
                }
                if paused_cats.contains(&job.category.to_ascii_lowercase()) {
                    if cfg.top_only && is_top {
                        return Ok(None);
                    }
                    continue;
                }
                // Propagation delay check: Force skips propagation delay!
                if cfg.propagation_delay_mins > 0 {
                    if let Some(pdate) = job.post_date {
                        let age_secs = now.saturating_sub(pdate);
                        if age_secs < (cfg.propagation_delay_mins as i64) * 60 {
                            if cfg.top_only && is_top {
                                return Ok(None);
                            }
                            continue;
                        }
                    }
                }
            }

            return Ok(Some(job));
        }

        Ok(None)
    }

    /// Pick the next job awaiting post-processing (`JobStatus::Verifying`) when PP is not paused.
    fn select_next_postproc_job(&self) -> Result<Option<JobRecord>> {
        if self.pp_paused.load(Ordering::SeqCst) || self.is_shutdown_requested() {
            return Ok(None);
        }
        let jobs = self.store.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(None);
        }
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();
        let pp_provider_paused = self.pp_provider_paused_jobs.lock().clone();
        let provider_paused = self.is_provider_fetch_paused();

        for job in jobs {
            if job.status == JobStatus::Verifying
                && !job.paused
                && !active_dl.contains(&job.nzo_id)
                && !active_pp.contains(&job.nzo_id)
                && !self.is_job_provider_deferred(&job.nzo_id)
                && !(provider_paused && pp_provider_paused.contains(&job.nzo_id))
            {
                return Ok(Some(job));
            }
        }
        Ok(None)
    }

    /// Execute the download phase for the next downloadable job and hand it off to
    /// the concurrent post-processing queue (`JobStatus::Verifying`).
    /// Returns `Ok(true)` if a job was downloaded/handled, `Ok(false)` if none was runnable.
    pub async fn download_next_job(&self) -> Result<bool> {
        let Some(mut job) = self.select_next_downloadable_job()? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };

        // Atomically claim job for download
        {
            let mut active = self.active_download_ids.lock();
            if !active.insert(job.nzo_id.clone()) {
                return Ok(false);
            }
        }
        let _guard = ActiveJobGuard {
            set: &self.active_download_ids,
            nzo_id: job.nzo_id.clone(),
        };
        let _worker_guard = ActiveWorkerGuard::enter(
            &self.active_download_workers,
            &self.flush_done_notify,
        );

        self.cancelled_jobs.lock().remove(&job.nzo_id);
        let dl_start = Instant::now();
        let cfg = self.config_snapshot();

        // Optional Pre-Check (STAT sample check before full download)
        if cfg.pre_check && !job.pre_check_done {
            let ok = self.run_pre_check(&mut job).await?;
            if !ok {
                let fail_msg =
                    "Pre-check determined job is unrepairable / missing too many articles"
                        .to_string();
                self.finalize_failed_job(&mut job, fail_msg, 0, 0).await?;
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                return Ok(true);
            }
        }

        // Download Phase
        job.status = JobStatus::Downloading;
        if job.fail_message.starts_with("Temporarily paused")
            || job.fail_message.starts_with("Paused after repeated provider limits")
            || job.fail_message.starts_with("Waiting for provider '")
            || job.fail_message.starts_with("Provider '")
        {
            job.fail_message.clear();
        }
        self.store.update_job(&job)?;

        let dl_outcome = self.download_job_files(&mut job).await?;
        let dl_elapsed = dl_start.elapsed();
        let download_time = dl_elapsed.as_secs();
        let download_duration_ms = (dl_elapsed.as_millis() as u64)
            .max(if dl_elapsed.is_zero() { 0 } else { 1 });

        // Sync live provider stats into SQLite
        for st in self.pool.all_stats() {
            let _ = self.store.upsert_server_stats(&st);
        }

        match dl_outcome {
            DownloadPhaseOutcome::Cancelled => {
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByUser | DownloadPhaseOutcome::PausedByShutdown => {
                let job_explicitly_paused = self.paused_jobs.lock().contains(&job.nzo_id);
                if job_explicitly_paused {
                    job.paused = true;
                    job.status = JobStatus::Paused;
                } else {
                    job.status = JobStatus::Queued;
                }
                self.store.update_job(&job)?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByRequiredServer(req_fail) => {
                job.status = JobStatus::Queued;
                self.store.update_job(&job)?;
                self.provider_auth_paused.store(true, Ordering::SeqCst);
                self.pause_global(Some(format!(
                    "Required server '{}' failed: {}",
                    req_fail.server_name, req_fail.reason
                )))
                .await;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu) => {
                let failed = self
                    .apply_provider_limit_pause(&mut job, tu, JobStatus::Queued, download_time)
                    .await?;
                if failed {
                    drop(_guard);
                    self.check_idle_and_end_of_queue().await?;
                }
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByProviderAuth(af) => {
                self.apply_provider_auth_pause(&mut job, af, JobStatus::Queued)
                    .await?;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByQuota(reason) => {
                job.status = JobStatus::Queued;
                self.store.update_job(&job)?;
                self.quota_paused.store(true, Ordering::SeqCst);
                self.pause_global(Some(reason.clone())).await;
                self.notifier
                    .dispatch(
                        &cfg,
                        NotifyEvent::QuotaReached,
                        "Quota Reached",
                        &reason,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
                Ok(true)
            }
            DownloadPhaseOutcome::PausedByDiskFull(msg) => {
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = msg.clone();
                self.store.update_job(&job)?;
                self.notifier
                    .dispatch(
                        &cfg,
                        NotifyEvent::DiskFull,
                        "Disk Full",
                        &msg,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
                Ok(true)
            }
            DownloadPhaseOutcome::InterruptedForRecovery(msg) => {
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = msg;
                self.store.update_job(&job)?;
                Ok(true)
            }
            DownloadPhaseOutcome::Failed(reason) => {
                self.notifier
                    .dispatch(
                        &cfg,
                        NotifyEvent::PostProcessStart,
                        &format!("Post-processing: {}", job.name),
                        "Finalizing failed download",
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
                self.finalize_failed_job(&mut job, reason, download_time, 0)
                    .await?;
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                Ok(true)
            }
            DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2,
                direct_unpack_report,
                bytes_tried,
            } => {
                Self::clear_transient_provider_job_warnings(&mut job);
                self.deferred_jobs.lock().remove(&job.nzo_id);
                self.deferred_job_rounds.lock().remove(&job.nzo_id);
                self.wake_deferred_jobs_for_recovered_providers();
                *self.last_provider_pause_key.lock() = None;
                self.pending_postproc.lock().insert(
                    job.nzo_id.clone(),
                    PendingPostProcData {
                        streaming_par2: Arc::new(*streaming_par2),
                        direct_unpack_report: direct_unpack_report.map(|r| *r),
                        download_time,
                        download_duration_ms,
                        bytes_tried,
                    },
                );
                job.status = JobStatus::Verifying;
                self.store.update_job(&job)?;
                // Release download claim before notifying so concurrent PP worker immediately picks up this job
                // while the download worker starts downloading the next job in the queue!
                drop(_guard);
                self.notify_queue();
                Ok(true)
            }
        }
    }

    /// Execute the post-processing phase (verify -> repair -> unpack -> script -> publish)
    /// for the next job waiting in `JobStatus::Verifying`.
    /// Runs independently and concurrently with `download_next_job()`.
    pub async fn postproc_next_job(&self) -> Result<bool> {
        let Some(mut job) = self.select_next_postproc_job()? else {
            self.check_idle_and_end_of_queue().await?;
            return Ok(false);
        };

        {
            let mut active = self.active_postproc_ids.lock();
            if !active.insert(job.nzo_id.clone()) {
                return Ok(false);
            }
        }
        let _guard = ActiveJobGuard {
            set: &self.active_postproc_ids,
            nzo_id: job.nzo_id.clone(),
        };
        let _pp_worker_guard = ActiveWorkerGuard::enter(
            &self.active_postproc_workers,
            &self.flush_done_notify,
        );

        let handoff = self.pending_postproc.lock().remove(&job.nzo_id);
        let (streaming_par2, direct_unpack_report, download_time, download_duration_ms, bytes_tried) =
            match handoff {
                Some(d) => (
                    Some(d.streaming_par2),
                    d.direct_unpack_report,
                    d.download_time,
                    d.download_duration_ms,
                    d.bytes_tried,
                ),
                None => (None, None, 0, 0, job.bytes_downloaded.max(job.bytes_total)),
            };
        let retry_streaming_par2 = streaming_par2.clone();
        let retry_direct_unpack_report = direct_unpack_report.clone();
        struct ActivePostProcPar2Guard<'a> {
            map: &'a Mutex<HashMap<String, Arc<StreamingPar2Verifier>>>,
            nzo_id: String,
        }
        impl Drop for ActivePostProcPar2Guard<'_> {
            fn drop(&mut self) {
                self.map.lock().remove(&self.nzo_id);
            }
        }
        if let Some(ref sv) = streaming_par2 {
            self.active_postproc_par2
                .lock()
                .insert(job.nzo_id.clone(), Arc::clone(sv));
        }
        let _active_pp_par2_guard = ActivePostProcPar2Guard {
            map: &self.active_postproc_par2,
            nzo_id: job.nzo_id.clone(),
        };

        let pp_start = Instant::now();
        let cfg = self.config_snapshot();
        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::PostProcessStart,
                &format!("Post-processing: {}", job.name),
                "Starting verification and unpack",
                Some(&job.category),
                Some(&job.nzo_id),
            )
            .await;

        let idx_pw = self.indexer_passwords.lock().get(&job.nzo_id).cloned();
        let fetcher = EnginePar2Fetcher {
            engine: self,
            nzo_id: job.nzo_id.clone(),
            work_dir: job.work_dir.clone(),
            post_date: job.post_date,
            paused_outcome: Mutex::new(None),
        };

        // Refresh config in case category or settings changed during download
        let pp_cfg = self.config_snapshot();
        let primary_group = self
            .store
            .get_job_files(&job.nzo_id)
            .ok()
            .and_then(|files| {
                files
                    .into_iter()
                    .find_map(|f| f.groups.into_iter().find(|g| !g.trim().is_empty()))
            })
            .unwrap_or_default();
        match run_post_processing(
            &pp_cfg,
            &self.store,
            &mut job,
            &primary_group,
            download_time,
            download_duration_ms,
            bytes_tried,
            streaming_par2.clone(),
            direct_unpack_report,
            idx_pw.as_deref(),
            &fetcher,
            &self.faults,
            Arc::clone(&self.shutdown_requested),
        )
        .await
        {
            Ok(PostProcResult::Completed {
                final_dir,
                stages,
                script_log,
                ..
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                Self::clear_transient_provider_job_warnings(&mut job);
                self.pp_provider_paused_jobs.lock().remove(&job.nzo_id);
                self.deferred_jobs.lock().remove(&job.nzo_id);
                self.deferred_job_rounds.lock().remove(&job.nzo_id);
                self.wake_deferred_jobs_for_recovered_providers();
                *self.last_provider_pause_key.lock() = None;
                job.final_dir = Some(final_dir.clone());
                job.published = true;
                job.status = JobStatus::Completed;
                job.completed_at = Some(Timestamp::now().as_second());
                job.stage_log.extend(stages);
                self.store.update_job(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                self.record_history_entry(&job, download_time, pp_time)?;
                self.completed_since_idle.fetch_add(1, Ordering::SeqCst);
                self.processed_since_idle.fetch_add(1, Ordering::SeqCst);

                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::Complete,
                        &format!("Completed: {}", job.name),
                        &format!("Published to {}", final_dir.display()),
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Ok(PostProcResult::CompletedPartial {
                final_dir,
                reason,
                stages,
                script_log,
                ..
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                let clean_reason = sanitize_error_paths_for_config(&reason, &pp_cfg);
                job.final_dir = Some(final_dir.clone());
                job.published = true;
                job.status = JobStatus::Failed;
                job.fail_message = clean_reason.clone();
                job.completed_at = Some(Timestamp::now().as_second());
                job.stage_log.extend(stages);
                self.store.update_job(&job)?;
                self.clear_clean_resume_cache_for_job(&job.nzo_id);
                self.record_history_entry(&job, download_time, pp_time)?;
                self.processed_since_idle.fetch_add(1, Ordering::SeqCst);

                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::Failed,
                        &format!("Partial/Broken: {}", job.name),
                        &format!("{clean_reason} (published to {})", final_dir.display()),
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Ok(PostProcResult::Paused { reason, stages }) => {
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = sanitize_error_paths_for_config(&reason, &pp_cfg);
                job.stage_log.extend(stages);
                self.store.update_job(&job)?;
            }
            Ok(PostProcResult::Failed {
                reason,
                stages,
                script_log,
            }) => {
                let pp_time = pp_start.elapsed().as_secs();
                if let Some(ref sl) = script_log {
                    let _ = self.store.insert_script_log(sl);
                }
                job.stage_log.extend(stages);
                self.finalize_failed_job(&mut job, reason, download_time, pp_time)
                    .await?;
            }
            Err(NzbError::Cancelled) => {
                let pause = fetcher.paused_outcome.lock().take();
                if let Some(pause) = pause {
                    if let Some(sv) = retry_streaming_par2 {
                        self.pending_postproc.lock().insert(
                            job.nzo_id.clone(),
                            PendingPostProcData {
                                streaming_par2: sv,
                                direct_unpack_report: retry_direct_unpack_report,
                                download_time,
                                download_duration_ms,
                                bytes_tried,
                            },
                        );
                    }
                    let mut failed_exhausted = false;
                    match pause {
                        Par2FetchPause::TemporaryLimit(tu) => {
                            if tu.scope == ProviderWaitScope::GlobalQueue {
                                self.pp_provider_paused_jobs
                                    .lock()
                                    .insert(job.nzo_id.clone());
                            }
                            failed_exhausted = self
                                .apply_provider_limit_pause(
                                    &mut job,
                                    tu,
                                    JobStatus::Verifying,
                                    download_time,
                                )
                                .await?;
                        }
                        Par2FetchPause::AuthFailure(af) => {
                            self.pp_provider_paused_jobs
                                .lock()
                                .insert(job.nzo_id.clone());
                            self.apply_provider_auth_pause(&mut job, af, JobStatus::Verifying)
                                .await?;
                        }
                        Par2FetchPause::RequiredServer(req_fail) => {
                            self.pp_provider_paused_jobs
                                .lock()
                                .insert(job.nzo_id.clone());
                            job.status = JobStatus::Verifying;
                            job.paused = false;
                            self.store.update_job(&job)?;
                            self.provider_auth_paused.store(true, Ordering::SeqCst);
                            self.pause_global(Some(format!(
                                "Required server '{}' failed: {}",
                                req_fail.server_name, req_fail.reason
                            )))
                            .await;
                        }
                    }
                    drop(_guard);
                    if failed_exhausted {
                        self.check_idle_and_end_of_queue().await?;
                    }
                    return Ok(true);
                }
                // Shutdown interrupted post-processing cleanly before publish; leave job status
                // untouched so `queue_repair` resumes it on restart without marking it Paused.
                drop(_guard);
                return Ok(false);
            }
            Err(NzbError::DiskFull(msg)) => {
                let clean = sanitize_error_paths_for_config(&msg, &pp_cfg);
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = clean.clone();
                self.store.update_job(&job)?;
                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::DiskFull,
                        "Complete Disk Full",
                        &clean,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Err(e) => {
                // Recoverable fault (e.g., publish boundary fault): preserve job state!
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = sanitize_error_paths_for_config(&e.to_string(), &pp_cfg);
                self.store.update_job(&job)?;
            }
        }

        drop(_guard);
        self.check_idle_and_end_of_queue().await?;
        Ok(true)
    }

    /// Process a single runnable job step-to-completion synchronously (download + post-process when unpaused).
    /// Returns `Ok(true)` if any work was performed, `Ok(false)` if no runnable download or PP job exists.
    pub async fn process_next_job(&self) -> Result<bool> {
        if self.download_next_job().await? {
            // If post-processing is active, complete the handed-off PP stage immediately for sequential callers
            if !self.pp_paused.load(Ordering::SeqCst) {
                let _ = self.postproc_next_job().await?;
            }
            return Ok(true);
        }
        self.postproc_next_job().await
    }

    /// Process all runnable jobs until the queue has no more runnable download or PP work.
    pub async fn run_until_idle(&self) -> Result<usize> {
        let mut processed = 0usize;
        while self.process_next_job().await? {
            processed += 1;
        }
        Ok(processed)
    }

    async fn check_idle_and_end_of_queue(&self) -> Result<()> {
        if !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
        {
            return Ok(());
        }
        let active = self.store.list_active_jobs()?;
        if active.is_empty() {
            let cfg = self.config_snapshot();
            if cfg.disconnect_on_empty_queue {
                self.pool.disconnect_idle().await;
            }
            if self.queue_was_active.swap(false, Ordering::SeqCst) {
                let completed_cnt = self.completed_since_idle.swap(0, Ordering::SeqCst);
                let processed_cnt = self.processed_since_idle.swap(0, Ordering::SeqCst);
                if processed_cnt > 0 {
                    if let Some(ref eoqs) = cfg.end_queue_script {
                        if !eoqs.trim().is_empty() && !eoqs.eq_ignore_ascii_case("none") {
                            if let Ok(res) = run_end_of_queue_script(&cfg, eoqs, completed_cnt).await
                            {
                                let _ = self.store.insert_script_log(&res.log_record);
                            }
                        }
                    }
                    self.notifier
                        .dispatch(
                            &cfg,
                            NotifyEvent::QueueDone,
                            "Queue Completed",
                            &format!(
                                "Queue finished ({processed_cnt} job(s) processed, {completed_cnt} completed)"
                            ),
                            None,
                            None,
                        )
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn run_pre_check(&self, job: &mut JobRecord) -> Result<bool> {
        let _ = self.store.reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let files = self.store.get_job_files(&job.nzo_id)?;
        let mut checked = 0usize;
        let mut missing = 0usize;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            let segs = self.store.get_file_segments(&job.nzo_id, f.file_index)?;
            let group = f.groups.first().map(|s| s.as_str());
            if let Some(first) = segs.first() {
                checked += 1;
                let bid = format!("<{}>", first.message_id.trim_matches(|c| c == '<' || c == '>'));
                match self.pool.stat_article(&bid, group, job.post_date).await {
                    Ok(true) => {}
                    Ok(false) => {
                        missing += 1;
                    }
                    Err(
                        NntpError::ConnectionLimit(_)
                        | NntpError::TemporaryAuthUnavailable(_)
                        | NntpError::ProviderDeferred(_)
                        | NntpError::AuthFailed(_),
                    ) => {
                        // Temporary connection/IP limit, temporary auth outage, or credential
                        // rejection is not a missing article; defer to main download handling.
                        return Ok(true);
                    }
                    Err(_) => {
                        missing += 1;
                    }
                }
            }
        }
        job.pre_check_done = true;
        self.store.update_job(job)?;
        let has_par2 = files.iter().any(|f| f.is_par2);
        // Fail early if all sampled non-recovery files are missing and no recovery can save them
        if checked > 0 && missing == checked && !has_par2 {
            Ok(false)
        } else {
            Ok(true)
        }
    }

    async fn download_job_files(&self, job: &mut JobRecord) -> Result<DownloadPhaseOutcome> {
        const DB_BATCH_SIZE: usize = 512;
        const DB_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
        const INFLIGHT_BYTE_BUDGET: usize = 32 * 1024 * 1024; // 32 MiB byte budget
        const DIRECT_WRITE_FLUSH_THRESHOLD: usize = 4 * 1024 * 1024; // 4 MiB sequential flush
        const DIRECT_WRITE_SPILL_THRESHOLD: usize = 24 * 1024 * 1024; // 24 MiB out-of-order spill

        let cfg = self.config_snapshot();
        std::fs::create_dir_all(&job.work_dir)?;
        self.pool.allow_backup_auth_probe_for_new_job();
        let cooldown_warnings_at_start = self.pool.active_backup_auth_cooldown_warnings();

        let _ = self.store.reconcile_par2_recovery_flags(Some(&job.nzo_id))?;
        let all_files = self.store.get_job_files(&job.nzo_id)?;
        // Order: base .par2 index files FIRST (so StreamingPar2Verifier can verify data files in memory
        // without re-reading disk!), then regular files in order; hold back.volXX+YY.par2 recovery volumes
        // for on-demand fetch during repair!
        let mut ordered_files: Vec<JobFileRecord> = all_files
            .iter()
            .filter(|f| !f.deleted && !f.is_par2_recovery)
            .cloned()
            .collect();
        if ordered_files.is_empty() {
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Failed(
                "Job contains no downloadable files (missing or empty NZB)".into(),
            ));
        }
        ordered_files.sort_by_key(|f| (!f.is_par2, f.file_index));

        let (mut streaming_par2, from_in_memory_cache) =
            match self.clean_par2_cache.lock().remove(&job.nzo_id) {
                Some(sv) => (sv, true),
                None => (StreamingPar2Verifier::default(), false),
            };
        let (mut persisted_clean_files, persisted_par2_json) =
            self.store.take_clean_restart_state(&job.nzo_id)?;
        if !from_in_memory_cache && cfg.par2_streaming_verify {
            if let Some(ref snap_json) = persisted_par2_json {
                if let Ok(snap) = serde_json::from_str::<StreamingPar2Snapshot>(snap_json) {
                    if !cfg.par2_full_md5_verify || snap.full_md5_verified {
                        streaming_par2.restore_snapshot(&snap);
                    }
                }
            }
        }
        let cached_du = self.paused_direct_unpack_cache.lock().remove(&job.nzo_id);
        let mut next_du_order: usize = 0;
        let mut completed_for_du: BTreeMap<usize, Option<PathBuf>> = BTreeMap::new();
        let mut direct_unpacker: Option<DirectUnpacker> = if cfg.direct_unpack
            && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32()
        {
            let name_pw = extract_braced_password(&job.name).or_else(|| {
                job.source
                    .original_filename
                    .as_deref()
                    .and_then(extract_braced_password)
            });
            let idx_pw = self.indexer_passwords.lock().get(&job.nzo_id).cloned();
            let candidates = resolve_password_candidates(
                job.password.as_deref(),
                name_pw.as_deref(),
                None,
                idx_pw.as_deref(),
                cfg.password_file.as_deref(),
            );
            let du_unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
            let reusable_du = cached_du.and_then(|mut st| {
                let prior_volumes_intact = st.next_du_order <= ordered_files.len()
                    && ordered_files.iter().take(st.next_du_order).all(|f| {
                        f.completed && job.work_dir.join(&f.filename).is_file()
                    });
                if st.flat_unpack == cfg.flat_unpack
                    && st.unpack_dir == du_unpack_dir
                    && !st.unpacker.is_aborted()
                    && (!st.unpacker.is_started() || du_unpack_dir.is_dir())
                    && prior_volumes_intact
                {
                    st.unpacker.set_passwords(candidates.clone());
                    Some(st)
                } else {
                    drop(st);
                    None
                }
            });
            if let Some(st) = reusable_du {
                next_du_order = st.next_du_order;
                completed_for_du = st.completed_for_du;
                Some(st.unpacker)
            } else {
                if du_unpack_dir.exists() {
                    if let Err(e) = std::fs::remove_dir_all(&du_unpack_dir) {
                        let warn_msg = sanitize_error_paths_for_config(
                            &format!("Failed to clear stale Direct Unpack staging directory: {e}"),
                            &cfg,
                        );
                        let _ = self.store.record_warning("WARNING", &warn_msg);
                    }
                }
                Some(DirectUnpacker::with_passwords(
                    du_unpack_dir,
                    cfg.flat_unpack,
                    candidates,
                ))
            }
        } else {
            drop(cached_du);
            None
        };

        // Pre-filter already completed on-disk files (fast-path for resumed/migrated jobs)
        let mut pending_files: VecDeque<(usize, JobFileRecord)> = VecDeque::new();
        for (order_idx, file) in ordered_files.into_iter().enumerate() {
            let fpath = job.work_dir.join(&file.filename);
            if file.completed && fpath.is_file() {
                let on_disk_ok = std::fs::metadata(&fpath)
                    .map(|m| {
                        file.actual_total_size
                            .map(|sz| m.len() == sz)
                            .unwrap_or(m.len() > 0)
                    })
                    .unwrap_or(false);
                if on_disk_ok {
                    if file.is_par2 && cfg.par2_streaming_verify {
                        if let Ok(sets) = load_par2_files(std::slice::from_ref(&fpath)) {
                            for set in sets.values() {
                                streaming_par2.register_set(set);
                            }
                        }
                    } else if !file.is_par2 && !from_in_memory_cache {
                        let clean_match = persisted_clean_files
                            .remove(&file.file_index)
                            .is_some_and(|rec| rec.completed && disk_signature_matches(&fpath, &rec));
                        if !clean_match {
                            streaming_par2.clear_file_state(&file.filename);
                        }
                    }
                    if order_idx >= next_du_order {
                        completed_for_du.insert(order_idx, Some(fpath));
                        drain_direct_unpack_ordered(
                            &mut direct_unpacker,
                            &mut completed_for_du,
                            &mut next_du_order,
                        );
                    }
                    continue;
                }
            }
            pending_files.push_back((order_idx, file));
        }

        if pending_files.is_empty() {
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            let du_report = direct_unpacker.and_then(|du| du.finish());
            return Ok(DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2: Box::new(streaming_par2),
                direct_unpack_report: du_report.map(Box::new),
                bytes_tried: job.bytes_downloaded,
            });
        }

        let control = StreamControl::new();
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        {
            self.active_streams.lock().push(ActiveStreamEntry {
                id: stream_id,
                nzo_id: job.nzo_id.clone(),
                category_lower: job.category.to_ascii_lowercase(),
                is_force: job.priority == Priority::Force,
                control: control.clone(),
            });
        }
        let _stream_guard = ActiveStreamGuard {
            streams: &self.active_streams,
            id: stream_id,
        };

        // Race-free check after registering `ActiveStreamEntry`
        if self.cancelled_jobs.lock().contains(&job.nzo_id) {
            control.request_abort();
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Cancelled);
        }
        if self.is_shutdown_requested() {
            control.request_stop_sending();
            let mut empty_active = HashMap::new();
            self.persist_clean_restart_checkpoint(
                job,
                &cfg,
                &mut empty_active,
                persisted_clean_files,
                &mut streaming_par2,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByShutdown);
        }
        if self.should_pause_download(job) {
            control.request_stop_sending();
            self.clean_par2_cache
                .lock()
                .insert(job.nzo_id.clone(), streaming_par2);
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByUser);
        }

        let mut missing_data_segments = 0usize;
        let mut total_bytes_tried: u64 = 0;
        let has_par2_recovery = all_files.iter().any(|f| {
            !f.deleted
                && (f.is_par2_recovery
                    || nzbrush_core::rar_recovery::is_rar_rev_file(Path::new(&f.filename)))
        });
        let max_conns_concurrency: usize = cfg
            .servers
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.connections)
            .sum::<usize>()
            .max(1);
        let max_inflight = cfg.max_inflight_articles.max(1);
        let effective_max_conns = if max_inflight == 1 {
            1
        } else {
            max_conns_concurrency.min(max_inflight).max(1)
        };
        let effective_depth = cfg.articles_per_request.max(1);
        let result_cap = (effective_max_conns * effective_depth).clamp(4, 32);
        let work_cap = (effective_max_conns * effective_depth).clamp(4, 64);
        let decode_limit = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8)
            .min(max_inflight)
            .max(1);
        let max_active_files = cfg.max_open_file_handles.clamp(4, 32);
        let direct_write_flush_bytes = cfg
            .article_cache_limit_bytes
            .clamp(64 * 1024, DIRECT_WRITE_FLUSH_THRESHOLD);
        let direct_write_spill_bytes = cfg
            .article_cache_limit_bytes
            .clamp(64 * 1024, DIRECT_WRITE_SPILL_THRESHOLD);

        let mut par2_pending_files: usize = if cfg.par2_streaming_verify {
            pending_files.iter().filter(|(_, f)| f.is_par2).count()
        } else {
            0
        };

        let (work_tx_inner, work_rx) = mpsc::channel::<DynamicWorkItem>(work_cap);
        let mut work_tx: Option<mpsc::Sender<DynamicWorkItem>> = Some(work_tx_inner);
        let (res_tx, mut rx) = mpsc::channel::<FetchWorkResult>(result_cap);

        let stream_opts = FetchStreamOptions {
            group: None,
            post_date: job.post_date,
            excluded_servers: HashSet::new(),
            max_connections: effective_max_conns,
            decode_yenc: effective_depth >= 2,
            high_priority: false,
        };
        let pool_clone = self.pool.clone();
        let control_for_stream = control.clone();
        let stream_handle = tokio::spawn(async move {
            pool_clone
                .fetch_stream_dynamic(work_rx, stream_opts, res_tx, control_for_stream)
                .await
        });

        let mut active_files: HashMap<usize, ActiveFileState> = HashMap::new();
        let mut dispatch_meta: Vec<SegmentDispatchMeta> = Vec::new();
        let mut ready_to_send: VecDeque<(DynamicWorkItem, usize)> = VecDeque::new();
        let mut in_flight_budget_bytes: usize = 0;
        let mut in_flight_segments: usize = 0;

        enum StreamingPar2Work {
            None,
            Verified(Vec<(usize, bool)>),
            Fragments(Vec<Par2SliceCrcFragment>),
        }
        fn compute_streaming_par2_work(
            decoded: &Result<YencFrame>,
            spec: Option<&Par2FileSpec>,
            full_md5: bool,
        ) -> StreamingPar2Work {
            match (decoded, spec) {
                (Ok(frame), Some(spec)) if full_md5 => {
                    let hits = verify_par2_range_fast(
                        spec,
                        frame.offset,
                        &frame.data,
                        frame.total_size,
                        Some(frame.actual_crc32),
                        true,
                    );
                    if hits.is_empty() {
                        StreamingPar2Work::None
                    } else {
                        StreamingPar2Work::Verified(hits)
                    }
                }
                (Ok(frame), Some(spec)) => {
                    let frags = compute_par2_range_crc_fragments(
                        spec,
                        frame.offset,
                        &frame.data,
                        frame.total_size,
                        Some(frame.actual_crc32),
                    );
                    if frags.is_empty() {
                        StreamingPar2Work::None
                    } else {
                        StreamingPar2Work::Fragments(frags)
                    }
                }
                _ => StreamingPar2Work::None,
            }
        }
        type DecodeTaskOutput = (usize, String, Result<YencFrame>, StreamingPar2Work);
        let mut decode_tasks: FuturesUnordered<tokio::task::JoinHandle<DecodeTaskOutput>> =
            FuturesUnordered::new();
        let mut rx_closed = false;
        let mut last_db_flush = Instant::now();
        let mut stats_dirty_segs = 0usize;
        let mut early_outcome: Option<DownloadPhaseOutcome> = None;
        let mut deferred_job_only_tu: Option<TemporaryProviderUnavailable> = None;
        let mut deferred_job_only_fallback: Option<(String, String, u64)> = None;
        let mut poll_tick = tokio::time::interval(Duration::from_millis(250));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            // 1. Check stop / cancel / pause signals
            if self.cancelled_jobs.lock().contains(&job.nzo_id) {
                control.request_abort();
                work_tx.take();
                ready_to_send.clear();
                early_outcome = Some(DownloadPhaseOutcome::Cancelled);
                break;
            }
            if !control.is_stop_sending()
                && (self.is_shutdown_requested() || self.should_pause_download(job))
            {
                control.request_stop_sending();
            }
            if control.is_stop_sending() {
                work_tx.take();
                ready_to_send.clear();
            } else {
                // 2. Admit next files lazily while keeping `active_files` bounded by `max_active_files`
                while active_files.len() < max_active_files
                    && ready_to_send.len() < work_cap * 2
                    && !pending_files.is_empty()
                {
                    if par2_pending_files > 0
                        && !pending_files.front().map(|(_, f)| f.is_par2).unwrap_or(false)
                    {
                        break;
                    }
                    let (order_idx, file) = pending_files.pop_front().unwrap();
                    let handle_permit = self
                        .open_handles_sem
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| NzbError::Storage("Open file handle limiter closed".into()))?;

                    let fpath = job.work_dir.join(&file.filename);
                    let mut assembler = FileAssembler::new(
                        fpath.clone(),
                        cfg.direct_write,
                        cfg.article_cache_limit_bytes,
                        self.limiter.metrics.clone(),
                    );
                    assembler.set_fault(self.faults.current_storage_fault());

                    // Guard against edge-case migrated/resumed rows marked Verified without offset/len
                    let raw_segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
                    let untracked_verified: Vec<(u32, SegmentState, u32)> = raw_segments
                        .iter()
                        .filter(|s| {
                            s.state == SegmentState::Verified
                                && (s.offset.is_none() || s.decoded_len.is_none())
                        })
                        .map(|s| (s.seg_number, SegmentState::Pending, s.attempts))
                        .collect();
                    if !untracked_verified.is_empty() {
                        self.store.mark_segments_state_batch(
                            &job.nzo_id,
                            file.file_index,
                            &untracked_verified,
                        )?;
                    }

                    // Restore cleanly paused files with zero disk re-reads, or reconcile off-thread
                    // on crash recovery / restart / external file modification.
                    let persisted_verified = self
                        .store
                        .get_verified_segments_for_file(&job.nzo_id, file.file_index)?;
                    let mut verified_segment_count = persisted_verified.len();
                    let cached_resume = self
                        .clean_resume_cache
                        .lock()
                        .remove(&(job.nzo_id.clone(), file.file_index));
                    let persisted_clean = persisted_clean_files.remove(&file.file_index);
                    if !persisted_verified.is_empty() {
                        let mut restored_clean = false;
                        if untracked_verified.is_empty() {
                            if let Some(mut cached) = cached_resume {
                                let meta_matches = persisted_verified.len()
                                    == cached.verified_segment_count
                                    && cached_resume_matches_disk(&fpath, &cached);
                                if meta_matches {
                                    if cached.direct_write == cfg.direct_write
                                        && cached.cache_limit_bytes == cfg.article_cache_limit_bytes
                                    {
                                        if let Some(mut cached_asm) = cached.assembler.take() {
                                            cached_asm
                                                .set_fault(self.faults.current_storage_fault());
                                            assembler = cached_asm;
                                            restored_clean = true;
                                        }
                                    }
                                    if !restored_clean {
                                        assembler.restore_verified_segments(persisted_verified.clone());
                                        assembler.mark_preexisting_ranges(&cached.ranges);
                                        assembler.set_expected_meta(
                                            cached.total_size.or(file.actual_total_size),
                                            cached.declared_crc32.or(file.declared_crc32),
                                        );
                                        restored_clean = true;
                                    }
                                }
                            } else if let Some(rec) = persisted_clean {
                                if !rec.completed
                                    && persisted_verified.len() == rec.verified_segment_count
                                    && disk_signature_matches(&fpath, &rec)
                                {
                                    assembler.restore_verified_segments(persisted_verified.clone());
                                    assembler.mark_preexisting_ranges(&rec.ranges);
                                    assembler.set_expected_meta(
                                        rec.total_size.or(file.actual_total_size),
                                        rec.declared_crc32.or(file.declared_crc32),
                                    );
                                    restored_clean = true;
                                }
                            }
                        }
                        if !restored_clean {
                            if cfg.par2_streaming_verify {
                                streaming_par2.clear_file_state(&file.filename);
                            }
                            let reconcile_par2_spec =
                                if cfg.par2_streaming_verify && !cfg.par2_full_md5_verify {
                                    streaming_par2.file_spec(&file.filename)
                                } else {
                                    None
                                };
                            let file_total_size = file.actual_total_size;
                            let file_declared_crc32 = file.declared_crc32;
                            let (reconciled_assembler, rep) = tokio::task::spawn_blocking(move || {
                                let rep = assembler.reconcile_from_disk_with_par2(
                                    file_total_size,
                                    file_declared_crc32,
                                    persisted_verified,
                                    reconcile_par2_spec.as_deref(),
                                );
                                rep.map(|r| (assembler, r))
                            })
                            .await
                            .map_err(|je| {
                                NzbError::Storage(format!("Disk reconcile worker panicked: {je}"))
                            })??;
                            assembler = reconciled_assembler;
                            verified_segment_count = rep.kept_segments.len();
                            if cfg.par2_streaming_verify
                                && !cfg.par2_full_md5_verify
                                && !rep.par2_fragments.is_empty()
                            {
                                streaming_par2
                                    .record_slice_crc_fragments(&file.filename, &rep.par2_fragments);
                            }
                            if !rep.invalidated_segments.is_empty() {
                                let reset_batch: Vec<(u32, SegmentState, u32)> = rep
                                    .invalidated_segments
                                    .into_iter()
                                    .map(|bad_seg| (bad_seg, SegmentState::Pending, 0))
                                    .collect();
                                self.store.mark_segments_state_batch(
                                    &job.nzo_id,
                                    file.file_index,
                                    &reset_batch,
                                )?;
                            }
                        }
                    }

                    let segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
                    let pending: Vec<JobSegmentRecord> = segments
                        .into_iter()
                        .filter(|s| s.state != SegmentState::Verified)
                        .collect();

                    if pending.is_empty() {
                        let mut af = ActiveFileState {
                            order_idx,
                            last_total_size: file.actual_total_size,
                            last_declared_crc32: file.declared_crc32,
                            file,
                            fpath,
                            assembler,
                            _handle_permit: handle_permit,
                            remaining_segments: 0,
                            deferred_segments: 0,
                            verified_segment_count,
                            pending_db_verified: Vec::new(),
                            pending_db_states: Vec::new(),
                            pending_delta_bytes: 0,
                            file_meta_dirty: false,
                        };
                        if let Some(fail_out) = finalize_active_file(
                            &self.store,
                            &self.faults,
                            &cfg,
                            &job.nzo_id,
                            &mut af,
                            &mut streaming_par2,
                            &mut direct_unpacker,
                            &mut completed_for_du,
                            &mut next_du_order,
                            has_par2_recovery,
                        )? {
                            control.request_abort();
                            early_outcome = Some(fail_out);
                            break;
                        }
                        if af.file.is_par2 && cfg.par2_streaming_verify {
                            par2_pending_files = par2_pending_files.saturating_sub(1);
                        }
                        continue;
                    }

                    let group = file.groups.first().cloned();
                    let remaining_segments = pending.len();
                    for seg in pending {
                        let work_id = dispatch_meta.len();
                        let budget_bytes =
                            (seg.declared_bytes as usize).clamp(64 * 1024, 4 * 1024 * 1024);
                        let bid = format!(
                            "<{}>",
                            seg.message_id.trim_matches(|c| c == '<' || c == '>')
                        );
                        dispatch_meta.push(SegmentDispatchMeta {
                            file_index: file.file_index,
                            seg_number: seg.seg_number,
                            message_id: seg.message_id,
                            declared_bytes: seg.declared_bytes,
                            attempts: seg.attempts,
                            group: group.clone(),
                            budget_bytes,
                        });
                        ready_to_send.push_back((
                            DynamicWorkItem {
                                item: FetchWorkItem {
                                    id: work_id,
                                    message_id: bid,
                                    expected_bytes: seg.declared_bytes.min(4 * 1024 * 1024) as usize,
                                },
                                group: group.clone(),
                            },
                            budget_bytes,
                        ));
                    }

                    let file_index = file.file_index;
                    let last_total_size = file.actual_total_size;
                    let last_declared_crc32 = file.declared_crc32;
                    active_files.insert(
                        file_index,
                        ActiveFileState {
                            order_idx,
                            file,
                            fpath,
                            assembler,
                            _handle_permit: handle_permit,
                            remaining_segments,
                            deferred_segments: 0,
                            verified_segment_count,
                            pending_db_verified: Vec::with_capacity(DB_BATCH_SIZE),
                            pending_db_states: Vec::new(),
                            pending_delta_bytes: 0,
                            last_total_size,
                            last_declared_crc32,
                            file_meta_dirty: false,
                        },
                    );
                }

                if early_outcome.is_some() {
                    break;
                }

                // 3. Pump ready segments into the single job-level stream within the 32 MiB byte budget
                if let Some(ref tx) = work_tx {
                    while let Some(&(_, next_budget)) = ready_to_send.front() {
                        let within_budget = in_flight_segments == 0
                            || (in_flight_budget_bytes.saturating_add(next_budget)
                                <= INFLIGHT_BYTE_BUDGET
                                && in_flight_segments < max_inflight);
                        if !within_budget {
                            break;
                        }
                        let (work, budget) = ready_to_send.pop_front().unwrap();
                        match tx.try_send(work) {
                            Ok(()) => {
                                in_flight_budget_bytes =
                                    in_flight_budget_bytes.saturating_add(budget);
                                in_flight_segments += 1;
                            }
                            Err(mpsc::error::TrySendError::Full(work)) => {
                                ready_to_send.push_front((work, budget));
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                work_tx.take();
                                break;
                            }
                        }
                    }
                }

                if pending_files.is_empty() && ready_to_send.is_empty() {
                    work_tx.take();
                }
            }

            if rx_closed && decode_tasks.is_empty() {
                break;
            }

            enum StepEvent {
                Received(Option<FetchWorkResult>),
                Decoded(std::result::Result<DecodeTaskOutput, tokio::task::JoinError>),
                CanFeed,
                Tick,
            }

            let can_recv = !rx_closed && decode_tasks.len() < decode_limit;
            let has_decodes = !decode_tasks.is_empty();
            let can_feed_wait = !control.is_stop_sending()
                && work_tx.is_some()
                && ready_to_send.front().is_some_and(|&(_, b)| {
                    in_flight_segments == 0
                        || (in_flight_budget_bytes.saturating_add(b) <= INFLIGHT_BYTE_BUDGET
                            && in_flight_segments < max_inflight)
                });

            let event = tokio::select! {
                biased;
                decoded = decode_tasks.next(), if has_decodes => {
                    match decoded {
                        Some(res) => StepEvent::Decoded(res),
                        None => StepEvent::Tick,
                    }
                }
                recv = rx.recv(), if can_recv => StepEvent::Received(recv),
                res = async {
                    match work_tx.as_ref() {
                        Some(tx) => tx.reserve().await.is_ok(),
                        None => false,
                    }
                }, if can_feed_wait => {
                    if !res {
                        work_tx.take();
                    }
                    StepEvent::CanFeed
                }
                _ = self.shutdown_notify.notified(), if !control.is_stop_sending() => {
                    control.request_stop_sending();
                    StepEvent::Tick
                }
                _ = poll_tick.tick() => StepEvent::Tick,
            };

            let mut ready_decoded = None;

            match event {
                StepEvent::CanFeed => {
                    // Loop top will immediately try_send the front of `ready_to_send`.
                }
                StepEvent::Tick => {
                    if last_db_flush.elapsed() >= DB_FLUSH_INTERVAL {
                        for af in active_files.values_mut() {
                            if !af.pending_db_verified.is_empty()
                                || !af.pending_db_states.is_empty()
                                || af.file_meta_dirty
                            {
                                flush_segment_db_batches(
                                    &self.store,
                                    &job.nzo_id,
                                    af.file.file_index,
                                    &mut af.pending_db_verified,
                                    &mut af.pending_delta_bytes,
                                    &mut af.pending_db_states,
                                    &mut af.file_meta_dirty,
                                    af.last_total_size,
                                    af.last_declared_crc32,
                                )?;
                            }
                        }
                        last_db_flush = Instant::now();
                    }
                }
                StepEvent::Received(None) => {
                    rx_closed = true;
                }
                StepEvent::Received(Some(work_res)) => {
                    let meta = &dispatch_meta[work_res.id];
                    total_bytes_tried = total_bytes_tried
                        .saturating_add(work_res.wire_bytes.max(meta.declared_bytes));
                    match work_res.outcome {
                        Ok(raw_body) => {
                            let id = work_res.id;
                            let provider_id = work_res.provider_id;
                            let pre_decoded = work_res.decoded;
                            let par2_spec = if cfg.par2_streaming_verify {
                                active_files
                                    .get(&meta.file_index)
                                    .filter(|af| !af.file.is_par2)
                                    .and_then(|af| streaming_par2.file_spec(&af.file.filename))
                            } else {
                                None
                            };
                            let full_md5 = cfg.par2_full_md5_verify;
                            if pre_decoded.is_none() || (par2_spec.is_some() && full_md5) {
                                decode_tasks.push(tokio::task::spawn_blocking(move || {
                                    let decoded = match pre_decoded {
                                        Some(d) => d,
                                        None => {
                                            let d = decode_yenc(&raw_body);
                                            nzbrush_core::storage::release_article_buf(raw_body);
                                            d
                                        }
                                    };
                                    let par2_work = compute_streaming_par2_work(
                                        &decoded,
                                        par2_spec.as_deref(),
                                        full_md5,
                                    );
                                    (id, provider_id, decoded, par2_work)
                                }));
                            } else if let Some(decoded) = pre_decoded {
                                // Fast CRC32-first streaming verification reuses yEnc's already-verified
                                // segment CRC32 for segments inside a slice and combines partial runs
                                // across unaligned or multi-article slices with zero disk re-reads.
                                let par2_work = compute_streaming_par2_work(
                                    &decoded,
                                    par2_spec.as_deref(),
                                    false,
                                );
                                ready_decoded = Some((id, provider_id, decoded, par2_work));
                            }
                        }
                        Err(err) => {
                            in_flight_budget_bytes =
                                in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
                            in_flight_segments = in_flight_segments.saturating_sub(1);

                            if err.is_temporary_provider_backoff() {
                                // Temporary concurrent IP/connection limit or temporary auth
                                // backend outage: preserve this segment as Pending.
                                let srv = if work_res.provider_id.is_empty() {
                                    "NNTP provider".to_string()
                                } else {
                                    work_res.provider_id.clone()
                                };
                                let scope = self.pool.wait_scope_for_server_name(&srv);
                                if scope == ProviderWaitScope::JobOnly {
                                    // Keep draining all segments served by healthy providers in
                                    // this wave; defer only after the stream finishes naturally.
                                    if deferred_job_only_fallback.is_none() {
                                        let epoch = self.pool.provider_success_epoch(&srv);
                                        deferred_job_only_fallback =
                                            Some((srv, err.to_string(), epoch));
                                    }
                                    let file_idx = meta.file_index;
                                    let mut finished_deferred_file = false;
                                    if let Some(af) = active_files.get_mut(&file_idx) {
                                        af.deferred_segments += 1;
                                        af.remaining_segments =
                                            af.remaining_segments.saturating_sub(1);
                                        finished_deferred_file = af.remaining_segments == 0;
                                    }
                                    if finished_deferred_file {
                                        if let Some(mut af) = active_files.remove(&file_idx) {
                                            flush_segment_db_batches(
                                                &self.store,
                                                &job.nzo_id,
                                                af.file.file_index,
                                                &mut af.pending_db_verified,
                                                &mut af.pending_delta_bytes,
                                                &mut af.pending_db_states,
                                                &mut af.file_meta_dirty,
                                                af.last_total_size,
                                                af.last_declared_crc32,
                                            )?;
                                            let is_par2 = af.file.is_par2;
                                            self.save_clean_resume_state_for_file(
                                                &job.nzo_id,
                                                file_idx,
                                                af,
                                                cfg.direct_write,
                                                cfg.article_cache_limit_bytes,
                                            );
                                            if is_par2 && cfg.par2_streaming_verify {
                                                par2_pending_files =
                                                    par2_pending_files.saturating_sub(1);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                let success_epoch_at_failure =
                                    self.pool.provider_success_epoch(&srv);
                                let (retry_after_secs, manual_resume_required, wave_id) =
                                    self.pool.next_escalated_pause_for_server_name(&srv);
                                control.request_stop_sending();
                                early_outcome = Some(
                                    DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                                        TemporaryProviderUnavailable {
                                            server_name: srv,
                                            reason: err.to_string(),
                                            retry_after_secs,
                                            manual_resume_required,
                                            scope,
                                            wave_id,
                                            from_active_backoff: false,
                                            success_epoch_at_failure,
                                            single_retry_only: false,
                                        },
                                    ),
                                );
                                break;
                            }
                            if let NntpError::AuthFailed(_) = &err {
                                // Credential rejection across all available providers: keep segments
                                // Pending and surface the provider's verbatim authentication error.
                                let srv = if work_res.provider_id.is_empty() {
                                    "NNTP provider".to_string()
                                } else {
                                    work_res.provider_id.clone()
                                };
                                control.request_stop_sending();
                                early_outcome = Some(DownloadPhaseOutcome::PausedByProviderAuth(
                                    ProviderAuthFailure {
                                        server_name: srv,
                                        reason: err.to_string(),
                                    },
                                ));
                                break;
                            }

                            missing_data_segments += 1;

                            let file_idx = meta.file_index;
                            let seg_number = meta.seg_number;
                            let attempts = meta.attempts + 1;
                            let mut finished_file = false;
                            if let Some(af) = active_files.get_mut(&file_idx) {
                                match err {
                                    NntpError::ArticleNotFound => {
                                        af.pending_db_states.push((
                                            seg_number,
                                            SegmentState::Missing,
                                            attempts,
                                        ));
                                    }
                                    other => {
                                        af.pending_db_states.push((
                                            seg_number,
                                            SegmentState::Failed,
                                            attempts,
                                        ));
                                        job.warnings.push(format!(
                                            "Segment {} of '{}' download error: {other}",
                                            seg_number, af.file.filename
                                        ));
                                    }
                                }
                                af.remaining_segments = af.remaining_segments.saturating_sub(1);
                                finished_file = af.remaining_segments == 0;
                            }
                            if finished_file {
                                if let Some(mut af) = active_files.remove(&file_idx) {
                                    if af.deferred_segments > 0 {
                                        flush_segment_db_batches(
                                            &self.store,
                                            &job.nzo_id,
                                            af.file.file_index,
                                            &mut af.pending_db_verified,
                                            &mut af.pending_delta_bytes,
                                            &mut af.pending_db_states,
                                            &mut af.file_meta_dirty,
                                            af.last_total_size,
                                            af.last_declared_crc32,
                                        )?;
                                        let is_par2 = af.file.is_par2;
                                        self.save_clean_resume_state_for_file(
                                            &job.nzo_id,
                                            file_idx,
                                            af,
                                            cfg.direct_write,
                                            cfg.article_cache_limit_bytes,
                                        );
                                        if is_par2 && cfg.par2_streaming_verify {
                                            par2_pending_files =
                                                par2_pending_files.saturating_sub(1);
                                        }
                                    } else {
                                        if let Some(fail_out) = finalize_active_file(
                                            &self.store,
                                            &self.faults,
                                            &cfg,
                                            &job.nzo_id,
                                            &mut af,
                                            &mut streaming_par2,
                                            &mut direct_unpacker,
                                            &mut completed_for_du,
                                            &mut next_du_order,
                                            has_par2_recovery,
                                        )? {
                                            control.request_abort();
                                            early_outcome = Some(fail_out);
                                            break;
                                        }
                                        if af.file.is_par2 && cfg.par2_streaming_verify {
                                            par2_pending_files =
                                                par2_pending_files.saturating_sub(1);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                StepEvent::Decoded(Err(join_err)) => {
                    control.request_abort();
                    return Err(NzbError::Storage(format!(
                        "yEnc decode worker panicked: {join_err}"
                    )));
                }
                StepEvent::Decoded(Ok(item)) => {
                    ready_decoded = Some(item);
                }
            }

            if let Some((work_id, first_srv, decoded_res, mut par2_work)) = ready_decoded {
                    let meta = dispatch_meta[work_id].clone();
                    in_flight_budget_bytes =
                        in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
                    in_flight_segments = in_flight_segments.saturating_sub(1);

                    // On corrupt yEnc / CRC mismatch, fail over ONLY this segment to remaining providers
                    let final_decoded = match decoded_res {
                        Ok(frame) => Ok(frame),
                        Err(first_err) => {
                            let failover_spec = if cfg.par2_streaming_verify {
                                active_files
                                    .get(&meta.file_index)
                                    .filter(|af| !af.file.is_par2)
                                    .and_then(|af| streaming_par2.file_spec(&af.file.filename))
                            } else {
                                None
                            };
                            let mut excluded_srvs = HashSet::new();
                            if !first_srv.is_empty() {
                                excluded_srvs.insert(first_srv);
                            }
                            let mut last_err = first_err;
                            let mut recovered = None;
                            let bid = format!(
                                "<{}>",
                                meta.message_id.trim_matches(|c| c == '<' || c == '>')
                            );
                            let mut req_fail_hit = None;
                            let mut temp_unavail_hit = None;
                            let mut auth_fail_hit = None;
                            loop {
                                if control.is_stop_sending() {
                                    break;
                                }
                                let fb = self
                                    .pool
                                    .fetch_batch_excluding(
                                        std::slice::from_ref(&bid),
                                        meta.group.as_deref(),
                                        job.post_date,
                                        &excluded_srvs,
                                    )
                                    .await;
                                self.record_provider_warnings_for_job(job, &fb.provider_warnings);
                                if let Some(rf) = fb.required_failure {
                                    req_fail_hit = Some(rf);
                                    break;
                                }
                                if let Some(tu) = fb.temporary_unavailable {
                                    temp_unavail_hit = Some(tu);
                                    break;
                                }
                                if let Some(af) = fb.auth_failure {
                                    auth_fail_hit = Some(af);
                                    break;
                                }
                                match fb.results.into_iter().next() {
                                    Some(Ok((backup_srv, backup_raw))) => {
                                        let spec_clone = failover_spec.clone();
                                        let full_md5 = cfg.par2_full_md5_verify;
                                        let (dec, work) = tokio::task::spawn_blocking(move || {
                                            let r = decode_yenc(&backup_raw);
                                            nzbrush_core::storage::release_article_buf(backup_raw);
                                            let work = compute_streaming_par2_work(
                                                &r,
                                                spec_clone.as_deref(),
                                                full_md5,
                                            );
                                            (r, work)
                                        })
                                        .await
                                        .map_err(|je| {
                                            NzbError::Storage(format!(
                                                "yEnc failover decode panicked: {je}"
                                            ))
                                        })?;
                                        match dec {
                                            Ok(frame) => {
                                                par2_work = work;
                                                recovered = Some(frame);
                                                break;
                                            }
                                            Err(e2) => {
                                                last_err = e2;
                                                if !excluded_srvs.insert(backup_srv) {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            if let Some(rf) = req_fail_hit {
                                control.request_abort();
                                early_outcome =
                                    Some(DownloadPhaseOutcome::PausedByRequiredServer(rf));
                                break;
                            }
                            if let Some(tu) = temp_unavail_hit {
                                if tu.scope == ProviderWaitScope::JobOnly {
                                    if deferred_job_only_tu.is_none() {
                                        deferred_job_only_tu = Some(tu);
                                    }
                                    let file_idx = meta.file_index;
                                    let mut finished_deferred_file = false;
                                    if let Some(af) = active_files.get_mut(&file_idx) {
                                        af.deferred_segments += 1;
                                        af.remaining_segments =
                                            af.remaining_segments.saturating_sub(1);
                                        finished_deferred_file = af.remaining_segments == 0;
                                    }
                                    if finished_deferred_file {
                                        if let Some(mut af) = active_files.remove(&file_idx) {
                                            flush_segment_db_batches(
                                                &self.store,
                                                &job.nzo_id,
                                                af.file.file_index,
                                                &mut af.pending_db_verified,
                                                &mut af.pending_delta_bytes,
                                                &mut af.pending_db_states,
                                                &mut af.file_meta_dirty,
                                                af.last_total_size,
                                                af.last_declared_crc32,
                                            )?;
                                            let is_par2 = af.file.is_par2;
                                            self.save_clean_resume_state_for_file(
                                                &job.nzo_id,
                                                file_idx,
                                                af,
                                                cfg.direct_write,
                                                cfg.article_cache_limit_bytes,
                                            );
                                            if is_par2 && cfg.par2_streaming_verify {
                                                par2_pending_files =
                                                    par2_pending_files.saturating_sub(1);
                                            }
                                        }
                                    }
                                    continue;
                                }
                                control.request_stop_sending();
                                early_outcome = Some(
                                    DownloadPhaseOutcome::PausedByTemporaryProviderLimit(tu),
                                );
                                break;
                            }
                            if let Some(af) = auth_fail_hit {
                                control.request_stop_sending();
                                early_outcome =
                                    Some(DownloadPhaseOutcome::PausedByProviderAuth(af));
                                break;
                            }
                            match recovered {
                                Some(frame) => Ok(frame),
                                None => Err(last_err),
                            }
                        }
                    };

                    let file_idx = meta.file_index;
                    let mut finished_file = false;
                    let mut should_flush_db = false;

                    if let Some(af) = active_files.get_mut(&file_idx) {
                        match final_decoded {
                            Ok(frame) => {
                                let decoded_len = frame.data.len() as u64;
                                if cfg.par2_streaming_verify && !af.file.is_par2 {
                                    match par2_work {
                                        StreamingPar2Work::None => {}
                                        StreamingPar2Work::Verified(hits) => {
                                            streaming_par2
                                                .record_verified_slices(&af.file.filename, &hits);
                                        }
                                        StreamingPar2Work::Fragments(frags) => {
                                            streaming_par2.record_slice_crc_fragments(
                                                &af.file.filename,
                                                &frags,
                                            );
                                        }
                                    }
                                }
                                af.assembler.set_fault(self.faults.current_storage_fault());
                                match af.assembler.write_segment(
                                    meta.seg_number,
                                    frame.offset,
                                    frame.data,
                                    frame.actual_crc32,
                                    frame.total_size,
                                    frame.declared_file_crc32,
                                ) {
                                    Ok(accepted_new) => {
                                        // In direct_write mode, flush contiguous prefix runs at 4 MiB
                                        // so normal multi-connection downloads write sequentially without
                                        // APFS sparse-extent fragmentation, while still spilling out-of-order
                                        // gaps directly to final offsets once cached_bytes reaches 24 MiB.
                                        if cfg.direct_write
                                            && af.assembler.cached_bytes() >= direct_write_flush_bytes
                                        {
                                            if let Err(e) = af
                                                .assembler
                                                .flush_direct_write_prefer_sequential(
                                                    direct_write_flush_bytes,
                                                    direct_write_spill_bytes,
                                                )
                                            {
                                                control.request_abort();
                                                early_outcome = Some(match e {
                                                    NzbError::DiskFull(msg) => {
                                                        DownloadPhaseOutcome::PausedByDiskFull(msg)
                                                    }
                                                    other => {
                                                        DownloadPhaseOutcome::InterruptedForRecovery(
                                                            other.to_string(),
                                                        )
                                                    }
                                                });
                                                break;
                                            }
                                        }

                                        if af.last_total_size != Some(frame.total_size)
                                            || (frame.declared_file_crc32.is_some()
                                                && af.last_declared_crc32
                                                    != frame.declared_file_crc32)
                                        {
                                            af.last_total_size = Some(frame.total_size);
                                            if frame.declared_file_crc32.is_some() {
                                                af.last_declared_crc32 = frame.declared_file_crc32;
                                            }
                                            af.file_meta_dirty = true;
                                        }
                                        af.pending_db_verified.push((
                                            meta.seg_number,
                                            frame.offset,
                                            decoded_len,
                                            frame.actual_crc32,
                                        ));
                                        stats_dirty_segs += 1;

                                        if accepted_new {
                                            af.verified_segment_count += 1;
                                            job.bytes_downloaded += decoded_len;
                                            af.pending_delta_bytes += decoded_len;
                                            let used = self
                                                .quota_bytes_used
                                                .fetch_add(decoded_len, Ordering::SeqCst)
                                                + decoded_len;
                                            if cfg.quota_size_bytes > 0
                                                && used >= cfg.quota_size_bytes
                                            {
                                                control.request_abort();
                                                early_outcome = Some(
                                                    DownloadPhaseOutcome::PausedByQuota(format!(
                                                        "Global download quota ({} bytes) reached",
                                                        cfg.quota_size_bytes
                                                    )),
                                                );
                                                break;
                                            }
                                        }
                                    }
                                    Err(NzbError::DiskFull(msg)) => {
                                        control.request_abort();
                                        early_outcome =
                                            Some(DownloadPhaseOutcome::PausedByDiskFull(msg));
                                        break;
                                    }
                                    Err(e) => {
                                        control.request_abort();
                                        early_outcome = Some(
                                            DownloadPhaseOutcome::InterruptedForRecovery(
                                                e.to_string(),
                                            ),
                                        );
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                af.pending_db_states.push((
                                    meta.seg_number,
                                    SegmentState::Failed,
                                    meta.attempts + 1,
                                ));
                                job.warnings.push(format!(
                                    "Segment {} of '{}' failed integrity check: {e}",
                                    meta.seg_number, af.file.filename
                                ));
                                missing_data_segments += 1;
                            }
                        }

                        af.remaining_segments = af.remaining_segments.saturating_sub(1);
                        finished_file = af.remaining_segments == 0;
                        should_flush_db = !finished_file
                            && (af.pending_db_verified.len() >= DB_BATCH_SIZE
                                || af.pending_db_states.len() >= DB_BATCH_SIZE
                                || last_db_flush.elapsed() >= DB_FLUSH_INTERVAL);
                    }

                    if finished_file {
                        if let Some(mut af) = active_files.remove(&file_idx) {
                            if af.deferred_segments > 0 {
                                flush_segment_db_batches(
                                    &self.store,
                                    &job.nzo_id,
                                    af.file.file_index,
                                    &mut af.pending_db_verified,
                                    &mut af.pending_delta_bytes,
                                    &mut af.pending_db_states,
                                    &mut af.file_meta_dirty,
                                    af.last_total_size,
                                    af.last_declared_crc32,
                                )?;
                                let is_par2 = af.file.is_par2;
                                self.save_clean_resume_state_for_file(
                                    &job.nzo_id,
                                    file_idx,
                                    af,
                                    cfg.direct_write,
                                    cfg.article_cache_limit_bytes,
                                );
                                if is_par2 && cfg.par2_streaming_verify {
                                    par2_pending_files = par2_pending_files.saturating_sub(1);
                                }
                            } else {
                                if let Some(fail_out) = finalize_active_file(
                                    &self.store,
                                    &self.faults,
                                    &cfg,
                                    &job.nzo_id,
                                    &mut af,
                                    &mut streaming_par2,
                                    &mut direct_unpacker,
                                    &mut completed_for_du,
                                    &mut next_du_order,
                                    has_par2_recovery,
                                )? {
                                    control.request_abort();
                                    early_outcome = Some(fail_out);
                                    break;
                                }
                                if af.file.is_par2 && cfg.par2_streaming_verify {
                                    par2_pending_files = par2_pending_files.saturating_sub(1);
                                }
                            }
                        }
                    } else if should_flush_db {
                        if let Some(af) = active_files.get_mut(&file_idx) {
                            flush_segment_db_batches(
                                &self.store,
                                &job.nzo_id,
                                af.file.file_index,
                                &mut af.pending_db_verified,
                                &mut af.pending_delta_bytes,
                                &mut af.pending_db_states,
                                &mut af.file_meta_dirty,
                                af.last_total_size,
                                af.last_declared_crc32,
                            )?;
                        }
                        last_db_flush = Instant::now();
                        if stats_dirty_segs >= DB_BATCH_SIZE {
                            stats_dirty_segs = 0;
                            for st in self.pool.all_stats() {
                                let _ = self.store.upsert_server_stats(&st);
                            }
                        }
                    }
                }
            }

            // Clean shutdown of stream & decode tasks
        work_tx.take();
        drop(rx);
        drop(decode_tasks);
        let summary = stream_handle.await.unwrap_or_default();
        nzbrush_core::storage::clear_article_buf_pool();
        self.record_provider_warnings_for_job(job, &summary.provider_warnings);

        if !summary.quota_alerts.is_empty() {
            let msg = format!(
                "Provider quota exceeded: {}",
                summary.quota_alerts.join(", ")
            );
            self.notifier
                .dispatch(
                    &cfg,
                    NotifyEvent::QuotaReached,
                    "Provider Quota Exceeded",
                    &msg,
                    Some(&job.category),
                    Some(&job.nzo_id),
                )
                .await;
        }

        // Flush batched SQLite updates for every remaining active file
        for af in active_files.values_mut() {
            flush_segment_db_batches(
                &self.store,
                &job.nzo_id,
                af.file.file_index,
                &mut af.pending_db_verified,
                &mut af.pending_delta_bytes,
                &mut af.pending_db_states,
                &mut af.file_meta_dirty,
                af.last_total_size,
                af.last_declared_crc32,
            )?;
        }
        if stats_dirty_segs > 0 {
            for st in self.pool.all_stats() {
                let _ = self.store.upsert_server_stats(&st);
            }
        }

        if missing_data_segments > 0 {
            self.record_provider_warnings_for_job(job, &cooldown_warnings_at_start);
        }

        if let Some(outcome) = early_outcome {
            match &outcome {
                DownloadPhaseOutcome::PausedByRequiredServer(_)
                | DownloadPhaseOutcome::PausedByTemporaryProviderLimit(_)
                | DownloadPhaseOutcome::PausedByProviderAuth(_)
                | DownloadPhaseOutcome::PausedByQuota(_) => {
                    self.save_clean_resume_state(
                        &job.nzo_id,
                        &mut active_files,
                        streaming_par2,
                        cfg.direct_write,
                        cfg.article_cache_limit_bytes,
                    );
                    self.save_paused_direct_unpack(
                        &job.nzo_id,
                        &mut direct_unpacker,
                        next_du_order,
                        completed_for_du,
                        cfg.flat_unpack,
                    );
                }
                _ => {
                    for af in active_files.values_mut() {
                        let _ = af.assembler.flush_available();
                    }
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                }
            }
            self.store.update_job(job)?;
            return Ok(outcome);
        }

        if let Some(req_fail) = summary.required_failure {
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByRequiredServer(req_fail));
        }

        let final_temp_unavail = summary
            .temporary_unavailable
            .or(deferred_job_only_tu)
            .or_else(|| {
                deferred_job_only_fallback.map(|(srv, reason, success_epoch_at_failure)| {
                    let (retry_after_secs, manual_resume_required, wave_id) =
                        self.pool.next_escalated_pause_for_server_name(&srv);
                    let scope = self.pool.wait_scope_for_server_name(&srv);
                    TemporaryProviderUnavailable {
                        server_name: srv,
                        reason,
                        retry_after_secs,
                        manual_resume_required,
                        scope,
                        wave_id,
                        from_active_backoff: false,
                        success_epoch_at_failure,
                        single_retry_only: false,
                    }
                })
            });
        if let Some(temp_unavail) = final_temp_unavail {
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                temp_unavail,
            ));
        }

        if let Some(auth_fail) = summary.auth_failure {
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByProviderAuth(auth_fail));
        }

        if self.cancelled_jobs.lock().contains(&job.nzo_id) {
            for af in active_files.values_mut() {
                let _ = af.assembler.flush_available();
            }
            self.clear_clean_resume_cache_for_job(&job.nzo_id);
            return Ok(DownloadPhaseOutcome::Cancelled);
        }

        if self.is_shutdown_requested() {
            self.persist_clean_restart_checkpoint(
                job,
                &cfg,
                &mut active_files,
                persisted_clean_files,
                &mut streaming_par2,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByShutdown);
        }

        let has_unfinished_work = !summary.cancelled_items.is_empty()
            || !pending_files.is_empty()
            || !active_files.is_empty()
            || !ready_to_send.is_empty();
        if (control.is_stop_sending() || self.should_pause_download(job)) && has_unfinished_work {
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByUser);
        }

        if !summary.cancelled_items.is_empty() {
            // Defensive safeguard: if the stream returned unfinished segments without an explicit
            // pause, stop, or provider failure, preserve verified progress and schedule a bounded
            // per-job retry rather than falsely finalizing pending segments as missing.
            let msg = format!(
                "Download stream left {} segment(s) unfinished; retrying",
                summary.cancelled_items.len()
            );
            if !job.warnings.iter().any(|w| w == &msg) {
                job.warnings.push(msg.clone());
            }
            self.save_clean_resume_state(
                &job.nzo_id,
                &mut active_files,
                streaming_par2,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            self.save_paused_direct_unpack(
                &job.nzo_id,
                &mut direct_unpacker,
                next_du_order,
                completed_for_du,
                cfg.flat_unpack,
            );
            self.store.update_job(job)?;
            return Ok(DownloadPhaseOutcome::PausedByTemporaryProviderLimit(
                TemporaryProviderUnavailable {
                    server_name: "NNTP pool".to_string(),
                    reason: msg,
                    retry_after_secs: 1,
                    manual_resume_required: false,
                    scope: ProviderWaitScope::JobOnly,
                    wave_id: 0,
                    from_active_backoff: false,
                    success_epoch_at_failure: 0,
                    single_retry_only: false,
                },
            ));
        }

        // Finalize any leftover active files (defensive fallback if all segments finished)
        let remaining_keys: Vec<usize> = active_files.keys().copied().collect();
        for file_idx in remaining_keys {
            if let Some(mut af) = active_files.remove(&file_idx) {
                if let Some(fail_out) = finalize_active_file(
                    &self.store,
                    &self.faults,
                    &cfg,
                    &job.nzo_id,
                    &mut af,
                    &mut streaming_par2,
                    &mut direct_unpacker,
                    &mut completed_for_du,
                    &mut next_du_order,
                    has_par2_recovery,
                )? {
                    self.clear_clean_resume_cache_for_job(&job.nzo_id);
                    self.store.update_job(job)?;
                    return Ok(fail_out);
                }
            }
        }

        self.clear_clean_resume_cache_for_job(&job.nzo_id);
        self.store.update_job(job)?;

        if missing_data_segments > 0 && !has_par2_recovery {
            return Ok(DownloadPhaseOutcome::Failed(
                "Download failed - Not on your server(s)".to_string(),
            ));
        }

        let du_report = direct_unpacker.and_then(|du| du.finish());
        Ok(DownloadPhaseOutcome::ReadyForPostProc {
            streaming_par2: Box::new(streaming_par2),
            direct_unpack_report: du_report.map(Box::new),
            bytes_tried: total_bytes_tried.max(job.bytes_downloaded),
        })
    }

    async fn finalize_failed_job(
        &self,
        job: &mut JobRecord,
        reason: String,
        download_time: u64,
        postproc_time: u64,
    ) -> Result<()> {
        let cfg = self.config_snapshot();
        let clean_reason = sanitize_error_paths_for_config(&reason, &cfg);
        job.status = JobStatus::Failed;
        job.fail_message = clean_reason.clone();
        job.completed_at = Some(Timestamp::now().as_second());
        self.clear_clean_resume_cache_for_job(&job.nzo_id);
        self.store.update_job(job)?;
        self.record_history_entry(job, download_time, postproc_time)?;
        self.processed_since_idle.fetch_add(1, Ordering::SeqCst);

        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Failed,
                &format!("Failed: {}", job.name),
                &clean_reason,
                Some(&job.category),
                Some(&job.nzo_id),
            )
            .await;

        // If `new_nzb_on_failure` is enabled and `X-DNZB-Failure` URL exists, enqueue replacement NZB!
        if cfg.new_nzb_on_failure {
            if let Some(ref fail_url) = job.failure_url {
                let opts = AddJobOptions {
                    name: Some(job.name.clone()),
                    category: Some(job.category.clone()),
                    pp: Some(job.pp_level),
                    script: Some(job.script.clone()),
                    password: job.password.clone(),
                    source_kind: "failure_replacement".into(),
                    source_origin: fail_url.clone(),
                    ..Default::default()
                };
                let _ = self.add_nzb_url(fail_url, opts).await;
            }
        }

        // Activate any paused duplicate candidate waiting on this job!
        if let Ok(active) = self.store.list_active_jobs() {
            for cand in active {
                if cand.duplicate_of.as_deref() == Some(job.nzo_id.as_str()) && cand.paused {
                    let _ = self.resume_job(&cand.nzo_id);
                    let _ = self.change_job_priority(&cand.nzo_id, Priority::Normal);
                    break;
                }
            }
        }

        Ok(())
    }

    fn record_history_entry(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
    ) -> Result<()> {
        let dir_path = job.final_dir.as_ref().unwrap_or(&job.work_dir);
        let path_str = dir_path.to_string_lossy().into_owned();
        let storage_str = if job.status == JobStatus::Completed {
            if let Some(ref fdir) = job.final_dir {
                single_file_storage_path(fdir)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path_str.clone())
            } else {
                path_str.clone()
            }
        } else {
            path_str.clone()
        };
        let total_bytes = if job.bytes_downloaded > 0 {
            job.bytes_downloaded
        } else {
            job.bytes_total
        };
        let rec = HistoryRecord {
            nzo_id: job.nzo_id.clone(),
            name: job.name.clone(),
            nzb_name: job
                .source
                .original_filename
                .clone()
                .unwrap_or_else(|| format!("{}.nzb", job.name)),
            category: job.category.clone(),
            pp: match job.pp_level {
                PostProcessLevel::Download => "D".into(),
                PostProcessLevel::Repair => "R".into(),
                PostProcessLevel::Unpack => "U".into(),
                PostProcessLevel::Delete => "D".into(),
            },
            script: job.script.clone(),
            status: job.status.as_str().to_string(),
            fail_message: sanitize_error_paths_for_config(&job.fail_message, &self.config_snapshot()),
            bytes: total_bytes,
            storage: storage_str,
            path: path_str,
            completed: job.completed_at.unwrap_or_else(|| Timestamp::now().as_second()),
            download_time,
            postproc_time,
            archived: false,
            stage_log: job.stage_log.clone(),
            retry_count: job.retry_count,
            password: job.password.clone(),
            failure_url: job.failure_url.clone(),
            content_hash: job.content_hash.clone(),
        };
        self.store.upsert_history(&rec)
    }

    pub fn notification_records(&self) -> Vec<NotificationDeliveryRecord> {
        self.notifier.records()
    }
}

enum DownloadPhaseOutcome {
    Cancelled,
    PausedByUser,
    PausedByShutdown,
    PausedByRequiredServer(RequiredServerFailure),
    PausedByTemporaryProviderLimit(TemporaryProviderUnavailable),
    PausedByProviderAuth(ProviderAuthFailure),
    PausedByQuota(String),
    PausedByDiskFull(String),
    InterruptedForRecovery(String),
    Failed(String),
    ReadyForPostProc {
        streaming_par2: Box<StreamingPar2Verifier>,
        direct_unpack_report: Option<Box<nzbrush_core::archive::ExtractReport>>,
        bytes_tried: u64,
    },
}

/// Parse the declared recovery slice count from a PAR2 recovery volume filename
/// (`<base>.vol<start>+<count>.par2` or `<base>.vol<start>-<end>.par2`, case-insensitive).
fn parse_par2_volume_slice_count(filename: &str) -> Option<usize> {
    nzbrush_core::nzb::par2_volume_slice_count(filename)
}

/// Choose the minimal batch of undownloaded recovery volumes covering `target_slices`.
///
/// When volumes carry standard `.vol<start>+<count>.par2` names, selects the smallest-overshoot
/// subset so all required volumes can be streamed concurrently in one high-priority pass.
/// Falls back to one smallest unknown volume per pass when filenames do not declare counts.
fn select_recovery_volume_batch(
    remaining_vols: &mut Vec<JobFileRecord>,
    target_slices: usize,
) -> Vec<JobFileRecord> {
    if remaining_vols.is_empty() {
        return Vec::new();
    }
    let want = target_slices.max(1);
    let mut known: Vec<(usize, usize, u64)> = Vec::new();
    for (idx, vol) in remaining_vols.iter().enumerate() {
        if let Some(count) = parse_par2_volume_slice_count(&vol.filename) {
            known.push((idx, count, vol.declared_bytes));
        }
    }

    let mut chosen_indices: Vec<usize> = Vec::new();
    if !known.is_empty() {
        known.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
        let mut suffix_sum = vec![0usize; known.len()];
        let mut acc = 0usize;
        for i in (0..known.len()).rev() {
            suffix_sum[i] = acc;
            acc = acc.saturating_add(known[i].1);
        }

        let mut rem = want;
        for (i, &(idx, count, _)) in known.iter().enumerate() {
            if rem == 0 {
                break;
            }
            if count <= rem || suffix_sum[i] < rem {
                chosen_indices.push(idx);
                rem = rem.saturating_sub(count);
            }
        }
        if chosen_indices.is_empty() {
            chosen_indices.push(known.last().unwrap().0);
        }
    } else if let Some((min_idx, _)) = remaining_vols
        .iter()
        .enumerate()
        .min_by_key(|(_, v)| v.declared_bytes)
    {
        chosen_indices.push(min_idx);
    }

    chosen_indices.sort_unstable();
    let chosen_set: HashSet<usize> = chosen_indices.into_iter().collect();
    let mut selected = Vec::with_capacity(chosen_set.len());
    let mut kept = Vec::with_capacity(remaining_vols.len().saturating_sub(chosen_set.len()));
    for (idx, vol) in remaining_vols.drain(..).enumerate() {
        if chosen_set.contains(&idx) {
            selected.push(vol);
        } else {
            kept.push(vol);
        }
    }
    *remaining_vols = kept;
    selected.sort_by_key(|v| v.declared_bytes);
    selected
}

enum Par2FetchPause {
    TemporaryLimit(TemporaryProviderUnavailable),
    AuthFailure(ProviderAuthFailure),
    RequiredServer(RequiredServerFailure),
}

/// On-demand PAR2 recovery volume fetcher invoked during post-processing repair.
struct EnginePar2Fetcher<'a> {
    engine: &'a NzbEngine,
    nzo_id: String,
    work_dir: PathBuf,
    post_date: Option<i64>,
    paused_outcome: Mutex<Option<Par2FetchPause>>,
}

/// Extract normalized base stem of a PAR2 filename (stripping `.par2` and optional
/// `.vol<start>+<count>` / `.vol<start>-<end>`).
fn par2_base_stem(filename: &str) -> Option<String> {
    nzbrush_core::nzb::par2_base_stem(filename)
}

/// Inspect the first 48 bytes of already-downloaded `.par2` files in `work_dir` to find the
/// base stem(s) belonging to `target_set_id` (enabling targeted multi-set recovery fetches).
fn find_par2_stems_for_set(work_dir: &Path, target_set_id: [u8; 16]) -> HashSet<String> {
    use std::io::Read;
    let mut stems = HashSet::new();
    let Ok(rd) = std::fs::read_dir(work_dir) else {
        return stems;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(stem) = par2_base_stem(fname) else {
            continue;
        };
        if let Ok(mut f) = std::fs::File::open(&p) {
            let mut hdr = [0u8; 48];
            if f.read_exact(&mut hdr).is_ok()
                && &hdr[0..8] == b"PAR2\0PKT"
                && hdr[32..48] == target_set_id
            {
                stems.insert(stem);
            }
        }
    }
    stems
}

impl<'a> Par2VolumeFetcher for EnginePar2Fetcher<'a> {
    async fn fetch_recovery_volumes(
        &self,
        target_set_id: [u8; 16],
        needed_slices: usize,
    ) -> Result<(usize, u64)> {
        let cfg = self.engine.config_snapshot();
        let files = self.engine.store.get_job_files(&self.nzo_id)?;
        let all_remaining: Vec<JobFileRecord> = files
            .into_iter()
            .filter(|f| !f.deleted && f.is_par2_recovery && !f.completed)
            .collect();

        // Prioritize recovery volumes whose base stem matches an already-downloaded `.par2`
        // file belonging to `target_set_id` so multi-set jobs fetch only the needed set first.
        let target_stems = find_par2_stems_for_set(&self.work_dir, target_set_id);
        let mut matching_vols: Vec<JobFileRecord> = Vec::new();
        let mut fallback_vols: Vec<JobFileRecord> = Vec::new();
        for vol in all_remaining {
            let matches_stem = par2_base_stem(&vol.filename)
                .is_some_and(|s| target_stems.contains(&s));
            if matches_stem {
                matching_vols.push(vol);
            } else {
                fallback_vols.push(vol);
            }
        }
        // Sort smallest recovery volumes first within each tier to minimize wasted transfer
        matching_vols.sort_by_key(|f| f.declared_bytes);
        fallback_vols.sort_by_key(|f| f.declared_bytes);

        let mut downloaded_files = 0usize;
        let mut total_fetched_bytes = 0u64;
        let mut fetched_slices_for_target = 0usize;

        while !matching_vols.is_empty() || !fallback_vols.is_empty() {
            if fetched_slices_for_target >= needed_slices && downloaded_files > 0 {
                break;
            }
            if self.engine.shutdown_requested.load(Ordering::Acquire) {
                return Err(NzbError::Cancelled);
            }

            let want_slices = needed_slices
                .saturating_sub(fetched_slices_for_target)
                .max(1);
            let active_pool = if !matching_vols.is_empty() {
                &mut matching_vols
            } else {
                &mut fallback_vols
            };
            let batch_vols = select_recovery_volume_batch(active_pool, want_slices);
            if batch_vols.is_empty() {
                break;
            }

            struct RecoverySegMeta {
                vol_idx: usize,
                seg_number: u32,
                bracketed_mid: String,
                group: Option<String>,
            }

            let mut assemblers: Vec<FileAssembler> = Vec::with_capacity(batch_vols.len());
            let mut verified_batches: Vec<Vec<(u32, u64, u64, u32)>> =
                Vec::with_capacity(batch_vols.len());
            let mut vol_bytes: Vec<u64> = vec![0u64; batch_vols.len()];
            let mut vol_expected_segs: Vec<usize> = vec![0usize; batch_vols.len()];
            let mut vol_prior_verified: Vec<usize> = vec![0usize; batch_vols.len()];
            let mut vol_paths: Vec<PathBuf> = Vec::with_capacity(batch_vols.len());
            let mut work_items: Vec<DynamicWorkItem> = Vec::new();
            let mut work_meta: Vec<RecoverySegMeta> = Vec::new();
            let mut default_group: Option<String> = None;

            for (vol_idx, vol) in batch_vols.iter().enumerate() {
                let segs = self
                    .engine
                    .store
                    .get_file_segments(&self.nzo_id, vol.file_index)?;
                let grp = vol.groups.first().cloned();
                if default_group.is_none() {
                    default_group = grp.clone();
                }
                let fpath = self.work_dir.join(&vol.filename);
                let mut asm = FileAssembler::new(
                    fpath.clone(),
                    cfg.direct_write,
                    cfg.article_cache_limit_bytes,
                    self.engine.limiter.metrics.clone(),
                );
                let persisted_verified = self
                    .engine
                    .store
                    .get_verified_segments_for_file(&self.nzo_id, vol.file_index)?;
                let mut kept_segs: HashSet<u32> = HashSet::new();
                if !persisted_verified.is_empty() {
                    let file_total_size = vol.actual_total_size;
                    let file_declared_crc32 = vol.declared_crc32;
                    let (reconciled_asm, rep) = tokio::task::spawn_blocking(move || {
                        let rep = asm.reconcile_from_disk(
                            file_total_size,
                            file_declared_crc32,
                            persisted_verified,
                        );
                        rep.map(|r| (asm, r))
                    })
                    .await
                    .map_err(|je| {
                        NzbError::Storage(format!("PAR2 disk reconcile worker panicked: {je}"))
                    })??;
                    asm = reconciled_asm;
                    for seg_num in rep.kept_segments {
                        kept_segs.insert(seg_num);
                    }
                    if !rep.invalidated_segments.is_empty() {
                        let reset_batch: Vec<(u32, SegmentState, u32)> = rep
                            .invalidated_segments
                            .into_iter()
                            .map(|bad_seg| (bad_seg, SegmentState::Pending, 0))
                            .collect();
                        self.engine.store.mark_segments_state_batch(
                            &self.nzo_id,
                            vol.file_index,
                            &reset_batch,
                        )?;
                    }
                }
                vol_prior_verified[vol_idx] = kept_segs.len();
                assemblers.push(asm);
                verified_batches.push(Vec::with_capacity(segs.len()));
                vol_paths.push(fpath);
                vol_expected_segs[vol_idx] = segs.len();

                for seg in segs {
                    if kept_segs.contains(&seg.seg_number) {
                        continue;
                    }
                    let mid = format!(
                        "<{}>",
                        seg.message_id.trim_matches(|c| c == '<' || c == '>')
                    );
                    let id = work_meta.len();
                    work_meta.push(RecoverySegMeta {
                        vol_idx,
                        seg_number: seg.seg_number,
                        bracketed_mid: mid.clone(),
                        group: grp.clone(),
                    });
                    work_items.push(DynamicWorkItem {
                        item: FetchWorkItem {
                            id,
                            message_id: mid,
                            expected_bytes: seg.declared_bytes as usize,
                        },
                        group: grp.clone(),
                    });
                }
            }

            if !work_items.is_empty() {
                let total_items = work_items.len();
                let chan_cap = total_items.clamp(32, 512);
                let (work_tx, work_rx) = mpsc::channel::<DynamicWorkItem>(chan_cap);
                let (res_tx, mut res_rx) = mpsc::channel::<FetchWorkResult>(chan_cap);
                let control = StreamControl::new();

                let shutdown_flag = Arc::clone(&self.engine.shutdown_requested);
                let shutdown_ctrl = control.clone();
                let shutdown_watcher = tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_millis(10));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        interval.tick().await;
                        if shutdown_flag.load(Ordering::Acquire) {
                            shutdown_ctrl.request_abort();
                            break;
                        }
                    }
                });

                let feeder_ctrl = control.clone();
                let feeder = tokio::spawn(async move {
                    for w in work_items {
                        if feeder_ctrl.is_stop_sending() || work_tx.send(w).await.is_err() {
                            break;
                        }
                    }
                });

                let stream_opts = FetchStreamOptions {
                    group: default_group,
                    post_date: self.post_date,
                    excluded_servers: HashSet::new(),
                    max_connections: total_items.max(1),
                    decode_yenc: true,
                    high_priority: true,
                };
                let pool = Arc::clone(&self.engine.pool);
                let stream_ctrl = control.clone();
                let stream_handle = tokio::spawn(async move {
                    pool.fetch_stream_dynamic(work_rx, stream_opts, res_tx, stream_ctrl)
                        .await
                });

                let mut stream_pause: Option<Par2FetchPause> = None;
                let mut deferred_par2_tu: Option<TemporaryProviderUnavailable> = None;
                let mut deferred_par2_fallback: Option<(String, String, u64)> = None;
                let mut stream_summary = nzbrush_nntp::pool::FetchStreamSummary::default();

                while let Some(res) = res_rx.recv().await {
                    if self.engine.shutdown_requested.load(Ordering::Acquire) {
                        control.request_abort();
                        break;
                    }
                    let Some(meta) = work_meta.get(res.id) else {
                        continue;
                    };

                    if let Err(
                        NntpError::ConnectionLimit(ref reason)
                        | NntpError::TemporaryAuthUnavailable(ref reason)
                        | NntpError::ProviderDeferred(ref reason),
                    ) = res.outcome
                    {
                        let srv = if res.provider_id.is_empty() {
                            "NNTP provider".to_string()
                        } else {
                            res.provider_id.clone()
                        };
                        let scope = self.engine.pool.wait_scope_for_server_name(&srv);
                        if scope == ProviderWaitScope::JobOnly {
                            if deferred_par2_fallback.is_none() {
                                let epoch = self.engine.pool.provider_success_epoch(&srv);
                                deferred_par2_fallback = Some((srv, reason.clone(), epoch));
                            }
                            continue;
                        }
                        let success_epoch_at_failure =
                            self.engine.pool.provider_success_epoch(&srv);
                        let (retry_after_secs, manual_resume_required, wave_id) =
                            self.engine.pool.next_escalated_pause_for_server_name(&srv);
                        stream_pause = Some(Par2FetchPause::TemporaryLimit(
                            TemporaryProviderUnavailable {
                                server_name: srv,
                                reason: reason.clone(),
                                retry_after_secs,
                                manual_resume_required,
                                scope,
                                wave_id,
                                from_active_backoff: false,
                                success_epoch_at_failure,
                                single_retry_only: false,
                            },
                        ));
                        control.request_stop_sending();
                        break;
                    }
                    if let Err(NntpError::AuthFailed(ref reason)) = res.outcome {
                        let srv = if res.provider_id.is_empty() {
                            "NNTP provider".to_string()
                        } else {
                            res.provider_id.clone()
                        };
                        stream_pause = Some(Par2FetchPause::AuthFailure(ProviderAuthFailure {
                            server_name: srv,
                            reason: reason.clone(),
                        }));
                        control.request_stop_sending();
                        break;
                    }

                    let decoded_frame: Option<YencFrame> = match (res.outcome, res.decoded) {
                        (Ok(_), Some(Ok(frame))) => Some(frame),
                        (Ok(raw), None) => decode_yenc(&raw).ok(),
                        (Ok(_), Some(Err(_))) if !res.provider_id.is_empty() => {
                            // Bad CRC on primary provider: try remaining backup providers.
                            let mut excluded = HashSet::with_capacity(1);
                            excluded.insert(res.provider_id);
                            let retry = self
                                .engine
                                .pool
                                .fetch_batch_excluding(
                                    std::slice::from_ref(&meta.bracketed_mid),
                                    meta.group.as_deref(),
                                    self.post_date,
                                    &excluded,
                                )
                                .await;
                            self.engine
                                .record_provider_warnings(&retry.provider_warnings);
                            if let Some(rf) = retry.required_failure {
                                stream_pause = Some(Par2FetchPause::RequiredServer(rf));
                                control.request_abort();
                                break;
                            }
                            if let Some(tu) = retry.temporary_unavailable {
                                if tu.scope == ProviderWaitScope::JobOnly {
                                    if deferred_par2_tu.is_none() {
                                        deferred_par2_tu = Some(tu);
                                    }
                                    continue;
                                }
                                stream_pause = Some(Par2FetchPause::TemporaryLimit(tu));
                                control.request_stop_sending();
                                break;
                            }
                            if let Some(af) = retry.auth_failure {
                                stream_pause = Some(Par2FetchPause::AuthFailure(af));
                                control.request_stop_sending();
                                break;
                            }
                            retry
                                .results
                                .into_iter()
                                .next()
                                .and_then(|r| r.ok())
                                .and_then(|(_, raw)| decode_yenc(&raw).ok())
                        }
                        _ => None,
                    };

                    if let Some(frame) = decoded_frame {
                        let decoded_len = frame.data.len() as u64;
                        if let Ok(accepted_new) = assemblers[meta.vol_idx].write_segment(
                            meta.seg_number,
                            frame.offset,
                            frame.data,
                            frame.actual_crc32,
                            frame.total_size,
                            frame.declared_file_crc32,
                        ) {
                            verified_batches[meta.vol_idx].push((
                                meta.seg_number,
                                frame.offset,
                                decoded_len,
                                frame.actual_crc32,
                            ));
                            if accepted_new {
                                vol_bytes[meta.vol_idx] =
                                    vol_bytes[meta.vol_idx].saturating_add(decoded_len);
                            }
                        }
                    }
                }

                drop(res_rx);
                let _ = feeder.await;
                if let Ok(summary) = stream_handle.await {
                    self.engine
                        .record_provider_warnings(&summary.provider_warnings);
                    if stream_pause.is_none() {
                        if let Some(rf) = summary.required_failure.clone() {
                            stream_pause = Some(Par2FetchPause::RequiredServer(rf));
                        } else if let Some(tu) = summary
                            .temporary_unavailable
                            .clone()
                            .or(deferred_par2_tu)
                            .or_else(|| {
                                deferred_par2_fallback.map(
                                    |(srv, reason, success_epoch_at_failure)| {
                                        let (retry_after_secs, manual_resume_required, wave_id) =
                                            self.engine
                                                .pool
                                                .next_escalated_pause_for_server_name(&srv);
                                        let scope =
                                            self.engine.pool.wait_scope_for_server_name(&srv);
                                        TemporaryProviderUnavailable {
                                            server_name: srv,
                                            reason,
                                            retry_after_secs,
                                            manual_resume_required,
                                            scope,
                                            wave_id,
                                            from_active_backoff: false,
                                            success_epoch_at_failure,
                                            single_retry_only: false,
                                        }
                                    },
                                )
                            })
                        {
                            stream_pause = Some(Par2FetchPause::TemporaryLimit(tu));
                        } else if let Some(af) = summary.auth_failure.clone() {
                            stream_pause = Some(Par2FetchPause::AuthFailure(af));
                        }
                    }
                    stream_summary = summary;
                }
                shutdown_watcher.abort();

                if self.engine.shutdown_requested.load(Ordering::Acquire) {
                    return Err(NzbError::Cancelled);
                }

                if let Some(pause) = stream_pause {
                    // Persist any verified segments already fetched, but do NOT mark incomplete
                    // volumes completed so they resume cleanly once the provider recovers.
                    for (vol_idx, (vol, mut asm)) in
                        batch_vols.into_iter().zip(assemblers).enumerate()
                    {
                        let vbatch = &verified_batches[vol_idx];
                        let vbytes = vol_bytes[vol_idx];
                        if !vbatch.is_empty() || vbytes > 0 {
                            let _ = self.engine.store.mark_segments_verified_batch(
                                &self.nzo_id,
                                vol.file_index,
                                vbatch,
                                vbytes,
                            );
                        }
                        let total_verified = vol_prior_verified[vol_idx] + vbatch.len();
                        if total_verified >= vol_expected_segs[vol_idx]
                            && vol_expected_segs[vol_idx] > 0
                            && asm.finalize().is_ok()
                        {
                            let _ = self.engine.store.update_job_file_meta(
                                &self.nzo_id,
                                vol.file_index,
                                asm.total_size(),
                                asm.declared_file_crc32(),
                                true,
                            );
                        } else if !vbatch.is_empty() {
                            let _ = asm.flush_all();
                            let _ = self.engine.store.update_job_file_meta(
                                &self.nzo_id,
                                vol.file_index,
                                asm.total_size(),
                                asm.declared_file_crc32(),
                                false,
                            );
                        }
                    }
                    *self.paused_outcome.lock() = Some(pause);
                    return Err(NzbError::Cancelled);
                }
                let _ = stream_summary;
            }

            let mut finalized_paths: Vec<PathBuf> = Vec::with_capacity(batch_vols.len());
            for (vol_idx, (vol, mut asm)) in batch_vols.into_iter().zip(assemblers).enumerate() {
                let vbatch = &verified_batches[vol_idx];
                let vbytes = vol_bytes[vol_idx];
                if !vbatch.is_empty() || vbytes > 0 {
                    let _ = self.engine.store.mark_segments_verified_batch(
                        &self.nzo_id,
                        vol.file_index,
                        vbatch,
                        vbytes,
                    );
                    total_fetched_bytes = total_fetched_bytes.saturating_add(vbytes);
                }

                if asm.finalize().is_ok() {
                    let _ = self.engine.store.update_job_file_meta(
                        &self.nzo_id,
                        vol.file_index,
                        asm.total_size(),
                        asm.declared_file_crc32(),
                        true,
                    );
                    finalized_paths.push(vol_paths[vol_idx].clone());
                    downloaded_files += 1;
                }
            }

            // Count ONLY recovery slices belonging to `target_set_id` (multi-set PAR2 support)
            // using a header-only scan off the Tokio async worker thread (avoids hashing payloads twice).
            if !finalized_paths.is_empty() {
                let counted = tokio::task::spawn_blocking(move || {
                    count_recovery_slices_for_set(&finalized_paths, target_set_id)
                })
                .await
                .unwrap_or(0);
                fetched_slices_for_target = fetched_slices_for_target.saturating_add(counted);
            }
        }

        Ok((downloaded_files, total_fetched_bytes))
    }
}

#[allow(clippy::too_many_arguments)]
fn flush_segment_db_batches(
    store: &StateStore,
    nzo_id: &str,
    file_index: usize,
    pending_verified: &mut Vec<(u32, u64, u64, u32)>,
    pending_delta_bytes: &mut u64,
    pending_states: &mut Vec<(u32, SegmentState, u32)>,
    file_meta_dirty: &mut bool,
    last_total_size: Option<u64>,
    last_declared_crc32: Option<u32>,
) -> Result<()> {
    if *file_meta_dirty {
        store.update_job_file_meta(nzo_id, file_index, last_total_size, last_declared_crc32, false)?;
        *file_meta_dirty = false;
    }
    if !pending_verified.is_empty() || *pending_delta_bytes > 0 {
        store.mark_segments_verified_batch(
            nzo_id,
            file_index,
            pending_verified,
            *pending_delta_bytes,
        )?;
        pending_verified.clear();
        *pending_delta_bytes = 0;
    }
    if !pending_states.is_empty() {
        store.mark_segments_state_batch(nzo_id, file_index, pending_states)?;
        pending_states.clear();
    }
    Ok(())
}

/// If `dir` contains exactly one regular file and zero subdirectories, return that file's path.
fn single_file_storage_path(dir: &Path) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut single_file: Option<PathBuf> = None;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            return None;
        }
        if p.is_file() {
            if single_file.is_some() {
                return None;
            }
            single_file = Some(p);
        }
    }
    single_file
}

fn entries_count_is_one(ids: &[String], warnings: &[String]) -> bool {
    ids.is_empty() && warnings.is_empty()
}

fn redact_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest
        .find("http://")
        .into_iter()
        .chain(rest.find("https://"))
        .chain(rest.find("socks5://"))
        .chain(rest.find("socks5h://"))
        .min()
    {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | '>' | ',' | ';'))
            .unwrap_or(after.len());
        let candidate = &after[..end];
        out.push_str(&redact_url_secrets(candidate));
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

struct ActiveJobGuard<'a> {
    set: &'a Mutex<HashSet<String>>,
    nzo_id: String,
}

impl<'a> Drop for ActiveJobGuard<'a> {
    fn drop(&mut self) {
        self.set.lock().remove(&self.nzo_id);
    }
}

struct ActiveFileState {
    order_idx: usize,
    file: JobFileRecord,
    fpath: PathBuf,
    assembler: FileAssembler,
    _handle_permit: tokio::sync::OwnedSemaphorePermit,
    remaining_segments: usize,
    deferred_segments: usize,
    verified_segment_count: usize,
    pending_db_verified: Vec<(u32, u64, u64, u32)>,
    pending_db_states: Vec<(u32, SegmentState, u32)>,
    pending_delta_bytes: u64,
    last_total_size: Option<u64>,
    last_declared_crc32: Option<u32>,
    file_meta_dirty: bool,
}

#[derive(Clone)]
struct SegmentDispatchMeta {
    file_index: usize,
    seg_number: u32,
    message_id: String,
    declared_bytes: u64,
    attempts: u32,
    group: Option<String>,
    budget_bytes: usize,
}

fn drain_direct_unpack_ordered(
    direct_unpacker: &mut Option<DirectUnpacker>,
    completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
    next_du_order: &mut usize,
) {
    while let Some(entry) = completed_for_du.remove(next_du_order) {
        *next_du_order += 1;
        if let (Some(fpath), Some(du)) = (entry, direct_unpacker.as_mut()) {
            let is_rar = nzbrush_core::archive::detect_archive_format(&fpath)
                .map(|f| {
                    matches!(
                        f,
                        nzbrush_core::archive::ArchiveFormat::Rar4
                            | nzbrush_core::archive::ArchiveFormat::Rar5
                    )
                })
                .unwrap_or(false);
            if is_rar && (du.is_started() || is_first_rar_volume(&fpath)) {
                let _ = du.feed_volume(&fpath);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_active_file(
    store: &StateStore,
    faults: &FaultInjector,
    cfg: &Config,
    nzo_id: &str,
    af: &mut ActiveFileState,
    streaming_par2: &mut StreamingPar2Verifier,
    direct_unpacker: &mut Option<DirectUnpacker>,
    completed_for_du: &mut BTreeMap<usize, Option<PathBuf>>,
    next_du_order: &mut usize,
    has_par2_recovery: bool,
) -> Result<Option<DownloadPhaseOutcome>> {
    flush_segment_db_batches(
        store,
        nzo_id,
        af.file.file_index,
        &mut af.pending_db_verified,
        &mut af.pending_delta_bytes,
        &mut af.pending_db_states,
        &mut af.file_meta_dirty,
        af.last_total_size,
        af.last_declared_crc32,
    )?;

    af.assembler.set_fault(faults.current_storage_fault());
    match af.assembler.finalize() {
        Ok(_fin) => {
            store.update_job_file_meta(
                nzo_id,
                af.file.file_index,
                af.assembler.total_size(),
                af.assembler.declared_file_crc32(),
                true,
            )?;
            // Register base PAR2 index immediately for streaming verification of subsequent files
            if af.file.is_par2 && cfg.par2_streaming_verify {
                if let Ok(sets) = load_par2_files(std::slice::from_ref(&af.fpath)) {
                    for set in sets.values() {
                        streaming_par2.register_set(set);
                    }
                }
            }
            completed_for_du.insert(af.order_idx, Some(af.fpath.clone()));
            drain_direct_unpack_ordered(direct_unpacker, completed_for_du, next_du_order);
            Ok(None)
        }
        Err(NzbError::DiskFull(msg)) => Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg))),
        Err(_e) => {
            // Flush whatever partial ranges were received so PAR2 repair can repair missing slices!
            let _ = af.assembler.flush_available();
            if let Some(total) = af.assembler.total_size() {
                if af.fpath.exists() {
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&af.fpath) {
                        let _ = f.set_len(total);
                    }
                }
            }
            if let Some(ref mut du) = direct_unpacker {
                du.abort("Incomplete/corrupt volume requires PAR2 repair");
            }
            completed_for_du.insert(af.order_idx, None);
            drain_direct_unpack_ordered(direct_unpacker, completed_for_du, next_du_order);
            if af.file.is_par2_recovery || has_par2_recovery {
                Ok(None)
            } else {
                Ok(Some(DownloadPhaseOutcome::Failed(
                    "Download failed - Not on your server(s)".to_string(),
                )))
            }
        }
    }
}

struct ActiveWorkerGuard<'a> {
    counter: &'a AtomicUsize,
    notify: &'a tokio::sync::Notify,
}

impl<'a> ActiveWorkerGuard<'a> {
    fn enter(counter: &'a AtomicUsize, notify: &'a tokio::sync::Notify) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self { counter, notify }
    }
}

impl<'a> Drop for ActiveWorkerGuard<'a> {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.notify.notify_waiters();
        }
    }
}

struct ActiveStreamGuard<'a> {
    streams: &'a Mutex<Vec<ActiveStreamEntry>>,
    id: u64,
}

impl<'a> Drop for ActiveStreamGuard<'a> {
    fn drop(&mut self) {
        self.streams.lock().retain(|e| e.id != self.id);
    }
}

fn log_level_name(level: u8) -> &'static str {
    match level {
        0 => "WARNING",
        1 => "INFO",
        _ => "DEBUG",
    }
}

fn redact_url_secrets_in_log(text: &str) -> String {
    nzbrush_core::config::redact_urls_in_text(text)
}

fn format_timed_pause_reason(secs: u64) -> String {
    if secs < 60 {
        format!("Timed pause ({secs}s)")
    } else if secs.is_multiple_of(60) {
        format!("Timed pause ({}m)", secs / 60)
    } else {
        format!("Timed pause ({}m {}s)", secs / 60, secs % 60)
    }
}

fn canonical_or_normalized(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Deletable root boundaries explicitly exclude `admin_dir`.
fn deletable_roots_for_config(cfg: &Config) -> Vec<PathBuf> {
    let mut roots = vec![cfg.download_dir.clone(), cfg.complete_dir.clone()];
    for r in &cfg.allowed_root_dirs {
        if canonical_or_normalized(r) != canonical_or_normalized(&cfg.admin_dir) {
            roots.push(r.clone());
        }
    }
    for cat in &cfg.categories {
        if !cat.dir.is_empty() {
            let cleaned = cat.dir.trim_end_matches('*');
            let p = PathBuf::from(cleaned);
            if p.is_absolute() {
                roots.push(p);
            }
        }
    }
    roots
}

fn is_protected_root_dir(canon_target: &Path, cfg: &Config) -> bool {
    let mut protected = vec![
        cfg.download_dir.clone(),
        cfg.complete_dir.clone(),
        cfg.admin_dir.clone(),
    ];
    if let Some(ref d) = cfg.watch_dir {
        protected.push(d.clone());
    }
    if let Some(ref d) = cfg.script_dir {
        protected.push(d.clone());
    }
    if let Some(ref d) = cfg.nzb_backup_dir {
        protected.push(d.clone());
    }
    for r in &cfg.allowed_root_dirs {
        protected.push(r.clone());
    }
    for c in &cfg.categories {
        if !c.dir.is_empty() {
            let cleaned = c.dir.trim_end_matches('*');
            let cp = PathBuf::from(cleaned);
            let abs = if cp.is_absolute() {
                cp
            } else {
                cfg.complete_dir.join(cp)
            };
            protected.push(abs);
        }
    }
    protected
        .into_iter()
        .any(|p| canonical_or_normalized(&p) == canon_target)
}

fn is_job_owned_directory(canon_dir: &Path, job_name: &str, nzo_id: &str, cfg: &Config) -> bool {
    let Some(base) = canon_dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let canon_dl = canonical_or_normalized(&cfg.download_dir);
    if canon_dir.starts_with(&canon_dl) && base == nzo_id {
        return true;
    }
    let sanitized = nzbrush_core::nzb::sanitize_dir_name(job_name);
    if sanitized.is_empty() {
        return false;
    }
    if base == sanitized || base == job_name || base == nzo_id {
        return true;
    }
    // `unique_dir_path` appends `.1`, `.2`, ... when colliding with an existing job directory
    if let Some(rest) = base.strip_prefix(&sanitized) {
        if let Some(num) = rest.strip_prefix('.') {
            if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use nzbrush_core::config::{NotificationChannel, NotificationChannelKind};

    #[test]
    fn single_file_storage_path_distinguishes_single_vs_multi_and_subdirs() {
        let tmp = tempfile::tempdir().unwrap();
        let single_dir = tmp.path().join("single");
        std::fs::create_dir_all(&single_dir).unwrap();
        let only_file = single_dir.join("movie.mkv");
        std::fs::write(&only_file, b"payload").unwrap();
        assert_eq!(single_file_storage_path(&single_dir), Some(only_file));

        let multi_dir = tmp.path().join("multi");
        std::fs::create_dir_all(&multi_dir).unwrap();
        std::fs::write(multi_dir.join("a.bin"), b"a").unwrap();
        std::fs::write(multi_dir.join("b.bin"), b"b").unwrap();
        assert_eq!(single_file_storage_path(&multi_dir), None);

        let nested_dir = tmp.path().join("nested");
        std::fs::create_dir_all(nested_dir.join("sub")).unwrap();
        std::fs::write(nested_dir.join("a.bin"), b"a").unwrap();
        assert_eq!(single_file_storage_path(&nested_dir), None);
    }

    #[tokio::test]
    async fn startup_shutdown_and_queue_done_after_failed_job_notifications() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.notifications = vec![NotificationChannel {
            name: "audit_webhook".into(),
            enabled: true,
            kind: NotificationChannelKind::Webhook {
                url: "http://127.0.0.1:1/unreachable".into(),
                headers: HashMap::new(),
            },
            events: vec![
                NotifyEvent::Startup,
                NotifyEvent::Shutdown,
                NotifyEvent::PostProcessStart,
                NotifyEvent::Failed,
                NotifyEvent::QueueDone,
            ],
            categories: vec![],
        }];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.notify_startup().await;

        let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester" date="1700000000" subject="Missing [1/1] - &quot;missing.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="1024" number="1">missing_seg@nzbrush.invalid</segment>
    </segments>
  </file>
</nzb>"#;

        let add = engine
            .add_nzb_bytes(
                "missing.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("MissingJob".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = &add.nzo_ids[0];
        engine.run_until_idle().await.unwrap();

        let hist = engine.store.get_history_item(nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert_eq!(hist.fail_message, "Download failed - Not on your server(s)");
        assert!(!hist.fail_message.contains("/tmp/"));
        assert!(!hist.fail_message.contains("/private/"));

        engine.request_shutdown();
        engine.wait_for_active_flush(Duration::from_secs(1)).await;
        engine.notify_shutdown().await;

        let events: Vec<NotifyEvent> = engine
            .notification_records()
            .into_iter()
            .map(|r| r.event)
            .collect();
        assert!(events.contains(&NotifyEvent::Startup));
        assert!(events.contains(&NotifyEvent::PostProcessStart));
        assert!(events.contains(&NotifyEvent::Failed));
        assert!(
            events.contains(&NotifyEvent::QueueDone),
            "QueueDone must fire even when all jobs failed; got {events:?}"
        );
        assert!(events.contains(&NotifyEvent::Shutdown));
    }

    #[tokio::test]
    async fn speedlimit_is_runtime_only_while_bandwidth_max_persists() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let cfg = Config::with_base_dir(tmp.path().join("data"));
        let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();

        engine.set_bandwidth_max(50 * 1024 * 1024);
        engine.set_speed_limit_spec(20 * 1024 * 1024, Some(40));

        // Live runtime state reflects the active 40% cap
        let live = engine.config_snapshot();
        assert_eq!(live.bandwidth_max_bps, 50 * 1024 * 1024);
        assert_eq!(live.speedlimit_percent, Some(40));
        assert_eq!(live.bandwidth_limit_bps, 20 * 1024 * 1024);
        assert_eq!(engine.diagnostics().bandwidth_limit_bps, 20 * 1024 * 1024);

        // Saving another config change (like adding a server) must NOT leak runtime speedlimit to TOML
        engine.upsert_server(ServerConfig {
            name: "s1".into(),
            host: "127.0.0.1".into(),
            port: 1190,
            ..Default::default()
        });

        let reloaded = Config::load_toml(&cfg_path).unwrap();
        assert_eq!(reloaded.bandwidth_max_bps, 50 * 1024 * 1024);
        assert_eq!(reloaded.speedlimit_percent, None);
        assert_eq!(reloaded.bandwidth_limit_bps, 0);
        assert!(reloaded.servers.iter().any(|s| s.name == "s1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn two_step_shutdown_notifications_use_startup_category_and_titles() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let script_dir = tmp.path().join("scripts");
        std::fs::create_dir_all(&script_dir).unwrap();
        let log_path = tmp.path().join("events.log");
        let script_path = script_dir.join("capture.sh");
        std::fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$NZBRUSH_NOTIFICATION_TYPE\" \"$NZBRUSH_NOTIFICATION_TITLE\" \"$NZBRUSH_NOTIFICATION_MSG\" >> \"{}\"\n",
                log_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.script_dir = Some(script_dir);
        // Channel subscribed ONLY to NotifyEvent::Startup must receive both shutdown events!
        cfg.notifications = vec![NotificationChannel {
            name: "nscript".into(),
            enabled: true,
            kind: NotificationChannelKind::Script {
                script_name: "capture.sh".into(),
            },
            events: vec![NotifyEvent::Startup],
            categories: vec![],
        }];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.notify_shutting_down().await;
        engine.request_shutdown();
        engine.wait_for_active_flush(Duration::from_secs(1)).await;
        engine.notify_shutdown().await;

        let lines: Vec<String> = std::fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(
            lines,
            vec![
                "startup|NZBrush: Startup/Shutdown|Shutting down",
                "startup|NZBrush: Startup/Shutdown|NZBrush shutdown finished",
            ]
        );
    }

    #[tokio::test]
    async fn wait_for_active_flush_waits_for_postproc_workers() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(tmp.path().join("data"));
        let engine = NzbEngine::new(cfg).unwrap();

        // Simulate an active post-processing worker running for 80ms
        let eng_bg = Arc::clone(&engine);
        let pp_task = tokio::spawn(async move {
            let _g = ActiveWorkerGuard::enter(
                &eng_bg.active_postproc_workers,
                &eng_bg.flush_done_notify,
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        let t0 = Instant::now();
        engine.request_shutdown();
        engine.wait_for_active_flush(Duration::from_secs(2)).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(50),
            "wait_for_active_flush must wait for active postproc worker; elapsed={elapsed:?}"
        );
        pp_task.await.unwrap();
    }

    #[tokio::test]
    async fn pause_global_stops_new_body_commands_immediately_and_resumes_cleanly() {
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let part_len = 2048usize;
        let num_parts = 6usize;
        let full_data: Vec<u8> = (0..(part_len * num_parts))
            .map(|i| ((i * 37 + 13) & 0xFF) as u8)
            .collect();
        let file_crc = crc32fast::hash(&full_data);

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut seg_xml = String::new();
        for p in 0..num_parts {
            let start = p * part_len;
            let end = start + part_len;
            let mid = format!("pseg{p}@engine.test");
            let yenc = encode_yenc(
                &full_data[start..end],
                "paused.bin",
                128,
                Some((
                    (p + 1) as u32,
                    num_parts as u32,
                    (start + 1) as u64,
                    end as u64,
                    full_data.len() as u64,
                    if p + 1 == num_parts { Some(file_crc) } else { None },
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            seg_xml.push_str(&format!(
                "      <segment bytes=\"{part_len}\" number=\"{}\">{mid}</segment>\n",
                p + 1
            ));
        }

        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let hold_once = Arc::new(AtomicBool::new(true));
        let paused_flag = Arc::new(AtomicBool::new(false));
        let new_during_pause = Arc::new(AtomicUsize::new(0));
        let req_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let arrived = Arc::clone(&arrived);
            let release = Arc::clone(&release);
            let hold_once = Arc::clone(&hold_once);
            let paused_flag = Arc::clone(&paused_flag);
            let new_during_pause = Arc::clone(&new_during_pause);
            let req_counts = Arc::clone(&req_counts);
            let srv_bodies = Arc::clone(&srv_bodies);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let arrived = Arc::clone(&arrived);
                    let release = Arc::clone(&release);
                    let hold_once = Arc::clone(&hold_once);
                    let paused_flag = Arc::clone(&paused_flag);
                    let new_during_pause = Arc::clone(&new_during_pause);
                    let req_counts = Arc::clone(&req_counts);
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let _ = w.write_all(b"200 Ready\r\n").await;
                        let mut br = BufReader::new(r);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let cmd = line.trim();
                            if cmd.starts_with("QUIT") {
                                let _ = w.write_all(b"205 Bye\r\n").await;
                                break;
                            } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                                let mid = mid.trim().to_string();
                                if paused_flag.load(Ordering::SeqCst) {
                                    new_during_pause.fetch_add(1, Ordering::SeqCst);
                                }
                                *req_counts.lock().entry(mid.clone()).or_insert(0) += 1;
                                if mid == "<pseg0@engine.test>"
                                    && hold_once.swap(false, Ordering::SeqCst)
                                {
                                    arrived.notify_waiters();
                                    release.notified().await;
                                }
                                if let Some(body) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if w.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 Missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.articles_per_request = 1;
        cfg.servers = vec![ServerConfig {
            name: "s_pause".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            articles_per_request: Some(1),
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <file poster=\"t\" date=\"1700000000\" subject=\"Pause [1/1] - &quot;paused.bin&quot; yEnc (1/{num_parts})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{seg_xml}    </segments>\n\
               </file>\n\
             </nzb>"
        );
        let add = engine
            .add_nzb_bytes(
                "pause.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("PauseJob".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        let eng_dl = Arc::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });

        tokio::time::timeout(Duration::from_secs(2), arrived.notified())
            .await
            .expect("first BODY command must arrive");

        engine.pause_global(Some("test pause".into())).await;
        paused_flag.store(true, Ordering::SeqCst);

        // Release the held first reply AFTER global pause is active
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();

        assert!(tokio::time::timeout(Duration::from_secs(2), dl_task)
            .await
            .expect("download must pause cleanly")
            .unwrap()
            .unwrap());

        assert_eq!(
            new_during_pause.load(Ordering::SeqCst),
            0,
            "zero new BODY commands may be sent after pause_global()"
        );
        // Resume and finish the remaining segments; pseg0 must NOT be re-requested!
        paused_flag.store(false, Ordering::SeqCst);
        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();

        let counts = req_counts.lock().clone();
        for p in 0..num_parts {
            let mid = format!("<pseg{p}@engine.test>");
            assert_eq!(
                counts.get(&mid).copied().unwrap_or(0),
                1,
                "segment {mid} must be fetched exactly once across pause/resume; counts={counts:?}"
            );
        }
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        srv.abort();
    }

    #[tokio::test]
    async fn multifile_job_streams_concurrently_across_connections_in_one_stream() {
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let num_files = 16usize;
        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();
        for i in 0..num_files {
            let fname = format!("small_{i:02}.bin");
            let data = vec![(i as u8).wrapping_add(1); 1024];
            let mid = format!("mf_{i}@engine.test");
            let yenc = encode_yenc(&data, &fname, 128, None);
            bodies.insert(format!("<{mid}>"), yenc);
            files_xml.push_str(&format!(
                "  <file poster=\"t\" date=\"1700000000\" subject=\"MF [{}/{}] - &quot;{fname}&quot; yEnc (1/1)\">\n\
                 \x20   <groups><group>alt.binaries.test</group></groups>\n\
                 \x20   <segments><segment bytes=\"1024\" number=\"1\">{mid}</segment></segments>\n\
                 \x20 </file>\n",
                i + 1,
                num_files
            ));
        }

        let conns_accepted = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let conns_accepted = Arc::clone(&conns_accepted);
            let srv_bodies = Arc::clone(&srv_bodies);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    conns_accepted.fetch_add(1, Ordering::SeqCst);
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let _ = w.write_all(b"200 Ready\r\n").await;
                        let mut br = BufReader::new(r);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let cmd = line.trim();
                            if cmd.starts_with("QUIT") {
                                let _ = w.write_all(b"205 Bye\r\n").await;
                                break;
                            } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                                let mid = mid.trim().to_string();
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                if let Some(body) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if w.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 Missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.articles_per_request = 2;
        cfg.servers = vec![ServerConfig {
            name: "s_mf".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 4,
            articles_per_request: Some(2),
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );
        let add = engine
            .add_nzb_bytes(
                "mf16.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("MultiFile16".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        let out_dir = PathBuf::from(&hist.path);
        for i in 0..num_files {
            let p = out_dir.join(format!("small_{i:02}.bin"));
            assert_eq!(std::fs::read(&p).unwrap(), vec![(i as u8).wrapping_add(1); 1024]);
        }
        assert!(
            conns_accepted.load(Ordering::SeqCst) >= 2,
            "16 single-segment files must stream concurrently across multiple connections, got {}",
            conns_accepted.load(Ordering::SeqCst)
        );
        srv.abort();
    }

    #[tokio::test]
    async fn in_process_pause_resume_zero_reread_and_tamper_fallback() {
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let part_len = 4096usize;
        let num_parts = 6usize;
        let full_data: Vec<u8> = (0..(part_len * num_parts))
            .map(|i| ((i * 53 + 17) & 0xFF) as u8)
            .collect();
        let file_crc = crc32fast::hash(&full_data);

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut seg_xml = String::new();
        for p in 0..num_parts {
            let start = p * part_len;
            let end = start + part_len;
            let mid = format!("zrseg{p}@engine.test");
            let yenc = encode_yenc(
                &full_data[start..end],
                "zero_reread.bin",
                128,
                Some((
                    (p + 1) as u32,
                    num_parts as u32,
                    (start + 1) as u64,
                    end as u64,
                    full_data.len() as u64,
                    if p + 1 == num_parts {
                        Some(file_crc)
                    } else {
                        None
                    },
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            seg_xml.push_str(&format!(
                "      <segment bytes=\"{part_len}\" number=\"{}\">{mid}</segment>\n",
                p + 1
            ));
        }

        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let hold_mid = Arc::new(Mutex::new(Some("<zrseg1@engine.test>".to_string())));
        let req_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let arrived = Arc::clone(&arrived);
            let release = Arc::clone(&release);
            let hold_mid = Arc::clone(&hold_mid);
            let req_counts = Arc::clone(&req_counts);
            let srv_bodies = Arc::clone(&srv_bodies);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let arrived = Arc::clone(&arrived);
                    let release = Arc::clone(&release);
                    let hold_mid = Arc::clone(&hold_mid);
                    let req_counts = Arc::clone(&req_counts);
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let _ = w.write_all(b"200 Ready\r\n").await;
                        let mut br = BufReader::new(r);
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let cmd = line.trim();
                            if cmd.starts_with("QUIT") {
                                let _ = w.write_all(b"205 Bye\r\n").await;
                                break;
                            } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                                let mid = mid.trim().to_string();
                                *req_counts.lock().entry(mid.clone()).or_insert(0) += 1;
                                let should_hold = {
                                    let mut guard = hold_mid.lock();
                                    if guard.as_deref() == Some(mid.as_str()) {
                                        *guard = None;
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if should_hold {
                                    arrived.notify_waiters();
                                    release.notified().await;
                                }
                                if let Some(body) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(body));
                                    if w.write_all(&resp).await.is_err() {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 Missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.articles_per_request = 1;
        cfg.servers = vec![ServerConfig {
            name: "s_zr".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            articles_per_request: Some(1),
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <file poster=\"t\" date=\"1700000000\" subject=\"ZR [1/1] - &quot;zero_reread.bin&quot; yEnc (1/{num_parts})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{seg_xml}    </segments>\n\
               </file>\n\
             </nzb>"
        );

        // Part A: Clean in-process pause -> resume must do ZERO disk re-reads
        let add1 = engine
            .add_nzb_bytes(
                "zr_clean.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ZeroRereadClean".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo1 = add1.nzo_ids[0].clone();

        let eng_dl = Arc::clone(&engine);
        let dl_task = tokio::spawn(async move { eng_dl.download_next_job().await });
        tokio::time::timeout(Duration::from_secs(2), arrived.notified())
            .await
            .expect("second BODY must arrive");
        engine.pause_global(Some("clean pause".into())).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();
        assert!(dl_task.await.unwrap().unwrap());
        assert_eq!(
            engine.diagnostics().disk_bytes_read,
            0,
            "clean pause must not read disk"
        );

        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();
        assert_eq!(
            engine.diagnostics().disk_bytes_read,
            0,
            "in-process pause->resume + finalize must incur 0 disk re-read bytes"
        );
        let hist1 = engine.store.get_history_item(&nzo1).unwrap().unwrap();
        assert_eq!(hist1.status, "Completed");
        assert_eq!(
            std::fs::read(PathBuf::from(&hist1.path).join("zero_reread.bin")).unwrap(),
            full_data
        );

        // Part B: External tamper on disk while paused must trigger off-thread reconcile_from_disk
        *hold_mid.lock() = Some("<zrseg1@engine.test>".to_string());
        req_counts.lock().clear();
        let add2 = engine
            .add_nzb_bytes(
                "zr_tamper.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ZeroRereadTamper".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo2 = add2.nzo_ids[0].clone();

        let eng_dl2 = Arc::clone(&engine);
        let dl_task2 = tokio::spawn(async move { eng_dl2.download_next_job().await });
        tokio::time::timeout(Duration::from_secs(2), arrived.notified())
            .await
            .expect("second BODY must arrive for tamper test");
        engine.pause_global(Some("tamper pause".into())).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();
        assert!(dl_task2.await.unwrap().unwrap());

        // Corrupt segment 0 on disk and change file size so metadata validation rejects the cache
        let job2 = engine.store.get_job(&nzo2).unwrap().unwrap();
        let partial_path = job2.work_dir.join("zero_reread.bin");
        let mut tampered = std::fs::read(&partial_path).unwrap();
        tampered[0] ^= 0xFF;
        tampered.push(0xAA);
        std::fs::write(&partial_path, &tampered).unwrap();

        engine.resume_global().await;
        engine.run_until_idle().await.unwrap();
        assert!(
            engine.diagnostics().disk_bytes_read > 0,
            "tampered partial file must fall back to reconcile_from_disk"
        );
        assert_eq!(
            req_counts.lock().get("<zrseg0@engine.test>").copied().unwrap_or(0),
            2,
            "corrupted segment 0 must be re-fetched after reconciliation"
        );
        let hist2 = engine.store.get_history_item(&nzo2).unwrap().unwrap();
        assert_eq!(hist2.status, "Completed");
        assert_eq!(
            std::fs::read(PathBuf::from(&hist2.path).join("zero_reread.bin")).unwrap(),
            full_data
        );
        srv.abort();
    }

    #[tokio::test]
    async fn bandwidth_max_enforced_on_startup_restart_and_download() {
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");

        // 1. Fresh NzbEngine::new with bandwidth_max_bps=50 MiB/s and bandwidth_limit_bps=0
        let mut init_cfg = Config::with_base_dir(tmp.path().join("data"));
        init_cfg.bandwidth_max_bps = 50 * 1024 * 1024;
        init_cfg.bandwidth_limit_bps = 0;
        let engine = NzbEngine::with_config_path(init_cfg, cfg_path.clone()).unwrap();
        assert_eq!(
            engine.diagnostics().bandwidth_limit_bps,
            50 * 1024 * 1024,
            "NzbEngine::new must default effective speed limit to 100% of bandwidth_max_bps"
        );

        // 2. Apply temporary 40% cap, persist, and restart -> effective limit must return to 100% of bandwidth_max
        engine.set_speed_limit_spec(20 * 1024 * 1024, Some(40));
        assert_eq!(engine.diagnostics().bandwidth_limit_bps, 20 * 1024 * 1024);
        engine.persist_config().unwrap();
        let reloaded = Config::load_toml(&cfg_path).unwrap();
        assert_eq!(reloaded.bandwidth_max_bps, 50 * 1024 * 1024);
        assert_eq!(reloaded.bandwidth_limit_bps, 0);
        let restarted = NzbEngine::new(reloaded).unwrap();
        assert_eq!(
            restarted.diagnostics().bandwidth_limit_bps,
            50 * 1024 * 1024,
            "restarted engine must enforce 100% of persisted bandwidth_max_bps"
        );

        // 3. Updating bandwidth_max when no percentage override is active immediately updates limiter
        restarted.set_bandwidth_max(10 * 1024 * 1024);
        assert_eq!(restarted.diagnostics().bandwidth_limit_bps, 10 * 1024 * 1024);

        // 4. Actual download throttling at bandwidth_max_bps = 64 KiB/s across 112 KiB payload
        // Initial 1s token bucket allows 64 KiB burst; remaining ~48 KiB+ takes >= ~0.65s.
        let part_len = 16 * 1024usize;
        let num_parts = 7usize;
        let full_data: Vec<u8> = (0..(part_len * num_parts))
            .map(|i| ((i * 19 + 7) & 0xFF) as u8)
            .collect();
        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut seg_xml = String::new();
        for p in 0..num_parts {
            let start = p * part_len;
            let end = start + part_len;
            let mid = format!("bwseg{p}@engine.test");
            let yenc = encode_yenc(
                &full_data[start..end],
                "throttled.bin",
                128,
                Some((
                    (p + 1) as u32,
                    num_parts as u32,
                    (start + 1) as u64,
                    end as u64,
                    full_data.len() as u64,
                    None,
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            seg_xml.push_str(&format!(
                "      <segment bytes=\"{part_len}\" number=\"{}\">{mid}</segment>\n",
                p + 1
            ));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Ready\r\n").await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim().to_string();
                            if let Some(body) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(body));
                                if w.write_all(&resp).await.is_err() {
                                    break;
                                }
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        });

        let mut dl_cfg = Config::with_base_dir(tmp.path().join("data_bw"));
        dl_cfg.bandwidth_max_bps = 64 * 1024;
        dl_cfg.bandwidth_limit_bps = 0;
        dl_cfg.servers = vec![ServerConfig {
            name: "s_bw".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            articles_per_request: Some(2),
            ..Default::default()
        }];
        let dl_engine = NzbEngine::new(dl_cfg).unwrap();
        assert_eq!(dl_engine.diagnostics().bandwidth_limit_bps, 64 * 1024);

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <file poster=\"t\" date=\"1700000000\" subject=\"BW [1/1] - &quot;throttled.bin&quot; yEnc (1/{num_parts})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{seg_xml}    </segments>\n\
               </file>\n\
             </nzb>"
        );
        let add = dl_engine
            .add_nzb_bytes(
                "bw.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ThrottledJob".into()),
                    pp: Some(PostProcessLevel::Download),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let t0 = Instant::now();
        dl_engine.run_until_idle().await.unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(450),
            "bandwidth_max_bps=64KiB/s must actively throttle 112KiB download; elapsed={elapsed:?}"
        );
        let hist = dl_engine
            .store
            .get_history_item(&add.nzo_ids[0])
            .unwrap()
            .unwrap();
        assert_eq!(hist.status, "Completed");
        srv.abort();
    }

    #[tokio::test]
    async fn parallel_streaming_par2_verifies_slices_without_postproc_reread() {
        use nzbrush_core::par2::create_par2_set;
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let slice_size = 4096usize;
        let num_parts = 4usize;
        let data_bytes: Vec<u8> = (0..(slice_size * num_parts))
            .map(|i| ((i * 61 + 23) & 0xFF) as u8)
            .collect();
        let data_path = src_dir.join("payload.bin");
        std::fs::write(&data_path, &data_bytes).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&data_path),
            &src_dir,
            "payload",
            slice_size as u64,
            &[],
        )
        .unwrap();
        let par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        bodies.insert(
            "<par2_idx@engine.test>".into(),
            encode_yenc(&par2_bytes, "payload.par2", 128, None),
        );
        let mut data_seg_xml = String::new();
        for p in 0..num_parts {
            let start = p * slice_size;
            let end = start + slice_size;
            let mid = format!("p2seg{p}@engine.test");
            let yenc = encode_yenc(
                &data_bytes[start..end],
                "payload.bin",
                128,
                Some((
                    (p + 1) as u32,
                    num_parts as u32,
                    (start + 1) as u64,
                    end as u64,
                    data_bytes.len() as u64,
                    None,
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            data_seg_xml.push_str(&format!(
                "      <segment bytes=\"{slice_size}\" number=\"{}\">{mid}</segment>\n",
                p + 1
            ));
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let _ = w.write_all(b"200 Ready\r\n").await;
                    let mut br = BufReader::new(r);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("QUIT") {
                            let _ = w.write_all(b"205 Bye\r\n").await;
                            break;
                        } else if let Some(mid) = cmd.strip_prefix("BODY ") {
                            let mid = mid.trim().to_string();
                            if let Some(body) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(body));
                                if w.write_all(&resp).await.is_err() {
                                    break;
                                }
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        });

        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.par2_streaming_verify = true;
        cfg.servers = vec![ServerConfig {
            name: "s_par2".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            ..Default::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
               <file poster=\"t\" date=\"1700000000\" subject=\"Set [1/2] - &quot;payload.par2&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">par2_idx@engine.test</segment></segments>\n\
               </file>\n\
               <file poster=\"t\" date=\"1700000000\" subject=\"Set [2/2] - &quot;payload.bin&quot; yEnc (1/{num_parts})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{data_seg_xml}    </segments>\n\
               </file>\n\
             </nzb>",
            par2_bytes.len()
        );
        let add = engine
            .add_nzb_bytes(
                "par2_stream.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("Par2StreamJob".into()),
                    pp: Some(PostProcessLevel::Repair),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        // Run download phase alone first so we can inspect streaming_par2 before postproc consumes it
        assert!(engine.download_next_job().await.unwrap());
        let verified_slices = engine
            .pending_postproc
            .lock()
            .get(&nzo_id)
            .map(|p| p.streaming_par2.streaming_verified_slices)
            .unwrap_or(0);
        assert_eq!(
            verified_slices, num_parts,
            "parallel worker threads must verify all {num_parts} PAR2 slices during download"
        );

        assert!(engine.postproc_next_job().await.unwrap());
        let hist = engine.store.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(hist.status, "Completed");
        assert!(
            hist.stage_log
                .iter()
                .any(|s| s.actions.iter().any(|a| a.contains("reread=0B"))),
            "postproc should reuse streaming PAR2 verification results with reread=0B; stages={:?}",
            hist.stage_log
        );
        srv.abort();
    }

    #[tokio::test]
    async fn idle_background_loops_wake_immediately_on_job_add() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(tmp.path().join("data"));
        let engine = NzbEngine::new(cfg).unwrap();
        let loops = engine.spawn_background_loops();

        // Let loops settle into their 1s idle wait
        tokio::time::sleep(Duration::from_millis(80)).await;

        let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="t" date="1700000000" subject="Wake [1/1] - &quot;wake.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="1024" number="1">wake_missing@engine.test</segment>
    </segments>
  </file>
</nzb>"#;

        let t0 = Instant::now();
        let add = engine
            .add_nzb_bytes(
                "wake.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("WakeJob".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = &add.nzo_ids[0];

        // With 1s idle fallback, immediate event-driven wakeup must process this job in well under 500ms
        let mut done = false;
        for _ in 0..50 {
            if engine.store.get_history_item(nzo_id).unwrap().is_some() {
                done = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let elapsed = t0.elapsed();
        engine.request_shutdown();
        loops.abort_all();
        assert!(done, "background loop must process newly added job");
        assert!(
            elapsed < Duration::from_millis(400),
            "event-driven wakeup must not wait for 1s idle timer; elapsed={elapsed:?}"
        );
    }

    #[tokio::test]
    async fn enqueue_add_url_async_returns_immediately_on_silent_server_with_fetching_placeholder() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept TCP connections and hold them silent without sending bytes.
        let srv = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                held.push(sock);
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        let engine = NzbEngine::new(cfg).unwrap();

        let url = format!("http://127.0.0.1:{port}/slow.nzb?apikey=SilentSecret999");
        let t0 = Instant::now();
        let nzo_id = engine
            .enqueue_add_url_async(url, AddJobOptions::default())
            .unwrap();
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_millis(100),
            "enqueue_add_url_async must return immediately; elapsed={elapsed:?}"
        );

        let job = engine
            .store
            .get_job(&nzo_id)
            .unwrap()
            .expect("placeholder job must exist in store");
        assert_eq!(job.status, JobStatus::Fetching);
        assert!(
            !job.name.contains("SilentSecret999"),
            "placeholder display name must redact API key: {}",
            job.name
        );
        assert!(
            !job.source.origin.contains("SilentSecret999"),
            "placeholder source origin must redact API key: {}",
            job.source.origin
        );
        assert!(
            engine
                .store
                .list_active_jobs()
                .unwrap()
                .iter()
                .any(|j| j.nzo_id == nzo_id && j.status == JobStatus::Fetching),
            "Fetching placeholder must be visible in active queue"
        );
        assert!(
            !engine.download_next_job().await.unwrap(),
            "download scheduler must never attempt to download a Fetching placeholder"
        );

        // User deleting a Fetching placeholder removes it cleanly without failing later.
        assert!(engine.delete_job(&nzo_id, true).unwrap());
        assert!(engine.store.get_job(&nzo_id).unwrap().is_none());

        engine.request_shutdown();
        srv.abort();
    }

    #[tokio::test]
    async fn enqueue_add_url_async_404_and_malformed_nzb_record_redacted_failed_history() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req.starts_with("GET /missing.nzb") {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found".to_string()
                    } else {
                        let body = "<html>not a valid nzb</html>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        let engine = NzbEngine::new(cfg).unwrap();

        // 1. HTTP 404 URL with secret query parameter
        let nzo_404 = engine
            .enqueue_add_url_async(
                format!("http://127.0.0.1:{port}/missing.nzb?apikey=SecretKey404"),
                AddJobOptions::default(),
            )
            .unwrap();

        let mut hist_404 = None;
        for _ in 0..100 {
            if let Some(h) = engine.store.get_history_item(&nzo_404).unwrap() {
                hist_404 = Some(h);
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let hist_404 = hist_404.expect("404 URL fetch must record Failed history entry");
        assert_eq!(hist_404.nzo_id, nzo_404);
        assert_eq!(hist_404.status, "Failed");
        assert!(
            hist_404.fail_message.starts_with("URL Fetching failed;"),
            "unexpected 404 fail_message: {}",
            hist_404.fail_message
        );
        assert!(
            !hist_404.fail_message.contains("SecretKey404"),
            "API key must be redacted in fail_message: {}",
            hist_404.fail_message
        );
        assert!(
            hist_404.fail_message.contains("apikey=**********"),
            "API key should be masked in fail_message: {}",
            hist_404.fail_message
        );
        assert!(
            engine.store.get_job(&nzo_404).unwrap().is_none(),
            "failed URL placeholder must be removed from jobs table"
        );
        assert!(!hist_404.stage_log.is_empty());

        // 2. HTTP 200 with malformed / empty NZB payload
        let nzo_bad = engine
            .enqueue_add_url_async(
                format!("http://127.0.0.1:{port}/broken.nzb?apikey=SecretKeyBad"),
                AddJobOptions::default(),
            )
            .unwrap();

        let mut hist_bad = None;
        for _ in 0..100 {
            if let Some(h) = engine.store.get_history_item(&nzo_bad).unwrap() {
                hist_bad = Some(h);
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let hist_bad = hist_bad.expect("malformed NZB fetch must record Failed history entry");
        assert_eq!(hist_bad.nzo_id, nzo_bad);
        assert_eq!(hist_bad.status, "Failed");
        assert!(
            hist_bad
                .fail_message
                .starts_with("URL Fetching failed; Empty NZB file broken.nzb"),
            "unexpected malformed NZB fail_message: {}",
            hist_bad.fail_message
        );
        assert!(
            !hist_bad.fail_message.contains("SecretKeyBad"),
            "API key must not leak in malformed NZB fail_message: {}",
            hist_bad.fail_message
        );
        assert!(
            engine.store.get_job(&nzo_bad).unwrap().is_none(),
            "malformed NZB placeholder must be removed from jobs table"
        );
        let warnings = engine.store.list_warnings().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.text.contains("URL Fetching failed;") && !w.text.contains("SecretKey")),
            "URL fetch failures must record redacted warnings: {warnings:?}"
        );

        engine.request_shutdown();
        srv.abort();
    }

    #[tokio::test]
    async fn enqueue_add_url_async_valid_nzb_replaces_placeholder_under_same_nzo_id() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let valid_nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.com" date="1700000000" subject="Release [1/1] - &quot;movie.mkv&quot; yEnc (1/2)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="512" number="1">seg1@asyncurl.test</segment>
      <segment bytes="512" number="2">seg2@asyncurl.test</segment>
    </segments>
  </file>
</nzb>"#;
        let body_bytes = valid_nzb.as_bytes().to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = body_bytes.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\n\
                         Content-Type: application/x-nzb\r\n\
                         Content-Disposition: attachment; filename=\"release.nzb\"\r\n\
                         X-DNZB-Name: AsyncFetchedMovie\r\n\
                         X-DNZB-Category: movies\r\n\
                         X-DNZB-Password: HeaderPass123\r\n\
                         Content-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
        cfg.nzb_backup_dir = Some(tmp.path().join("backup"));
        cfg.categories.push(CategoryConfig {
            name: "movies".into(),
            ..Default::default()
        });
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .enqueue_add_url_async(
                format!("http://127.0.0.1:{port}/getnzb?id=42&apikey=ValidUrlSecret"),
                AddJobOptions::default(),
            )
            .unwrap();

        let mut populated = None;
        for _ in 0..100 {
            if let Some(j) = engine.store.get_job(&nzo_id).unwrap() {
                if j.status == JobStatus::Queued {
                    populated = Some(j);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let populated = populated.expect("valid URL fetch must replace placeholder with Queued job");
        assert_eq!(populated.nzo_id, nzo_id);
        assert_eq!(populated.status, JobStatus::Queued);
        assert_eq!(populated.name, "AsyncFetchedMovie");
        assert_eq!(populated.category, "movies");
        assert_eq!(populated.password.as_deref(), Some("HeaderPass123"));
        assert_eq!(populated.bytes_total, 1024);
        assert!(!populated.source.origin.contains("ValidUrlSecret"));

        let files = engine.store.get_job_files(&nzo_id).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].filename, "movie.mkv");
        let segs = engine.store.get_file_segments(&nzo_id, 0).unwrap();
        assert_eq!(segs.len(), 2);
        assert!(
            tmp.path().join("backup").join(format!("{nzo_id}.nzb")).is_file(),
            "NZB backup file must be written under the placeholder's nzo_id"
        );

        engine.request_shutdown();
        srv.abort();
    }

    #[tokio::test]
    async fn test_recover_pending_fetches_resumes_and_cleans_legacy_placeholders() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let nzb_body = br#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="a@b.c" date="1700000000" subject="recovered.bin (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="512" number="1">rec-seg1@test</segment>
    </segments>
  </file>
</nzb>"#
            .to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_secret = Arc::new(AtomicBool::new(false));
        let seen_secret_srv = Arc::clone(&seen_secret);
        let body_clone = nzb_body.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = body_clone.clone();
                let flag = Arc::clone(&seen_secret_srv);
                tokio::spawn(async move {
                    let mut req = [0u8; 4096];
                    let n = sock.read(&mut req).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req[..n]);
                    if req_str.contains("apikey=RestartSecret99") {
                        flag.store(true, Ordering::SeqCst);
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\n\
                         Content-Type: application/x-nzb\r\n\
                         Content-Disposition: attachment; filename=\"recovered.nzb\"\r\n\
                         Content-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(data_dir.clone());
            cfg.proxy.no_proxy = vec!["127.0.0.1".into()];
            cfg
        };

        // Pre-populate SQLite with:
        // 1) A Fetching placeholder WITH pending_fetches raw URL (simulating restart/SIGKILL mid-fetch)
        // 2) A legacy Fetching placeholder WITHOUT pending_fetches row
        let raw_url = format!("http://127.0.0.1:{port}/dl?id=7&apikey=RestartSecret99");
        let safe_url = redact_url_secrets(&raw_url);
        let nzo_recoverable = "NZBrush_nzo_recover_test_1".to_string();
        let nzo_legacy = "NZBrush_nzo_legacy_test_2".to_string();
        {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let make_ph = |id: &str, name: &str, paused: bool| JobRecord {
                nzo_id: id.into(),
                name: name.into(),
                source: JobSource {
                    kind: "url".into(),
                    origin: safe_url.clone(),
                    original_filename: None,
                },
                category: "*".into(),
                priority: Priority::High,
                pp_level: PostProcessLevel::default(),
                script: String::new(),
                password: None,
                status: JobStatus::Fetching,
                paused,
                fail_message: String::new(),
                recovered_incomplete: false,
                recovered_files: 0,
                recovered_segments: 0,
                warnings: Vec::new(),
                content_hash: String::new(),
                failure_url: None,
                work_dir: data_dir.join("incomplete").join(id),
                final_dir: None,
                queue_order: 1,
                created_at: Timestamp::now().as_second(),
                completed_at: None,
                bytes_total: 0,
                bytes_downloaded: 0,
                post_date: None,
                retry_count: 0,
                pre_check_done: false,
                duplicate_of: None,
                published: false,
                stage_log: Vec::new(),
            };
            let ph1 = make_ph(&nzo_recoverable, "CustomRestartJob", true);
            let opts_json = serde_json::to_string(&AddJobOptions {
                name: Some("CustomRestartJob".into()),
                priority: Some(Priority::High),
                ..Default::default()
            })
            .unwrap();
            eng1.store
                .insert_placeholder_job_with_fetch(&ph1, &raw_url, &opts_json)
                .unwrap();

            let ph2 = make_ph(&nzo_legacy, "LegacyStuckFetch", false);
            eng1.store.insert_placeholder_job(&ph2).unwrap();
        }

        // Restart fresh engine and run startup recovery
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        eng2.recover_pending_fetches();

        // Wait for recoverable job to become Paused (preserving paused=true) and legacy job to enter Failed history
        let mut recovered_job = None;
        let mut legacy_failed = false;
        for _ in 0..100 {
            if recovered_job.is_none() {
                if let Some(j) = eng2.store.get_job(&nzo_recoverable).unwrap() {
                    if j.status != JobStatus::Fetching {
                        recovered_job = Some(j);
                    }
                }
            }
            if !legacy_failed {
                let hist = eng2.store.list_history(false, true, None, None).unwrap();
                if hist.iter().any(|h| h.nzo_id == nzo_legacy && h.status == "Failed") {
                    legacy_failed = true;
                }
            }
            if recovered_job.is_some() && legacy_failed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let job = recovered_job.expect("Fetching placeholder with stored URL must resume on restart");
        assert!(seen_secret.load(Ordering::SeqCst), "indexer must receive unredacted raw URL");
        assert_eq!(job.name, "CustomRestartJob");
        assert_eq!(job.priority, Priority::High);
        assert_eq!(job.status, JobStatus::Paused);
        assert!(job.paused);
        assert!(!job.source.origin.contains("RestartSecret99"));
        assert!(
            eng2.store.list_fetching_jobs_with_urls().unwrap().is_empty(),
            "no Fetching jobs or pending_fetches may remain after recovery"
        );
        assert!(legacy_failed, "legacy Fetching job without raw URL must transition to Failed history");

        eng2.request_shutdown();
        srv.abort();
    }

    #[test]
    fn test_engine_startup_cleans_stale_upload_tmp() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(dir.path());
        cfg.ensure_dirs().unwrap();
        let stale_dir = cfg.admin_dir.join("upload_tmp");
        std::fs::create_dir_all(&stale_dir).unwrap();
        let stale_file = stale_dir.join("stale_upload.nzb.tmp");
        std::fs::write(&stale_file, b"leftover").unwrap();
        assert!(stale_file.exists());

        let _eng = NzbEngine::new(cfg).unwrap();
        assert!(!stale_dir.exists(), "stale admin_dir/upload_tmp should be removed on startup");
    }

    #[tokio::test]
    async fn par2_restart_graceful_zero_reread_and_crash_single_pass_reconcile() {
        use nzbrush_core::par2::create_par2_set;
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // Helper that builds an unaligned PAR2 job (data 36 KiB, 6 segments x 6 KiB, slice 10 KiB)
        // and runs either:
        // - `graceful = true`: clean shutdown at segment 3 -> restart -> 0 data disk reads & reread=0B
        // - `graceful = false, tamper_seg2 = false`: simulated crash -> 1-pass reconcile & reread=0B
        // - `graceful = false, tamper_seg2 = true`: crash with tampered seg2 (matching yEnc CRC) ->
        //   detects bad slice, fetches recovery volume on demand, repairs to exact original bytes
        async fn run_case(graceful: bool, tamper_seg2: bool) {
            let tmp = tempfile::tempdir().unwrap();
            let src_dir = tmp.path().join("src");
            std::fs::create_dir_all(&src_dir).unwrap();

            let seg_len = 6144usize;
            let num_segs = 6usize;
            let full_data: Vec<u8> = (0..(seg_len * num_segs))
                .map(|i| ((i * 73 + 29) & 0xFF) as u8)
                .collect();
            let orig_path = src_dir.join("unaligned.bin");
            std::fs::write(&orig_path, &full_data).unwrap();

            // Unaligned slice size (10 KiB vs 6 KiB segments -> every slice spans multiple segments)
            let par2_paths = create_par2_set(
                std::slice::from_ref(&orig_path),
                &src_dir,
                "unaligned",
                10_240,
                &[(0, 2)],
            )
            .unwrap();

            let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
            let mut nzb_files_xml = String::new();

            // Include .par2 index and recovery volume in NZB
            for (idx, p) in par2_paths.iter().enumerate() {
                let pdata = std::fs::read(p).unwrap();
                let pname = p.file_name().unwrap().to_str().unwrap();
                let mid = format!("par2_{idx}@u5.test");
                let yenc = encode_yenc(
                    &pdata,
                    pname,
                    128,
                    Some((
                        1,
                        1,
                        1,
                        pdata.len() as u64,
                        pdata.len() as u64,
                        Some(crc32fast::hash(&pdata)),
                    )),
                );
                bodies.insert(format!("<{mid}>"), yenc);
                nzb_files_xml.push_str(&format!(
                    "  <file poster=\"t@u5.test\" date=\"1700000000\" subject=\"u5 - &quot;{pname}&quot; yEnc (1/1)\">\n\
                     <groups><group>alt.binaries.test</group></groups>\n\
                     <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                     </file>\n",
                    pdata.len()
                ));
            }

            // Build 6 segments for unaligned.bin (optionally tampering segment 2 with matching yEnc CRC)
            let mut wire_data = full_data.clone();
            if tamper_seg2 {
                for b in &mut wire_data[seg_len..seg_len + 64] {
                    *b ^= 0x5A;
                }
            }
            let wire_crc = crc32fast::hash(&wire_data);
            let mut data_seg_xml = String::new();
            for s in 0..num_segs {
                let start = s * seg_len;
                let end = start + seg_len;
                let mid = format!("dataseg{s}@u5.test");
                let yenc = encode_yenc(
                    &wire_data[start..end],
                    "unaligned.bin",
                    128,
                    Some((
                        (s + 1) as u32,
                        num_segs as u32,
                        (start + 1) as u64,
                        end as u64,
                        wire_data.len() as u64,
                        if s + 1 == num_segs {
                            Some(wire_crc)
                        } else {
                            None
                        },
                    )),
                );
                bodies.insert(format!("<{mid}>"), yenc);
                data_seg_xml.push_str(&format!(
                    "      <segment bytes=\"{seg_len}\" number=\"{}\">{mid}</segment>\n",
                    s + 1
                ));
            }
            nzb_files_xml.push_str(&format!(
                "  <file poster=\"t@u5.test\" date=\"1700000000\" subject=\"u5 - &quot;unaligned.bin&quot; yEnc (1/{num_segs})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{data_seg_xml}    </segments>\n  </file>\n"
            ));
            let nzb_xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_files_xml}</nzb>"
            );

            let arrived = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let hold_mid = Arc::new(Mutex::new(Some("<dataseg3@u5.test>".to_string())));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv_bodies = Arc::new(bodies);
            let srv = tokio::spawn({
                let arrived = Arc::clone(&arrived);
                let release = Arc::clone(&release);
                let hold_mid = Arc::clone(&hold_mid);
                let srv_bodies = Arc::clone(&srv_bodies);
                async move {
                    loop {
                        let Ok((socket, _)) = listener.accept().await else {
                            break;
                        };
                        let arrived = Arc::clone(&arrived);
                        let release = Arc::clone(&release);
                        let hold_mid = Arc::clone(&hold_mid);
                        let srv_bodies = Arc::clone(&srv_bodies);
                        tokio::spawn(async move {
                            let (r, mut w) = socket.into_split();
                            let mut br = BufReader::new(r);
                            let _ = w.write_all(b"200 ready\r\n").await;
                            let mut line = String::new();
                            loop {
                                line.clear();
                                let Ok(n) = br.read_line(&mut line).await else {
                                    break;
                                };
                                if n == 0 {
                                    break;
                                }
                                let trimmed = line.trim();
                                let upper = trimmed.to_ascii_uppercase();
                                if upper == "QUIT" {
                                    let _ = w.write_all(b"205 bye\r\n").await;
                                    break;
                                } else if upper.starts_with("GROUP ") {
                                    let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                                } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                    let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                    let should_hold = hold_mid.lock().as_deref() == Some(mid.as_str());
                                    if should_hold {
                                        arrived.notify_one();
                                        release.notified().await;
                                    }
                                    if let Some(raw) = srv_bodies.get(&mid) {
                                        let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                        resp.extend_from_slice(&dot_stuff_body(raw));
                                        let _ = w.write_all(&resp).await;
                                        let _ = w.flush().await;
                                    } else {
                                        let _ = w.write_all(b"430 no such article\r\n").await;
                                        let _ = w.flush().await;
                                    }
                                } else {
                                    let _ = w.write_all(b"500 unknown\r\n").await;
                                }
                            }
                        });
                    }
                }
            });

            let data_dir = tmp.path().join("data");
            let make_cfg = || {
                let mut cfg = Config::with_base_dir(&data_dir);
                cfg.articles_per_request = 1;
                cfg.max_inflight_articles = 1;
                cfg.direct_write = true;
                cfg.par2_streaming_verify = true;
                cfg.par2_full_md5_verify = false;
                cfg.servers = vec![ServerConfig {
                    name: "sim".into(),
                    display_name: "sim".into(),
                    host: "127.0.0.1".into(),
                    port,
                    connections: 1,
                    priority: 0,
                    enabled: true,
                    timeout_secs: 10,
                    ..Default::default()
                }];
                cfg
            };

            // Phase 1: start engine 1, download segments 0..=2, hold at segment 3, then shut down.
            let nzo_id = {
                let eng1 = NzbEngine::new(make_cfg()).unwrap();
                let add = eng1
                    .add_nzb_bytes("u5.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
                    .await
                    .unwrap();
                let nzo_id = add.nzo_ids[0].clone();
                let dl_task = tokio::spawn({
                    let eng1 = Arc::clone(&eng1);
                    async move {
                        let _ = eng1.process_next_job().await;
                    }
                });

                tokio::time::timeout(Duration::from_secs(5), arrived.notified())
                    .await
                    .expect("engine 1 must reach segment 3");

                eng1.request_shutdown();
                *hold_mid.lock() = None;
                release.notify_waiters();
                dl_task.await.unwrap();
                if !graceful {
                    // Simulate SIGKILL by removing clean-shutdown checkpoint records while leaving
                    // the persisted partial file and SQLite verified segment rows intact.
                    eng1.store.clear_clean_restart_state(&nzo_id).unwrap();
                }
                nzo_id
            };

            // Phase 2: fresh engine restarts on the same state directory and finishes the job.
            let eng2 = NzbEngine::new(make_cfg()).unwrap();
            let processed = eng2.run_until_idle().await.unwrap();
            assert!(processed > 0, "restarted engine must complete the queued job");

            let hist = eng2.store.list_history(false, false, None, None).unwrap();
            let rec = hist
                .iter()
                .find(|h| h.nzo_id == nzo_id)
                .expect("job must enter history");
            assert_eq!(rec.status, "Completed");

            let delivered = std::fs::read(&rec.storage).unwrap();
            assert_eq!(delivered, full_data, "delivered file must match original bytes");

            let par2_actions: Vec<&str> = rec
                .stage_log
                .iter()
                .flat_map(|s| s.actions.iter().map(String::as_str))
                .collect();
            assert!(
                par2_actions.iter().any(|a| a.contains("reread=0B")),
                "PAR2 verification after restart must have reread=0B; stage_log={par2_actions:?}"
            );

            let bytes_read = eng2
                .limiter
                .metrics
                .total_bytes_read
                .load(Ordering::Relaxed);
            if graceful {
                assert_eq!(
                    bytes_read, 0,
                    "graceful restart must perform zero FileAssembler/reconcile disk reads"
                );
            } else if !tamper_seg2 {
                // Single reconcile pass over segments 0..=3 (at most 4 * seg_len), zero second pass.
                assert!(
                    bytes_read > 0 && bytes_read <= (4 * seg_len) as u64,
                    "crash restart should read persisted segments once during reconcile; got {bytes_read}"
                );
            } else {
                assert!(
                    par2_actions.iter().any(|a| a.contains("Repaired")),
                    "tampered segment after crash restart must trigger PAR2 repair; stage_log={par2_actions:?}"
                );
            }

            eng2.request_shutdown();
            srv.abort();
        }

        run_case(true, false).await;
        run_case(false, false).await;
        run_case(false, true).await;
    }

    #[tokio::test]
    async fn pending_postproc_graceful_shutdown_zero_reread_and_tamper_detection() {
        use nzbrush_core::par2::create_par2_set;
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        async fn run_pp_case(tamper_while_stopped: bool) {
            let tmp = tempfile::tempdir().unwrap();
            let src_dir = tmp.path().join("src");
            std::fs::create_dir_all(&src_dir).unwrap();

            let seg_len = 6144usize;
            let num_segs = 6usize;
            let full_data: Vec<u8> = (0..(seg_len * num_segs))
                .map(|i| ((i * 41 + 19) & 0xFF) as u8)
                .collect();
            let orig_path = src_dir.join("ppwait.bin");
            std::fs::write(&orig_path, &full_data).unwrap();

            let par2_paths = create_par2_set(
                std::slice::from_ref(&orig_path),
                &src_dir,
                "ppwait",
                10_240,
                &[(0, 2)],
            )
            .unwrap();

            let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
            let mut nzb_files_xml = String::new();
            for (idx, p) in par2_paths.iter().enumerate() {
                let pdata = std::fs::read(p).unwrap();
                let pname = p.file_name().unwrap().to_str().unwrap();
                let mid = format!("pp_par2_{idx}@u6.test");
                let yenc = encode_yenc(
                    &pdata,
                    pname,
                    128,
                    Some((
                        1,
                        1,
                        1,
                        pdata.len() as u64,
                        pdata.len() as u64,
                        Some(crc32fast::hash(&pdata)),
                    )),
                );
                bodies.insert(format!("<{mid}>"), yenc);
                nzb_files_xml.push_str(&format!(
                    "  <file poster=\"t@u6.test\" date=\"1700000000\" subject=\"u6 - &quot;{pname}&quot; yEnc (1/1)\">\n\
                     <groups><group>alt.binaries.test</group></groups>\n\
                     <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                     </file>\n",
                    pdata.len()
                ));
            }
            let file_crc = crc32fast::hash(&full_data);
            let mut data_seg_xml = String::new();
            for s in 0..num_segs {
                let start = s * seg_len;
                let end = start + seg_len;
                let mid = format!("pp_data_{s}@u6.test");
                let yenc = encode_yenc(
                    &full_data[start..end],
                    "ppwait.bin",
                    128,
                    Some((
                        (s + 1) as u32,
                        num_segs as u32,
                        (start + 1) as u64,
                        end as u64,
                        full_data.len() as u64,
                        if s + 1 == num_segs {
                            Some(file_crc)
                        } else {
                            None
                        },
                    )),
                );
                bodies.insert(format!("<{mid}>"), yenc);
                data_seg_xml.push_str(&format!(
                    "      <segment bytes=\"{seg_len}\" number=\"{}\">{mid}</segment>\n",
                    s + 1
                ));
            }
            nzb_files_xml.push_str(&format!(
                "  <file poster=\"t@u6.test\" date=\"1700000000\" subject=\"u6 - &quot;ppwait.bin&quot; yEnc (1/{num_segs})\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments>\n{data_seg_xml}    </segments>\n  </file>\n"
            ));
            let nzb_xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_files_xml}</nzb>"
            );

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv_bodies = Arc::new(bodies);
            let srv = tokio::spawn({
                let srv_bodies = Arc::clone(&srv_bodies);
                async move {
                    loop {
                        let Ok((socket, _)) = listener.accept().await else {
                            break;
                        };
                        let srv_bodies = Arc::clone(&srv_bodies);
                        tokio::spawn(async move {
                            let (r, mut w) = socket.into_split();
                            let mut br = BufReader::new(r);
                            let _ = w.write_all(b"200 ready\r\n").await;
                            let mut line = String::new();
                            loop {
                                line.clear();
                                let Ok(n) = br.read_line(&mut line).await else {
                                    break;
                                };
                                if n == 0 {
                                    break;
                                }
                                let trimmed = line.trim();
                                let upper = trimmed.to_ascii_uppercase();
                                if upper == "QUIT" {
                                    let _ = w.write_all(b"205 bye\r\n").await;
                                    break;
                                } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                    let mid = trimmed.split_whitespace().nth(1).unwrap_or("");
                                    if let Some(raw) = srv_bodies.get(mid) {
                                        let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                        resp.extend_from_slice(&dot_stuff_body(raw));
                                        let _ = w.write_all(&resp).await;
                                        let _ = w.flush().await;
                                    } else {
                                        let _ = w.write_all(b"430 missing\r\n").await;
                                        let _ = w.flush().await;
                                    }
                                }
                            }
                        });
                    }
                }
            });

            let data_dir = tmp.path().join("data");
            let make_cfg = || {
                let mut cfg = Config::with_base_dir(&data_dir);
                cfg.direct_write = true;
                cfg.par2_streaming_verify = true;
                cfg.par2_full_md5_verify = false;
                cfg.servers = vec![ServerConfig {
                    name: "sim".into(),
                    display_name: "sim".into(),
                    host: "127.0.0.1".into(),
                    port,
                    connections: 2,
                    priority: 0,
                    enabled: true,
                    timeout_secs: 10,
                    ..Default::default()
                }];
                cfg
            };

            // Phase 1: pause post-processing, download entire job into `pending_postproc`, then shut down cleanly.
            let (nzo_id, work_dir) = {
                let eng1 = NzbEngine::new(make_cfg()).unwrap();
                eng1.pause_pp();
                let add = eng1
                    .add_nzb_bytes("u6.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
                    .await
                    .unwrap();
                let nzo_id = add.nzo_ids[0].clone();
                assert!(eng1.download_next_job().await.unwrap());
                let job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
                assert_eq!(job.status, JobStatus::Verifying);
                let work_dir = job.work_dir.clone();

                eng1.request_shutdown();
                eng1.wait_for_active_flush(Duration::from_secs(2)).await;
                (nzo_id, work_dir)
            };

            if tamper_while_stopped {
                // Corrupt bytes in the completed file while stopped; restart must detect mismatch and repair.
                let target = work_dir.join("ppwait.bin");
                let mut bytes = std::fs::read(&target).unwrap();
                for b in &mut bytes[1200..1232] {
                    *b ^= 0xFF;
                }
                std::fs::write(&target, &bytes).unwrap();
            }

            // Phase 2: restart fresh engine, reset Verifying -> Queued like daemon startup, and finish.
            let eng2 = NzbEngine::new(make_cfg()).unwrap();
            eng2.queue_repair().unwrap();
            assert!(eng2.run_until_idle().await.unwrap() > 0);

            let hist = eng2.store.list_history(false, false, None, None).unwrap();
            let rec = hist
                .iter()
                .find(|h| h.nzo_id == nzo_id)
                .expect("job must enter history");
            assert_eq!(rec.status, "Completed");
            assert_eq!(std::fs::read(&rec.storage).unwrap(), full_data);

            let par2_actions: Vec<&str> = rec
                .stage_log
                .iter()
                .flat_map(|s| s.actions.iter().map(String::as_str))
                .collect();
            if !tamper_while_stopped {
                assert!(
                    par2_actions.iter().any(|a| a.contains("reread=0B")),
                    "clean pending_postproc restart must verify with reread=0B; stage_log={par2_actions:?}"
                );
            } else {
                assert!(
                    par2_actions.iter().any(|a| a.contains("Repaired")),
                    "tampered file while stopped must trigger PAR2 repair; stage_log={par2_actions:?}"
                );
            }

            eng2.request_shutdown();
            srv.abort();
        }

        run_pp_case(false).await;
        run_pp_case(true).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_during_postproc_script_does_not_redownload_or_duplicate_publish() {
        use nzbrush_core::par2::create_par2_set;
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let scripts_dir = tmp.path().join("scripts");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&scripts_dir).unwrap();

        let marker = tmp.path().join("busy.marker");
        let script_path = scripts_dir.join("busy.sh");
        std::fs::write(
            &script_path,
            format!("#!/bin/sh\ntouch '{}'\nsleep 15\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let full_data: Vec<u8> = (0..24_576).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        let orig_path = src_dir.join("ppbusy.bin");
        std::fs::write(&orig_path, &full_data).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&orig_path),
            &src_dir,
            "ppbusy",
            8192,
            &[(0, 1)],
        )
        .unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut nzb_files_xml = String::new();
        for (idx, p) in par2_paths.iter().enumerate() {
            let pdata = std::fs::read(p).unwrap();
            let pname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("ppb_par2_{idx}@u7.test");
            let yenc = encode_yenc(
                &pdata,
                pname,
                128,
                Some((
                    1,
                    1,
                    1,
                    pdata.len() as u64,
                    pdata.len() as u64,
                    Some(crc32fast::hash(&pdata)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            nzb_files_xml.push_str(&format!(
                "  <file poster=\"t@u7.test\" date=\"1700000000\" subject=\"u7 - &quot;{pname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                pdata.len()
            ));
        }
        let mid_data = "ppb_data_0@u7.test";
        let yenc_data = encode_yenc(
            &full_data,
            "ppbusy.bin",
            128,
            Some((
                1,
                1,
                1,
                full_data.len() as u64,
                full_data.len() as u64,
                Some(crc32fast::hash(&full_data)),
            )),
        );
        bodies.insert(format!("<{mid_data}>"), yenc_data);
        nzb_files_xml.push_str(&format!(
            "  <file poster=\"t@u7.test\" date=\"1700000000\" subject=\"u7 - &quot;ppbusy.bin&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid_data}</segment></segments>\n\
             </file>\n",
            full_data.len()
        ));
        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_files_xml}</nzb>"
        );

        let body_requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            let body_requests = Arc::clone(&body_requests);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    let body_requests = Arc::clone(&body_requests);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                body_requests.fetch_add(1, Ordering::SeqCst);
                                let mid = trimmed.split_whitespace().nth(1).unwrap_or("");
                                if let Some(raw) = srv_bodies.get(mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&data_dir);
            cfg.script_dir = Some(scripts_dir.clone());
            cfg.direct_write = true;
            cfg.par2_streaming_verify = true;
            cfg.servers = vec![ServerConfig {
                name: "sim".into(),
                display_name: "sim".into(),
                host: "127.0.0.1".into(),
                port,
                connections: 2,
                priority: 0,
                enabled: true,
                timeout_secs: 10,
                ..Default::default()
            }];
            cfg
        };

        // Phase 1: run job with slow script; interrupt & abort worker while script is running.
        let nzo_id = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes(
                    "ppbusy_job.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        script: Some("busy.sh".into()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            let worker = tokio::spawn({
                let eng1 = Arc::clone(&eng1);
                async move {
                    let _ = eng1.process_next_job().await;
                }
            });

            // Wait until post-processing script has started (file already published + DB persisted).
            let deadline = Instant::now() + Duration::from_secs(5);
            while !marker.exists() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(marker.exists(), "post-processing script must start");

            let mid_job = eng1.store.get_job(&nzo_id).unwrap().unwrap();
            assert!(mid_job.published, "published flag must be persisted before script runs");
            assert_eq!(mid_job.status, JobStatus::RunningScript);

            eng1.request_shutdown();
            worker.abort();
            let _ = worker.await;
            nzo_id
        };

        let requests_before_restart = body_requests.load(Ordering::SeqCst);
        assert!(requests_before_restart > 0);

        // Phase 2: fresh engine restarts, runs queue_repair, and must finalize without re-downloading.
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let rep = eng2.queue_repair().unwrap();
        assert_eq!(rep.finalized_published_jobs, 1);
        assert_eq!(eng2.run_until_idle().await.unwrap(), 0);
        assert_eq!(
            body_requests.load(Ordering::SeqCst),
            requests_before_restart,
            "restart after publish must issue zero NNTP re-download requests"
        );

        let hist = eng2.store.list_history(false, false, None, None).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].nzo_id, nzo_id);
        assert_eq!(hist[0].status, "Completed");
        assert_eq!(std::fs::read(&hist[0].storage).unwrap(), full_data);

        let complete_dir = data_dir.join("complete");
        let entries: Vec<String> = std::fs::read_dir(&complete_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries.len(),
            1,
            "complete directory must contain exactly one published copy, got: {entries:?}"
        );

        eng2.request_shutdown();
        srv.abort();
    }

    #[test]
    fn test_parse_and_select_recovery_volume_batch() {
        assert_eq!(parse_par2_volume_slice_count("set.vol00+01.par2"), Some(1));
        assert_eq!(parse_par2_volume_slice_count("set.VOL031+064.PAR2"), Some(64));
        assert_eq!(parse_par2_volume_slice_count("set.vol31-63.par2"), Some(32));
        assert_eq!(parse_par2_volume_slice_count("set.VOL0000-0001.PAR2"), Some(1));
        assert_eq!(parse_par2_volume_slice_count("set.vol31-31.par2"), None);
        assert_eq!(parse_par2_volume_slice_count("set.vol63-31.par2"), None);
        assert_eq!(parse_par2_volume_slice_count("set.par2"), None);
        assert_eq!(parse_par2_volume_slice_count("obfuscated_01.par2"), None);

        let make_vol = |idx: usize, name: &str, bytes: u64| JobFileRecord {
            nzo_id: "j1".into(),
            file_index: idx,
            subject: name.into(),
            filename: name.into(),
            poster: String::new(),
            post_date: 0,
            groups: vec![],
            declared_bytes: bytes,
            actual_total_size: None,
            declared_crc32: None,
            is_par2: true,
            is_par2_recovery: true,
            completed: false,
            deleted: false,
        };

        // Power-of-2 set (+ syntax): 100 slices -> exact 64 + 32 + 4 = 100 in 3 files.
        let mut vols = vec![
            make_vol(0, "a.vol00+01.par2", 1_000),
            make_vol(1, "a.vol01+02.par2", 2_000),
            make_vol(2, "a.vol03+04.par2", 4_000),
            make_vol(3, "a.vol07+08.par2", 8_000),
            make_vol(4, "a.vol15+16.par2", 16_000),
            make_vol(5, "a.vol31+32.par2", 32_000),
            make_vol(6, "a.vol63+64.par2", 64_000),
            make_vol(7, "a.vol127+128.par2", 128_000),
        ];
        let picked = select_recovery_volume_batch(&mut vols, 100);
        let picked_names: Vec<&str> = picked.iter().map(|v| v.filename.as_str()).collect();
        assert_eq!(
            picked_names,
            vec!["a.vol03+04.par2", "a.vol31+32.par2", "a.vol63+64.par2"]
        );

        // Equivalent half-open range set (- syntax): 100 slices -> exact 64 + 32 + 4 = 100 in 3 files.
        let mut range_vols = vec![
            make_vol(0, "a.vol00-01.par2", 1_000),
            make_vol(1, "a.vol01-03.par2", 2_000),
            make_vol(2, "a.vol03-07.par2", 4_000),
            make_vol(3, "a.vol07-15.par2", 8_000),
            make_vol(4, "a.vol15-31.par2", 16_000),
            make_vol(5, "a.vol31-63.par2", 32_000),
            make_vol(6, "a.vol63-127.par2", 64_000),
            make_vol(7, "a.vol127-255.par2", 128_000),
        ];
        let picked_range = select_recovery_volume_batch(&mut range_vols, 100);
        let picked_range_names: Vec<&str> =
            picked_range.iter().map(|v| v.filename.as_str()).collect();
        assert_eq!(
            picked_range_names,
            vec!["a.vol03-07.par2", "a.vol31-63.par2", "a.vol63-127.par2"]
        );
        assert_eq!(vols.len(), 5);

        // Unknown filenames fall back to 1 smallest volume at a time.
        let mut unknown = vec![
            make_vol(0, "obf_big.par2", 50_000),
            make_vol(1, "obf_small.par2", 10_000),
        ];
        let picked_u = select_recovery_volume_batch(&mut unknown, 5);
        assert_eq!(picked_u.len(), 1);
        assert_eq!(picked_u[0].filename, "obf_small.par2");
        assert_eq!(unknown.len(), 1);
    }

    #[tokio::test]
    async fn test_recovery_job_completes_before_large_concurrent_download() {
        use nzbrush_core::par2::create_par2_set;
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        // Job A: 64 KiB file split across 8 x 8 KiB segments (segment 3 returns 430 -> needs PAR2 recovery).
        let data_a: Vec<u8> = (0..65_536)
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        let path_a = src_dir.join("payload_a.bin");
        std::fs::write(&path_a, &data_a).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&path_a),
            &src_dir,
            "payload_a",
            8192,
            &[(0, 1), (1, 2)],
        )
        .unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut nzb_a_files = String::new();

        for (idx, p) in par2_paths.iter().enumerate() {
            let pdata = std::fs::read(p).unwrap();
            let pname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("joba_par2_{idx}@prio.test");
            let yenc = encode_yenc(
                &pdata,
                pname,
                128,
                Some((
                    1,
                    1,
                    1,
                    pdata.len() as u64,
                    pdata.len() as u64,
                    Some(crc32fast::hash(&pdata)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            nzb_a_files.push_str(&format!(
                "  <file poster=\"t@prio.test\" date=\"1700000000\" subject=\"joba - &quot;{pname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                pdata.len()
            ));
        }

        let mut segs_a_xml = String::new();
        let seg_size_a = 8192usize;
        let total_segs_a = data_a.len() / seg_size_a;
        for s in 0..total_segs_a {
            let start = s * seg_size_a;
            let end = start + seg_size_a;
            let mid = format!("joba_seg_{s}@prio.test");
            if s != 3 {
                let yenc = encode_yenc(
                    &data_a[start..end],
                    "payload_a.bin",
                    128,
                    Some((
                        (s + 1) as u32,
                        total_segs_a as u32,
                        (start + 1) as u64,
                        end as u64,
                        data_a.len() as u64,
                        Some(crc32fast::hash(&data_a)),
                    )),
                );
                bodies.insert(format!("<{mid}>"), yenc);
            }
            segs_a_xml.push_str(&format!(
                "      <segment bytes=\"{seg_size_a}\" number=\"{}\">{mid}</segment>\n",
                s + 1
            ));
        }
        nzb_a_files.push_str(&format!(
            "  <file poster=\"t@prio.test\" date=\"1700000000\" subject=\"joba - &quot;payload_a.bin&quot; yEnc (1/{total_segs_a})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{segs_a_xml}    </segments>\n\
             </file>\n"
        ));
        let nzb_a_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{nzb_a_files}</nzb>"
        );

        // Job B: 80 segments (no PAR2) so downloading B takes noticeably longer than A's repair.
        let seg_size_b = 4096usize;
        let total_segs_b = 80usize;
        let data_b: Vec<u8> = (0..seg_size_b * total_segs_b)
            .map(|i| ((i * 19 + 5) & 0xFF) as u8)
            .collect();
        let mut segs_b_xml = String::new();
        for s in 0..total_segs_b {
            let start = s * seg_size_b;
            let end = start + seg_size_b;
            let mid = format!("jobb_seg_{s}@prio.test");
            let yenc = encode_yenc(
                &data_b[start..end],
                "payload_b.bin",
                128,
                Some((
                    (s + 1) as u32,
                    total_segs_b as u32,
                    (start + 1) as u64,
                    end as u64,
                    data_b.len() as u64,
                    Some(crc32fast::hash(&data_b)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            segs_b_xml.push_str(&format!(
                "      <segment bytes=\"{seg_size_b}\" number=\"{}\">{mid}</segment>\n",
                s + 1
            ));
        }
        let nzb_b_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
             <file poster=\"t@prio.test\" date=\"1700000000\" subject=\"jobb - &quot;payload_b.bin&quot; yEnc (1/{total_segs_b})\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments>\n{segs_b_xml}    </segments>\n\
             </file>\n\
             </nzb>"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = socket.set_nodelay(true);
                    let srv_bodies = Arc::clone(&srv_bodies);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                let mid = trimmed.split_whitespace().nth(1).unwrap_or("");
                                if let Some(raw) = srv_bodies.get(mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                    let _ = w.flush().await;
                                } else {
                                    let _ = w.write_all(b"430 missing\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.direct_write = true;
        cfg.par2_streaming_verify = true;
        cfg.servers = vec![ServerConfig {
            name: "prio_sim".into(),
            display_name: "prio_sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];
        cfg.articles_per_request = 1;

        let eng = NzbEngine::new(cfg).unwrap();
        let add_a = eng
            .add_nzb_bytes("repair_a.nzb", nzb_a_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_a = add_a.nzo_ids[0].clone();
        let add_b = eng
            .add_nzb_bytes("big_b.nzb", nzb_b_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_b = add_b.nzo_ids[0].clone();

        let loops = eng.spawn_background_loops();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut done_a: Option<Instant> = None;
        let mut done_b: Option<Instant> = None;
        while (done_a.is_none() || done_b.is_none()) && Instant::now() < deadline {
            let hist = eng.store.list_history(false, false, None, None).unwrap();
            for h in &hist {
                if h.nzo_id == nzo_a && done_a.is_none() {
                    done_a = Some(Instant::now());
                }
                if h.nzo_id == nzo_b && done_b.is_none() {
                    done_b = Some(Instant::now());
                }
            }
            if done_a.is_none() || done_b.is_none() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }

        eng.request_shutdown();
        eng.wait_for_active_flush(Duration::from_secs(5)).await;
        loops.abort_all();
        srv.abort();

        let ta = done_a.expect("repair job A must complete");
        let tb = done_b.expect("large job B must complete");
        assert!(
            ta < tb,
            "repair job A must preempt B for recovery volumes and complete BEFORE B finishes"
        );

        let hist = eng.store.list_history(false, false, None, None).unwrap();
        let ha = hist.iter().find(|h| h.nzo_id == nzo_a).unwrap();
        let hb = hist.iter().find(|h| h.nzo_id == nzo_b).unwrap();
        assert_eq!(ha.status, "Completed");
        assert_eq!(hb.status, "Completed");
        assert_eq!(std::fs::read(&ha.storage).unwrap(), data_a);
        assert_eq!(std::fs::read(&hb.storage).unwrap(), data_b);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_tokio_runtime_stays_responsive_during_par2_repair() {
        use nzbrush_core::par2::{
            create_par2_set, load_par2_files, repair_par2_set_cancellable,
            verify_par2_set_cancellable,
        };

        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();

        let slice_size = 65_536usize;
        let data: Vec<u8> = (0..slice_size * 32)
            .map(|i| ((i * 53 + 7) & 0xFF) as u8)
            .collect();
        let fpath = work.join("resp.bin");
        std::fs::write(&fpath, &data).unwrap();
        let par2_paths =
            create_par2_set(std::slice::from_ref(&fpath), &work, "resp", slice_size as u64, &[(0, 8)])
                .unwrap();

        // Corrupt 4 slices so repair must run full GF(2^16) reconstruction.
        let mut damaged = data.clone();
        for s in [1usize, 5, 11, 20] {
            damaged[s * slice_size] ^= 0xFF;
        }
        std::fs::write(&fpath, &damaged).unwrap();

        let sets = load_par2_files(&par2_paths).unwrap();
        let set = sets.into_values().next().unwrap();
        let vrep = verify_par2_set_cancellable(&set, &work, None, false, None).unwrap();
        assert!(vrep.needs_repair && vrep.repairable);

        let done = Arc::new(AtomicBool::new(false));
        let done_probe = Arc::clone(&done);
        let probe = tokio::spawn(async move {
            let mut max_gap = Duration::ZERO;
            while !done_probe.load(Ordering::Acquire) {
                let t0 = Instant::now();
                tokio::time::sleep(Duration::from_millis(5)).await;
                let elapsed = t0.elapsed();
                if elapsed > max_gap {
                    max_gap = elapsed;
                }
            }
            max_gap
        });

        let work_rep = work.clone();
        let rrep = tokio::task::spawn_blocking(move || {
            repair_par2_set_cancellable(&set, &work_rep, &vrep, true, 0, 64, None)
        })
        .await
        .unwrap()
        .unwrap();
        done.store(true, Ordering::Release);
        let max_gap = probe.await.unwrap();

        assert_eq!(rrep.repaired_slices, 4);
        assert_eq!(std::fs::read(&fpath).unwrap(), data);
        assert!(
            max_gap < Duration::from_millis(200),
            "Tokio async runtime stalled for {:?} during spawn_blocking PAR2 repair",
            max_gap
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_direct_unpack_preserves_progress_across_pause_resume_and_cleans_on_shutdown()
    {
        use nzbrush_core::archive::create_rar4_volumes_real;
        use nzbrush_core::yenc::encode_yenc;
        use nzbrush_nntp::protocol::dot_stuff_body;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src_vols");
        std::fs::create_dir_all(&src_dir).unwrap();

        let movie_data: Vec<u8> = (0..180 * 1024usize)
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        let vol_names = vec![
            "rel.part1.rar".to_string(),
            "rel.part2.rar".to_string(),
            "rel.part3.rar".to_string(),
        ];
        let vol_paths = create_rar4_volumes_real(
            &[("movie.bin", movie_data.as_slice())],
            &src_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();

        // Build yEnc articles (1 segment per volume) and an NZB referencing all 3 volumes.
        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut nzb = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n");
        for (idx, (vname, vpath)) in vol_names.iter().zip(&vol_paths).enumerate() {
            let vbytes = std::fs::read(vpath).unwrap();
            let mid = format!("du-vol-{idx}@test.local");
            let encoded = encode_yenc(
                &vbytes,
                vname,
                128,
                Some((
                    1,
                    1,
                    1,
                    vbytes.len() as u64,
                    vbytes.len() as u64,
                    Some(crc32fast::hash(&vbytes)),
                )),
            );
            bodies.insert(format!("<{mid}>"), encoded);
            nzb.push_str(&format!(
                "  <file poster=\"t@t\" date=\"1700000000\" subject=\"&quot;{vname}&quot; yEnc (1/1)\">\n\
                 \x20   <groups><group>alt.binaries.test</group></groups>\n\
                 \x20   <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 \x20 </file>\n",
                vbytes.len()
            ));
        }
        nzb.push_str("</nzb>\n");

        // Gate release of volume 2 so we deterministically pause AFTER volume 1 is unpacked by DU.
        let gate_open = Arc::new(AtomicBool::new(false));
        let vol1_served = Arc::new(AtomicUsize::new(0));
        let bodies = Arc::new(bodies);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::clone(&bodies);
        let srv_gate = Arc::clone(&gate_open);
        let srv_v1 = Arc::clone(&vol1_served);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let bmap = Arc::clone(&srv_bodies);
                let gate = Arc::clone(&srv_gate);
                let v1 = Arc::clone(&srv_v1);
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut reader = BufReader::new(r);
                    let _ = w.write_all(b"200 sim ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.eq_ignore_ascii_case("QUIT") {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        }
                        if let Some(mid) = cmd
                            .strip_prefix("BODY ")
                            .or_else(|| cmd.strip_prefix("body "))
                        {
                            let mid = mid.trim();
                            if mid == "<du-vol-1@test.local>" {
                                while !gate.load(Ordering::Acquire) {
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }
                            if let Some(raw) = bmap.get(mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                                let _ = w.flush().await;
                                if mid == "<du-vol-0@test.local>" {
                                    v1.fetch_add(1, Ordering::Release);
                                }
                            } else {
                                let _ = w.write_all(b"430 missing\r\n").await;
                                let _ = w.flush().await;
                            }
                        }
                    }
                });
            }
        });

        let data_dir = tmp.path().join("data");
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.direct_unpack = true;
        cfg.direct_write = true;
        cfg.servers = vec![ServerConfig {
            name: "du_sim".into(),
            display_name: "du_sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 1,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];
        cfg.articles_per_request = 1;

        let eng = NzbEngine::new(cfg).unwrap();
        let add = eng
            .add_nzb_bytes("du_pause.nzb", nzb.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let job_rec = eng.store.get_job(&nzo_id).unwrap().unwrap();
        let unpack_dir = job_rec.work_dir.join(format!("_UNPACK_{nzo_id}"));
        let staged_movie = unpack_dir.join("movie.bin");

        let loops = eng.spawn_background_loops();

        // Wait until Direct Unpack has extracted volume 1 into `_UNPACK_<nzo_id>/movie.bin`.
        let wait_du = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_du {
            if staged_movie.is_file()
                && std::fs::metadata(&staged_movie).map(|m| m.len()).unwrap_or(0) > 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            staged_movie.is_file(),
            "DirectUnpacker must create staged movie.bin after volume 1"
        );

        // Pause the job while volume 2 is gated; then release the gate so the single in-flight
        // volume 2 completes immediately while volume 3 is not fetched, settling into Paused.
        assert!(eng.pause_job(&nzo_id).unwrap());
        gate_open.store(true, Ordering::Release);
        let wait_pause = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_pause {
            if let Ok(Some(j)) = eng.store.get_job(&nzo_id) {
                if j.status == JobStatus::Paused
                    && !eng.active_download_ids.lock().contains(&nzo_id)
                {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Verify `_UNPACK_` progress is RETAINED while paused AND cached in engine!
        assert!(
            eng.paused_direct_unpack_cache.lock().contains_key(&nzo_id),
            "paused DirectUnpacker state must be retained across pause"
        );
        assert!(
            staged_movie.is_file(),
            "_UNPACK_/movie.bin must remain on disk while paused"
        );
        #[cfg(unix)]
        let paused_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&staged_movie).unwrap().ino()
        };
        let paused_len = std::fs::metadata(&staged_movie).unwrap().len();
        assert!(paused_len > 0 && paused_len < movie_data.len() as u64);

        // Resume job in the SAME process -> must continue from volume 3 without
        // recreating `_UNPACK_/movie.bin`, and deliver ONLY complete `du_pause.bin`.
        assert!(eng.resume_job(&nzo_id).unwrap());

        let wait_done = Instant::now() + Duration::from_secs(15);
        let mut completed_storage: Option<PathBuf> = None;
        while Instant::now() < wait_done {
            let hist = eng.store.list_history(false, false, None, None).unwrap();
            if let Some(h) = hist.iter().find(|h| h.nzo_id == nzo_id) {
                assert_eq!(h.status, "Completed");
                completed_storage = Some(PathBuf::from(&h.storage));
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let storage = completed_storage.expect("resumed DU job must complete");
        let (delivered_dir, delivered_file) = if storage.is_file() {
            (storage.parent().unwrap().to_path_buf(), storage.clone())
        } else {
            (storage.clone(), storage.join("du_pause.bin"))
        };
        assert_eq!(
            delivered_file.file_name().and_then(|s| s.to_str()),
            Some("du_pause.bin")
        );
        assert_eq!(std::fs::read(&delivered_file).unwrap(), movie_data);
        assert!(
            !delivered_dir.join("movie(1).bin").exists()
                && !delivered_dir.join("movie_1.bin").exists(),
            "resumed DU must not leave duplicate/colliding outputs"
        );
        // Hardlink publishing preserves the original staged inode when the file wasn't rewritten!
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let final_ino = std::fs::metadata(&delivered_file).unwrap().ino();
            assert_eq!(
                final_ino, paused_ino,
                "resumed DirectUnpacker must continue writing the same file inode without rewriting prior volumes"
            );
        }

        // Second check: pausing and then gracefully shutting down MUST clean up `_UNPACK_`!
        gate_open.store(false, Ordering::Release);
        let add2 = eng
            .add_nzb_bytes("du_pause_shut.nzb", nzb.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        let nzo2 = add2.nzo_ids[0].clone();
        let job2 = eng.store.get_job(&nzo2).unwrap().unwrap();
        let unpack_dir2 = job2.work_dir.join(format!("_UNPACK_{nzo2}"));
        let staged2 = unpack_dir2.join("movie.bin");

        let wait_du2 = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_du2 {
            if staged2.is_file() && std::fs::metadata(&staged2).map(|m| m.len()).unwrap_or(0) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(staged2.is_file());
        assert!(eng.pause_job(&nzo2).unwrap());
        gate_open.store(true, Ordering::Release);
        let wait_pause2 = Instant::now() + Duration::from_secs(10);
        while Instant::now() < wait_pause2 {
            if eng.paused_direct_unpack_cache.lock().contains_key(&nzo2) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(unpack_dir2.exists());

        // Graceful shutdown must clear paused DirectUnpacker and remove `_UNPACK_` cleanly!
        eng.request_shutdown();
        eng.wait_for_active_flush(Duration::from_secs(5)).await;
        assert!(
            !unpack_dir2.exists(),
            "graceful shutdown must clean up paused DirectUnpacker _UNPACK_ staging dir"
        );
        loops.abort_all();
        srv.abort();
    }
}
