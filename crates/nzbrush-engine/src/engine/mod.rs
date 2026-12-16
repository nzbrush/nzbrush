macro_rules! emit_dual_log {
    ($engine:expr, $level:expr, $component:literal, $fallback_msg:expr, $($tracing_stmt:tt)+) => {
        if $engine.logging_runtime.lock().is_some() {
            $($tracing_stmt)+
        } else {
            $engine.record_log($level, $component, $fallback_msg);
        }
    };
}

mod admin;
mod checkpoint;
mod control;
mod download;
mod ingest;
mod live_download;
pub use live_download::{DownloadPressure, Signal as DownloadSignal};
mod pipeline;
mod quota;
mod telemetry_ring;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_resume;

pub use telemetry_ring::{ProviderSample, TelemetryRing, TelemetrySample, TELEMETRY_RING_CAPACITY};

use crate::fault::FaultInjector;
pub use crate::fetch_source::ManagedIndexerFetch;
use crate::http_client::{
    explain_http_proxy_route, fetch_nzb_url_scheduled, fetch_nzb_url_scheduled_with_check,
};
use crate::http_redirect::PreSendCheck;
use crate::indexer::{
    test_indexer_detailed_scheduled_with_check, IndexerPreSendCheckFactory, IndexerSearchResponse,
    IndexerTestResult, DEFAULT_SEARCH_BUDGET,
};
use crate::notify::{Notice, NotificationDeliveryRecord, Notifier};
use crate::origin_rate_limit::OriginHttpScheduler;
use crate::postproc::{
    extract_braced_password_after_cat_prefix, run_post_processing_for_lane,
    sanitize_error_paths_for_config, split_leading_category_prefix, Par2RecoveryFetchReport,
    Par2VolumeFetcher, PostProcResult,
};
use crate::rss::{
    evaluate_rss_rules, fetch_rss_feed_detailed_scheduled, reevaluate_stored_feed_items,
    RssPollReport,
};
use crate::scripts::{run_end_of_queue_script, run_pre_queue_script};
use crate::watch::{WatchScanReport, WatchScanner};
pub use admin::{
    auto_backup_dir, AutoBackupFileInfo, AutoBackupKind, AutoBackupRunReport, AutoBackupStatus,
    IndexerMutationError, IndexerSaveOutcome, RestoreConfigReport,
};
use checkpoint::CleanFileResumeState;
use futures::stream::{FuturesUnordered, StreamExt};
use jiff::tz::Offset;
use jiff::Timestamp;
use nzbrush_core::archive::{
    is_first_rar_volume, resolve_password_candidates, DirectUnpacker, ExtractReport,
};
use nzbrush_core::category::{resolve_category, CategoryInputs};
use nzbrush_core::config::normalize_loaded_indexers;
use nzbrush_core::config::{
    collect_config_secret_refs, collect_config_secrets, collect_url_secret_values,
    external_url_requires_secret_store, persist_config_with_secrets, redact_external_download_url,
    redact_url_secrets, redact_urls_in_text, resolve_config_secret_refs, sanitize_upstream_field,
    scrub_secrets_in_text, CategoryConfig, Config, ConfigSecretRefs, DupAction, IndexerConfig,
    InetExposure, MissingCredential, NotificationChannel, NotifyEvent, PostProcessLevel, Priority,
    ProxyConfig, RssFeedConfig, ScheduleAction, ScheduleItem, ServerConfig, SortingRule,
    SECRET_MASK,
};
use nzbrush_core::dedup::{check_duplicate, smart_dedup_key, DupDecision};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::indexer_policy::{
    resolve_indexer_save, validate_indexer_url, IndexerFormInput, IndexerKeyIntent,
    IndexerPolicyError,
};
pub use nzbrush_core::logging::{log_level_name, LogQuery, LoggingRuntime, RuntimeLogEntry};
use nzbrush_core::nzb::{
    extract_braced_password, extract_nzbs_from_container, extract_nzbs_from_container_owned,
    parse_nzb, strip_braced_password,
};
use nzbrush_core::par2::{
    compute_par2_range_crc_fragments, load_par2_metadata_files, verify_par2_range_fast,
    Par2FileSpec, Par2SliceCrcFragment, StreamingPar2Snapshot, StreamingPar2Verifier,
};
use nzbrush_core::schedule::{due_schedules_at, startup_effective_actions};
use nzbrush_core::sorting::assert_within_allowed_roots;
use nzbrush_core::state::{
    CleanRestartFileRecord, HistoryRecord, JobFileRecord, JobRecord, JobSegmentRecord, JobSource,
    JobStatus, QueueRepairReport, RssItemRecord, ScriptLogRecord, SegmentState, ServerStatsRecord,
    StageLogEntry, StateStore, WarningEntry,
};
pub use nzbrush_core::storage::ArticleBufPoolStats;
use nzbrush_core::storage::{
    DecodeMemoryBudget, DecodeMemoryPermit, FileAssembler, ResourceLimiter,
};
use nzbrush_core::yenc::{decode_yenc, YencFrame};
use nzbrush_core::{is_secret_ref, SecretStore};
use nzbrush_nntp::client::NntpConnection;
use nzbrush_nntp::pool::{
    AsyncDecodeBudget, DynamicWorkItem, FetchStreamOptions, FetchWorkItem, FetchWorkResult,
    PoolPipelineTelemetry, ProviderAuthFailure, ProviderPool, ProviderWaitScope,
    RequiredServerFailure, StreamControl, TemporaryProviderUnavailable,
};
use nzbrush_nntp::protocol::NntpError;
use nzbrush_nntp::proxy::is_no_proxy;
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
    #[serde(default)]
    pub rss_entry_cat: Option<String>,
    pub watch_subdir_cat: Option<String>,
    #[serde(default)]
    pub indexer_header_cats: Vec<String>,
    pub failure_url: Option<String>,
    pub indexer_header_pw: Option<String>,
    pub source_kind: String,
    pub source_origin: String,
    pub original_filename: Option<String>,
}

/// Single-entry decision at ingest time, independent of subsequent queue transitions.
#[derive(Debug, Clone, Copy)]
pub enum PreQueueBlock {
    Rejected,
    MarkedFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddJobOutcome {
    #[serde(skip)]
    pub pre_queue_block: Option<PreQueueBlock>,
    pub accepted: bool,
    pub nzo_ids: Vec<String>,
    pub warnings: Vec<String>,
    pub rejected_reason: Option<String>,
}

/// A job that belongs to the post-processing side, rendered as a History row.
#[derive(Debug, Clone)]
pub struct ActiveHistoryRow {
    pub record: HistoryRecord,
    /// A PP worker owns the job; `false` means it is waiting for a PP slot.
    pub running: bool,
    /// API `action_line`: what the worker is doing right now, empty when unknown.
    pub action_line: String,
    /// When the job was added, in Unix seconds. `record.completed` is 0 until it finishes.
    pub time_added: i64,
}

/// Recovery volumes a post-processing worker is transferring for a job, in declared
/// article bytes. While it runs the job is shown in the Queue as `Fetching`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Par2FetchSnapshot {
    /// Articles of the volumes selected so far that had to be transferred.
    pub selected_bytes: u64,
    /// Selected articles already answered, whether or not they arrived intact.
    pub done_bytes: u64,
    /// Articles of the job that are known to be missing, data and recovery alike.
    pub missing_bytes: u64,
}

impl Par2FetchSnapshot {
    pub fn left_bytes(&self) -> u64 {
        self.selected_bytes.saturating_sub(self.done_bytes)
    }
}

/// Result of a Retry request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryOutcome {
    /// The attempt to follow from now on: a new ID for a failed attempt, or the same ID
    /// for a queued job resumed in place.
    Started(String),
    /// Nothing was retried, with the reason.
    Refused(String),
}

impl RetryOutcome {
    pub fn started(&self) -> Option<&str> {
        match self {
            Self::Started(id) => Some(id),
            Self::Refused(_) => None,
        }
    }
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

/// Lock-free aggregate NNTP pipeline telemetry snapshot exposed in [`EngineDiagnostics`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NntpPipelineDiagnostics {
    pub max_observed_effective_depth: usize,
    pub worker_starved_wait_us: u64,
    pub backpressure_active_us: u64,
    pub max_first_byte_rtt_ewma_us: u64,
    pub max_sojourn_ewma_us: u64,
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
    pub quota_bytes_used: u64,
    pub last_pause_reason: Option<String>,
    pub pause_until_ts: Option<i64>,
    pub pause_remaining_secs: u64,
    pub current_bytes_per_sec: f64,
    pub expiry_warnings: Vec<String>,
    #[serde(default)]
    pub article_buf_pool: ArticleBufPoolStats,
    #[serde(default)]
    pub nntp_pipeline: NntpPipelineDiagnostics,
}

#[inline]
fn duration_to_us(d: Duration) -> u64 {
    if d.is_zero() {
        0
    } else {
        u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1)
    }
}

#[inline]
fn us_to_ms_ceil_nonzero(us: u64) -> u64 {
    if us == 0 {
        0
    } else {
        (us / 1000).max(1)
    }
}

/// Hand-off payload passed from Download worker to concurrent Post-Processing worker.
pub(super) struct PendingPostProcData {
    streaming_par2: Arc<StreamingPar2Verifier>,
    direct_unpack_report: Option<ExtractReport>,
    segments_missing: u64,
    download_time: u64,
    download_duration_ms: u64,
    bytes_tried: u64,
    dl_perf: Option<checkpoint::DownloadPerfSnapshot>,
    fast_lane_disqualified: bool,
}

pub(super) fn is_nested_par2_path(path: &Path) -> bool {
    crate::postproc::is_par2_file_path(path)
        || path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(nzbrush_core::par2::is_par2_filename)
}

fn is_nested_archive_path(path: &Path) -> bool {
    crate::postproc::is_archive_or_volume_path(path)
        || nzbrush_core::rar_recovery::is_rar_rev_file(path)
}

impl PendingPostProcData {
    /// Conservative fast-lane check: Direct Unpack completed cleanly with zero missing segments,
    /// zero streaming PAR2 slice mismatches, zero corrupt files, zero aborted multi-set slots,
    /// no nested `.par2` files, and (when `cfg.recursive_unpack` is enabled) no nested archives.
    pub(super) fn is_fast_lane_eligible(&self, cfg: &Config) -> bool {
        if self.fast_lane_disqualified
            || self.segments_missing > 0
            || self.streaming_par2.has_failed_slices()
        {
            return false;
        }
        let Some(ref report) = self.direct_unpack_report else {
            return false;
        };
        if !report.corrupt_files.is_empty() {
            return false;
        }
        let mut extracted_count = 0usize;
        let mut source_count = report.source_volumes.len();
        for ef in &report.extracted_files {
            extracted_count += 1;
            if is_nested_par2_path(ef) || (cfg.recursive_unpack && is_nested_archive_path(ef)) {
                return false;
            }
        }
        if let Some(ref multiset) = report.direct_unpack_multiset {
            if multiset.aborted_sets_count > 0 || multiset.had_partial_set_abort {
                return false;
            }
            for set in &multiset.completed_sets {
                source_count += set.source_volumes.len();
                for ef in &set.extracted_files {
                    extracted_count += 1;
                    if is_nested_par2_path(ef)
                        || (cfg.recursive_unpack && is_nested_archive_path(ef))
                    {
                        return false;
                    }
                }
            }
        }
        extracted_count > 0 && source_count > 0
    }
}

/// Active streaming download control entry registered on `NzbEngine` so pause/cancel/shutdown
/// flip `StreamControl` synchronously before returning.
pub(super) struct ActiveStreamEntry {
    id: u64,
    nzo_id: String,
    category_lower: String,
    is_force: bool,
    control: StreamControl,
}

/// Handles to the 6 background daemon loops spawned by `NzbEngine::spawn_background_loops`.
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

pub(super) struct PausedDirectUnpackState {
    unpacker: DirectUnpacker,
    next_du_order: usize,
    completed_for_du: BTreeMap<usize, Option<PathBuf>>,
    flat_unpack: bool,
    unpack_dir: PathBuf,
    stats: checkpoint::DirectUnpackStats,
}

#[derive(Debug, Clone)]
pub(super) struct DeferredJobWait {
    server_name: String,
    until: Instant,
    server_success_epoch: u64,
}

type PropagationPostDateCache = HashMap<String, (u32, u64, Vec<i64>)>;

#[cfg(test)]
type PostQueryHook = Arc<dyn Fn(&str) + Send + Sync>;

#[cfg(test)]
pub(in crate::engine) type DirectUnpackVolumeHook = Arc<dyn Fn(&str, usize) + Send + Sync>;

#[cfg(test)]
pub(in crate::engine) type PostProcBeforeRunHook =
    Arc<dyn Fn(&str) -> Option<Arc<tokio::sync::Notify>> + Send + Sync>;

/// Compact, non-sensitive state summary emitted over Web UI SSE (`/ui/events`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiEventSnapshot {
    pub paused: bool,
    pub quota_paused: bool,
    pub pp_paused: bool,
    pub active_downloads: usize,
    pub pp_running: usize,
    pub speed_bps: u64,
    #[serde(default)]
    pub download_counter: u64,
    pub history_seq: i64,
    pub config_revision: u64,
    pub pending_restart: bool,
    pub state_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthExposureSnapshot {
    api_key: String,
    nzb_key: String,
    web_username: String,
    web_password: String,
    inet_exposure: InetExposure,
    xff_trusted_hosts: Vec<String>,
}

impl AuthExposureSnapshot {
    fn from_config(cfg: &Config) -> Self {
        Self {
            api_key: cfg.api_key.clone(),
            nzb_key: cfg.nzb_key.clone(),
            web_username: cfg.web_username.clone(),
            web_password: cfg.web_password.clone(),
            inet_exposure: cfg.inet_exposure,
            xff_trusted_hosts: cfg.xff_trusted_hosts.clone(),
        }
    }
}

/// Core NZBrush orchestration engine coordinating concurrent download & post-processing,
/// PAR2, Direct Unpack, watch folder, RSS, indexers, schedules, scripts, and notifications.
pub struct NzbEngine {
    pub config: Arc<Mutex<Config>>,
    /// Serializes all config mutations and disk persistence; never held across `.await`.
    config_write_lock: Mutex<()>,
    config_path: Option<PathBuf>,
    secret_store: Arc<SecretStore>,
    config_secret_refs: Mutex<ConfigSecretRefs>,
    store: Arc<StateStore>,
    pool: Arc<ProviderPool>,
    pub limiter: Arc<ResourceLimiter>,
    pub faults: Arc<FaultInjector>,
    pub notifier: Arc<Notifier>,
    http_scheduler: Arc<OriginHttpScheduler>,
    watch_scanner: WatchScanner,

    /// Real async semaphore enforcing `max_open_file_handles`.
    open_handles_sem: Arc<Semaphore>,
    /// Current total permit capacity added to `open_handles_sem` so live config increases add
    /// permits and `stream_loop` never requests more concurrent handles than exist.
    open_handles_capacity: AtomicUsize,
    /// Listener configuration captured at engine startup so config changes requiring a daemon
    /// restart can be detected dynamically.
    startup_host: String,
    startup_port: u16,
    startup_url_base: String,
    /// Runtime-only listener overrides from external CLI flags or environment variables.
    /// Stored separately from `self.config` so persisting config changes never overwrites the
    /// saved `host`/`port` in `nzbrush.toml`.
    cli_host_override: Mutex<Option<String>>,
    cli_port_override: Mutex<Option<u16>>,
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
    /// Event-driven wakeup for idle background worker loops and real-time UI subscribers.
    queue_notify: Arc<tokio::sync::Notify>,
    /// Monotonic counter bumped on config mutations and speed-limit updates.
    config_revision: AtomicU64,
    /// Monotonic counter bumped whenever authentication credentials or network exposure
    /// settings change (or config is restored), used to revoke active SSE streams immediately.
    auth_epoch: AtomicU64,
    /// Monotonic counter bumped on queue/control state transitions via `notify_queue`.
    ui_state_seq: AtomicU64,
    /// Jobs currently being downloaded or post-processed (prevents double-picking across concurrent workers).
    active_download_ids: Mutex<HashSet<String>>,
    /// Resumed jobs currently feeding a local RAR volume, before starting their NNTP stream.
    local_unpack_ids: Mutex<HashSet<String>>,
    /// Live Direct Unpack sessions of running downloads: consumed-volume counter, optional
    /// single-set volume count, and active background OS worker teardown barriers.
    pub(in crate::engine) direct_unpack_progress: DirectUnpackProgressMap,
    active_postproc_ids: Mutex<HashSet<String>>,
    /// Serializes post-processing selection and claim across concurrent standard and fast-lane
    /// workers so a stalled worker never re-claims a job from a stale `Verifying` snapshot.
    postproc_claim_lock: Mutex<()>,
    /// Monotonic token distinguishing consecutive post-processing claims of the same `nzo_id`.
    next_postproc_claim_token: AtomicU64,
    /// Serializes atomic final destination slot selection & rename across concurrent post-processing
    /// workers (standard + fast-lane) so identical sanitized job names never collide or clobber.
    publish_lock: Arc<Mutex<()>>,
    /// Stop flags of running post-processing workers keyed by `nzo_id` and claim token
    /// (see [`PostProcCancel`]).
    postproc_cancel: Mutex<HashMap<String, (u64, PostProcCancel)>>,

    global_paused: AtomicBool,
    pp_paused: AtomicBool,
    quota_paused: AtomicBool,
    paused_categories: TrackedStringSet,
    paused_jobs: TrackedStringSet,
    cancelled_jobs: TrackedStringSet,
    cancelled_del_files_jobs: Mutex<HashSet<String>>,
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
    /// Runtime log level (0=Error/Warn, 1=Info, 2=Debug, 3=Trace)
    log_level: AtomicU8,
    /// Per-engine in-memory log ring used when no shared `LoggingRuntime` is attached (e.g. unit tests).
    local_logs: Mutex<nzbrush_core::logging::LogRing>,
    /// Bounded 15-minute telemetry ring buffer sampled periodically in the background loop.
    telemetry_ring: Mutex<TelemetryRing>,
    live_downloads: live_download::Registry,
    /// Optional shared process-wide logging runtime wired by `nzbrush-host`.
    logging_runtime: Mutex<Option<Arc<LoggingRuntime>>>,
    download_dir_bench: Mutex<Option<DirBenchmarkResult>>,
    complete_dir_bench: Mutex<Option<DirBenchmarkResult>>,
    /// Maps nzo_id -> indexer header password (not persisted in plain logs)
    indexer_passwords: Mutex<HashMap<String, String>>,
    /// Serializes Retry so one failed attempt yields at most one new attempt; holds the
    /// IDs whose retry is still awaiting an asynchronous add.
    retry_gate: Mutex<HashSet<String>>,
    /// Serializes watch-folder scans across periodic ticks and manual `watched_now` calls
    /// so concurrent scanners never race on claim/clear_candidate/partial-container progress.
    watch_scan_lock: tokio::sync::Mutex<()>,
    /// Serializes automatic backup runs (scheduled ticks and manual `run_auto_backup_now`)
    /// and tracks scheduled failure backoff so backups and retention rotations never overlap
    /// or hammer disk on persistent failures.
    auto_backup_lock: Mutex<admin::AutoBackupRunState>,
    /// Per-job cached distinct non-deleted file `post_date` values keyed by
    /// `(retry_count, bytes_total)` so propagation-delay scheduling avoids N+1 `job_files` queries.
    propagation_post_date_cache: Mutex<PropagationPostDateCache>,
    /// Monotonic invalidation epoch bumped after DB mutations (`delete_job_file`, `restore_state_db`)
    /// so in-flight `get_job_files` reads cannot backfill stale pre-mutation dates into the cache.
    propagation_post_date_epoch: AtomicU64,
    /// Tracks jobs that have already logged a `job_files` propagation-delay query error so
    /// persistent DB failures warn once per job instead of spamming every scheduler tick.
    propagation_post_date_warned: Mutex<HashSet<String>>,
    /// Tracks whether queue was previously non-empty to fire end-of-queue script/notification exactly once
    queue_was_active: AtomicBool,
    completed_since_idle: AtomicUsize,
    processed_since_idle: AtomicUsize,
    download_quota: Arc<quota::Ledger>,
    restart_requested: AtomicBool,
    restart_notify: Arc<tokio::sync::Notify>,
    shutdown_requested: Arc<AtomicBool>,
    shutdown_notify: Arc<tokio::sync::Notify>,
    pub(in crate::engine) drain_interrupt_notify: Arc<tokio::sync::Notify>,
    active_download_workers: AtomicUsize,
    active_postproc_workers: AtomicUsize,
    flush_done_notify: Arc<tokio::sync::Notify>,
    active_streams: Mutex<Vec<ActiveStreamEntry>>,
    next_stream_id: AtomicU64,
    #[cfg(test)]
    pub(super) retry_pre_apply_hook: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    #[cfg(test)]
    pub(super) propagation_post_date_post_query_hook: Mutex<Option<PostQueryHook>>,
    #[cfg(test)]
    pub(super) propagation_post_date_fail_query: AtomicBool,
    #[cfg(test)]
    pub(super) direct_unpack_before_volume_hook: Mutex<Option<DirectUnpackVolumeHook>>,
    #[cfg(test)]
    pub(super) direct_unpack_after_volume_hook: Mutex<Option<DirectUnpackVolumeHook>>,
    #[cfg(test)]
    pub(super) direct_unpack_fed_log: Arc<Mutex<Vec<(String, usize)>>>,
    #[cfg(test)]
    pub(super) postproc_before_run_hook: Mutex<Option<PostProcBeforeRunHook>>,
    #[cfg(test)]
    pub(super) postproc_claim_after_select_hook: Mutex<Option<PostQueryHook>>,
    #[cfg(test)]
    pause_drain_grace: Mutex<Option<Duration>>,
}

impl NzbEngine {
    /// Return the bound configuration file path if explicitly set.
    pub fn config_path(&self) -> Option<PathBuf> {
        self.config_path.clone()
    }

    /// Return the protected local secret store (`<admin_dir>/secrets/credentials.json`).
    pub fn secret_store(&self) -> &Arc<SecretStore> {
        &self.secret_store
    }

    /// Return the shared per-origin HTTP rate limiter / backoff scheduler.
    pub fn http_scheduler(&self) -> &Arc<OriginHttpScheduler> {
        &self.http_scheduler
    }

    /// Grace period allowed for already-sent NNTP `BODY` commands to drain cleanly on user/queue
    /// pause before escalating to `request_abort()` so slow or throttled links still stop promptly.
    pub(super) fn pause_drain_grace(&self) -> Duration {
        const DEFAULT_PAUSE_DRAIN_GRACE: Duration = Duration::from_secs(2);
        #[cfg(test)]
        if let Some(d) = *self.pause_drain_grace.lock() {
            return d;
        }
        DEFAULT_PAUSE_DRAIN_GRACE
    }

    #[cfg(test)]
    pub(super) fn set_pause_drain_grace(&self, grace: Option<Duration>) {
        *self.pause_drain_grace.lock() = grace;
    }

    fn persist_config_snapshot(&self, cfg: &Config) -> Result<()> {
        let Some(ref path) = self.config_path else {
            return Ok(());
        };
        let mut tracked = self.config_secret_refs.lock();
        persist_config_with_secrets(cfg, path, &self.secret_store, &mut tracked)
    }

    /// Persist the current in-memory configuration to `config_path` if configured.
    /// Runtime-only speedlimit percentage and active limit are excluded so they reset on restart,
    /// while `bandwidth_max_bps` persists in TOML.
    pub fn persist_config(&self) -> Result<()> {
        let _write_guard = self.config_write_lock.lock();
        let cfg = self.config.lock().clone();
        self.persist_config_snapshot(&cfg)
    }

    // ── Queue, history, warnings, RSS & state DB facade ────────────────────────

    pub fn list_active_jobs(&self) -> Result<Vec<JobRecord>> {
        self.store.list_active_jobs()
    }

    pub fn local_unpack_jobs(&self) -> HashSet<String> {
        self.local_unpack_ids.lock().clone()
    }

    /// API `direct_unpack` progress of a running download: `"03/12"` when the set size is
    /// known, the current volume alone when it is not, `None` when Direct Unpack is idle.
    pub fn direct_unpack_progress(&self, nzo_id: &str) -> Option<String> {
        let guard = self.direct_unpack_progress.lock();
        let (counter, total) = guard.get(nzo_id)?.live.as_ref()?;
        let done = counter.load(Ordering::Relaxed);
        format_direct_unpack_progress(done, *total)
    }

    /// Wait for any active background `nzbrush-direct-unpack` OS thread for `nzo_id` to
    /// finish completely (including `DirectUnpacker::drop` / `_UNPACK_<nzo_id>` cleanup).
    pub(in crate::engine) async fn await_direct_unpack_worker_exit(&self, nzo_id: &str) {
        await_direct_unpack_worker_exit_in(&self.direct_unpack_progress, nzo_id).await;
    }

    /// API `cancel_pp`: abort the running post-processing of `nzo_id`. The worker stops at
    /// its next checkpoint (a running script is killed) and records the job as Failed with
    /// "Post-processing was aborted"; files already published stay in place. Returns whether
    /// `nzo_id` is a post-processing job. A job still waiting for a PP slot is reported but
    /// left alone.
    pub fn cancel_postproc(&self, nzo_id: &str) -> bool {
        let is_pp = matches!(
            self.store.get_job(nzo_id),
            Ok(Some(ref job)) if job.status.is_postproc()
        );
        if let Some((_, c)) = self.postproc_cancel.lock().get(nzo_id) {
            c.user.store(true, Ordering::SeqCst);
            c.stop.store(true, Ordering::SeqCst);
            return true;
        }
        is_pp
    }

    /// Jobs whose post-processing worker is transferring recovery volumes right now.
    /// They belong to the Queue until the transfer ends.
    pub fn par2_fetch_progress(&self) -> HashMap<String, Par2FetchSnapshot> {
        self.postproc_cancel
            .lock()
            .iter()
            .filter(|(_, (_, c))| c.fetch.active.load(Ordering::Acquire))
            .map(|(id, (_, c))| (id.clone(), c.fetch.snapshot()))
            .collect()
    }

    /// IDs a post-processing worker currently owns. A job in `Verifying` that is not in
    /// this set has finished its transfer and is waiting for a PP slot.
    pub fn active_postproc_jobs(&self) -> HashSet<String> {
        self.active_postproc_ids.lock().clone()
    }

    /// Monotonic `last_history_update` value shared by every History endpoint.
    pub fn history_update_seq(&self) -> i64 {
        self.store.history_update_seq().unwrap_or(0)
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

    pub fn history_page(
        &self,
        archived: Option<bool>,
        filter: &nzbrush_core::state::HistoryFilter,
        excluded: &[String],
        start: usize,
        limit: usize,
        now: i64,
    ) -> Result<nzbrush_core::state::HistoryPage> {
        self.store
            .history_page(archived, filter, excluded, start, limit, now)
    }

    pub fn recent_history_page(
        &self,
        include_archived: bool,
        start: usize,
        limit: usize,
        now: i64,
    ) -> Result<(Vec<HistoryRecord>, nzbrush_core::state::HistoryTotals)> {
        self.store
            .recent_history_page(include_archived, start, limit, now)
    }

    pub fn list_all_history(&self) -> Result<Vec<HistoryRecord>> {
        self.store.list_all_history()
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
        let secrets = collect_config_secrets(&self.config_snapshot());
        let clean = scrub_secrets_in_text(text, &secrets);
        self.store.record_warning(kind, &clean)?;
        if kind.eq_ignore_ascii_case("ERROR") {
            tracing::error!(component = "warnings", "{clean}");
        } else {
            tracing::warn!(component = "warnings", "{clean}");
        }
        Ok(())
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
        let secrets = collect_config_secrets(&self.config_snapshot());
        self.download_quota.flush(&self.store)?;
        self.store.backup_to_with_secrets(dest_path, &secrets)
    }

    /// Restore the state database from a backup and invalidate in-memory resume/PAR2/unpack
    /// caches so runtime state cannot diverge from the restored database.
    pub fn restore_state_db(&self, backup_path: &Path) -> Result<()> {
        {
            let cfg = self.config.lock();
            self.download_quota.restore(&self.store, backup_path)?;
            self.update_quota_locked(&cfg, Timestamp::now(), 0, false, true);
        }
        self.clean_resume_cache.lock().clear();
        self.clean_par2_cache.lock().clear();
        self.paused_direct_unpack_cache.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        self.propagation_post_date_epoch
            .fetch_add(1, Ordering::AcqRel);
        self.propagation_post_date_cache.lock().clear();
        self.propagation_post_date_warned.lock().clear();
        self.watch_scanner
            .reset_and_hydrate(self.store.list_watch_file_states().unwrap_or_default());
        Ok(())
    }

    // ── NNTP provider pool facade ──────────────────────────────────────────────

    pub fn server_stats(&self) -> Vec<ServerStatsRecord> {
        self.pool.all_stats()
    }

    pub fn server_runtime_metrics(&self) -> HashMap<String, (usize, usize, u64)> {
        self.pool.server_runtime_metrics()
    }

    /// Capture one point-in-time throughput and provider-health sample into the bounded
    /// 15-minute in-memory telemetry ring buffer.
    pub fn record_telemetry_sample(&self) {
        let ts = Timestamp::now().as_second();
        let now = Instant::now();
        let download_counter = self.pool.total_bytes_downloaded.load(Ordering::Relaxed);
        let download_bps = {
            let bps = self.pool.current_bytes_per_sec();
            if bps.is_finite() && bps > 0.0 {
                bps.round() as u64
            } else {
                0
            }
        };
        let disk_bytes_written = self
            .limiter
            .metrics
            .total_bytes_written
            .load(Ordering::Relaxed);
        let active_conns = u32::try_from(self.pool.active_connection_count()).unwrap_or(u32::MAX);
        let stats_by_name: HashMap<String, ServerStatsRecord> = self
            .server_stats()
            .into_iter()
            .map(|s| (s.server_name.clone(), s))
            .collect();
        let live_by_name = self.server_runtime_metrics();
        let server_names: Vec<String> = self
            .config
            .lock()
            .servers
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let providers_input: Vec<telemetry_ring::ProviderSampleInput> = server_names
            .into_iter()
            .map(|name| {
                let (active, _, bps) = live_by_name.get(&name).copied().unwrap_or((0, 0, 0));
                let (articles_tried, articles_failed) = stats_by_name
                    .get(&name)
                    .map(|s| (s.articles_tried, s.articles_failed))
                    .unwrap_or((0, 0));
                telemetry_ring::ProviderSampleInput {
                    name,
                    bps,
                    active_conns: u32::try_from(active).unwrap_or(u32::MAX),
                    articles_tried,
                    articles_failed,
                }
            })
            .collect();
        self.telemetry_ring.lock().record_with_totals(
            ts,
            now,
            (download_bps, download_counter),
            disk_bytes_written,
            active_conns,
            &providers_input,
        );
    }

    /// Return the chronological snapshot of recent telemetry samples (up to 180 entries / 15m).
    pub fn telemetry_history(&self) -> Vec<TelemetrySample> {
        self.telemetry_ring.lock().samples()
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

    /// Monotonic epoch incremented whenever auth credentials or network exposure settings change.
    pub fn auth_epoch(&self) -> u64 {
        self.auth_epoch.load(Ordering::SeqCst)
    }

    fn apply_config_side_effects_locked(
        &self,
        prev_max: u64,
        prev_proxy: &ProxyConfig,
        prev_auth: &AuthExposureSnapshot,
        cfg: &mut Config,
    ) -> bool {
        if AuthExposureSnapshot::from_config(cfg) != *prev_auth {
            self.auth_epoch.fetch_add(1, Ordering::SeqCst);
        }
        self.update_quota_locked(cfg, Timestamp::now(), 0, false, true);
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
        let desired_handles = cfg.max_open_file_handles.max(4);
        let prev_handles = self.open_handles_capacity.load(Ordering::Acquire);
        if desired_handles > prev_handles {
            let delta = desired_handles - prev_handles;
            self.open_handles_capacity
                .store(desired_handles, Ordering::Release);
            self.open_handles_sem.add_permits(delta);
        }
        self.pool
            .apply_article_defaults(cfg.articles_per_request, cfg.max_art_tries);
        self.pool
            .apply_network_config(cfg.proxy.clone(), cfg.bandwidth_limit_bps);
        cfg.proxy.socks5_url != prev_proxy.socks5_url
            || cfg.proxy.http_proxy != prev_proxy.http_proxy
            || cfg.proxy.https_proxy != prev_proxy.https_proxy
            || cfg.proxy.no_proxy != prev_proxy.no_proxy
            || cfg.proxy.nntp_over_http_connect != prev_proxy.nntp_over_http_connect
    }

    pub fn live_open_handles_capacity(&self) -> usize {
        self.open_handles_capacity.load(Ordering::Acquire)
    }

    /// Record runtime-only `host` and/or `port` values pinned by external CLI flags or
    /// environment overrides, without mutating the persisted `Config` values.
    pub fn set_runtime_listener_overrides(&self, host: Option<String>, port: Option<u16>) {
        *self.cli_host_override.lock() = host;
        *self.cli_port_override.lock() = port;
    }

    /// Record whether `host` and/or `port` are pinned by external CLI flags or environment
    /// overrides (using the engine's startup host/port as the active runtime override values).
    pub fn set_listener_overrides(&self, host_overridden: bool, port_overridden: bool) {
        self.set_runtime_listener_overrides(
            host_overridden.then(|| self.startup_host.clone()),
            port_overridden.then_some(self.startup_port),
        );
    }

    /// Effective runtime listen host (CLI/env override if active, otherwise persisted config host).
    pub fn effective_host(&self) -> String {
        let overridden = self.cli_host_override.lock().clone();
        overridden.unwrap_or_else(|| self.config.lock().host.clone())
    }

    /// Effective runtime listen port (CLI/env override if active, otherwise persisted config port).
    pub fn effective_port(&self) -> u16 {
        let overridden = *self.cli_port_override.lock();
        overridden.unwrap_or_else(|| self.config.lock().port)
    }

    /// Return listener config field names currently pinned by external CLI/environment overrides,
    /// in deterministic order.
    pub fn cli_overridden_fields(&self) -> Vec<&'static str> {
        let host_overridden = self.cli_host_override.lock().is_some();
        let port_overridden = self.cli_port_override.lock().is_some();
        let mut fields = Vec::new();
        if host_overridden {
            fields.push("host");
        }
        if port_overridden {
            fields.push("port");
        }
        fields
    }

    /// Return config field names whose current values differ from the active startup/live
    /// runtime state and therefore require a daemon restart to take effect, in deterministic order.
    /// Fields pinned by external CLI/environment overrides are excluded because restarting with the
    /// same launch arguments keeps the external override active.
    pub fn pending_restart_fields(&self) -> Vec<&'static str> {
        let host_overridden = self.cli_host_override.lock().is_some();
        let port_overridden = self.cli_port_override.lock().is_some();
        let cfg = self.config.lock();
        let mut fields = Vec::new();
        if !host_overridden && cfg.host.trim() != self.startup_host {
            fields.push("host");
        }
        if !port_overridden && cfg.port != self.startup_port {
            fields.push("port");
        }
        if normalize_url_base_str(&cfg.url_base) != self.startup_url_base {
            fields.push("url_base");
        }
        if cfg.max_open_file_handles.max(4) < self.live_open_handles_capacity() {
            fields.push("max_open_file_handles");
        }
        fields
    }

    fn reset_provider_state_after_proxy_change(&self) {
        self.provider_auth_paused.store(false, Ordering::SeqCst);
        *self.provider_limit_backoff_until.lock() = None;
        *self.last_provider_pause_key.lock() = None;
        self.recorded_provider_warnings.lock().clear();
        self.pp_provider_paused_jobs.lock().clear();
        self.deferred_jobs.lock().clear();
        self.deferred_job_rounds.lock().clear();
        self.pool.reset_provider_failures_on_manual_resume();
    }

    /// Atomically serialize a fallible config update, persist the candidate config to disk FIRST,
    /// and publish it into live memory only after disk persistence succeeds.
    ///
    /// Synchronous by design so `config_write_lock` is never held across `.await`.
    pub fn try_update_config_with<R, E, F>(&self, f: F) -> std::result::Result<R, E>
    where
        F: FnOnce(&mut Config) -> std::result::Result<R, E>,
        E: From<NzbError>,
    {
        let _write_guard = self.config_write_lock.lock();
        let mut candidate = self.config.lock().clone();
        let prev_max = candidate.bandwidth_max_bps;
        let prev_proxy = candidate.proxy.clone();
        let prev_auth = AuthExposureSnapshot::from_config(&candidate);

        let result = f(&mut candidate)?;
        self.persist_config_snapshot(&candidate).map_err(E::from)?;

        let proxy_changed = {
            let mut live = self.config.lock();
            *live = candidate;
            self.apply_config_side_effects_locked(prev_max, &prev_proxy, &prev_auth, &mut live)
        };
        self.config_revision.fetch_add(1, Ordering::SeqCst);
        drop(_write_guard);

        if proxy_changed {
            self.reset_provider_state_after_proxy_change();
        }
        self.notify_queue();
        Ok(result)
    }

    pub fn update_config<F: FnOnce(&mut Config)>(&self, f: F) {
        let _write_guard = self.config_write_lock.lock();
        let (proxy_changed, snapshot) = {
            let mut cfg = self.config.lock();
            let prev_max = cfg.bandwidth_max_bps;
            let prev_proxy = cfg.proxy.clone();
            let prev_auth = AuthExposureSnapshot::from_config(&cfg);
            f(&mut cfg);
            let changed =
                self.apply_config_side_effects_locked(prev_max, &prev_proxy, &prev_auth, &mut cfg);
            (changed, cfg.clone())
        };
        let _ = self.persist_config_snapshot(&snapshot);
        self.config_revision.fetch_add(1, Ordering::SeqCst);
        drop(_write_guard);
        if proxy_changed {
            self.reset_provider_state_after_proxy_change();
        }
        self.notify_queue();
    }

    fn notify_queue(&self) {
        self.ui_state_seq.fetch_add(1, Ordering::SeqCst);
        self.queue_notify.notify_waiters();
    }

    /// Return a shared handle to the engine's queue/state notification channel.
    pub fn queue_notify_handle(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.queue_notify)
    }

    /// Wait for the next queue, pause/resume, job, or config notification.
    pub fn wait_queue_notify(&self) -> tokio::sync::futures::Notified<'_> {
        self.queue_notify.notified()
    }

    /// Read-only compact fingerprint of engine state for real-time Web UI SSE updates.
    pub fn ui_event_fingerprint(&self) -> UiEventSnapshot {
        self.check_timed_pause_expiry();
        UiEventSnapshot {
            paused: self.is_global_paused(),
            quota_paused: self.is_quota_paused(),
            pp_paused: self.is_pp_paused(),
            active_downloads: self.active_download_ids.lock().len(),
            pp_running: self.active_postproc_ids.lock().len(),
            download_counter: self.pool.total_bytes_downloaded.load(Ordering::Relaxed),
            speed_bps: self.pool.current_bytes_per_sec().max(0.0).round() as u64,
            history_seq: self.history_update_seq(),
            config_revision: self.config_revision.load(Ordering::SeqCst),
            pending_restart: self.restart_requested() || !self.pending_restart_fields().is_empty(),
            state_seq: self.ui_state_seq.load(Ordering::SeqCst),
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

    pub fn notification_records(&self) -> Vec<NotificationDeliveryRecord> {
        self.notifier.records()
    }

    /// Receive every notification the engine dispatches from now on (see [`Notifier::subscribe`]).
    pub fn subscribe_notices(&self) -> tokio::sync::broadcast::Receiver<Notice> {
        self.notifier.subscribe()
    }

    /// Attach the shared process-wide [`LoggingRuntime`] (used by `nzbrush-host::serve`).
    pub fn attach_logging_runtime(&self, runtime: Arc<LoggingRuntime>) {
        self.log_level.store(runtime.level(), Ordering::Relaxed);
        *self.logging_runtime.lock() = Some(runtime);
    }

    /// Re-apply `[logging]` settings from the current config live (filter level, format, file rotation).
    pub fn apply_logging_config(&self) {
        let cfg = self.config_snapshot();
        let clamped = cfg.logging.clamped_log_level();
        self.log_level.store(clamped, Ordering::Relaxed);
        let log_dir = cfg.effective_log_dir();
        if cfg.logging.log_to_file {
            let _ = std::fs::create_dir_all(&log_dir);
        }
        if let Some(rt) = self.logging_runtime.lock().clone() {
            rt.apply_config(&cfg.logging, log_dir, false);
        }
    }

    /// Human-readable description of active log sinks for API status/get_logs.
    pub fn log_output_mode(&self) -> String {
        if let Some(rt) = self.logging_runtime.lock().as_ref() {
            rt.output_mode_label()
        } else {
            let cfg = self.config_snapshot();
            if cfg.logging.log_to_file {
                "rotating file + in-memory ring buffer".to_string()
            } else {
                "in-memory ring buffer".to_string()
            }
        }
    }

    pub fn record_log(&self, level: u8, component: &str, message: &str) {
        if self.logging_runtime.lock().is_some() {
            match level {
                0 => tracing::warn!(component = %component, "{message}"),
                1 => tracing::info!(component = %component, "{message}"),
                2 => tracing::debug!(component = %component, "{message}"),
                _ => tracing::trace!(component = %component, "{message}"),
            }
            return;
        }
        if level > self.log_level.load(Ordering::Relaxed) {
            return;
        }
        let now = Timestamp::now();
        self.local_logs.lock().push(RuntimeLogEntry {
            time: now.as_second(),
            time_ms: now.as_millisecond(),
            level,
            level_name: log_level_name(level).to_string(),
            component: component.to_string(),
            nzo_id: None,
            server: None,
            message: nzbrush_core::logging::redact_log_message(message),
        });
    }

    pub fn change_job_priority(&self, nzo_id: &str, priority: Priority) -> Result<bool> {
        let Some(prev_job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        if priority == Priority::Paused
            && (prev_job.status.is_postproc()
                || matches!(
                    prev_job.status,
                    JobStatus::Completed | JobStatus::Failed | JobStatus::Deleted
                ))
        {
            return Ok(false);
        }
        if priority == Priority::Force
            && prev_job.status == JobStatus::Paused
            && !prev_job.published
            && self.can_resume_in_postproc(&prev_job).unwrap_or(false)
        {
            let _ = self.store.resume_job_tx(nzo_id, true)?;
        }
        if !self.store.set_job_priority(nzo_id, priority)? {
            return Ok(false);
        }
        if priority == Priority::Paused {
            self.paused_jobs.lock().insert(nzo_id.to_string());
            self.stop_active_streams_for_job(nzo_id);
        } else {
            if priority == Priority::Force {
                self.clear_resume_pause_state(nzo_id);
                self.pp_provider_paused_jobs.lock().remove(nzo_id);
                self.queue_was_active.store(true, Ordering::SeqCst);
            }
            self.refresh_active_streams_for_job(nzo_id, None, priority);
            self.notify_queue();
        }
        Ok(true)
    }

    /// Reload user-editable metadata fields from SQLite so workers writing History or spawning
    /// `X-DNZB-Failure` replacement NZBs never discard edits made while the job was running.
    pub(super) fn refresh_user_editable_job_fields(&self, job: &mut JobRecord) {
        if let Ok(Some(fresh)) = self.store.get_job(&job.nzo_id) {
            job.name = fresh.name;
            job.category = fresh.category;
            job.priority = fresh.priority;
            job.pp_level = fresh.pp_level;
            job.script = fresh.script;
            job.password = fresh.password;
            job.queue_order = fresh.queue_order;
        }
    }

    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }

    pub(super) async fn finalize_failed_job(
        &self,
        job: &mut JobRecord,
        reason: String,
        download_time: u64,
        postproc_time: u64,
    ) -> Result<()> {
        self.finalize_failed_job_with(job, reason, download_time, postproc_time, true)
            .await
    }

    /// Fails a job whose post-processing the user aborted. The job did not fail on its
    /// own, so no replacement NZB is fetched from its failure URL.
    pub(super) async fn finalize_aborted_job(
        &self,
        job: &mut JobRecord,
        reason: String,
        download_time: u64,
        postproc_time: u64,
    ) -> Result<()> {
        self.finalize_failed_job_with(job, reason, download_time, postproc_time, false)
            .await
    }

    async fn finalize_failed_job_with(
        &self,
        job: &mut JobRecord,
        reason: String,
        download_time: u64,
        postproc_time: u64,
        fetch_replacement: bool,
    ) -> Result<()> {
        self.refresh_user_editable_job_fields(job);
        let cfg = self.config_snapshot();
        let secrets = collect_config_secrets(&cfg);
        let clean_reason =
            scrub_secrets_in_text(&sanitize_error_paths_for_config(&reason, &cfg), &secrets);
        job.status = JobStatus::Failed;
        job.fail_message = clean_reason.clone();
        for w in &mut job.warnings {
            *w = scrub_secrets_in_text(w, &secrets);
        }
        for entry in &mut job.stage_log {
            for act in &mut entry.actions {
                *act = scrub_secrets_in_text(act, &secrets);
            }
        }
        job.completed_at = Some(Timestamp::now().as_second());
        self.clear_clean_resume_cache_for_job(&job.nzo_id);
        let _ = self.store.clear_postproc_checkpoint(&job.nzo_id);
        self.store.update_job_progress(job)?;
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
        if cfg.new_nzb_on_failure && fetch_replacement {
            match self.resolve_job_failure_url(job.failure_url.as_deref()) {
                Ok(Some(fail_url)) => {
                    let safe_origin = redact_url_secrets(&fail_url);
                    let opts = AddJobOptions {
                        name: Some(job.name.clone()),
                        category: Some(job.category.clone()),
                        pp: Some(job.pp_level),
                        script: Some(job.script.clone()),
                        password: job.password.clone(),
                        source_kind: "failure_replacement".into(),
                        source_origin: safe_origin,
                        ..Default::default()
                    };
                    let _ = self.add_nzb_url(&fail_url, opts).await;
                }
                Ok(None) => {}
                Err(msg) => {
                    let _ = self.record_warning("WARNING", msg);
                }
            }
        }

        // Activate any paused duplicate candidate waiting on this job!
        if let Ok(active) = self.store.list_active_jobs() {
            for cand in active {
                if cand.duplicate_of.as_deref() == Some(job.nzo_id.as_str()) && cand.paused {
                    let _ = self.resume_job_async(&cand.nzo_id).await;
                    let _ = self.change_job_priority(&cand.nzo_id, Priority::Normal);
                    break;
                }
            }
        }

        Ok(())
    }

    pub(super) fn record_history_entry(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
    ) -> Result<()> {
        self.record_history_entry_with_perf(job, download_time, postproc_time, None, None)
    }

    pub(super) fn record_history_entry_with_perf(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
        perf_telemetry: Option<nzbrush_core::state::JobPerfTelemetry>,
        stage_timings: Option<nzbrush_core::state::StageTimings>,
    ) -> Result<()> {
        let mut rec = self.history_record_for(job, download_time, postproc_time);
        rec.perf_telemetry = perf_telemetry;
        rec.stage_timings = stage_timings;
        self.store.upsert_history(&rec)
    }

    /// Jobs owned by post-processing, projected as active History rows. A job that has
    /// finished its transfer but holds no PP slot yet reads `Queued`; claimed jobs carry
    /// their current stage under the public History names.
    pub fn active_postproc_history(&self) -> Result<Vec<ActiveHistoryRow>> {
        let running = self.active_postproc_ids.lock().clone();
        let fetching = self.par2_fetch_progress();
        let mut out = Vec::new();
        for job in self.store.list_active_jobs()? {
            if !job.status.is_postproc() || fetching.contains_key(&job.nzo_id) {
                continue;
            }
            let running = running.contains(&job.nzo_id);
            let status = match job.status {
                JobStatus::Verifying if !running => "Queued",
                JobStatus::Unpacking => "Extracting",
                JobStatus::RunningScript => "Running",
                other => other.as_str(),
            };
            let action_line = match job.status {
                JobStatus::RunningScript if running => format!("Running script: {}", job.script),
                _ => String::new(),
            };
            let mut record = self.history_record_for(&job, 0, 0);
            record.status = status.to_string();
            // Not finished yet: no completion time.
            record.completed = 0;
            out.push(ActiveHistoryRow {
                record,
                running,
                action_line,
                time_added: job.created_at,
            });
        }
        Ok(out)
    }

    fn history_record_for(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
    ) -> HistoryRecord {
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
        let cfg_snap = self.config_snapshot();
        let secrets = collect_config_secrets(&cfg_snap);
        let safe_fail_message = scrub_secrets_in_text(
            &sanitize_error_paths_for_config(&job.fail_message, &cfg_snap),
            &secrets,
        );
        let safe_stage_log: Vec<StageLogEntry> = job
            .stage_log
            .iter()
            .map(|e| StageLogEntry {
                name: e.name.clone(),
                actions: e
                    .actions
                    .iter()
                    .map(|a| scrub_secrets_in_text(a, &secrets))
                    .collect(),
            })
            .collect();
        HistoryRecord {
            nzo_id: job.nzo_id.clone(),
            name: scrub_secrets_in_text(&job.name, &secrets),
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
            fail_message: safe_fail_message,
            bytes: total_bytes,
            storage: storage_str,
            path: path_str,
            completed: job
                .completed_at
                .unwrap_or_else(|| Timestamp::now().as_second()),
            download_time,
            postproc_time,
            archived: false,
            stage_log: safe_stage_log,
            retry_count: job.retry_count,
            password: job.password.clone(),
            failure_url: job.failure_url.clone(),
            content_hash: job.content_hash.clone(),
            perf_telemetry: None,
            stage_timings: None,
        }
    }
}

/// Stop flags of one running post-processing worker. `stop` is what the PP stages and PAR2
/// fetches poll; shutdown and `cancel_pp` both raise it. `user` is set only by `cancel_pp`,
/// which turns the stop into a Failed result instead of a resumable interruption.
#[derive(Clone, Default)]
struct PostProcCancel {
    stop: Arc<AtomicBool>,
    user: Arc<AtomicBool>,
    fetch: Arc<Par2FetchProgress>,
}

/// Live counters behind [`Par2FetchSnapshot`]; `active` is raised only while recovery
/// articles are in flight.
#[derive(Default)]
struct Par2FetchProgress {
    active: AtomicBool,
    selected_bytes: AtomicU64,
    done_bytes: AtomicU64,
    missing_bytes: AtomicU64,
    /// Recovery articles that failed in earlier rounds of this post-processing run; they
    /// are not recorded per segment, so a later round starts from this total.
    failed_recovery_bytes: AtomicU64,
}

impl Par2FetchProgress {
    fn snapshot(&self) -> Par2FetchSnapshot {
        Par2FetchSnapshot {
            selected_bytes: self.selected_bytes.load(Ordering::Relaxed),
            done_bytes: self.done_bytes.load(Ordering::Relaxed),
            missing_bytes: self.missing_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Completion barrier for a background `nzbrush-direct-unpack` OS thread.
/// Signaled strictly after `run_direct_unpack_worker` and `DirectUnpacker::drop`
/// (including `_UNPACK_<nzo_id>` removal) have completely finished.
pub(in crate::engine) struct DirectUnpackWorkerBarrier {
    done: AtomicBool,
    notify: tokio::sync::Notify,
}

impl DirectUnpackWorkerBarrier {
    pub(in crate::engine) fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        }
    }

    pub(in crate::engine) fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub(in crate::engine) fn signal_done(&self) {
        self.done.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub(in crate::engine) async fn wait(&self) {
        if self.is_done() {
            return;
        }
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_done() {
            return;
        }
        notified.await;
    }
}

/// Live Direct Unpack state for a job: consumed-volume counter and set volume count while
/// downloading, plus teardown barriers for any spawned `nzbrush-direct-unpack` OS threads.
#[derive(Default)]
pub(in crate::engine) struct DirectUnpackProgress {
    pub(in crate::engine) live: Option<(Arc<AtomicUsize>, Option<usize>)>,
    pub(in crate::engine) barriers: Vec<Arc<DirectUnpackWorkerBarrier>>,
}

pub(in crate::engine) type DirectUnpackProgressMap = Mutex<HashMap<String, DirectUnpackProgress>>;

pub(in crate::engine) async fn await_direct_unpack_worker_exit_in(
    progress_map: &DirectUnpackProgressMap,
    nzo_id: &str,
) {
    loop {
        let pending: Vec<Arc<DirectUnpackWorkerBarrier>> = {
            let mut guard = progress_map.lock();
            let Some(entry) = guard.get_mut(nzo_id) else {
                return;
            };
            entry.barriers.retain(|b| !b.is_done());
            if entry.barriers.is_empty() {
                if entry.live.is_none() {
                    guard.remove(nzo_id);
                }
                return;
            }
            entry.barriers.clone()
        };
        for barrier in &pending {
            barrier.wait().await;
        }
    }
}

fn format_direct_unpack_progress(done: usize, total: Option<usize>) -> Option<String> {
    if done == 0 {
        return None;
    }
    Some(match total {
        Some(total) if total >= done => {
            let width = total.to_string().len().max(2);
            format!("{done:0width$}/{total:0width$}")
        }
        _ => format!("{done:02}"),
    })
}

/// Number of volumes in the job's RAR set when every RAR volume in the NZB belongs to one
/// set; `None` when there is no set or several.
fn single_rar_set_volume_count<'a>(names: impl Iterator<Item = &'a str>) -> Option<usize> {
    let mut key: Option<(String, nzbrush_core::archive::RarVolumeScheme)> = None;
    let mut count = 0usize;
    for name in names {
        let Some(v) = nzbrush_core::archive::parse_rar_volume_name(name) else {
            continue;
        };
        let this = (v.stem.to_ascii_lowercase(), v.scheme);
        match &key {
            None => key = Some(this),
            Some(k) if *k == this => {}
            Some(_) => return None,
        }
        count += 1;
    }
    (count > 0).then_some(count)
}

/// Unregisters a download's Direct Unpack progress when the download phase ends.
struct DirectUnpackProgressGuard<'a> {
    map: &'a Mutex<HashMap<String, DirectUnpackProgress>>,
    nzo_id: String,
}

impl Drop for DirectUnpackProgressGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.map.lock();
        if let Some(entry) = guard.get_mut(&self.nzo_id) {
            entry.live = None;
            entry.barriers.retain(|b| !b.is_done());
            if entry.barriers.is_empty() {
                guard.remove(&self.nzo_id);
            }
        }
    }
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

/// Mutex-backed `HashSet<String>` maintaining an atomic length mirror so per-segment pause and
/// cancel checks avoid lock acquisition and cloning when the set is empty.
pub(super) struct TrackedStringSet {
    inner: Mutex<HashSet<String>>,
    len: AtomicUsize,
}

pub(super) struct TrackedStringSetGuard<'a> {
    guard: parking_lot::MutexGuard<'a, HashSet<String>>,
    len: &'a AtomicUsize,
    mutated: bool,
}

impl TrackedStringSet {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(HashSet::new()),
            len: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.len.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(super) fn contains(&self, value: &str) -> bool {
        !self.is_empty() && self.inner.lock().contains(value)
    }

    #[inline]
    pub(super) fn lock(&self) -> TrackedStringSetGuard<'_> {
        TrackedStringSetGuard {
            guard: self.inner.lock(),
            len: &self.len,
            mutated: false,
        }
    }
}

impl std::ops::Deref for TrackedStringSetGuard<'_> {
    type Target = HashSet<String>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for TrackedStringSetGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.mutated = true;
        &mut self.guard
    }
}

impl Drop for TrackedStringSetGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.mutated {
            self.len.store(self.guard.len(), Ordering::Release);
        }
    }
}

fn normalize_url_base_str(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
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

/// If `dir` contains exactly one regular file and zero subdirectories, return that file's path.
pub(super) fn single_file_storage_path(dir: &Path) -> Option<PathBuf> {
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
