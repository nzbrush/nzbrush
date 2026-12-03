use crate::fault::FaultInjector;
use crate::http_client::fetch_nzb_url;
use crate::indexer::{search_indexers, IndexerSearchResponse};
use crate::notify::{NotificationDeliveryRecord, Notifier};
use crate::postproc::{run_post_processing, Par2VolumeFetcher, PostProcResult};
use crate::rss::{
    evaluate_rss_rules, fetch_rss_feed, reevaluate_stored_feed_items, RssPollReport,
};
use crate::scripts::{run_end_of_queue_script, run_pre_queue_script};
use crate::watch::{WatchScanReport, WatchScanner};
use jiff::tz::Offset;
use jiff::Timestamp;
use futures::stream::{FuturesUnordered, StreamExt};
use nzbrush_core::archive::{is_first_rar_volume, DirectUnpacker, ExtractReport};
use nzbrush_core::category::{
    extract_filename_category_prefix, resolve_category, CategoryInputs,
};
use nzbrush_core::config::{
    CategoryConfig, Config, DupAction, NotifyEvent, PostProcessLevel, Priority, ScheduleAction,
    ServerConfig,
};
use nzbrush_core::dedup::{check_duplicate, DupDecision};
use nzbrush_core::error::{NzbError, Result};
use nzbrush_core::nzb::{
    extract_braced_password, extract_nzbs_from_container, parse_nzb, strip_braced_password,
};
use nzbrush_core::par2::{load_par2_files, StreamingPar2Verifier};
use nzbrush_core::schedule::{due_schedules_at, startup_effective_actions};
use nzbrush_core::state::{
    HistoryRecord, JobFileRecord, JobRecord, JobSegmentRecord, JobSource, JobStatus,
    QueueRepairReport, RssItemRecord, SegmentState, StateStore,
};
use nzbrush_core::storage::{FileAssembler, ResourceLimiter};
use nzbrush_core::yenc::decode_yenc;
use nzbrush_nntp::pool::{ProviderPool, RequiredServerFailure};
use nzbrush_nntp::protocol::NntpError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Options supplied when submitting an NZB via API/UI/Watch/RSS/Indexer.
#[derive(Debug, Clone, Default)]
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
    pub current_bytes_per_sec: f64,
    pub expiry_warnings: Vec<String>,
}

/// Hand-off payload passed from Download worker to concurrent Post-Processing worker.
struct PendingPostProcData {
    streaming_par2: StreamingPar2Verifier,
    direct_unpack_report: Option<ExtractReport>,
    download_time: u64,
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

/// Core NZBrush orchestration engine coordinating concurrent download & post-processing,
/// PAR2, Direct Unpack, watch folder, RSS, indexers, schedules, scripts, and notifications.
pub struct NzbEngine {
    pub config: Mutex<Config>,
    config_path: Mutex<Option<PathBuf>>,
    pub store: Arc<StateStore>,
    pub pool: Arc<ProviderPool>,
    pub limiter: Arc<ResourceLimiter>,
    pub faults: Arc<FaultInjector>,
    pub notifier: Arc<Notifier>,
    watch_scanner: WatchScanner,

    /// Real async semaphores enforcing `max_inflight_articles` and `max_open_file_handles`.
    inflight_sem: Arc<Semaphore>,
    open_handles_sem: Arc<Semaphore>,
    /// Handoff map between Download worker and concurrent Post-Processing worker.
    pending_postproc: Mutex<HashMap<String, PendingPostProcData>>,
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
    /// Maps nzo_id -> indexer header password (not persisted in plain logs)
    indexer_passwords: Mutex<HashMap<String, String>>,
    /// Tracks whether queue was previously non-empty to fire end-of-queue script/notification exactly once
    queue_was_active: AtomicBool,
    completed_since_idle: AtomicUsize,
    quota_bytes_used: AtomicU64,
    restart_requested: AtomicBool,
    restart_notify: Arc<tokio::sync::Notify>,
}

impl NzbEngine {
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        cfg.ensure_dirs()?;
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

        let inflight_sem = Arc::new(Semaphore::new(cfg.max_inflight_articles.max(1)));
        let open_handles_sem = Arc::new(Semaphore::new(cfg.max_open_file_handles.max(4)));

        let engine = Arc::new(Self {
            config: Mutex::new(cfg),
            config_path: Mutex::new(None),
            store,
            pool,
            limiter,
            faults: Arc::new(FaultInjector::new()),
            notifier: Arc::new(Notifier::new()),
            watch_scanner: WatchScanner::new(),
            inflight_sem,
            open_handles_sem,
            pending_postproc: Mutex::new(HashMap::new()),
            active_download_ids: Mutex::new(HashSet::new()),
            active_postproc_ids: Mutex::new(HashSet::new()),
            global_paused: AtomicBool::new(false),
            pp_paused: AtomicBool::new(false),
            quota_paused: AtomicBool::new(false),
            paused_categories: Mutex::new(HashSet::new()),
            paused_jobs: Mutex::new(HashSet::new()),
            cancelled_jobs: Mutex::new(HashSet::new()),
            last_pause_reason: Mutex::new(None),
            indexer_passwords: Mutex::new(HashMap::new()),
            queue_was_active: AtomicBool::new(false),
            completed_since_idle: AtomicUsize::new(0),
            quota_bytes_used: AtomicU64::new(0),
            restart_requested: AtomicBool::new(false),
            restart_notify: Arc::new(tokio::sync::Notify::new()),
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

    /// Bind a TOML configuration path so runtime config mutations persist across restarts.
    pub fn set_config_path(&self, path: PathBuf) {
        *self.config_path.lock() = Some(path);
    }

    /// Persist the current in-memory configuration to `config_path` if configured.
    pub fn persist_config(&self) -> Result<()> {
        let Some(path) = self.config_path.lock().clone() else {
            return Ok(());
        };
        let cfg = self.config.lock().clone();
        cfg.save_toml(&path)
    }

    pub fn config_snapshot(&self) -> Config {
        self.config.lock().clone()
    }

    pub fn update_config<F: FnOnce(&mut Config)>(&self, f: F) {
        {
            let mut cfg = self.config.lock();
            f(&mut cfg);
            self.pool.update_proxy(cfg.proxy.clone());
            self.pool.limiter.set_limit(cfg.bandwidth_limit_bps);
        }
        let _ = self.persist_config();
    }

    pub fn diagnostics(&self) -> EngineDiagnostics {
        let m = &self.limiter.metrics;
        let expiry_warnings: Vec<String> = self
            .pool
            .check_expiry_alerts()
            .into_iter()
            .map(|(_, msg)| msg)
            .collect();
        EngineDiagnostics {
            global_paused: self.global_paused.load(Ordering::Relaxed),
            pp_paused: self.pp_paused.load(Ordering::Relaxed),
            paused_categories: self.paused_categories.lock().iter().cloned().collect(),
            bandwidth_limit_bps: self.pool.limiter.limit_bps(),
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
        self.store
            .move_job_files_direction(nzo_id, &indices, direction, size)
    }

    /// Sort active queue jobs by field and direction.
    pub fn sort_queue(&self, sort_by: &str, ascending: bool) -> Result<bool> {
        self.store.sort_active_jobs(sort_by, ascending)
    }

    /// Spawn all 5 background daemon loops:
    /// 1. Concurrent download worker
    /// 2. Concurrent post-processing worker (runs in parallel while next job downloads!)
    /// 3. Periodic watch-folder scanner
    /// 4. Periodic RSS poller (honors `rss_rate_secs` or `rss_rate_mins`)
    /// 5. Periodic schedule ticker (fires due schedules promptly when crossing minute boundaries)
    pub fn spawn_background_loops(self: &Arc<Self>) -> BackgroundLoops {
        let mut handles = Vec::new();

        // 1. Download worker loop
        let dl_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                match dl_eng.download_next_job().await {
                    Ok(true) => continue,
                    Ok(false) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
                }
            }
        }));

        // 2. Concurrent Post-Processing worker loop
        let pp_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                match pp_eng.postproc_next_job().await {
                    Ok(true) => continue,
                    Ok(false) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
                }
            }
        }));

        // 3. Watch-folder loop
        let w_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let secs = w_eng.config_snapshot().watch_dir_scan_secs.max(1);
                let _ = w_eng.scan_watch_dir(true).await;
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        }));

        // 4. Periodic RSS polling loop
        // When an enabled schedule has `ScheduleAction::ReadRss`, scheduled execution owns
        // automatic RSS reads and regular periodic polling is paused (manual `rss_now` still works).
        let rss_eng = self.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let interval_secs = {
                    let c = rss_eng.config.lock();
                    c.rss_rate_secs
                        .unwrap_or_else(|| c.rss_rate_mins.max(1) * 60)
                        .max(1)
                };
                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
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

        // 5. Periodic Schedule ticker loop (fires due actions when crossing each minute)
        let sch_eng = self.clone();
        handles.push(tokio::spawn(async move {
            let mut last_fired_key: Option<(i16, i16, i8, i8)> = None;
            loop {
                let poll_ms = sch_eng.config.lock().schedule_poll_ms.clamp(50, 5000);
                let now = Timestamp::now();
                let zdt = Offset::UTC.to_datetime(now);
                let key = (zdt.year(), zdt.day_of_year(), zdt.hour(), zdt.minute());
                if last_fired_key != Some(key) {
                    last_fired_key = Some(key);
                    let _ = sch_eng.run_schedules_at(now).await;
                }
                tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            }
        }));

        BackgroundLoops { handles }
    }

    // =========================================================================
    // Queue & Control Operations
    // =========================================================================

    pub async fn pause_global(&self, reason: Option<String>) {
        self.global_paused.store(true, Ordering::SeqCst);
        *self.last_pause_reason.lock() = reason.clone();
        self.pool.disconnect_idle().await;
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

    pub async fn resume_global(&self) {
        self.global_paused.store(false, Ordering::SeqCst);
        self.quota_paused.store(false, Ordering::SeqCst);
        *self.last_pause_reason.lock() = None;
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
    }

    pub fn is_pp_paused(&self) -> bool {
        self.pp_paused.load(Ordering::SeqCst)
    }

    pub fn pause_category(&self, cat: &str) {
        self.paused_categories
            .lock()
            .insert(cat.to_ascii_lowercase());
    }

    pub fn resume_category(&self, cat: &str) {
        self.paused_categories
            .lock()
            .remove(&cat.to_ascii_lowercase());
    }

    pub fn set_speed_limit(&self, bps: u64) {
        {
            let mut cfg = self.config.lock();
            cfg.bandwidth_limit_bps = bps;
            cfg.speedlimit_percent = None;
            self.pool.limiter.set_limit(bps);
        }
        let _ = self.persist_config();
    }

    /// Update speed limit with optional percentage metadata (for `speedlimit` 0..=100% API semantics).
    pub fn set_speed_limit_spec(&self, bps: u64, percent: Option<u8>) {
        {
            let mut cfg = self.config.lock();
            cfg.bandwidth_limit_bps = bps;
            cfg.speedlimit_percent = percent;
            self.pool.limiter.set_limit(bps);
        }
        let _ = self.persist_config();
    }

    /// Update configured max line bandwidth and recompute active limit if a percentage cap is active.
    pub fn set_bandwidth_max(&self, max_bps: u64) {
        {
            let mut cfg = self.config.lock();
            cfg.bandwidth_max_bps = max_bps;
            if let Some(pct) = cfg.speedlimit_percent {
                let eff = if pct == 0 || max_bps == 0 {
                    0
                } else {
                    ((max_bps as u128 * pct as u128) / 100) as u64
                };
                cfg.bandwidth_limit_bps = eff;
                self.pool.limiter.set_limit(eff);
            }
        }
        let _ = self.persist_config();
    }

    pub fn reset_quota(&self) {
        self.quota_bytes_used.store(0, Ordering::SeqCst);
        self.pool.reset_quotas();
        let auto_resume = self.config.lock().quota_resume;
        if self.quota_paused.swap(false, Ordering::SeqCst) && auto_resume {
            self.global_paused.store(false, Ordering::SeqCst);
        }
    }

    pub fn pause_job(&self, nzo_id: &str) -> Result<bool> {
        self.paused_jobs.lock().insert(nzo_id.to_string());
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
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        job.paused = false;
        if job.status == JobStatus::Paused {
            job.status = JobStatus::Queued;
        }
        self.store.update_job(&job)?;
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
        Ok(true)
    }

    pub fn change_job_priority(&self, nzo_id: &str, priority: Priority) -> Result<bool> {
        let Some(mut job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        job.priority = priority;
        if priority == Priority::Paused {
            job.paused = true;
            if job.status == JobStatus::Queued {
                job.status = JobStatus::Paused;
            }
        } else if priority == Priority::Force {
            job.paused = false;
            if job.status == JobStatus::Paused {
                job.status = JobStatus::Queued;
            }
        }
        self.store.update_job(&job)?;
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
        self.cancelled_jobs.lock().insert(nzo_id.to_string());
        self.pending_postproc.lock().remove(nzo_id);
        let Some(job) = self.store.get_job(nzo_id)? else {
            return Ok(false);
        };
        let existed = self.store.delete_job(nzo_id)?;
        if del_files && job.work_dir.exists() {
            let _ = std::fs::remove_dir_all(&job.work_dir);
        }
        Ok(existed)
    }

    pub fn delete_job_file(&self, nzo_id: &str, file_index: usize) -> Result<bool> {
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
        self.store.queue_repair(&dl_dir)
    }

    pub fn request_restart(&self) {
        self.restart_requested.store(true, Ordering::SeqCst);
        self.restart_notify.notify_waiters();
    }

    pub fn restart_requested(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
    }

    pub async fn wait_for_restart(&self) {
        if self.restart_requested.load(Ordering::SeqCst) {
            return;
        }
        self.restart_notify.notified().await;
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

    async fn ingest_single_nzb(
        &self,
        entry_name: &str,
        raw: &[u8],
        opts: AddJobOptions,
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
        let mut paused = report.recovered_incomplete || priority == Priority::Paused;
        let mut duplicate_of: Option<String> = None;
        if fail_immediately.is_none() {
            match check_duplicate(&self.store, &cfg, &job_name, &nzb.content_hash)? {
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

        let nzo_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
        let work_dir = cfg.download_dir.join(&nzo_id);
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

        let order = self.store.next_queue_order()?;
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
            work_dir,
            final_dir: None,
            queue_order: order,
            created_at: Timestamp::now().as_second(),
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

        self.store.insert_job(&job, &nzb)?;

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

    /// Poll all enabled RSS feeds with per-feed failure isolation.
    pub async fn poll_rss(&self, force_download_initial: bool) -> Result<RssPollReport> {
        let cfg = self.config_snapshot();
        let mut report = RssPollReport::default();
        let now = Timestamp::now().as_second();

        for feed in cfg.rss_feeds.iter().filter(|f| f.enabled) {
            report.feeds_polled += 1;
            let entries = match fetch_rss_feed(&cfg, feed).await {
                Ok(e) => e,
                Err(err) => {
                    // Single RSS URL failure MUST NOT stop remaining feeds
                    report.feeds_failed.push((feed.name.clone(), err.to_string()));
                    continue;
                }
            };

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
            ScheduleAction::ResumeDownload => self.global_paused.store(false, Ordering::SeqCst),
            ScheduleAction::PausePostProc => self.pp_paused.store(true, Ordering::SeqCst),
            ScheduleAction::ResumePostProc => self.pp_paused.store(false, Ordering::SeqCst),
            ScheduleAction::SpeedLimit { bps } => self.set_speed_limit(*bps),
            ScheduleAction::EnableServer { server } => {
                self.pool.set_server_enabled(server, true);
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
            // Skip jobs that have already finished downloading and are in/awaiting post-processing
            if matches!(
                job.status,
                JobStatus::Verifying
                    | JobStatus::Repairing
                    | JobStatus::Unpacking
                    | JobStatus::RunningScript
                    | JobStatus::Moving
            ) {
                continue;
            }
            if active_dl.contains(&job.nzo_id) || active_pp.contains(&job.nzo_id) {
                continue;
            }

            let is_top = seen_non_pp == 0;
            seen_non_pp += 1;

            let is_force = job.priority == Priority::Force;

            if job.paused || job.status == JobStatus::Paused || job.priority == Priority::Paused {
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
        if self.pp_paused.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let jobs = self.store.list_active_jobs()?;
        if jobs.is_empty() {
            return Ok(None);
        }
        let active_dl = self.active_download_ids.lock().clone();
        let active_pp = self.active_postproc_ids.lock().clone();

        for job in jobs {
            if job.status == JobStatus::Verifying
                && !job.paused
                && !active_dl.contains(&job.nzo_id)
                && !active_pp.contains(&job.nzo_id)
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
        self.store.update_job(&job)?;

        let dl_outcome = self.download_job_files(&mut job).await?;
        let download_time = dl_start.elapsed().as_secs();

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
            DownloadPhaseOutcome::PausedByUser => {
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
                self.pause_global(Some(format!(
                    "Required server '{}' failed: {}",
                    req_fail.server_name, req_fail.reason
                )))
                .await;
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
                self.finalize_failed_job(&mut job, reason, download_time, 0)
                    .await?;
                drop(_guard);
                self.check_idle_and_end_of_queue().await?;
                Ok(true)
            }
            DownloadPhaseOutcome::ReadyForPostProc {
                streaming_par2,
                direct_unpack_report,
            } => {
                self.pending_postproc.lock().insert(
                    job.nzo_id.clone(),
                    PendingPostProcData {
                        streaming_par2,
                        direct_unpack_report,
                        download_time,
                    },
                );
                job.status = JobStatus::Verifying;
                self.store.update_job(&job)?;
                // Release download claim so concurrent PP worker can immediately pick up this job
                // while the download worker starts downloading the next job in the queue!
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

        let handoff = self.pending_postproc.lock().remove(&job.nzo_id);
        let (streaming_par2, direct_unpack_report, download_time) = match handoff {
            Some(d) => (Some(d.streaming_par2), d.direct_unpack_report, d.download_time),
            None => (None, None, 0),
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
            &mut job,
            &primary_group,
            streaming_par2.as_ref(),
            direct_unpack_report,
            idx_pw.as_deref(),
            &fetcher,
            &self.faults,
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
                job.final_dir = Some(final_dir.clone());
                job.published = true;
                job.status = JobStatus::Completed;
                job.completed_at = Some(Timestamp::now().as_second());
                job.stage_log.extend(stages);
                self.store.update_job(&job)?;
                self.record_history_entry(&job, download_time, pp_time)?;
                self.completed_since_idle.fetch_add(1, Ordering::SeqCst);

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
            Ok(PostProcResult::Paused { reason, stages }) => {
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = reason;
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
            Err(NzbError::DiskFull(msg)) => {
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = msg.clone();
                self.store.update_job(&job)?;
                self.notifier
                    .dispatch(
                        &pp_cfg,
                        NotifyEvent::DiskFull,
                        "Complete Disk Full",
                        &msg,
                        Some(&job.category),
                        Some(&job.nzo_id),
                    )
                    .await;
            }
            Err(e) => {
                // Recoverable fault (e.g., publish boundary fault): preserve job state!
                job.status = JobStatus::Paused;
                job.paused = true;
                job.fail_message = e.to_string();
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
                if completed_cnt > 0 {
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
                            &format!("Finished {completed_cnt} job(s)"),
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
        let files = self.store.get_job_files(&job.nzo_id)?;
        let mut checked = 0usize;
        let mut missing = 0usize;
        for f in files.iter().filter(|f| !f.deleted && !f.is_par2_recovery) {
            let segs = self.store.get_file_segments(&job.nzo_id, f.file_index)?;
            let group = f.groups.first().map(|s| s.as_str());
            if let Some(first) = segs.first() {
                checked += 1;
                let bid = format!("<{}>", first.message_id.trim_matches(|c| c == '<' || c == '>'));
                if !self
                    .pool
                    .stat_article(&bid, group, job.post_date)
                    .await
                    .unwrap_or(false)
                {
                    missing += 1;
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
        let cfg = self.config_snapshot();
        std::fs::create_dir_all(&job.work_dir)?;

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
            return Ok(DownloadPhaseOutcome::Failed(
                "Job contains no downloadable files (missing or empty NZB)".into(),
            ));
        }
        ordered_files.sort_by_key(|f| (!f.is_par2, f.file_index));

        let mut streaming_par2 = StreamingPar2Verifier::default();
        let mut direct_unpacker: Option<DirectUnpacker> = if cfg.direct_unpack
            && job.pp_level.as_i32() >= PostProcessLevel::Unpack.as_i32()
        {
            Some(DirectUnpacker::new(
                job.work_dir.join(format!("_UNPACK_{}", job.nzo_id)),
                cfg.flat_unpack,
            ))
        } else {
            None
        };

        let mut missing_data_segments = 0usize;
        let has_par2_recovery = all_files.iter().any(|f| !f.deleted && f.is_par2_recovery);
        let max_conns_concurrency: usize = cfg
            .servers
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.connections)
            .sum::<usize>()
            .max(1);

        for file in ordered_files {
            if self.cancelled_jobs.lock().contains(&job.nzo_id) {
                return Ok(DownloadPhaseOutcome::Cancelled);
            }
            if self.should_pause_download(job) {
                self.store.update_job(job)?;
                return Ok(DownloadPhaseOutcome::PausedByUser);
            }

            // Enforce `max_open_file_handles` with a real async semaphore permit
            let _handle_permit = self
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

            // Reconcile any previously persisted verified segments against disk
            let persisted_verified = self
                .store
                .get_verified_segments_for_file(&job.nzo_id, file.file_index)?;
            if !persisted_verified.is_empty() {
                let rep = assembler.reconcile_from_disk(
                    file.actual_total_size,
                    file.declared_crc32,
                    persisted_verified,
                )?;
                for bad_seg in rep.invalidated_segments {
                    self.store.mark_segment_state(
                        &job.nzo_id,
                        file.file_index,
                        bad_seg,
                        SegmentState::Pending,
                        0,
                    )?;
                }
            }

            let segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
            let pending: Vec<JobSegmentRecord> = segments
                .into_iter()
                .filter(|s| s.state != SegmentState::Verified)
                .collect();

            if !pending.is_empty() {
                let group = file.groups.first().cloned();
                // Stream pipelined batches with FuturesUnordered bounded by `max_inflight_articles`
                // and provider connection concurrency so each completed batch enters decode+write
                // immediately without waiting for slower batches in a wave.
                let max_inflight = cfg.max_inflight_articles.max(1);
                let batch_size = cfg.articles_per_request.max(1).min(max_inflight);
                let mut chunk_iter = pending
                    .chunks(batch_size)
                    .map(|c| c.to_vec())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .peekable();

                let mut inflight = FuturesUnordered::new();

                // Drive batches without ever blocking on `inflight_sem` while `inflight` is non-empty,
                // because `FuturesUnordered` only polls futures (and releases their permits) during `.next().await`.
                loop {
                    while !self.cancelled_jobs.lock().contains(&job.nzo_id)
                        && !self.should_pause_download(job)
                        && inflight.len() < max_conns_concurrency
                    {
                        let Some(next_len) = chunk_iter.peek().map(|b| b.len()) else {
                            break;
                        };
                        let permits = (next_len.max(1)).min(max_inflight) as u32;
                        let inflight_permit = if inflight.is_empty() {
                            self.inflight_sem
                                .clone()
                                .acquire_many_owned(permits)
                                .await
                                .map_err(|_| {
                                    NzbError::Storage("Inflight article limiter closed".into())
                                })?
                        } else {
                            match self.inflight_sem.clone().try_acquire_many_owned(permits) {
                                Ok(p) => p,
                                Err(_) => break,
                            }
                        };
                        let seg_batch = chunk_iter.next().unwrap();
                        inflight.push(fetch_segment_batch(
                            self.pool.clone(),
                            seg_batch,
                            group.clone(),
                            job.post_date,
                            inflight_permit,
                        ));
                    }

                    let Some((seg_batch, outcome)) = inflight.next().await else {
                        break;
                    };

                    if let Some(req_fail) = outcome.required_failure {
                        let _ = assembler.flush_available();
                        return Ok(DownloadPhaseOutcome::PausedByRequiredServer(req_fail));
                    }

                    if !outcome.quota_alerts.is_empty() {
                        let msg = format!(
                            "Provider quota exceeded: {}",
                            outcome.quota_alerts.join(", ")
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

                    for (seg, res) in seg_batch.into_iter().zip(outcome.results) {
                        match res {
                            Ok((first_srv, first_raw)) => {
                                // Decode yEnc and, on corrupt body / CRC mismatch, fail over ONLY
                                // this segment to backup providers excluding servers that returned
                                // corrupt payloads.
                                let mut excluded_srvs = HashSet::new();
                                let decoded_frame = match decode_yenc(&first_raw) {
                                    Ok(f) => Ok(f),
                                    Err(first_err) => {
                                        excluded_srvs.insert(first_srv.clone());
                                        let mut last_err = first_err;
                                        let mut recovered = None;
                                        let bid = format!(
                                            "<{}>",
                                            seg.message_id.trim_matches(|c| c == '<' || c == '>')
                                        );
                                        loop {
                                            let fb = self
                                                .pool
                                                .fetch_batch_excluding(
                                                    std::slice::from_ref(&bid),
                                                    group.as_deref(),
                                                    job.post_date,
                                                    &excluded_srvs,
                                                )
                                                .await;
                                            if let Some(req_fail) = fb.required_failure {
                                                let _ = assembler.flush_available();
                                                return Ok(
                                                    DownloadPhaseOutcome::PausedByRequiredServer(
                                                        req_fail,
                                                    ),
                                                );
                                            }
                                            match fb.results.into_iter().next() {
                                                Some(Ok((backup_srv, backup_raw))) => {
                                                    match decode_yenc(&backup_raw) {
                                                        Ok(frame) => {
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
                                        match recovered {
                                            Some(frame) => Ok(frame),
                                            None => Err(last_err),
                                        }
                                    }
                                };

                                match decoded_frame {
                                    Ok(frame) => {
                                        let decoded_len = frame.data.len() as u64;
                                        assembler.set_fault(self.faults.current_storage_fault());
                                        match assembler.write_segment(
                                            seg.seg_number,
                                            frame.offset,
                                            frame.data.clone(),
                                            frame.actual_crc32,
                                            frame.total_size,
                                            frame.declared_file_crc32,
                                        ) {
                                            Ok(accepted_new) => {
                                                // Stream-verify PAR2 slices directly from memory (0 disk rereads!)
                                                if cfg.par2_streaming_verify && !file.is_par2 {
                                                    streaming_par2.feed_contiguous_range(
                                                        &file.filename,
                                                        frame.offset,
                                                        &frame.data,
                                                        frame.total_size,
                                                    );
                                                }
                                                self.store.update_job_file_meta(
                                                    &job.nzo_id,
                                                    file.file_index,
                                                    Some(frame.total_size),
                                                    frame.declared_file_crc32,
                                                    false,
                                                )?;
                                                self.store.mark_segment_verified(
                                                    &job.nzo_id,
                                                    file.file_index,
                                                    seg.seg_number,
                                                    frame.offset,
                                                    decoded_len,
                                                    frame.actual_crc32,
                                                )?;
                                                if accepted_new {
                                                    job.bytes_downloaded += decoded_len;
                                                    let used = self
                                                        .quota_bytes_used
                                                        .fetch_add(decoded_len, Ordering::SeqCst)
                                                        + decoded_len;
                                                    if cfg.quota_size_bytes > 0
                                                        && used >= cfg.quota_size_bytes
                                                    {
                                                        let _ = assembler.flush_available();
                                                        self.store.update_job(job)?;
                                                        return Ok(
                                                            DownloadPhaseOutcome::PausedByQuota(
                                                                format!(
                                                                    "Global download quota ({} bytes) reached",
                                                                    cfg.quota_size_bytes
                                                                ),
                                                            ),
                                                        );
                                                    }
                                                }
                                            }
                                            Err(NzbError::DiskFull(msg)) => {
                                                self.store.update_job(job)?;
                                                return Ok(DownloadPhaseOutcome::PausedByDiskFull(
                                                    msg,
                                                ));
                                            }
                                            Err(e) => {
                                                self.store.update_job(job)?;
                                                return Ok(
                                                    DownloadPhaseOutcome::InterruptedForRecovery(
                                                        e.to_string(),
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        // Corrupt yEnc / bad pcrc32 / truncated article across all tried providers
                                        self.store.mark_segment_state(
                                            &job.nzo_id,
                                            file.file_index,
                                            seg.seg_number,
                                            SegmentState::Failed,
                                            seg.attempts + 1,
                                        )?;
                                        job.warnings.push(format!(
                                            "Segment {} of '{}' failed integrity check: {e}",
                                            seg.seg_number, file.filename
                                        ));
                                        missing_data_segments += 1;
                                    }
                                }
                            }
                            Err(NntpError::ArticleNotFound) => {
                                self.store.mark_segment_state(
                                    &job.nzo_id,
                                    file.file_index,
                                    seg.seg_number,
                                    SegmentState::Missing,
                                    seg.attempts + 1,
                                )?;
                                missing_data_segments += 1;
                            }
                            Err(e) => {
                                self.store.mark_segment_state(
                                    &job.nzo_id,
                                    file.file_index,
                                    seg.seg_number,
                                    SegmentState::Failed,
                                    seg.attempts + 1,
                                )?;
                                job.warnings.push(format!(
                                    "Segment {} of '{}' download error: {e}",
                                    seg.seg_number, file.filename
                                ));
                                missing_data_segments += 1;
                            }
                        }
                    }
                    self.store.update_job(job)?;
                    if self.cancelled_jobs.lock().contains(&job.nzo_id) {
                        let _ = assembler.flush_available();
                        return Ok(DownloadPhaseOutcome::Cancelled);
                    }
                    if self.should_pause_download(job) && inflight.is_empty() {
                        let _ = assembler.flush_available();
                        self.store.update_job(job)?;
                        return Ok(DownloadPhaseOutcome::PausedByUser);
                    }
                }
                if self.should_pause_download(job) {
                    let _ = assembler.flush_available();
                    self.store.update_job(job)?;
                    return Ok(DownloadPhaseOutcome::PausedByUser);
                }
            }

            // Flush & finalize file
            assembler.set_fault(self.faults.current_storage_fault());
            match assembler.finalize() {
                Ok(_fin) => {
                    self.store.update_job_file_meta(
                        &job.nzo_id,
                        file.file_index,
                        assembler.total_size(),
                        assembler.declared_file_crc32(),
                        true,
                    )?;
                    // Register base PAR2 index immediately for streaming verification of subsequent files!
                    if file.is_par2 && cfg.par2_streaming_verify {
                        if let Ok(sets) = load_par2_files(std::slice::from_ref(&fpath)) {
                            for set in sets.values() {
                                streaming_par2.register_set(set);
                            }
                        }
                    }
                    // Feed RAR4 & RAR5 volumes incrementally to Direct Unpack as each completes!
                    if let Some(ref mut du) = direct_unpacker {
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
                Err(NzbError::DiskFull(msg)) => {
                    return Ok(DownloadPhaseOutcome::PausedByDiskFull(msg));
                }
                Err(e) => {
                    // Flush whatever partial ranges were received so PAR2 repair can repair missing slices!
                    let _ = assembler.flush_available();
                    if let Some(total) = assembler.total_size() {
                        if fpath.exists() {
                            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&fpath) {
                                let _ = f.set_len(total);
                            }
                        }
                    }
                    if let Some(ref mut du) = direct_unpacker {
                        du.abort("Incomplete/corrupt volume requires PAR2 repair");
                    }
                    if !has_par2_recovery {
                        return Ok(DownloadPhaseOutcome::Failed(format!(
                            "File '{}' incomplete/corrupt and no PAR2 recovery available: {e}",
                            file.filename
                        )));
                    }
                }
            }
        }

        if missing_data_segments > 0 && !has_par2_recovery {
            return Ok(DownloadPhaseOutcome::Failed(format!(
                "Download failed with {missing_data_segments} missing/corrupt segment(s) and no PAR2 recovery"
            )));
        }

        let du_report = direct_unpacker.and_then(|du| du.finish());
        Ok(DownloadPhaseOutcome::ReadyForPostProc {
            streaming_par2,
            direct_unpack_report: du_report,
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
        job.status = JobStatus::Failed;
        job.fail_message = reason.clone();
        job.completed_at = Some(Timestamp::now().as_second());
        self.store.update_job(job)?;
        self.record_history_entry(job, download_time, postproc_time)?;

        self.notifier
            .dispatch(
                &cfg,
                NotifyEvent::Failed,
                &format!("Failed: {}", job.name),
                &reason,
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
        let storage_path = job
            .final_dir
            .as_ref()
            .unwrap_or(&job.work_dir)
            .to_string_lossy()
            .into_owned();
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
            fail_message: job.fail_message.clone(),
            bytes: job.bytes_downloaded.max(job.bytes_total),
            storage: storage_path.clone(),
            path: storage_path,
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
    PausedByRequiredServer(RequiredServerFailure),
    PausedByQuota(String),
    PausedByDiskFull(String),
    InterruptedForRecovery(String),
    Failed(String),
    ReadyForPostProc {
        streaming_par2: StreamingPar2Verifier,
        direct_unpack_report: Option<nzbrush_core::archive::ExtractReport>,
    },
}

/// On-demand PAR2 recovery volume fetcher invoked during post-processing repair.
struct EnginePar2Fetcher<'a> {
    engine: &'a NzbEngine,
    nzo_id: String,
    work_dir: PathBuf,
    post_date: Option<i64>,
}

impl<'a> Par2VolumeFetcher for EnginePar2Fetcher<'a> {
    async fn fetch_recovery_volumes(&self, target_set_id: [u8; 16], needed_slices: usize) -> Result<usize> {
        let cfg = self.engine.config_snapshot();
        let files = self.engine.store.get_job_files(&self.nzo_id)?;
        let mut recovery_vols: Vec<JobFileRecord> = files
            .into_iter()
            .filter(|f| !f.deleted && f.is_par2_recovery && !f.completed)
            .collect();
        // Sort smallest recovery volumes first to minimize wasted transfer
        recovery_vols.sort_by_key(|f| f.declared_bytes);

        let mut downloaded_files = 0usize;
        let mut fetched_slices_for_target = 0usize;

        for vol in recovery_vols {
            if fetched_slices_for_target >= needed_slices && downloaded_files > 0 {
                break;
            }
            let segs = self
                .engine
                .store
                .get_file_segments(&self.nzo_id, vol.file_index)?;
            let bids: Vec<String> = segs
                .iter()
                .map(|s| {
                    format!(
                        "<{}>",
                        s.message_id.trim_matches(|c| c == '<' || c == '>')
                    )
                })
                .collect();
            let grp = vol.groups.first().map(|s| s.as_str());
            let outcome = self.engine.pool.fetch_batch(&bids, grp, self.post_date).await;

            let fpath = self.work_dir.join(&vol.filename);
            let mut asm = FileAssembler::new(
                fpath.clone(),
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
                self.engine.limiter.metrics.clone(),
            );

            for (seg, res) in segs.into_iter().zip(outcome.results) {
                if let Ok((_, raw)) = res {
                    if let Ok(frame) = decode_yenc(&raw) {
                        let _ = asm.write_segment(
                            seg.seg_number,
                            frame.offset,
                            frame.data,
                            frame.actual_crc32,
                            frame.total_size,
                            frame.declared_file_crc32,
                        );
                        let _ = self.engine.store.mark_segment_verified(
                            &self.nzo_id,
                            vol.file_index,
                            seg.seg_number,
                            frame.offset,
                            frame.expected_len,
                            frame.actual_crc32,
                        );
                    }
                }
            }

            if asm.finalize().is_ok() {
                let _ = self.engine.store.update_job_file_meta(
                    &self.nzo_id,
                    vol.file_index,
                    asm.total_size(),
                    asm.declared_file_crc32(),
                    true,
                );
                // Count ONLY recovery slices belonging to `target_set_id` (multi-set PAR2 support)!
                if let Ok(sets) = load_par2_files(std::slice::from_ref(&fpath)) {
                    if let Some(tset) = sets.get(&target_set_id) {
                        fetched_slices_for_target += tset.recovery_slice_count();
                    }
                }
                downloaded_files += 1;
            }
        }

        Ok(downloaded_files)
    }
}

async fn fetch_segment_batch(
    pool: Arc<ProviderPool>,
    seg_batch: Vec<JobSegmentRecord>,
    group: Option<String>,
    post_date: Option<i64>,
    inflight_permit: tokio::sync::OwnedSemaphorePermit,
) -> (Vec<JobSegmentRecord>, nzbrush_nntp::pool::BatchFetchOutcome) {
    let _permit = inflight_permit;
    let bids: Vec<String> = seg_batch
        .iter()
        .map(|s| format!("<{}>", s.message_id.trim_matches(|c| c == '<' || c == '>')))
        .collect();
    let outcome = pool.fetch_batch(&bids, group.as_deref(), post_date).await;
    (seg_batch, outcome)
}

fn entries_count_is_one(ids: &[String], warnings: &[String]) -> bool {
    ids.is_empty() && warnings.is_empty()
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
