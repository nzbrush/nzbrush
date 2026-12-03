use crate::client::NntpConnection;
use crate::protocol::{NntpError, NntpResult};
use crate::throttle::BandwidthLimiter;
use jiff::civil::Date;
use jiff::tz::Offset;
use jiff::Timestamp;
use nzbrush_core::config::{ProxyConfig, ServerConfig};
use nzbrush_core::state::ServerStatsRecord;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Reason a Required server forced a global queue pause.
#[derive(Debug, Clone)]
pub struct RequiredServerFailure {
    pub server_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeriodKeys {
    day: (i16, i8, i8),
    week: (i16, i8),
    month: (i16, i8),
}

/// Rolling UTC day / ISO-week / month byte counters for accurate provider traffic stats.
struct PeriodBytesTracker {
    keys: PeriodKeys,
    bytes_day: u64,
    bytes_week: u64,
    bytes_month: u64,
}

impl PeriodBytesTracker {
    fn new(now: Timestamp, day: u64, week: u64, month: u64) -> Self {
        Self {
            keys: Self::keys_for(now),
            bytes_day: day,
            bytes_week: week,
            bytes_month: month,
        }
    }

    fn keys_for(ts: Timestamp) -> PeriodKeys {
        let dt = Offset::UTC.to_datetime(ts).date();
        let iso = dt.iso_week_date();
        PeriodKeys {
            day: (dt.year(), dt.month(), dt.day()),
            week: (iso.year(), iso.week()),
            month: (dt.year(), dt.month()),
        }
    }

    fn rollover(&mut self, ts: Timestamp) {
        let cur = Self::keys_for(ts);
        if self.keys.day != cur.day {
            self.keys.day = cur.day;
            self.bytes_day = 0;
        }
        if self.keys.week != cur.week {
            self.keys.week = cur.week;
            self.bytes_week = 0;
        }
        if self.keys.month != cur.month {
            self.keys.month = cur.month;
            self.bytes_month = 0;
        }
    }

    fn record(&mut self, bytes: u64, ts: Timestamp) {
        self.rollover(ts);
        self.bytes_day = self.bytes_day.saturating_add(bytes);
        self.bytes_week = self.bytes_week.saturating_add(bytes);
        self.bytes_month = self.bytes_month.saturating_add(bytes);
    }

    fn snapshot(&mut self, ts: Timestamp) -> (u64, u64, u64) {
        self.rollover(ts);
        (self.bytes_day, self.bytes_week, self.bytes_month)
    }
}

/// Live runtime state for one configured NNTP provider.
pub struct ProviderRuntime {
    pub config: Mutex<ServerConfig>,
    permits: Arc<Semaphore>,
    idle_conns: Mutex<VecDeque<NntpConnection>>,
    pub active_conns: AtomicUsize,
    pub bytes_total: AtomicU64,
    period_bytes: Mutex<PeriodBytesTracker>,
    pub articles_tried: AtomicU64,
    pub articles_success: AtomicU64,
    pub articles_failed: AtomicU64,
    pub consecutive_failures: AtomicUsize,
    pub backoff_until: Mutex<Option<Instant>>,
    pub quota_exhausted: AtomicBool,
    pub last_error: Mutex<Option<String>>,
}

impl ProviderRuntime {
    fn new(cfg: ServerConfig, initial_stats: Option<&ServerStatsRecord>) -> Self {
        let max_conns = cfg.connections.max(1);
        let now = Timestamp::now();
        Self {
            config: Mutex::new(cfg),
            permits: Arc::new(Semaphore::new(max_conns)),
            idle_conns: Mutex::new(VecDeque::new()),
            active_conns: AtomicUsize::new(0),
            bytes_total: AtomicU64::new(initial_stats.map(|s| s.bytes_total).unwrap_or(0)),
            period_bytes: Mutex::new(PeriodBytesTracker::new(
                now,
                initial_stats.map(|s| s.bytes_day).unwrap_or(0),
                initial_stats.map(|s| s.bytes_week).unwrap_or(0),
                initial_stats.map(|s| s.bytes_month).unwrap_or(0),
            )),
            articles_tried: AtomicU64::new(initial_stats.map(|s| s.articles_tried).unwrap_or(0)),
            articles_success: AtomicU64::new(initial_stats.map(|s| s.articles_success).unwrap_or(0)),
            articles_failed: AtomicU64::new(initial_stats.map(|s| s.articles_failed).unwrap_or(0)),
            consecutive_failures: AtomicUsize::new(0),
            backoff_until: Mutex::new(None),
            quota_exhausted: AtomicBool::new(false),
            last_error: Mutex::new(initial_stats.and_then(|s| s.last_error.clone())),
        }
    }

    /// Record downloaded bytes against cumulative total and rolling UTC day/week/month buckets.
    pub fn record_bytes_at(&self, bytes: u64, ts: Timestamp) {
        self.bytes_total.fetch_add(bytes, Ordering::Relaxed);
        self.period_bytes.lock().record(bytes, ts);
    }

    pub fn snapshot_stats(&self) -> ServerStatsRecord {
        self.snapshot_stats_at(Timestamp::now())
    }

    pub fn snapshot_stats_at(&self, ts: Timestamp) -> ServerStatsRecord {
        let cfg = self.config.lock();
        let bytes = self.bytes_total.load(Ordering::Relaxed);
        let (bytes_day, bytes_week, bytes_month) = self.period_bytes.lock().snapshot(ts);
        ServerStatsRecord {
            server_name: cfg.name.clone(),
            bytes_total: bytes,
            bytes_day,
            bytes_week,
            bytes_month,
            articles_tried: self.articles_tried.load(Ordering::Relaxed),
            articles_success: self.articles_success.load(Ordering::Relaxed),
            articles_failed: self.articles_failed.load(Ordering::Relaxed),
            last_error: self.last_error.lock().clone(),
        }
    }

    pub fn is_available(&self, post_date: Option<i64>) -> bool {
        let cfg = self.config.lock();
        if !cfg.enabled {
            return false;
        }
        if self.quota_exhausted.load(Ordering::Relaxed) {
            return false;
        }
        if cfg.quota_bytes > 0 && self.bytes_total.load(Ordering::Relaxed) >= cfg.quota_bytes {
            self.quota_exhausted.store(true, Ordering::Relaxed);
            return false;
        }
        if let Some(until) = *self.backoff_until.lock() {
            if Instant::now() < until {
                return false;
            }
        }
        // Retention optimization
        if cfg.retention_days > 0 {
            if let Some(pdate) = post_date {
                let age_secs = Timestamp::now().as_second().saturating_sub(pdate);
                let max_secs = (cfg.retention_days as i64) * 86_400;
                if age_secs > max_secs {
                    return false;
                }
            }
        }
        true
    }

    pub fn has_idle_capacity(&self) -> bool {
        self.permits.available_permits() > 0
    }
}

/// Outcome of fetching a batch of articles across the provider pool.
#[derive(Debug)]
pub struct BatchFetchOutcome {
    /// Indexed per input article: Ok((server_name, body_bytes)) or Err(last_error)
    pub results: Vec<NntpResult<(String, Vec<u8>)>>,
    /// Set if a `Required` server encountered a connection/auth/quota/timeout failure.
    pub required_failure: Option<RequiredServerFailure>,
    /// Servers that hit quota limits during this batch.
    pub quota_alerts: Vec<String>,
}

/// Rolling 5-second download speed meter for live `kbpersec` and ETA calculations.
#[derive(Default)]
struct SpeedMeter {
    samples: VecDeque<(Instant, u64)>,
}

impl SpeedMeter {
    fn record(&mut self, bytes: u64) {
        let now = Instant::now();
        self.samples.push_back((now, bytes));
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(Duration::from_secs(5)).unwrap_or(now);
        while let Some(&(ts, _)) = self.samples.front() {
            if ts < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    fn bytes_per_sec(&mut self) -> f64 {
        let now = Instant::now();
        self.prune(now);
        if self.samples.is_empty() {
            return 0.0;
        }
        let total: u64 = self.samples.iter().map(|(_, b)| *b).sum();
        let oldest = self.samples.front().unwrap().0;
        let span = now.duration_since(oldest).as_secs_f64().clamp(0.1, 5.0);
        total as f64 / span
    }
}

/// Multi-provider NNTP connection pool & priority scheduler.
pub struct ProviderPool {
    providers: Mutex<Vec<Arc<ProviderRuntime>>>,
    proxy: Mutex<ProxyConfig>,
    default_pipeline_depth: AtomicUsize,
    max_art_tries: AtomicUsize,
    pub limiter: Arc<BandwidthLimiter>,
    pub total_bytes_downloaded: AtomicU64,
    pub total_retries: AtomicU64,
    speed_meter: Mutex<SpeedMeter>,
}

impl ProviderPool {
    pub fn new(
        servers: Vec<ServerConfig>,
        proxy: ProxyConfig,
        default_pipeline_depth: usize,
        max_art_tries: u32,
        bandwidth_limit_bps: u64,
        persisted_stats: &[ServerStatsRecord],
    ) -> Self {
        let stats_map: HashMap<&str, &ServerStatsRecord> = persisted_stats
            .iter()
            .map(|s| (s.server_name.as_str(), s))
            .collect();
        let providers = servers
            .into_iter()
            .map(|s| {
                let st = stats_map.get(s.name.as_str()).copied();
                Arc::new(ProviderRuntime::new(s, st))
            })
            .collect();
        Self {
            providers: Mutex::new(providers),
            proxy: Mutex::new(proxy),
            default_pipeline_depth: AtomicUsize::new(default_pipeline_depth.max(1)),
            max_art_tries: AtomicUsize::new(max_art_tries.max(1) as usize),
            limiter: Arc::new(BandwidthLimiter::new(bandwidth_limit_bps)),
            total_bytes_downloaded: AtomicU64::new(0),
            total_retries: AtomicU64::new(0),
            speed_meter: Mutex::new(SpeedMeter::default()),
        }
    }

    pub fn current_bytes_per_sec(&self) -> f64 {
        self.speed_meter.lock().bytes_per_sec()
    }

    /// Record bytes for a named server at an explicit UTC timestamp (useful for period rollover tests).
    pub fn record_server_bytes_at(&self, name: &str, bytes: u64, ts: Timestamp) {
        for p in self.providers.lock().iter() {
            if p.config.lock().name == name {
                p.record_bytes_at(bytes, ts);
                break;
            }
        }
    }

    /// Snapshot all server stats evaluated at an explicit UTC timestamp.
    pub fn all_stats_at(&self, ts: Timestamp) -> Vec<ServerStatsRecord> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.snapshot_stats_at(ts))
            .collect()
    }

    /// Check all enabled servers for expired or soon-expiring `expire_date` (YYYY-MM-DD, within 7 days).
    pub fn check_expiry_alerts(&self) -> Vec<(String, String)> {
        let today = Offset::UTC.to_datetime(Timestamp::now()).date();
        let mut alerts = Vec::new();
        for p in self.providers.lock().iter() {
            let cfg = p.config.lock();
            if !cfg.enabled {
                continue;
            }
            if let Some(ref exp_str) = cfg.expire_date {
                if let Ok(exp_date) = exp_str.trim().parse::<Date>() {
                    let days_left = today.until(exp_date).map(|s| s.get_days()).unwrap_or(0);
                    if days_left < 0 {
                        alerts.push((
                            cfg.name.clone(),
                            format!("Server '{}' expired on {exp_str}", cfg.name),
                        ));
                    } else if days_left <= 7 {
                        alerts.push((
                            cfg.name.clone(),
                            format!(
                                "Server '{}' expires in {days_left} day(s) ({exp_str})",
                                cfg.name
                            ),
                        ));
                    }
                }
            }
        }
        alerts
    }

    /// Add or replace a server configuration live in the pool.
    pub fn upsert_server(&self, cfg: ServerConfig) {
        let mut guard = self.providers.lock();
        if let Some(existing) = guard.iter().find(|p| p.config.lock().name == cfg.name) {
            *existing.config.lock() = cfg;
        } else {
            guard.push(Arc::new(ProviderRuntime::new(cfg, None)));
        }
    }

    /// Remove a server by name from the pool.
    pub fn remove_server(&self, name: &str) -> bool {
        let mut guard = self.providers.lock();
        let before = guard.len();
        guard.retain(|p| p.config.lock().name != name);
        guard.len() != before
    }

    pub fn update_proxy(&self, proxy: ProxyConfig) {
        *self.proxy.lock() = proxy;
    }

    pub fn set_server_enabled(&self, name: &str, enabled: bool) -> bool {
        let guard = self.providers.lock();
        for p in guard.iter() {
            let mut cfg = p.config.lock();
            if cfg.name == name {
                cfg.enabled = enabled;
                if enabled {
                    *p.backoff_until.lock() = None;
                    p.consecutive_failures.store(0, Ordering::Relaxed);
                }
                return true;
            }
        }
        false
    }

    pub fn reset_quotas(&self) {
        let guard = self.providers.lock();
        for p in guard.iter() {
            p.quota_exhausted.store(false, Ordering::Relaxed);
            *p.backoff_until.lock() = None;
        }
    }

    /// Close all idle connections (called when queue is empty or paused).
    pub async fn disconnect_idle(&self) {
        let conns: Vec<NntpConnection> = {
            let guard = self.providers.lock();
            let mut out = Vec::new();
            for p in guard.iter() {
                let mut idle = p.idle_conns.lock();
                while let Some(c) = idle.pop_front() {
                    out.push(c);
                }
            }
            out
        };
        for c in conns {
            c.quit().await;
        }
    }

    pub fn active_connection_count(&self) -> usize {
        self.providers
            .lock()
            .iter()
            .map(|p| p.active_conns.load(Ordering::Relaxed))
            .sum()
    }

    pub fn all_stats(&self) -> Vec<ServerStatsRecord> {
        self.providers
            .lock()
            .iter()
            .map(|p| p.snapshot_stats())
            .collect()
    }

    pub fn pipeline_depth_for(&self, provider: &ProviderRuntime) -> usize {
        provider
            .config
            .lock()
            .articles_per_request
            .unwrap_or_else(|| self.default_pipeline_depth.load(Ordering::Relaxed))
            .max(1)
    }

    /// Return providers grouped by priority (0 highest .. 99 lowest).
    /// Within each priority group, servers with available idle permits are ordered first.
    fn priority_groups(&self, post_date: Option<i64>) -> Vec<Vec<Arc<ProviderRuntime>>> {
        let providers = self.providers.lock().clone();
        let mut by_prio: BTreeMap<u8, Vec<Arc<ProviderRuntime>>> = BTreeMap::new();
        for p in providers {
            if p.is_available(post_date) {
                let prio = p.config.lock().priority;
                by_prio.entry(prio).or_default().push(p);
            }
        }
        let mut groups = Vec::with_capacity(by_prio.len());
        for (_, mut list) in by_prio {
            // Prefer servers that currently have free connection permits
            list.sort_by_key(|p| (!p.has_idle_capacity(), p.active_conns.load(Ordering::Relaxed)));
            groups.push(list);
        }
        groups
    }

    /// Check article availability using `STAT` across priority groups (pre-check).
    pub async fn stat_article(
        &self,
        bracketed_id: &str,
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> NntpResult<bool> {
        let groups = self.priority_groups(post_date);
        for prio_group in groups {
            for provider in prio_group {
                let permit = provider
                    .permits
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| NntpError::ConnectionClosed)?;
                let mut conn = match self.checkout_conn(&provider).await {
                    Ok(c) => c,
                    Err(_) => {
                        drop(permit);
                        continue;
                    }
                };
                if let Some(g) = group {
                    if provider.config.lock().send_group {
                        let _ = conn.ensure_group(g).await;
                    }
                }
                let res = conn.stat_article(bracketed_id).await;
                match res {
                    Ok(true) => {
                        self.checkin_conn(&provider, conn);
                        drop(permit);
                        return Ok(true);
                    }
                    Ok(false) => {
                        self.checkin_conn(&provider, conn);
                        drop(permit);
                    }
                    Err(_) => {
                        provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                        drop(permit);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Fetch a batch of articles using priority-group failover and per-connection pipelining
    ///.
    ///
    /// - Articles in a batch are first tried on priority group 0 (trying all servers in group 0
    ///   before moving to priority group 1!).
    /// - If a connection drops mid-pipeline, only unconfirmed/incomplete articles are
    ///   retried on a fresh connection up to `max_art_tries`.
    /// - If a `Required` server fails to connect/auth/quota/timeout, stops immediately and reports
    ///   `required_failure` without querying lower-priority fill servers.
    pub async fn fetch_batch(
        &self,
        bracketed_ids: &[String],
        group: Option<&str>,
        post_date: Option<i64>,
    ) -> BatchFetchOutcome {
        let none = HashSet::new();
        self.fetch_batch_excluding(bracketed_ids, group, post_date, &none)
            .await
    }

    /// Fetch a batch of articles across available providers, skipping any server names in
    /// `excluded_servers` (used to fail over corrupt-CRC/bad-yEnc articles to backup providers).
    pub async fn fetch_batch_excluding(
        &self,
        bracketed_ids: &[String],
        group: Option<&str>,
        post_date: Option<i64>,
        excluded_servers: &HashSet<String>,
    ) -> BatchFetchOutcome {
        let n = bracketed_ids.len();
        type SlotResult = Option<NntpResult<(String, Vec<u8>)>>;
        let mut results: Vec<SlotResult> = (0..n).map(|_| None).collect();
        let mut required_failure: Option<RequiredServerFailure> = None;
        let mut quota_alerts: Vec<String> = Vec::new();
        let max_tries = self.max_art_tries.load(Ordering::Relaxed);

        let prio_groups = self.priority_groups(post_date);
        if prio_groups.is_empty() {
            return BatchFetchOutcome {
                results: (0..n)
                    .map(|_| Err(NntpError::ConnectFailed("No enabled/available NNTP servers".into())))
                    .collect(),
                required_failure: None,
                quota_alerts,
            };
        }

        'group_loop: for prio_group in prio_groups {
            for provider in prio_group {
                let pending_indices: Vec<usize> = (0..n)
                    .filter(|&i| !matches!(results[i], Some(Ok(_))))
                    .collect();
                if pending_indices.is_empty() {
                    break 'group_loop;
                }

                let (srv_name, is_required, is_optional, send_group) = {
                    let c = provider.config.lock();
                    (c.name.clone(), c.required, c.optional, c.send_group)
                };
                if excluded_servers.contains(&srv_name) {
                    continue;
                }

                let depth = self.pipeline_depth_for(&provider);
                let mut cursor = 0usize;

                while cursor < pending_indices.len() {
                    let end = (cursor + depth).min(pending_indices.len());
                    let mut slice_indices: Vec<usize> = pending_indices[cursor..end].to_vec();
                    let mut attempt = 0usize;

                    while !slice_indices.is_empty() && attempt < max_tries {
                        attempt += 1;
                        if attempt > 1 {
                            self.total_retries.fetch_add(1, Ordering::Relaxed);
                        }

                        let permit = match provider.permits.clone().acquire_owned().await {
                            Ok(p) => p,
                            Err(_) => break,
                        };

                        let mut conn = match self.checkout_conn(&provider).await {
                            Ok(c) => c,
                            Err(e) => {
                                drop(permit);
                                self.record_provider_error(
                                    &provider,
                                    &e,
                                    is_optional,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: e.to_string(),
                                    });
                                    break 'group_loop;
                                }
                                // Move to next server for connection/auth/quota failures
                                if matches!(
                                    e,
                                    NntpError::AuthFailed(_)
                                        | NntpError::QuotaExceeded(_)
                                        | NntpError::Tls(_)
                                        | NntpError::ConnectFailed(_)
                                        | NntpError::Proxy(_)
                                ) {
                                    break;
                                }
                                continue;
                            }
                        };

                        if send_group {
                            if let Some(g) = group {
                                let _ = conn.ensure_group(g).await;
                            }
                        }

                        let batch_ids: Vec<String> = slice_indices
                            .iter()
                            .map(|&i| bracketed_ids[i].clone())
                            .collect();

                        let (batch_res, healthy) = conn.fetch_bodies_pipelined(&batch_ids).await;
                        if healthy {
                            self.checkin_conn(&provider, conn);
                        } else {
                            provider.active_conns.fetch_sub(1, Ordering::Relaxed);
                        }
                        drop(permit);

                        let mut next_retry_indices = Vec::new();
                        let mut fatal_server_err: Option<NntpError> = None;

                        for (slot_idx, res) in slice_indices.iter().copied().zip(batch_res) {
                            provider.articles_tried.fetch_add(1, Ordering::Relaxed);
                            match res {
                                Ok(body) => {
                                    let blen = body.len() as u64;
                                    provider.articles_success.fetch_add(1, Ordering::Relaxed);
                                    provider.record_bytes_at(blen, Timestamp::now());
                                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                                    self.total_bytes_downloaded.fetch_add(blen, Ordering::Relaxed);
                                    self.speed_meter.lock().record(blen);
                                    self.limiter.consume(blen).await;
                                    results[slot_idx] = Ok((srv_name.clone(), body)).into();
                                }
                                Err(NntpError::ArticleNotFound) => {
                                    // 430: definite miss on this server, do NOT retry on same server
                                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                                    provider.consecutive_failures.store(0, Ordering::Relaxed);
                                    results[slot_idx] = Some(Err(NntpError::ArticleNotFound));
                                }
                                Err(e) => {
                                    provider.articles_failed.fetch_add(1, Ordering::Relaxed);
                                    results[slot_idx] = Some(Err(e.clone()));
                                    match e {
                                        NntpError::ConnectionClosed | NntpError::Timeout => {
                                            // Transient / mid-pipeline disconnect -> retry unconfirmed slot!
                                            next_retry_indices.push(slot_idx);
                                            if fatal_server_err.is_none() {
                                                fatal_server_err = Some(e);
                                            }
                                        }
                                        NntpError::QuotaExceeded(_) | NntpError::AuthFailed(_) => {
                                            fatal_server_err = Some(e);
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }

                        if let Some(ref ferr) = fatal_server_err {
                            if matches!(
                                ferr,
                                NntpError::QuotaExceeded(_) | NntpError::AuthFailed(_)
                            ) {
                                self.record_provider_error(
                                    &provider,
                                    ferr,
                                    is_optional,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: ferr.to_string(),
                                    });
                                    break 'group_loop;
                                }
                                break;
                            }
                            // If all retry attempts exhausted on a Required server for timeout/disconnect
                            if attempt >= max_tries {
                                self.record_provider_error(
                                    &provider,
                                    ferr,
                                    is_optional,
                                    &mut quota_alerts,
                                );
                                if is_required {
                                    required_failure = Some(RequiredServerFailure {
                                        server_name: srv_name.clone(),
                                        reason: ferr.to_string(),
                                    });
                                    break 'group_loop;
                                }
                            }
                        }

                        slice_indices = next_retry_indices;
                    }

                    cursor = end;
                }
            }
        }

        let final_results = results
            .into_iter()
            .map(|opt| opt.unwrap_or(Err(NntpError::ArticleNotFound)))
            .collect();

        BatchFetchOutcome {
            results: final_results,
            required_failure,
            quota_alerts,
        }
    }

    async fn checkout_conn(&self, provider: &ProviderRuntime) -> NntpResult<NntpConnection> {
        if let Some(conn) = provider.idle_conns.lock().pop_front() {
            return Ok(conn);
        }
        let srv_cfg = provider.config.lock().clone();
        let proxy_cfg = self.proxy.lock().clone();
        let conn = NntpConnection::connect(&srv_cfg, &proxy_cfg).await?;
        provider.active_conns.fetch_add(1, Ordering::Relaxed);
        Ok(conn)
    }

    fn checkin_conn(&self, provider: &ProviderRuntime, conn: NntpConnection) {
        provider.idle_conns.lock().push_back(conn);
    }

    fn record_provider_error(
        &self,
        provider: &ProviderRuntime,
        err: &NntpError,
        is_optional: bool,
        quota_alerts: &mut Vec<String>,
    ) {
        *provider.last_error.lock() = Some(err.to_string());
        let fails = provider.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        let name = provider.config.lock().name.clone();

        if matches!(err, NntpError::QuotaExceeded(_)) {
            provider.quota_exhausted.store(true, Ordering::Relaxed);
            if !quota_alerts.contains(&name) {
                quota_alerts.push(name);
            }
            return;
        }

        if is_optional && fails >= 2 {
            // Temporarily skip optional server after repeated failures
            let cooldown = Duration::from_secs((fails as u64 * 5).min(60));
            *provider.backoff_until.lock() = Some(Instant::now() + cooldown);
        }
    }
}
