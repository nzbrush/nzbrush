use crate::auth::{
    auth_failure_status, authorize_api_call, evaluate_key, has_usable_credentials,
    resolve_client_access, resolve_session_scope, KeyScope,
};
use crate::handlers::query_disk_space_bytes;
use crate::ApiState;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::NzbEngine;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const CANONICAL_ACTIVE_STATUSES: &[JobStatus] = &[
    JobStatus::Fetching,
    JobStatus::Queued,
    JobStatus::Paused,
    JobStatus::Downloading,
    JobStatus::Verifying,
    JobStatus::Repairing,
    JobStatus::Unpacking,
    JobStatus::RunningScript,
    JobStatus::Moving,
];

/// Escape a Prometheus label value per the text exposition specification (`\`, `"`, `\n`).
pub fn escape_prometheus_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Extract an API key from `X-Api-Key`, `Authorization: Bearer <token>`, or `apikey` query param.
fn extract_metrics_key<'a>(
    params: &'a HashMap<String, String>,
    headers: &'a HeaderMap,
) -> Option<&'a str> {
    if let Some(k) = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(k);
    }
    if let Some(auth) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if auth.len() >= 7 && auth[..7].eq_ignore_ascii_case("bearer ") {
            let tok = auth[7..].trim();
            if !tok.is_empty() {
                return Some(tok);
            }
        }
    }
    params
        .get("apikey")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

/// Authenticated `GET /metrics` (and `GET {url_base}/metrics`) Prometheus exposition endpoint.
///
/// Requires an Admin API key (`X-Api-Key` / `Authorization: Bearer` / `apikey` query) or a valid
/// `nzbrush_session` cookie. Rejects unauthenticated callers with `401`, Add-Only NZB keys with
/// `403`, and enforces `inet_exposure`.
pub(crate) async fn metrics_handler(
    State(state): State<ApiState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let cfg = state.engine.config_snapshot();
    let client = resolve_client_access(&cfg, peer.map(|c| c.0), &headers);
    let provided_key = extract_metrics_key(&params, &headers);
    let key_scope = evaluate_key(&cfg, provided_key);
    let scope =
        if key_scope == KeyScope::None && resolve_session_scope(&state, &cfg, &headers).is_some() {
            KeyScope::ApiKey
        } else {
            key_scope
        };

    if let Err(err_msg) = authorize_api_call(&cfg, "status", scope, &client) {
        let status = if !has_usable_credentials(&cfg) {
            StatusCode::UNAUTHORIZED
        } else {
            auth_failure_status(scope)
        };
        return (
            status,
            [
                (CONTENT_TYPE, "text/plain; charset=utf-8"),
                (CACHE_CONTROL, "no-store"),
            ],
            format!("{err_msg}\n"),
        )
            .into_response();
    }

    let engine = state.engine.clone();
    let body = tokio::task::spawn_blocking(move || render_prometheus_metrics(&engine))
        .await
        .unwrap_or_default();

    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE),
            (CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// Render all NZBrush Prometheus metrics without exposing URLs, passwords, hosts, or API keys.
pub fn render_prometheus_metrics(engine: &NzbEngine) -> String {
    let cfg = engine.config_snapshot();
    let diag = engine.diagnostics();
    let active_jobs = engine.list_active_jobs().unwrap_or_default();
    let stats_by_name: HashMap<String, _> = engine
        .server_stats()
        .into_iter()
        .map(|s| (s.server_name.clone(), s))
        .collect();
    let live_by_name = engine.server_runtime_metrics();

    let (dl_free_bytes, _) = query_disk_space_bytes(&cfg.download_dir);
    let (comp_free_bytes, _) = if cfg.complete_dir == cfg.download_dir {
        (dl_free_bytes, 0)
    } else {
        query_disk_space_bytes(&cfg.complete_dir)
    };

    let mut status_counts: HashMap<&'static str, usize> = HashMap::new();
    for &st in CANONICAL_ACTIVE_STATUSES {
        status_counts.insert(st.as_str(), 0);
    }
    let mut extra_statuses: BTreeMap<&'static str, usize> = BTreeMap::new();
    for job in &active_jobs {
        let key = job.status.as_str();
        if let Some(cnt) = status_counts.get_mut(key) {
            *cnt += 1;
        } else {
            *extra_statuses.entry(key).or_insert(0) += 1;
        }
    }

    let dl_bps = if diag.current_bytes_per_sec.is_finite() && diag.current_bytes_per_sec >= 0.0 {
        diag.current_bytes_per_sec
    } else {
        0.0
    };

    let mut seen_providers = HashSet::new();
    let mut provider_names = Vec::with_capacity(cfg.servers.len());
    for s in &cfg.servers {
        if seen_providers.insert(s.name.clone()) {
            provider_names.push(s.name.clone());
        }
    }

    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP nzbrush_download_bytes_per_second Current aggregate NNTP download throughput in bytes per second."
    );
    let _ = writeln!(out, "# TYPE nzbrush_download_bytes_per_second gauge");
    let _ = writeln!(out, "nzbrush_download_bytes_per_second {dl_bps:.2}");

    let _ = writeln!(
        out,
        "# HELP nzbrush_download_bytes_total Total NNTP payload bytes downloaded since process start."
    );
    let _ = writeln!(out, "# TYPE nzbrush_download_bytes_total counter");
    let _ = writeln!(
        out,
        "nzbrush_download_bytes_total {}",
        diag.total_bytes_downloaded
    );

    let _ = writeln!(
        out,
        "# HELP nzbrush_disk_write_bytes_total Total bytes written to disk by the download writer since process start."
    );
    let _ = writeln!(out, "# TYPE nzbrush_disk_write_bytes_total counter");
    let _ = writeln!(
        out,
        "nzbrush_disk_write_bytes_total {}",
        diag.disk_bytes_written
    );

    let _ = writeln!(
        out,
        "# HELP nzbrush_queue_jobs Number of active jobs grouped by lifecycle status."
    );
    let _ = writeln!(out, "# TYPE nzbrush_queue_jobs gauge");
    for &st in CANONICAL_ACTIVE_STATUSES {
        let name = st.as_str();
        let cnt = status_counts.get(name).copied().unwrap_or(0);
        let _ = writeln!(out, "nzbrush_queue_jobs{{status=\"{name}\"}} {cnt}");
    }
    for (name, cnt) in extra_statuses {
        let escaped = escape_prometheus_label_value(name);
        let _ = writeln!(out, "nzbrush_queue_jobs{{status=\"{escaped}\"}} {cnt}");
    }

    let _ = writeln!(
        out,
        "# HELP nzbrush_paused Whether global downloads are paused (1 = paused, 0 = active)."
    );
    let _ = writeln!(out, "# TYPE nzbrush_paused gauge");
    let _ = writeln!(out, "nzbrush_paused {}", u8::from(diag.global_paused));

    let _ = writeln!(
        out,
        "# HELP nzbrush_quota_paused Whether downloads are paused due to download quota exhaustion (1 = paused, 0 = active)."
    );
    let _ = writeln!(out, "# TYPE nzbrush_quota_paused gauge");
    let _ = writeln!(out, "nzbrush_quota_paused {}", u8::from(diag.quota_paused));

    let _ = writeln!(
        out,
        "# HELP nzbrush_pp_paused Whether post-processing is paused (1 = paused, 0 = active)."
    );
    let _ = writeln!(out, "# TYPE nzbrush_pp_paused gauge");
    let _ = writeln!(out, "nzbrush_pp_paused {}", u8::from(diag.pp_paused));

    let _ = writeln!(
        out,
        "# HELP nzbrush_quota_limit_bytes Configured periodic download quota limit in bytes (0 = unlimited)."
    );
    let _ = writeln!(out, "# TYPE nzbrush_quota_limit_bytes gauge");
    let _ = writeln!(
        out,
        "nzbrush_quota_limit_bytes {}",
        cfg.download_quota_limit()
    );

    let _ = writeln!(
        out,
        "# HELP nzbrush_quota_used_bytes Bytes consumed in the current download quota window."
    );
    let _ = writeln!(out, "# TYPE nzbrush_quota_used_bytes gauge");
    let _ = writeln!(out, "nzbrush_quota_used_bytes {}", diag.quota_bytes_used);

    let _ = writeln!(
        out,
        "# HELP nzbrush_free_disk_bytes Available disk space in bytes for configured download and complete directories."
    );
    let _ = writeln!(out, "# TYPE nzbrush_free_disk_bytes gauge");
    let _ = writeln!(
        out,
        "nzbrush_free_disk_bytes{{dir=\"download\"}} {dl_free_bytes}"
    );
    let _ = writeln!(
        out,
        "nzbrush_free_disk_bytes{{dir=\"complete\"}} {comp_free_bytes}"
    );

    let _ = writeln!(
        out,
        "# HELP nzbrush_provider_active_connections Active NNTP connections per configured provider."
    );
    let _ = writeln!(out, "# TYPE nzbrush_provider_active_connections gauge");
    for name in &provider_names {
        let escaped = escape_prometheus_label_value(name);
        let active = live_by_name.get(name).map(|(a, _, _)| *a).unwrap_or(0);
        let _ = writeln!(
            out,
            "nzbrush_provider_active_connections{{provider=\"{escaped}\"}} {active}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP nzbrush_provider_bytes_total Cumulative bytes downloaded per configured provider."
    );
    let _ = writeln!(out, "# TYPE nzbrush_provider_bytes_total counter");
    for name in &provider_names {
        let escaped = escape_prometheus_label_value(name);
        let bytes = stats_by_name.get(name).map(|s| s.bytes_total).unwrap_or(0);
        let _ = writeln!(
            out,
            "nzbrush_provider_bytes_total{{provider=\"{escaped}\"}} {bytes}"
        );
    }

    let _ = writeln!(
        out,
        "# HELP nzbrush_provider_articles_total Cumulative article fetch outcomes per configured provider."
    );
    let _ = writeln!(out, "# TYPE nzbrush_provider_articles_total counter");
    for name in &provider_names {
        let escaped = escape_prometheus_label_value(name);
        let (ok_count, failed_count) = stats_by_name
            .get(name)
            .map(|s| (s.articles_success, s.articles_failed))
            .unwrap_or((0, 0));
        let _ = writeln!(
            out,
            "nzbrush_provider_articles_total{{provider=\"{escaped}\",result=\"ok\"}} {ok_count}"
        );
        let _ = writeln!(
            out,
            "nzbrush_provider_articles_total{{provider=\"{escaped}\",result=\"failed\"}} {failed_count}"
        );
    }

    out
}
