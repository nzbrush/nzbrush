pub mod auth;
pub mod format;
pub mod handlers;
pub mod host;
mod https;
pub mod metrics;
pub mod opensearch;
mod rpc;
pub mod search_cache;
pub mod search_tokens;
mod sessions;
pub mod sse;
pub mod ui;
pub(crate) mod web_api;

use crate::handlers::{
    api_get_handler, api_post_handler, MAX_CONCURRENT_NZB_UPLOAD_STREAMS, MAX_CONCURRENT_UPLOADS,
    MAX_CONCURRENT_UPLOAD_STREAMS, UPLOAD_CHUNK_IDLE_TIMEOUT, UPLOAD_MIN_RATE_BYTES,
    UPLOAD_MIN_RATE_WINDOW, UPLOAD_PERMIT_WAIT_TIMEOUT, UPLOAD_TOTAL_TIMEOUT,
};
use crate::sse::{ui_events_handler, MAX_CONCURRENT_SSE_SUBSCRIBERS};
use crate::ui::{
    normalize_url_base, ui_index_handler, ui_locale_handler, ui_script_handler,
    ui_stylesheet_handler,
};
use axum::extract::{DefaultBodyLimit, FromRef, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use nzbrush_engine::engine::NzbEngine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_http::compression::CompressionLayer;
use tower_http::cors::CorsLayer;

pub use nzbrush_core::state::WebSession;

/// Shared auxiliary runtime stores grouped behind one `Arc` to keep [`ApiState`] compact.
pub struct ApiAuxState {
    pub(crate) startup_extensions: serde_json::Value,
    started_at: Instant,
    session_writes: Mutex<()>,
    pub(crate) https: https::Runtime,
    pub indexer_caps_cache: Mutex<crate::search_cache::IndexerCapsCache>,
    /// Per-client-IP login failure tracking `(consecutive_failures, last_failure_unix_ts)`.
    pub login_failures: Mutex<HashMap<IpAddr, (u32, i64)>>,
}

/// Shared state for an HTTP API server instance.
#[derive(Clone)]
pub struct ApiState {
    pub engine: Arc<NzbEngine>,
    /// Apply the extension’s history and speed display conventions on its dedicated route.
    sabconnect_compat: bool,
    pub upload_semaphore: Arc<Semaphore>,
    pub upload_stream_semaphore: Arc<Semaphore>,
    pub nzb_upload_stream_semaphore: Arc<Semaphore>,
    pub upload_chunk_idle_timeout: Duration,
    pub upload_total_timeout: Duration,
    pub upload_permit_wait_timeout: Duration,
    pub upload_min_rate_window: Duration,
    pub upload_min_rate_bytes: usize,
    pub sessions: Arc<Mutex<HashMap<String, WebSession>>>,
    pub search_tokens: Arc<Mutex<crate::search_tokens::SearchTokenStore>>,
    pub search_cache: Arc<Mutex<crate::search_cache::SearchResultCache>>,
    pub aux: Arc<ApiAuxState>,
    /// Current count of active `/ui/events` SSE subscribers.
    pub sse_subscribers: Arc<AtomicUsize>,
    /// Maximum concurrent `/ui/events` SSE subscribers permitted before returning HTTP 429.
    pub max_sse_subscribers: usize,
}

impl ApiState {
    pub fn new(engine: Arc<NzbEngine>) -> Self {
        Self::with_start_time(engine, Instant::now())
    }

    /// Use the host's monotonic start time, including startup before binding the API.
    pub fn with_start_time(engine: Arc<NzbEngine>, started_at: Instant) -> Self {
        let https = https::Runtime::new(engine.listener_https().clone());
        let cfg = engine.config_snapshot();
        let startup_extensions = rpc::diagnostics::extensions(&cfg);
        let sessions = sessions::load(&engine, &cfg);
        Self {
            engine,
            sabconnect_compat: false,
            upload_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOADS)),
            upload_stream_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOAD_STREAMS)),
            nzb_upload_stream_semaphore: Arc::new(Semaphore::new(
                MAX_CONCURRENT_NZB_UPLOAD_STREAMS,
            )),
            upload_chunk_idle_timeout: UPLOAD_CHUNK_IDLE_TIMEOUT,
            upload_total_timeout: UPLOAD_TOTAL_TIMEOUT,
            upload_permit_wait_timeout: UPLOAD_PERMIT_WAIT_TIMEOUT,
            upload_min_rate_window: UPLOAD_MIN_RATE_WINDOW,
            upload_min_rate_bytes: UPLOAD_MIN_RATE_BYTES,
            sessions: Arc::new(Mutex::new(sessions)),
            search_tokens: Arc::new(Mutex::new(crate::search_tokens::SearchTokenStore::new())),
            search_cache: Arc::new(Mutex::new(crate::search_cache::SearchResultCache::new())),
            aux: Arc::new(ApiAuxState {
                startup_extensions,
                session_writes: Mutex::new(()),
                started_at,
                https,
                indexer_caps_cache: Mutex::new(crate::search_cache::IndexerCapsCache::new()),
                login_failures: Mutex::new(HashMap::new()),
            }),
            sse_subscribers: Arc::new(AtomicUsize::new(0)),
            max_sse_subscribers: MAX_CONCURRENT_SSE_SUBSCRIBERS,
        }
    }

    pub(crate) fn uptime(&self) -> Duration {
        self.aux.started_at.elapsed()
    }

    /// Return the bounded TTL cache for per-indexer Newznab `t=caps` capabilities.
    pub fn indexer_caps_cache(&self) -> &Mutex<crate::search_cache::IndexerCapsCache> {
        &self.aux.indexer_caps_cache
    }

    /// Return the per-IP login failure tracking map.
    pub fn login_failures(&self) -> &Mutex<HashMap<IpAddr, (u32, i64)>> {
        &self.aux.login_failures
    }
}

impl FromRef<ApiState> for Arc<NzbEngine> {
    fn from_ref(state: &ApiState) -> Self {
        state.engine.clone()
    }
}

/// Git commit this binary was built from, when the build knew it.
pub const BUILD_COMMIT: Option<&str> = option_env!("NZBRUSH_GIT_COMMIT");

/// Maximum single uploaded file size accepted by the API (256 MiB).
pub const MAX_UPLOAD_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum cumulative size of non-file form fields or URL-encoded POST bodies (64 KiB).
pub const MAX_FORM_TEXT_BYTES: usize = 64 * 1024;

/// Maximum INI payload size accepted by `migrate_preview` and `migrate_apply` (512 KiB).
pub const MAX_MIGRATE_INI_BYTES: usize = 512 * 1024;

/// Maximum HTTP request body size accepted by the API (260 MiB: 256 MiB max NZB + 4 MiB multipart overhead).
pub const MAX_API_BODY_BYTES: usize = MAX_UPLOAD_FILE_BYTES + 4 * 1024 * 1024;

/// Unauthenticated liveness/readiness endpoint for container orchestrators and probes.
///
/// Intentionally exposes only minimal process health status without secrets, paths,
/// queue counts, or private configuration state.
pub async fn healthz_handler(State(state): State<ApiState>) -> Response {
    let (status, body) = if state.engine.is_shutdown_requested() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"status":"shutting_down","service":"nzbrush"}"#,
        )
    } else if state.engine.startup_repair_pending() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"status":"recovering","service":"nzbrush"}"#,
        )
    } else {
        (StatusCode::OK, r#"{"status":"ok","service":"nzbrush"}"#)
    };

    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

/// Build the Axum router from an explicit `ApiState` mounted at `cfg.url_base`.
pub fn build_router_with_state(state: ApiState) -> Router {
    let url_base = normalize_url_base(&state.engine.config_snapshot().url_base);
    let p = |sub: &str| {
        if url_base.is_empty() {
            sub.to_string()
        } else {
            format!("{url_base}{sub}")
        }
    };

    // UI pages and static assets are gzip-compressed. Keep `/api`, SSE and `/metrics` out of
    // this router: compressing responses that carry secrets invites BREACH-style attacks.
    let mut ui_pages = Router::new();
    if url_base.is_empty() {
        ui_pages = ui_pages.route("/", get(ui_index_handler));
    } else {
        ui_pages = ui_pages
            .route(&url_base, get(ui_index_handler))
            .route(&format!("{url_base}/"), get(ui_index_handler));
    }

    for sub in [
        "/sabconnect",
        "/sabconnect/",
        "/queue",
        "/queue/",
        "/history",
        "/history/",
        "/add",
        "/add/",
        "/search",
        "/search/",
        "/status",
        "/status/",
        "/wizard",
        "/wizard/",
        "/config",
        "/config/",
        "/config/:section",
        "/config/:section/",
    ] {
        ui_pages = ui_pages.route(&p(sub), get(ui_index_handler));
    }

    ui_pages = ui_pages
        .route(&p("/ui/app.css"), get(ui_stylesheet_handler))
        .route(&p("/opensearch.xml"), get(opensearch::description_handler))
        .route(&p("/ui/js/:file"), get(ui_script_handler))
        .route(&p("/ui/locales/:file"), get(ui_locale_handler))
        .layer(CompressionLayer::new());
    let mut ui_routes = ui_pages
        .route(&p("/ui/events"), get(ui_events_handler))
        .route(&p("/metrics"), get(metrics::metrics_handler));
    if !url_base.is_empty() {
        ui_routes = ui_routes.route("/metrics", get(metrics::metrics_handler));
    }

    let mut health_routes = Router::new().route("/healthz", get(healthz_handler));
    if !url_base.is_empty() {
        health_routes = health_routes.route(&p("/healthz"), get(healthz_handler));
    }

    let api_routes_at = |path: &str, state: ApiState| {
        let handler = get(api_get_handler).post(api_post_handler);
        Router::new()
            .route(&p(path), handler.clone())
            .route(&p(&format!("{path}/")), handler)
            .with_state(state)
    };
    let extension_state = ApiState {
        sabconnect_compat: true,
        ..state.clone()
    };
    let api_routes = api_routes_at("/api", state.clone())
        .merge(api_routes_at("/sabconnect/api", extension_state))
        .layer(CorsLayer::permissive());

    ui_routes
        .route(&p("/jsonrpc"), axum::routing::post(rpc::handle))
        .merge(api_routes)
        .layer(axum::middleware::from_fn_with_state(
            state.engine.clone(),
            auth::enforce_host,
        ))
        .merge(health_routes)
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
}

/// Build the Axum router mounted at `cfg.url_base` (supporting non-root reverse proxy prefixes).
pub fn build_router(engine: Arc<NzbEngine>) -> Router {
    build_router_with_state(ApiState::new(engine))
}

/// Bind and serve the HTTP API server on `addr`, returning the bound `SocketAddr` and server handle.
pub async fn spawn_http_server(
    engine: Arc<NzbEngine>,
    bind_addr: &str,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    spawn_http_server_with_state(ApiState::new(engine), bind_addr).await
}

/// Like [`spawn_http_server`], but serving an existing `ApiState`, so an embedding host's
/// in-process calls ([`host::call_api`]) share sessions and search tokens with HTTP clients.
pub async fn spawn_http_server_with_state(
    state: ApiState,
    bind_addr: &str,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    // Only the symbolic localhost host opts into a second address. Explicit IPs,
    // wildcards and custom DNS names always keep their original bind semantics.
    let dual = bind_addr.rsplit_once(':').filter(|(host, _)| {
        host.eq_ignore_ascii_case("localhost") && state.engine.config_snapshot().ipv6_hosting
    });
    let listeners = if let Some((_, port)) = dual {
        bind_loopbacks(
            port.parse()
                .map_err(|_| std::io::Error::other("Invalid port"))?,
        )
        .await?
    } else {
        vec![TcpListener::bind(bind_addr).await?]
    };
    let local_addr = listeners[0].local_addr()?;
    https::retire_tokens(&state);
    if state.aux.https.listener.mode != nzbrush_core::config::HttpsMode::Off {
        return https::start(state, listeners).await;
    }
    let engine = state.engine.clone();
    let router = build_router_with_state(state);
    let handle = tokio::spawn(async move {
        let services = listeners.into_iter().map(|listener| {
            let shutdown = engine.clone();
            let service = router
                .clone()
                .into_make_service_with_connect_info::<SocketAddr>();
            async move {
                let _ = axum::serve(listener, service)
                    .with_graceful_shutdown(async move { shutdown.wait_for_shutdown().await })
                    .await;
            }
        });
        futures::future::join_all(services).await;
    });
    Ok((local_addr, handle))
}

/// Bind both addresses before serving, using the same ephemeral port when requested.
/// The primary IPv4 endpoint remains the health-check and listener metadata address.
async fn bind_loopbacks(port: u16) -> std::io::Result<Vec<TcpListener>> {
    let v4 = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let v6 = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, v4.local_addr()?.port())).await?;
    Ok(vec![v4, v6])
}
