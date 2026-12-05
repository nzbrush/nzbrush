pub mod auth;
pub mod format;
pub mod handlers;
pub mod ui;
pub mod web_api;

use crate::handlers::{
    api_get_handler, api_post_handler, MAX_CONCURRENT_NZB_UPLOAD_STREAMS, MAX_CONCURRENT_UPLOADS,
    MAX_CONCURRENT_UPLOAD_STREAMS, UPLOAD_CHUNK_IDLE_TIMEOUT, UPLOAD_MIN_RATE_BYTES,
    UPLOAD_MIN_RATE_WINDOW, UPLOAD_PERMIT_WAIT_TIMEOUT, UPLOAD_TOTAL_TIMEOUT,
};
use crate::ui::{normalize_url_base, ui_index_handler};
use axum::extract::{DefaultBodyLimit, FromRef};
use axum::routing::get;
use axum::Router;
use nzbrush_engine::engine::NzbEngine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_http::cors::CorsLayer;

/// Active authenticated Web UI session created when optional username/password login is configured.
#[derive(Debug, Clone)]
pub struct WebSession {
    pub id: String,
    pub username: String,
    pub created_at: i64,
    pub last_seen: i64,
    pub remote_ip: String,
    pub user_agent: String,
}

/// Shared state for an HTTP API server instance.
#[derive(Clone)]
pub struct ApiState {
    pub engine: Arc<NzbEngine>,
    pub upload_semaphore: Arc<Semaphore>,
    pub upload_stream_semaphore: Arc<Semaphore>,
    pub nzb_upload_stream_semaphore: Arc<Semaphore>,
    pub upload_chunk_idle_timeout: Duration,
    pub upload_total_timeout: Duration,
    pub upload_permit_wait_timeout: Duration,
    pub upload_min_rate_window: Duration,
    pub upload_min_rate_bytes: usize,
    pub sessions: Arc<Mutex<HashMap<String, WebSession>>>,
    pub search_tokens: Arc<Mutex<HashMap<String, (String, i64)>>>,
}

impl ApiState {
    pub fn new(engine: Arc<NzbEngine>) -> Self {
        Self {
            engine,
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
            sessions: Arc::new(Mutex::new(HashMap::new())),
            search_tokens: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl FromRef<ApiState> for Arc<NzbEngine> {
    fn from_ref(state: &ApiState) -> Self {
        state.engine.clone()
    }
}

/// Maximum single uploaded file size accepted by the API (256 MiB).
pub const MAX_UPLOAD_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum cumulative size of non-file form fields or URL-encoded POST bodies (64 KiB).
pub const MAX_FORM_TEXT_BYTES: usize = 64 * 1024;

/// Maximum HTTP request body size accepted by the API (260 MiB: 256 MiB max NZB + 4 MiB multipart overhead).
pub const MAX_API_BODY_BYTES: usize = MAX_UPLOAD_FILE_BYTES + 4 * 1024 * 1024;

/// Build the Axum router from an explicit `ApiState` mounted at `cfg.url_base`.
pub fn build_router_with_state(state: ApiState) -> Router {
    let url_base = normalize_url_base(&state.engine.config_snapshot().url_base);

    let inner = Router::new()
        .route("/", get(ui_index_handler))
        .route("/queue", get(ui_index_handler))
        .route("/history", get(ui_index_handler))
        .route("/add", get(ui_index_handler))
        .route("/search", get(ui_index_handler))
        .route("/status", get(ui_index_handler))
        .route("/wizard", get(ui_index_handler))
        .route("/config", get(ui_index_handler))
        .route("/config/:section", get(ui_index_handler))
        .route("/api", get(api_get_handler).post(api_post_handler))
        .with_state(state);

    let app = if url_base.is_empty() {
        inner
    } else {
        Router::new().nest(&url_base, inner)
    };

    app.layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(CorsLayer::permissive())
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
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let router = build_router(engine);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok((local_addr, handle))
}
