pub mod auth;
pub mod format;
pub mod handlers;
pub mod ui;

use crate::handlers::{api_get_handler, api_post_handler, MAX_CONCURRENT_UPLOADS};
use crate::ui::{normalize_url_base, ui_index_handler};
use axum::extract::{DefaultBodyLimit, FromRef};
use axum::routing::get;
use axum::Router;
use nzbrush_engine::engine::NzbEngine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tower_http::cors::CorsLayer;

/// Shared state for an HTTP API server instance.
#[derive(Clone)]
pub struct ApiState {
    pub engine: Arc<NzbEngine>,
    pub upload_semaphore: Arc<Semaphore>,
}

impl ApiState {
    pub fn new(engine: Arc<NzbEngine>) -> Self {
        Self {
            engine,
            upload_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_UPLOADS)),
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

/// Build the Axum router mounted at `cfg.url_base` (supporting non-root reverse proxy prefixes).
pub fn build_router(engine: Arc<NzbEngine>) -> Router {
    let url_base = normalize_url_base(&engine.config_snapshot().url_base);

    let state = ApiState::new(engine);

    let inner = Router::new()
        .route("/", get(ui_index_handler))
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
