pub mod auth;
pub mod format;
pub mod handlers;
pub mod ui;

use crate::handlers::{api_get_handler, api_post_handler};
use crate::ui::{normalize_url_base, ui_index_handler};
use axum::extract::DefaultBodyLimit;
use axum::routing::get;
use axum::Router;
use nzbrush_engine::engine::NzbEngine;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;

/// Maximum HTTP request body size accepted by the API (260 MiB: 256 MiB max NZB + 4 MiB multipart overhead).
pub const MAX_API_BODY_BYTES: usize = (256 + 4) * 1024 * 1024;

/// Build the Axum router mounted at `cfg.url_base` (supporting non-root reverse proxy prefixes).
pub fn build_router(engine: Arc<NzbEngine>) -> Router {
    let url_base = normalize_url_base(&engine.config_snapshot().url_base);

    let inner = Router::new()
        .route("/", get(ui_index_handler))
        .route("/api", get(api_get_handler).post(api_post_handler))
        .with_state(engine.clone());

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
