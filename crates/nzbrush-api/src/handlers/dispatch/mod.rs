mod auth_log;
mod benchmark;
mod post;
mod router;

#[cfg(test)]
pub(in crate::handlers) use auth_log::{AuthLogDecision, AuthLogThrottle};
pub use post::api_post_handler;
pub(crate) use router::{route_api_mode, ApiCaller};

use crate::ApiState;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use std::collections::HashMap;
use std::net::SocketAddr;

/// Unified GET `/api` handler.
pub async fn api_get_handler(
    State(state): State<ApiState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    router::dispatch_api(
        state,
        connect_info.map(|c| c.0),
        headers,
        params,
        None,
        None,
        false,
    )
    .await
}
