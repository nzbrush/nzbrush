use crate::auth::{
    auth_failure_status, authorize_api_call, evaluate_key, extract_header_api_key,
    has_usable_credentials, is_session_active, resolve_client_access, resolve_session_id_and_scope,
    KeyScope, NO_CREDENTIALS_CONFIGURED_MSG,
};
use crate::ApiState;
use axum::extract::{ConnectInfo, State};
use axum::http::header::{self, HeaderName};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use nzbrush_engine::engine::{NzbEngine, UiEventSnapshot};
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Default maximum number of concurrent SSE subscribers allowed per HTTP server instance.
pub const MAX_CONCURRENT_SSE_SUBSCRIBERS: usize = 32;

const SSE_ACTIVE_TICK: Duration = Duration::from_secs(1);
const SSE_IDLE_TICK: Duration = Duration::from_secs(5);
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// RAII guard that tracks active SSE subscribers and always decrements on stream drop.
struct SseSubscriberGuard {
    counter: Arc<AtomicUsize>,
}

impl SseSubscriberGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for SseSubscriberGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SseStreamState {
    state: ApiState,
    engine: Arc<NzbEngine>,
    queue_notify: Arc<tokio::sync::Notify>,
    initial_auth_epoch: u64,
    session_id: Option<String>,
    last_snapshot: Option<UiEventSnapshot>,
    _guard: SseSubscriberGuard,
}

fn sse_error_response(status: StatusCode, error: &'static str) -> Response {
    let mut resp = (
        status,
        axum::Json(json!({
            "status": false,
            "error": error,
        })),
    )
        .into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn make_state_event(snapshot: &UiEventSnapshot) -> Event {
    let data = serde_json::to_string(snapshot).unwrap_or_else(|_| "{}".to_string());
    Event::default().event("state").data(data)
}

/// Authenticated Server-Sent Events stream (`GET /ui/events` and `GET {url_base}/ui/events`).
///
/// Security:
/// - Accepts `nzbrush_session` cookie, `X-Api-Key`, or `Authorization: Bearer <api_key>` headers
///   (query-string `apikey` is intentionally ignored).
/// - Rejects unauthenticated/invalid callers with `401 Unauthorized`.
/// - Rejects add-only `nzb_key` callers and external `inet_exposure` denials with `403 Forbidden`.
/// - Enforces a bounded concurrent subscriber limit (`MAX_CONCURRENT_SSE_SUBSCRIBERS`) with RAII
///   cleanup on disconnect, returning `429 Too Many Requests` when full.
pub async fn ui_events_handler(
    State(state): State<ApiState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    // Capture auth_epoch BEFORE snapshotting config so any concurrent auth/exposure
    // change after the snapshot strictly advances auth_epoch above initial_auth_epoch.
    let initial_auth_epoch = state.engine.auth_epoch();
    let cfg = state.engine.config_snapshot();
    let peer = connect_info.map(|c| c.0);
    let client = resolve_client_access(&cfg, peer, &headers);

    if !has_usable_credentials(&cfg) {
        return sse_error_response(StatusCode::UNAUTHORIZED, NO_CREDENTIALS_CONFIGURED_MSG);
    }

    let provided_key = extract_header_api_key(&headers);
    let key_scope = evaluate_key(&cfg, provided_key);
    let (scope, session_id) = if key_scope == KeyScope::None {
        if let Some((sid, _, _)) = resolve_session_id_and_scope(&state, &cfg, &headers) {
            (KeyScope::ApiKey, Some(sid))
        } else {
            (KeyScope::None, None)
        }
    } else {
        (key_scope, None)
    };

    if let Err(err_msg) = authorize_api_call(&cfg, "queue", scope, &client) {
        return sse_error_response(auth_failure_status(scope), err_msg);
    }

    // Defense-in-depth for cookie-authenticated streams: reject cross-site fetches.
    if session_id.is_some() {
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            let sfs_l = sfs.trim().to_ascii_lowercase();
            if !matches!(sfs_l.as_str(), "same-origin" | "none") {
                return sse_error_response(
                    StatusCode::FORBIDDEN,
                    "Cross-origin or cross-port session request rejected",
                );
            }
        }
    }

    let Some(guard) =
        SseSubscriberGuard::try_acquire(&state.sse_subscribers, state.max_sse_subscribers)
    else {
        return sse_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many concurrent event stream subscribers",
        );
    };

    let engine = state.engine.clone();
    let queue_notify = engine.queue_notify_handle();
    let stream_state = SseStreamState {
        state,
        engine,
        queue_notify,
        initial_auth_epoch,
        session_id,
        last_snapshot: None,
        _guard: guard,
    };

    let stream = futures::stream::unfold(stream_state, |mut st| async move {
        loop {
            if st.engine.is_shutdown_requested() {
                return None;
            }
            if st.engine.auth_epoch() != st.initial_auth_epoch {
                return None;
            }
            if let Some(ref sid) = st.session_id {
                let live_cfg = st.engine.config_snapshot();
                if !is_session_active(&st.state, &live_cfg, sid) {
                    return None;
                }
            }

            // Register wakeup BEFORE sampling so no transition between sample and sleep is lost.
            let notified = Arc::clone(&st.queue_notify).notified_owned();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if st.engine.is_shutdown_requested() {
                return None;
            }
            if st.engine.auth_epoch() != st.initial_auth_epoch {
                return None;
            }

            let current = st.engine.ui_event_fingerprint();
            if st.last_snapshot.as_ref() != Some(&current) {
                let event = make_state_event(&current);
                st.last_snapshot = Some(current);
                return Some((Ok::<Event, Infallible>(event), st));
            }

            let tick = if current.active_downloads > 0 || current.pp_running > 0 {
                SSE_ACTIVE_TICK
            } else {
                SSE_IDLE_TICK
            };

            tokio::select! {
                biased;
                _ = st.engine.wait_for_shutdown() => {
                    return None;
                }
                _ = &mut notified => {}
                _ = tokio::time::sleep(tick) => {}
            }
        }
    });

    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(SSE_KEEPALIVE_INTERVAL)
            .text("keep-alive"),
    );

    let mut resp = sse.into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hdrs.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}
