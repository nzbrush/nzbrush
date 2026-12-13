use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct MockHttpReply {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MockHttpReply {
    pub fn ok(content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status: StatusCode::OK,
            headers: vec![(header::CONTENT_TYPE.to_string(), content_type.to_string())],
            body,
        }
    }
}

#[derive(Default)]
pub struct MockHttpState {
    /// Route path (e.g. `/nzb/1`, `/rss/feed1`) -> FIFO scripted replies; last reply repeats if sticky.
    pub routes: Mutex<HashMap<String, VecDeque<MockHttpReply>>>,
    pub sticky_routes: Mutex<HashMap<String, MockHttpReply>>,
    pub requests_log: Mutex<Vec<String>>,
    pub webhooks_received: Mutex<Vec<serde_json::Value>>,
    pub fail_webhook: Mutex<bool>,
}

impl MockHttpState {
    pub fn set_sticky(&self, path: &str, reply: MockHttpReply) {
        self.sticky_routes.lock().insert(path.to_string(), reply);
    }

    pub fn push_once(&self, path: &str, reply: MockHttpReply) {
        self.routes
            .lock()
            .entry(path.to_string())
            .or_default()
            .push_back(reply);
    }
}

pub struct MockHttpServer {
    pub addr: SocketAddr,
    pub state: Arc<MockHttpState>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockHttpServer {
    pub async fn start(state: Arc<MockHttpState>) -> Self {
        let app = Router::new()
            .route("/webhook", post(handle_webhook))
            .route("/*path", get(handle_get))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            addr,
            state,
            handle,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    pub fn shutdown(&self) {
        self.handle.abort();
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_get(
    State(st): State<Arc<MockHttpState>>,
    Path(path): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let full = format!("/{path}");
    let log_entry = if q.is_empty() {
        full.clone()
    } else {
        format!("{full}?{q:?}")
    };
    st.requests_log.lock().push(log_entry);

    let reply = {
        let mut r = st.routes.lock();
        if let Some(queue) = r.get_mut(&full) {
            queue.pop_front()
        } else {
            None
        }
    }
    .or_else(|| st.sticky_routes.lock().get(&full).cloned());

    match reply {
        Some(rep) => {
            let mut hmap = HeaderMap::new();
            for (k, v) in rep.headers {
                if let (Ok(hn), Ok(hv)) = (
                    header::HeaderName::from_bytes(k.as_bytes()),
                    header::HeaderValue::from_str(&v),
                ) {
                    hmap.insert(hn, hv);
                }
            }
            (rep.status, hmap, rep.body).into_response()
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn handle_webhook(
    State(st): State<Arc<MockHttpState>>,
    axum::Json(payload): axum::Json<serde_json::Value>,
) -> Response {
    if *st.fail_webhook.lock() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "webhook error").into_response();
    }
    st.webhooks_received.lock().push(payload);
    (StatusCode::OK, "ok").into_response()
}
