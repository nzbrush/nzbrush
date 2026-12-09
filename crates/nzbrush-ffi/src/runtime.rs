//! The embedded runtime: a dedicated thread runs the engine through
//! `nzbrush_host::serve`; requests run as tasks on its Tokio runtime and events wait in
//! a bounded queue for a single reader.

use crate::envelope::FfiError;
use anyhow::{Context, Result};
use base64::Engine as _;
use futures::FutureExt;
use nzbrush_api::host::{call_api, HostUpload};
use nzbrush_host::{serve, Lifecycle, Running, ServeOptions};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, watch};

/// Events kept for a slow reader before the oldest are dropped.
const EVENT_BACKLOG: usize = 1024;
/// How long a request waits for the engine to finish starting or restarting.
const REQUEST_READY_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a stopped runtime lets leftover tasks finish.
const RUNTIME_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration accepted by `nzbrush_runtime_create`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmbeddedConfig {
    /// Data directory; holds `nzbrush.toml` unless `config_path` is given.
    data_dir: PathBuf,
    config_path: Option<PathBuf>,
    /// Serve the HTTP API and Web UI as well (default true).
    #[serde(default = "default_true")]
    http: bool,
    /// Override the configured listen host or port.
    host: Option<String>,
    port: Option<u16>,
    /// `tracing` filter for logs written to stderr, e.g. `"info"`. The first runtime
    /// that sets it installs the process-wide subscriber.
    log_filter: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone)]
enum Phase {
    Starting,
    Running(Running),
    Restarting,
    /// The engine has stopped; carries the startup or run error, if any.
    Stopped(Option<String>),
}

/// State shared with the runtime thread and its tasks.
struct Shared {
    phase: watch::Sender<Phase>,
    /// Guards `phase` changes so blocking waiters do not miss a notification.
    phase_lock: Mutex<()>,
    phase_changed: Condvar,
    events: EventQueue,
}

impl Shared {
    fn set_phase(&self, phase: Phase) {
        let _guard = self.phase_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.phase.send_replace(phase);
        self.phase_changed.notify_all();
    }

    fn phase(&self) -> Phase {
        self.phase.borrow().clone()
    }
}

pub(crate) struct Runtime {
    handle: tokio::runtime::Handle,
    shared: Arc<Shared>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Runtime {
    pub(crate) fn create(config_json: &str) -> Result<Self, FfiError> {
        let cfg: EmbeddedConfig = serde_json::from_str(config_json)
            .map_err(|e| FfiError::new("config.invalid", format!("invalid configuration: {e}")))?;
        let console_sink = if let Some(filter) = cfg.log_filter.as_deref() {
            let _ = tracing_subscriber::EnvFilter::try_new(filter)
                .map_err(|e| FfiError::new("config.invalid", format!("invalid log_filter: {e}")))?;
            nzbrush_core::logging::ConsoleSink::Stderr
        } else {
            nzbrush_core::logging::ConsoleSink::None
        };
        let log_cfg = nzbrush_core::config::LoggingConfig {
            log_to_file: false,
            ..nzbrush_core::config::LoggingConfig::default()
        };
        let _ = nzbrush_core::logging::init_global_logging(
            &log_cfg,
            cfg.data_dir.join("admin").join("logs"),
            console_sink,
            cfg.log_filter.as_deref(),
        );
        let opts = ServeOptions {
            config_path: cfg
                .config_path
                .clone()
                .unwrap_or_else(|| cfg.data_dir.join("nzbrush.toml")),
            data_dir: cfg.data_dir,
            host: cfg.host,
            port: cfg.port,
            http: cfg.http,
        };
        Self::start(opts).map_err(|e| FfiError::new("runtime.start_failed", format!("{e:#}")))
    }

    fn start(opts: ServeOptions) -> Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .thread_name("nzbrush-worker")
            .enable_all()
            .build()
            .context("build the Tokio runtime")?;
        let handle = rt.handle().clone();
        let shared = Arc::new(Shared {
            phase: watch::channel(Phase::Starting).0,
            phase_lock: Mutex::new(()),
            phase_changed: Condvar::new(),
            events: EventQueue::new(EVENT_BACKLOG),
        });
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let thread_shared = shared.clone();
        let thread = std::thread::Builder::new()
            .name("nzbrush-runtime".into())
            .spawn(move || run_engine(rt, opts, stop_rx, thread_shared))
            .context("spawn the runtime thread")?;
        Ok(Self {
            handle,
            shared,
            stop: Mutex::new(Some(stop_tx)),
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Block until the engine runs, stops, or `timeout` passes.
    pub(crate) fn wait_ready(&self, timeout: Duration) -> Result<Value, FfiError> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .shared
            .phase_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            match self.shared.phase() {
                Phase::Running(running) => return Ok(ready_result(&running)),
                Phase::Stopped(error) => return Err(stopped_error(error)),
                Phase::Starting | Phase::Restarting => {}
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(FfiError::new(
                    "runtime.not_ready",
                    "the engine is still starting",
                ));
            }
            guard = self
                .shared
                .phase_changed
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Run `request_json` and pass the result to `done`, exactly once.
    pub(crate) fn request_async(&self, request_json: &str, done: Completion) {
        let (params, upload) = match parse_request(request_json) {
            Ok(parsed) => parsed,
            Err(e) => return done.finish(Err(e)),
        };
        if let Phase::Stopped(error) = self.shared.phase() {
            return done.finish(Err(stopped_error(error)));
        }
        let mut phase = self.shared.phase.subscribe();
        // A task dropped unfinished (the runtime shut down) reports through `done`'s Drop.
        self.handle.spawn(async move {
            let running = match wait_running(&mut phase).await {
                Ok(running) => running,
                Err(e) => return done.finish(Err(e)),
            };
            let call = AssertUnwindSafe(call_api(&running.api, params, upload));
            match call.catch_unwind().await {
                Ok(resp) => done.finish(api_result(resp.status, resp.body)),
                Err(_) => done.finish(Err(FfiError::new(
                    "core.panicked",
                    "internal error: the request panicked",
                ))),
            }
        });
    }

    /// Block until the request has an answer.
    pub(crate) fn request(&self, request_json: &str) -> Result<Value, FfiError> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.request_async(
            request_json,
            Completion::new(move |result| {
                let _ = tx.send(result);
            }),
        );
        rx.recv().unwrap_or_else(|_| Err(stopped_error(None)))
    }

    /// The next event, `None` after `timeout` without one.
    pub(crate) fn next_event(&self, timeout: Duration) -> Result<Option<Value>, FfiError> {
        self.shared.events.pop(timeout)
    }

    /// Ask the engine to stop gracefully; returns at once.
    pub(crate) fn shutdown(&self) {
        let stop = self.stop.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(stop) = stop {
            let _ = stop.send(());
        }
    }

    /// Stop the engine and wait for the runtime thread to exit.
    pub(crate) fn shutdown_and_join(&self) {
        self.shutdown();
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

/// Wait for the engine to run, through a start or restart in progress.
async fn wait_running(phase: &mut watch::Receiver<Phase>) -> Result<Running, FfiError> {
    let ready = tokio::time::timeout(
        REQUEST_READY_TIMEOUT,
        phase.wait_for(|p| matches!(p, Phase::Running(_) | Phase::Stopped(_))),
    )
    .await;
    let phase = match ready {
        Ok(Ok(p)) => p.clone(),
        Ok(Err(_)) => return Err(stopped_error(None)),
        Err(_) => {
            return Err(FfiError::new(
                "runtime.not_ready",
                "the engine did not finish starting",
            ))
        }
    };
    match phase {
        Phase::Running(running) => Ok(running),
        Phase::Stopped(error) => Err(stopped_error(error)),
        Phase::Starting | Phase::Restarting => unreachable!("wait_for accepted a waiting phase"),
    }
}

/// Body of the runtime thread: run the engine until it stops, then close the event
/// stream and let leftover tasks finish.
fn run_engine(
    rt: tokio::runtime::Runtime,
    opts: ServeOptions,
    stop: oneshot::Receiver<()>,
    shared: Arc<Shared>,
) {
    let run = std::panic::catch_unwind(AssertUnwindSafe(|| {
        rt.block_on(serve(
            &opts,
            async {
                let _ = stop.await;
            },
            |step| on_lifecycle(&shared, step),
        ))
    }));
    let error = match run {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(format!("{e:#}")),
        Err(_) => Some("the engine panicked".to_string()),
    };
    shared
        .events
        .push(json!({ "kind": "stopped", "error": error }));
    shared.events.close();
    shared.set_phase(Phase::Stopped(error));
    rt.shutdown_timeout(RUNTIME_DRAIN_TIMEOUT);
}

fn on_lifecycle(shared: &Arc<Shared>, step: Lifecycle) {
    match step {
        Lifecycle::Started(running) => {
            forward_notices(shared.clone(), running.engine.subscribe_notices());
            shared.events.push(json!({
                "kind": "started",
                "http_addr": running.http_addr.map(|a| a.to_string()),
            }));
            shared.set_phase(Phase::Running(running));
        }
        Lifecycle::Restarting => {
            shared.set_phase(Phase::Restarting);
            shared.events.push(json!({ "kind": "restarting" }));
        }
        Lifecycle::Stopping => {
            shared.events.push(json!({ "kind": "stopping" }));
        }
    }
}

/// Copy the engine's notifications into the event stream until that engine is gone.
fn forward_notices(
    shared: Arc<Shared>,
    mut notices: broadcast::Receiver<nzbrush_engine::notify::Notice>,
) {
    tokio::spawn(async move {
        loop {
            match notices.recv().await {
                Ok(notice) => shared
                    .events
                    .push(json!({ "kind": "notice", "notice": notice })),
                Err(broadcast::error::RecvError::Lagged(missed)) => shared
                    .events
                    .push(json!({ "kind": "lagged", "dropped": missed })),
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
}

fn ready_result(running: &Running) -> Value {
    json!({ "http_addr": running.http_addr.map(|a| a.to_string()) })
}

fn stopped_error(error: Option<String>) -> FfiError {
    match error {
        Some(e) => FfiError::new("runtime.start_failed", e),
        None => FfiError::new("runtime.stopped", "the engine has stopped"),
    }
}

/// Map an `/api` answer: 2xx is a success with the payload as result, anything else an
/// `api.status` error carrying the HTTP status.
fn api_result(status: u16, body: Value) -> Result<Value, FfiError> {
    if (200..300).contains(&status) {
        return Ok(body);
    }
    let message = body
        .get("error")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| format!("API request failed with HTTP {status}"));
    Err(FfiError::new("api.status", message).with_arg("status", status.to_string()))
}

/// Split a request object into `/api` parameters and an optional NZB upload.
///
/// String, number and boolean values become parameters; `null` is skipped. The `file`
/// key holds an upload as `{"name": "...", "base64": "..."}`.
fn parse_request(
    request_json: &str,
) -> Result<(HashMap<String, String>, Option<HostUpload>), FfiError> {
    let invalid = |msg: String| FfiError::new("request.invalid", msg);
    let obj: Map<String, Value> = serde_json::from_str(request_json)
        .map_err(|e| invalid(format!("request must be a JSON object: {e}")))?;
    let mut params = HashMap::new();
    let mut upload = None;
    for (key, value) in obj {
        if key == "file" {
            upload = Some(parse_upload(&value).map_err(invalid)?);
            continue;
        }
        let text = match value {
            Value::Null => continue,
            Value::String(s) => s,
            Value::Bool(b) => if b { "1" } else { "0" }.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Array(_) | Value::Object(_) => {
                return Err(invalid(format!(
                    "parameter '{key}' must be a string, number or boolean"
                )))
            }
        };
        params.insert(key, text);
    }
    if !params.contains_key("mode") {
        return Err(invalid("request needs a 'mode'".into()));
    }
    Ok((params, upload))
}

fn parse_upload(value: &Value) -> Result<HostUpload, String> {
    let name = value.get("name").and_then(Value::as_str);
    let data = value.get("base64").and_then(Value::as_str);
    let (Some(name), Some(data)) = (name, data) else {
        return Err("'file' must be {\"name\": string, \"base64\": string}".into());
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| format!("'file.base64' is not valid base64: {e}"))?;
    Ok(HostUpload {
        filename: name.to_string(),
        bytes,
    })
}

type CompletionFn = Box<dyn FnOnce(Result<Value, FfiError>) + Send>;

/// Delivers a request result exactly once: through [`Completion::finish`], or as a
/// `runtime.stopped` error when dropped unfinished.
pub(crate) struct Completion(Option<CompletionFn>);

impl Completion {
    pub(crate) fn new(f: impl FnOnce(Result<Value, FfiError>) + Send + 'static) -> Self {
        Self(Some(Box::new(f)))
    }

    pub(crate) fn finish(mut self, result: Result<Value, FfiError>) {
        if let Some(f) = self.0.take() {
            f(result);
        }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f(Err(stopped_error(None)));
        }
    }
}

/// Bounded event queue with a single reader. When full, the oldest event is dropped and
/// the reader gets a `lagged` event before the remaining ones.
struct EventQueue {
    state: Mutex<EventState>,
    available: Condvar,
    capacity: usize,
}

struct EventState {
    events: VecDeque<Value>,
    dropped: u64,
    closed: bool,
}

impl EventQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(EventState {
                events: VecDeque::new(),
                dropped: 0,
                closed: false,
            }),
            available: Condvar::new(),
            capacity,
        }
    }

    fn push(&self, event: Value) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return;
        }
        if state.events.len() >= self.capacity {
            state.events.pop_front();
            state.dropped += 1;
        }
        state.events.push_back(event);
        self.available.notify_all();
    }

    fn close(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        self.available.notify_all();
    }

    fn pop(&self, timeout: Duration) -> Result<Option<Value>, FfiError> {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if state.dropped > 0 {
                let dropped = std::mem::take(&mut state.dropped);
                return Ok(Some(json!({ "kind": "lagged", "dropped": dropped })));
            }
            if let Some(event) = state.events.pop_front() {
                return Ok(Some(event));
            }
            if state.closed {
                return Err(FfiError::new(
                    "runtime.closed",
                    "the event stream has ended",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            state = self
                .available
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_request_stringifies_scalars_and_decodes_the_upload() {
        let (params, upload) = parse_request(
            r#"{"mode":"queue","start":0,"limit":20,"search":null,"compact":true,
                "file":{"name":"a.nzb","base64":"PG56Yi8+"}}"#,
        )
        .unwrap();
        assert_eq!(params["mode"], "queue");
        assert_eq!(params["start"], "0");
        assert_eq!(params["compact"], "1");
        assert!(!params.contains_key("search"));
        let upload = upload.unwrap();
        assert_eq!(upload.filename, "a.nzb");
        assert_eq!(upload.bytes, b"<nzb/>");

        for bad in [
            r#"[]"#,
            r#"{"name":"x"}"#,
            r#"{"mode":"q","x":[1]}"#,
            r#"{"mode":"addfile","file":{"name":"a"}}"#,
        ] {
            let err = parse_request(bad).unwrap_err();
            assert_eq!(err.code, "request.invalid", "{bad}");
        }
    }

    #[test]
    fn api_result_maps_non_2xx_to_status_errors() {
        assert_eq!(api_result(200, json!({"a": 1})).unwrap(), json!({"a": 1}));
        let err = api_result(
            403,
            json!({"status": false, "error": "Configuration is locked"}),
        )
        .unwrap_err();
        assert_eq!(err.code, "api.status");
        assert_eq!(err.message, "Configuration is locked");
        assert_eq!(err.args["status"], "403");
    }

    #[test]
    fn event_queue_reports_dropped_events_then_closes() {
        let q = EventQueue::new(2);
        for i in 0..4 {
            q.push(json!(i));
        }
        let zero = Duration::ZERO;
        assert_eq!(
            q.pop(zero).unwrap().unwrap(),
            json!({"kind": "lagged", "dropped": 2})
        );
        assert_eq!(q.pop(zero).unwrap().unwrap(), json!(2));
        assert_eq!(q.pop(zero).unwrap().unwrap(), json!(3));
        assert_eq!(q.pop(zero).unwrap(), None);
        q.push(json!(4));
        q.close();
        q.push(json!(5));
        assert_eq!(q.pop(zero).unwrap().unwrap(), json!(4));
        assert_eq!(q.pop(zero).unwrap_err().code, "runtime.closed");
    }

    #[test]
    fn dropped_completion_reports_a_stopped_runtime() {
        let (tx, rx) = std::sync::mpsc::channel();
        drop(Completion::new(move |r| tx.send(r).unwrap()));
        assert_eq!(rx.recv().unwrap().unwrap_err().code, "runtime.stopped");
    }
}
