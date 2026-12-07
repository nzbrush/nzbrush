use super::*;
use base64::Engine as _;
use serde_json::json;
use std::sync::mpsc;
use tempfile::TempDir;

const SAMPLE_NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.invalid" date="1700000000" subject="Embedded [1/1] - &quot;part1.dat&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="10240" number="1">ffi-seg1@example.invalid</segment></segments>
  </file>
</nzb>"#;

const WAIT: Duration = Duration::from_secs(30);

fn config_json(dir: &TempDir, http: bool) -> String {
    json!({
        "data_dir": dir.path().join("data"),
        "http": http,
        "host": "127.0.0.1",
        "port": 0,
    })
    .to_string()
}

/// Read events until one matches `want`, returning it.
fn wait_for_event(rt: &EmbeddedRuntime, what: &str, want: impl Fn(&Value) -> bool) -> Value {
    let deadline = std::time::Instant::now() + WAIT;
    while std::time::Instant::now() < deadline {
        if let Some(event) = rt.next_event(Duration::from_millis(200)).unwrap() {
            if want(&event) {
                return event;
            }
        }
    }
    panic!("no {what} event");
}

fn wait_event(rt: &EmbeddedRuntime, kind: &str) -> Value {
    wait_for_event(rt, kind, |e| e["kind"] == kind)
}

/// Requests reach the in-process API; failures carry stable codes; notifications and
/// lifecycle steps arrive as events; a restart keeps the runtime usable.
#[test]
fn embedded_runtime_serves_requests_events_and_restarts() {
    let dir = TempDir::new().unwrap();
    let rt = EmbeddedRuntime::create(&config_json(&dir, false)).unwrap();
    let ready = rt.wait_ready(WAIT).unwrap();
    assert_eq!(ready["http_addr"], Value::Null);
    assert_eq!(wait_event(&rt, "started")["http_addr"], Value::Null);

    let version = rt.request_value(&json!({"mode": "version"})).unwrap();
    assert!(version["version"].is_string());

    // Paused, so the job (with no server configured) stays in the queue.
    let startup = wait_event(&rt, "notice");
    assert_eq!(startup["notice"]["event"], "startup");
    rt.request_value(&json!({"mode": "pause"})).unwrap();
    let paused = wait_event(&rt, "notice");
    assert_eq!(paused["notice"]["event"], "pause_resume");

    let upload = base64::engine::general_purpose::STANDARD.encode(SAMPLE_NZB);
    let added = rt
        .request_value(&json!({
            "mode": "addfile",
            "file": {"name": "embedded.nzb", "base64": upload},
        }))
        .unwrap();
    let nzo_id = added["nzo_ids"][0].as_str().unwrap().to_string();
    let queue = rt.request_value(&json!({"mode": "queue"})).unwrap();
    let slots = queue["queue"]["slots"].as_array().unwrap();
    assert!(slots.iter().any(|s| s["nzo_id"] == nzo_id.as_str()));

    let unknown = rt
        .request_value(&json!({"mode": "no_such_mode"}))
        .unwrap_err();
    assert_eq!(unknown.code, "api.status");
    assert_eq!(unknown.args["status"], "400");
    let invalid: Value = serde_json::from_str(&rt.request("{\"name\": 1}")).unwrap();
    assert_eq!(invalid["ok"], false);
    assert_eq!(invalid["code"], "request.invalid");

    let added_notice = wait_event(&rt, "notice");
    assert_eq!(added_notice["notice"]["event"], "nzb_added");
    assert_eq!(added_notice["notice"]["nzo_id"], nzo_id.as_str());

    rt.request_value(&json!({"mode": "restart"})).unwrap();
    wait_event(&rt, "restarting");
    wait_event(&rt, "started");
    // The new engine loads the saved job, in the queue or (if it failed) in History.
    let queue = rt.request_value(&json!({"mode": "queue"})).unwrap();
    let history = rt.request_value(&json!({"mode": "history"})).unwrap();
    let mut slots = queue["queue"]["slots"].as_array().unwrap().iter();
    let mut rows = history["history"]["slots"].as_array().unwrap().iter();
    assert!(
        slots.any(|s| s["nzo_id"] == nzo_id.as_str())
            || rows.any(|s| s["nzo_id"] == nzo_id.as_str()),
        "job lost across the restart: {queue} {history}"
    );

    rt.shutdown();
    wait_event(&rt, "stopping");
    let stopped = wait_event(&rt, "stopped");
    assert_eq!(stopped["error"], Value::Null);
    assert_eq!(
        rt.next_event(Duration::ZERO).unwrap_err().code,
        "runtime.closed"
    );
    let after = rt.request_value(&json!({"mode": "version"})).unwrap_err();
    assert_eq!(after.code, "runtime.stopped");
    rt.shutdown_and_wait();
}

#[test]
fn embedded_runtime_reports_the_http_address_and_bad_configuration() {
    let dir = TempDir::new().unwrap();
    let rt = EmbeddedRuntime::create(&config_json(&dir, true)).unwrap();
    let ready = rt.wait_ready(WAIT).unwrap();
    let addr = ready["http_addr"].as_str().unwrap();
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");
    drop(rt);

    let err = EmbeddedRuntime::create("{\"data_dir\": 1}").err().unwrap();
    assert_eq!(err.code, "config.invalid");
    let err = EmbeddedRuntime::create("{\"data_dir\": \"/x\", \"unknown\": 1}")
        .err()
        .unwrap();
    assert_eq!(err.code, "config.invalid");
}

/// A configuration file that cannot be read stops the engine; readiness reports why.
#[test]
fn embedded_runtime_reports_a_startup_failure() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("nzbrush.toml");
    std::fs::write(&config_path, "this is = = not toml").unwrap();
    let cfg = json!({"data_dir": dir.path(), "config_path": config_path, "http": false});
    let rt = EmbeddedRuntime::create(&cfg.to_string()).unwrap();
    let err = rt.wait_ready(WAIT).unwrap_err();
    assert_eq!(err.code, "runtime.start_failed");
    assert!(wait_event(&rt, "stopped")["error"].is_string());
}

unsafe extern "C" fn send_to_channel(context: *mut c_void, response: *mut c_char) {
    let tx = &*(context as *const mpsc::Sender<String>);
    let text = CStr::from_ptr(response).to_str().unwrap().to_string();
    nzbrush_string_free(response);
    tx.send(text).unwrap();
}

/// Take an owned envelope from the C ABI.
unsafe fn take(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null());
    let v = serde_json::from_str(CStr::from_ptr(ptr).to_str().unwrap()).unwrap();
    nzbrush_string_free(ptr);
    v
}

#[test]
fn c_abi_runs_requests_and_reports_errors() {
    unsafe {
        let dir = TempDir::new().unwrap();
        let cfg = CString::new(config_json(&dir, false)).unwrap();
        let mut error: *mut c_char = null_mut();
        let rt = nzbrush_runtime_create(cfg.as_ptr(), &mut error);
        assert!(!rt.is_null());
        assert!(error.is_null());
        assert_eq!(take(nzbrush_runtime_wait_ready(rt, 30_000))["ok"], true);

        let version = CString::new(r#"{"mode":"version"}"#).unwrap();
        let sync = take(nzbrush_runtime_request(rt, version.as_ptr()));
        assert_eq!(sync["ok"], true);

        let (tx, rx) = mpsc::channel::<String>();
        let ctx = &tx as *const mpsc::Sender<String> as *mut c_void;
        nzbrush_runtime_request_async(rt, version.as_ptr(), Some(send_to_channel), ctx);
        let answer: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap()).unwrap();
        assert_eq!(answer["ok"], true);
        assert!(answer["result"]["version"].is_string());
        // Malformed requests answer through the callback too.
        nzbrush_runtime_request_async(rt, null_mut(), Some(send_to_channel), ctx);
        let answer: Value = serde_json::from_str(&rx.recv_timeout(WAIT).unwrap()).unwrap();
        assert_eq!(answer["code"], "request.invalid");

        let event = take(nzbrush_runtime_next_event(rt, 30_000));
        assert_eq!(event["result"]["kind"], "started");

        nzbrush_runtime_shutdown(rt);
        nzbrush_runtime_destroy(rt);

        let null_rt = take(nzbrush_runtime_request(null_mut(), version.as_ptr()));
        assert_eq!(null_rt["code"], "request.invalid");
        nzbrush_runtime_shutdown(null_mut());
        nzbrush_runtime_destroy(null_mut());
        nzbrush_string_free(null_mut());

        let bad = CString::new("not json").unwrap();
        let rt = nzbrush_runtime_create(bad.as_ptr(), &mut error);
        assert!(rt.is_null());
        assert_eq!(take(error)["code"], "config.invalid");

        let version = CStr::from_ptr(nzbrush_version()).to_str().unwrap();
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }
}
