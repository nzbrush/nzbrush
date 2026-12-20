mod auth_and_requests;
mod auth_and_tokens;
mod auto_backup_restore;
mod config_and_logging;
mod migrate;
mod nonblocking_io;
mod queue_compat;
mod queue_upload;
mod search_cache_and_caps;
mod secrets_and_backups;
mod secrets_passwords_and_backups;
mod sqlite_maintenance_and_upload_restore;
mod sse;
mod suites;

use crate::{spawn_http_server_with_state, ui::normalize_url_base, ApiState};
use nzbrush_core::config::{Config, ServerConfig};
use nzbrush_core::state::{HistoryRecord, ScriptLogRecord};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use reqwest::multipart;
use serde_json::Value;
use std::net::SocketAddr;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

static GLOBAL_LOGGING_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
    std::sync::OnceLock::new();

pub(super) async fn lock_global_logging_test() -> tokio::sync::MutexGuard<'static, ()> {
    GLOBAL_LOGGING_TEST_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

pub(crate) fn sample_nzb() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="poster@example.invalid" date="1700000000" subject="Test [1/3] - &quot;part1.dat&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="10240" number="1">seg1@example.invalid</segment>
</segments>
  </file>
  <file poster="poster@example.invalid" date="1700000000" subject="Test [2/3] - &quot;part2.dat&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="20480" number="1">seg2@example.invalid</segment>
</segments>
  </file>
  <file poster="poster@example.invalid" date="1700000000" subject="Test [3/3] - &quot;part3.dat&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments>
  <segment bytes="30720" number="1">seg3@example.invalid</segment>
</segments>
  </file>
</nzb>"#
        .to_string()
}

pub(crate) fn test_history_record(
    nzo_id: &str,
    name: &str,
    status: &str,
    completed: i64,
) -> HistoryRecord {
    HistoryRecord {
        nzo_id: nzo_id.into(),
        name: name.into(),
        nzb_name: format!("{name}.nzb"),
        category: "*".into(),
        pp: "D".into(),
        script: String::new(),
        status: status.into(),
        fail_message: String::new(),
        bytes: 0,
        storage: String::new(),
        path: String::new(),
        completed,
        download_time: 1,
        postproc_time: 0,
        archived: false,
        stage_log: Vec::new(),
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: String::new(),
        perf_telemetry: None,
        stage_timings: None,
    }
}

pub(crate) fn make_stored_zip(entry_name: &str, data: &[u8]) -> Vec<u8> {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc = !crc;
    let name_b = entry_name.as_bytes();
    let data_len = data.len() as u32;
    let name_len = name_b.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name_b);
    out.extend_from_slice(data);
    let cd_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(name_b);
    let cd_len = (out.len() as u32) - cd_offset;
    out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn default_test_server() -> ServerConfig {
    ServerConfig {
        name: "sim1".into(),
        display_name: "sim1".into(),
        host: "127.0.0.1".into(),
        port: 1190,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 60,
        ..Default::default()
    }
}

fn has_apikey_param(query: &str) -> bool {
    query.split('&').any(|kv| {
        kv.split('=')
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("apikey"))
    })
}

#[derive(Clone)]
pub(crate) struct TestApiClient {
    pub(crate) client: reqwest::Client,
    pub(crate) base: String,
    pub(crate) api_key: String,
}

impl TestApiClient {
    pub(crate) fn url(&self, query: &str) -> String {
        if query.is_empty() {
            format!("{}?apikey={}", self.base, self.api_key)
        } else if has_apikey_param(query) {
            format!("{}?{query}", self.base)
        } else {
            format!("{}?{query}&apikey={}", self.base, self.api_key)
        }
    }

    pub(crate) fn raw_url(&self, query: &str) -> String {
        if query.is_empty() {
            self.base.clone()
        } else {
            format!("{}?{query}", self.base)
        }
    }

    pub(crate) fn raw_get(&self, query: &str) -> reqwest::RequestBuilder {
        self.client.get(self.raw_url(query))
    }

    pub(crate) fn raw_post(&self, query: &str) -> reqwest::RequestBuilder {
        self.client.post(self.raw_url(query))
    }

    pub(crate) fn authed_get(&self, query: &str) -> reqwest::RequestBuilder {
        self.client.get(self.url(query))
    }

    pub(crate) fn authed_post(&self, query: &str) -> reqwest::RequestBuilder {
        self.client.post(self.url(query))
    }

    pub(crate) async fn get_resp(&self, query: &str) -> reqwest::Response {
        self.authed_get(query).send().await.unwrap()
    }

    pub(crate) async fn get_status(&self, query: &str) -> u16 {
        self.get_resp(query).await.status().as_u16()
    }

    pub(crate) async fn get_json(&self, query: &str) -> Value {
        let resp = self.get_resp(query).await;
        assert_eq!(resp.status(), 200, "GET {query} returned {}", resp.status());
        resp.json().await.unwrap()
    }

    pub(crate) async fn get_json_params(&self, query: &str, params: &[(&str, &str)]) -> Value {
        let resp = self.authed_get(query).query(params).send().await.unwrap();
        assert_eq!(resp.status(), 200, "GET {query} returned {}", resp.status());
        resp.json().await.unwrap()
    }

    pub(crate) async fn get_text(&self, query: &str) -> String {
        let resp = self.get_resp(query).await;
        assert_eq!(resp.status(), 200, "GET {query} returned {}", resp.status());
        resp.text().await.unwrap()
    }

    pub(crate) async fn post_resp(&self, query: &str) -> reqwest::Response {
        self.authed_post(query).send().await.unwrap()
    }

    pub(crate) async fn post_json(&self, query: &str) -> Value {
        let resp = self.post_resp(query).await;
        assert_eq!(
            resp.status(),
            200,
            "POST {query} returned {}",
            resp.status()
        );
        resp.json().await.unwrap()
    }

    pub(crate) async fn post_text(&self, query: &str) -> String {
        self.post_resp(query).await.text().await.unwrap()
    }

    pub(crate) async fn post_form_resp(
        &self,
        query: &str,
        form: &[(&str, &str)],
    ) -> reqwest::Response {
        self.authed_post(query).form(form).send().await.unwrap()
    }

    pub(crate) async fn post_form_json(&self, query: &str, form: &[(&str, &str)]) -> Value {
        let resp = self.post_form_resp(query, form).await;
        assert_eq!(
            resp.status(),
            200,
            "POST {query} returned {}",
            resp.status()
        );
        resp.json().await.unwrap()
    }

    pub(crate) async fn post_multipart_resp(
        &self,
        query: &str,
        form: multipart::Form,
    ) -> reqwest::Response {
        self.authed_post(query)
            .multipart(form)
            .send()
            .await
            .unwrap()
    }

    pub(crate) async fn post_multipart_json(&self, query: &str, form: multipart::Form) -> Value {
        let resp = self.post_multipart_resp(query, form).await;
        assert_eq!(
            resp.status(),
            200,
            "POST multipart {query} returned {}",
            resp.status()
        );
        resp.json().await.unwrap()
    }

    pub(crate) async fn upload_nzb_resp(
        &self,
        query: &str,
        field_name: &str,
        file_name: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> reqwest::Response {
        let part = multipart::Part::bytes(bytes.into()).file_name(file_name.to_string());
        let form = multipart::Form::new().part(field_name.to_string(), part);
        self.post_multipart_resp(query, form).await
    }

    pub(crate) async fn upload_nzb(
        &self,
        query: &str,
        field_name: &str,
        file_name: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> Value {
        let resp = self
            .upload_nzb_resp(query, field_name, file_name, bytes)
            .await;
        assert_eq!(
            resp.status(),
            200,
            "upload_nzb {query} ({file_name}) returned {}",
            resp.status()
        );
        resp.json().await.unwrap()
    }
}

pub(crate) struct TestApiHarness {
    tmp: Option<TempDir>,
    pub(crate) state: ApiState,
    pub(crate) engine: Arc<NzbEngine>,
    pub(crate) addr: SocketAddr,
    api: TestApiClient,
    url_base_norm: String,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Deref for TestApiHarness {
    type Target = TestApiClient;

    fn deref(&self) -> &Self::Target {
        &self.api
    }
}

impl Drop for TestApiHarness {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

impl TestApiHarness {
    pub(crate) async fn new(allow_incomplete: bool) -> Self {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.allow_incomplete_nzb = allow_incomplete;
        cfg.servers = vec![default_test_server()];
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
        Self::from_state(tmp, ApiState::new(engine)).await
    }

    pub(crate) async fn with_custom_state(customize: impl FnOnce(&mut ApiState)) -> Self {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("nzbrush.toml");
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.api_key = "test-api-key".into();
        cfg.nzb_key = "test-nzb-key".into();
        cfg.servers = vec![default_test_server()];
        cfg.save_toml(&cfg_path).unwrap();
        let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
        let mut state = ApiState::new(engine);
        customize(&mut state);
        Self::from_state(tmp, state).await
    }

    pub(crate) async fn with_url_base(url_base: &str, config_lock: bool) -> Self {
        let tmp = TempDir::new().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.url_base = url_base.into();
        cfg.config_lock = config_lock;
        cfg.api_key = "test-api-key".into();
        let engine = NzbEngine::new(cfg).unwrap();
        Self::from_state(tmp, ApiState::new(engine)).await
    }

    pub(crate) async fn with_memory_logging(configure: impl FnOnce(&mut Config)) -> Self {
        let tmp = TempDir::new().unwrap();
        let mut cfg = Config::with_base_dir(tmp.path());
        cfg.api_key = "test-api-key".into();
        cfg.logging.log_to_file = false;
        cfg.logging.log_level = 2;
        configure(&mut cfg);
        let engine = NzbEngine::new(cfg).unwrap();
        let snap = engine.config_snapshot();
        let rt = nzbrush_core::logging::init_global_logging(
            &snap.logging,
            snap.effective_log_dir(),
            nzbrush_core::logging::ConsoleSink::None,
            None,
        );
        engine.attach_logging_runtime(rt);
        engine.update_config(|c| c.logging.log_to_file = false);
        engine.apply_logging_config();
        Self::from_state(tmp, ApiState::new(engine)).await
    }

    pub(crate) async fn from_state(tmp: TempDir, state: ApiState) -> Self {
        let snap = state.engine.config_snapshot();
        let url_base_norm = normalize_url_base(&snap.url_base);
        let api_key = snap.api_key.clone();
        let engine = state.engine.clone();
        let (addr, handle) = spawn_http_server_with_state(state.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = format!("http://{addr}{url_base_norm}/api");
        Self {
            tmp: Some(tmp),
            state,
            engine,
            addr,
            api: TestApiClient {
                client,
                base,
                api_key,
            },
            url_base_norm,
            handle: Some(handle),
        }
    }

    pub(crate) fn path(&self) -> &Path {
        self.tmp.as_ref().unwrap().path()
    }

    pub(crate) fn host_port(&self) -> String {
        self.addr.to_string()
    }

    pub(crate) fn api_client(&self) -> TestApiClient {
        self.api.clone()
    }

    pub(crate) fn sabconnect(&self) -> TestApiClient {
        TestApiClient {
            client: self.api.client.clone(),
            base: format!("http://{}{}/sabconnect/api", self.addr, self.url_base_norm),
            api_key: self.api.api_key.clone(),
        }
    }

    pub(crate) fn take_server_handle(&mut self) -> tokio::task::JoinHandle<()> {
        self.handle.take().unwrap()
    }

    pub(crate) fn into_temp_dir(mut self) -> TempDir {
        if let Some(h) = self.handle.take() {
            h.abort();
        }
        self.tmp.take().unwrap()
    }
}

pub(crate) struct SlowMultipartConn {
    stream: tokio::net::TcpStream,
}

impl SlowMultipartConn {
    pub(crate) async fn connect_raw_post(
        host_port: &str,
        path_and_query: &str,
        content_type: &str,
        content_length: usize,
        initial_body: &[u8],
    ) -> Self {
        use tokio::io::AsyncWriteExt;
        let mut stream = tokio::net::TcpStream::connect(host_port).await.unwrap();
        let headers = format!(
            "POST {path_and_query} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Content-Type: {content_type}\r\n\
             Content-Length: {content_length}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(headers.as_bytes()).await.unwrap();
        if !initial_body.is_empty() {
            stream.write_all(initial_body).await.unwrap();
        }
        stream.flush().await.unwrap();
        Self { stream }
    }

    pub(crate) async fn start_file_upload(
        host_port: &str,
        path_and_query: &str,
        boundary: &str,
        content_length: usize,
        file_name: &str,
        initial_payload: &[u8],
    ) -> Self {
        let mut body = format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"name\"; filename=\"{file_name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(initial_payload);
        let content_type = format!("multipart/form-data; boundary={boundary}");
        Self::connect_raw_post(
            host_port,
            path_and_query,
            &content_type,
            content_length,
            &body,
        )
        .await
    }

    pub(crate) async fn read_raw_response(mut self, timeout: Duration) -> String {
        use tokio::io::AsyncReadExt;
        let mut raw = Vec::new();
        tokio::time::timeout(timeout, self.stream.read_to_end(&mut raw))
            .await
            .expect("raw HTTP response timed out")
            .unwrap();
        String::from_utf8_lossy(&raw).into_owned()
    }

    pub(crate) async fn read_status_and_json(self, timeout: Duration) -> (u16, Value) {
        parse_raw_http_json(&self.read_raw_response(timeout).await)
    }

    pub(crate) async fn drip_and_read_status_json(
        self,
        chunk: Vec<u8>,
        max_chunks: usize,
        interval: Duration,
        timeout: Duration,
    ) -> (u16, Value) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut reader, mut writer) = self.stream.into_split();
        let dripper = tokio::spawn(async move {
            for _ in 0..max_chunks {
                if writer.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
                nzbrush_test_support::Pacer::latency(interval).await;
            }
        });
        let mut raw = Vec::new();
        tokio::time::timeout(timeout, reader.read_to_end(&mut raw))
            .await
            .expect("slow-drip response timed out")
            .unwrap();
        dripper.abort();
        parse_raw_http_json(&String::from_utf8_lossy(&raw))
    }
}

fn parse_raw_http_json(resp_text: &str) -> (u16, Value) {
    let status_line = resp_text.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line in: {resp_text}"));
    let (_, json_body) = resp_text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("missing HTTP body separator in: {resp_text}"));
    let parsed: Value = serde_json::from_str(json_body)
        .unwrap_or_else(|e| panic!("invalid JSON body ({e}) in: {resp_text}"));
    (code, parsed)
}

async fn login_web_session(
    api: &TestApiHarness,
    username: &str,
    password: &str,
) -> (String, String) {
    let resp = api
        .raw_post("mode=login")
        .form(&[("username", username), ("password", password)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all(axum::http::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            s.split(';')
                .next()
                .filter(|p| p.starts_with("nzbrush_session="))
        })
        .expect("expected nzbrush_session Set-Cookie")
        .to_string();
    let body: serde_json::Value = resp.json().await.unwrap();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    (cookie, csrf)
}

#[test]
fn uptime_formats_the_first_minute_in_seconds() {
    for (secs, expected) in [
        (0, "0s"),
        (59, "59s"),
        (60, "1m"),
        (3600, "1h 0m"),
        (90061, "1d 1h 1m"),
    ] {
        assert_eq!(super::process_uptime(secs), expected);
    }
}

#[tokio::test]
async fn uptime_includes_time_before_first_status_request() {
    let api = TestApiHarness::with_custom_state(|state| {
        let started_at = nzbrush_test_support::Stopwatch::start().started_at()
            - std::time::Duration::from_secs(305);

        *state = ApiState::with_start_time(state.engine.clone(), started_at);
    })
    .await;
    for mode in ["status", "fullstatus", "status"] {
        let response = api.get_json(&format!("mode={mode}")).await;
        assert_eq!(response["status"]["uptime"], "5m");
    }
}
