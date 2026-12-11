mod auth_and_requests;
mod config_and_logging;
mod queue_upload;

use crate::spawn_http_server;
use nzbrush_core::config::{Config, ServerConfig};
use nzbrush_core::state::{HistoryRecord, ScriptLogRecord};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use reqwest::multipart;
use serde_json::Value;
use tempfile::TempDir;

static GLOBAL_LOGGING_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
    std::sync::OnceLock::new();

async fn lock_global_logging_test() -> tokio::sync::MutexGuard<'static, ()> {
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

pub(super) async fn setup_test_api(
    allow_incomplete: bool,
) -> (
    TempDir,
    std::sync::Arc<NzbEngine>,
    String,
    tokio::task::JoinHandle<()>,
) {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("nzbrush.toml");
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.api_key = "test-api-key".into();
    cfg.allow_incomplete_nzb = allow_incomplete;
    cfg.servers = vec![ServerConfig {
        name: "sim1".into(),
        display_name: "sim1".into(),
        host: "127.0.0.1".into(),
        port: 1190,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 60,
        ..Default::default()
    }];
    cfg.save_toml(&cfg_path).unwrap();
    let engine = NzbEngine::with_config_path(cfg, cfg_path).unwrap();
    let (addr, handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let base = format!("http://{addr}/api");
    (tmp, engine, base, handle)
}
