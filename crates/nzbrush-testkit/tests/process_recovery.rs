//! Real process-death recovery. Only the parent owns the fixture and loopback server.
//! The child never receives a path to any external config or state database.
use nzbrush_api::spawn_http_server;
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::{
    fixtures::{build_nzb_simple, deterministic_bytes, named_server_cfg, zip_entries},
    mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse},
};
use reqwest::{multipart, Client, Response, StatusCode};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::{
    env, fs,
    path::Path,
    process::{Child, Command},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::sync::Notify;

const PHASES: &[&str] = &[
    "queued",
    "inflight",
    "transfer",
    "downloaded",
    "published",
    "completed",
];
const MODE: &str = "NZBRUSH_TEST_RECOVERY_CHILD";
const SECRET: &str = "synthetic-process-recovery-secret";

async fn worker(phase: &str) {
    let root = env::current_dir().unwrap();
    assert!(root
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("nzbrush-crash-"));
    let mut cfg = Config::with_base_dir(&root);
    let port = fs::read_to_string("port").unwrap().parse().unwrap();
    let mut server = named_server_cfg("local", port, 1, 0);
    server.adaptive_pipeline = false;
    server.articles_per_request = Some(1);
    cfg.servers.push(server);
    cfg.articles_per_request = 1;
    cfg.max_inflight_articles = 1;
    cfg.article_cache_limit_bytes = 65536;
    cfg.direct_write = true;
    cfg.default_pp = PostProcessLevel::Delete;

    let engine = NzbEngine::new(cfg).unwrap();
    engine.queue_repair().unwrap();
    if phase == "recover" {
        let id = fs::read_to_string("id").unwrap();
        let job = engine.get_job(&id).unwrap().unwrap();
        assert_eq!(job.password.as_deref(), Some(SECRET));
        engine.run_until_idle().await.unwrap();
        let history = engine.list_all_history().unwrap();
        assert_eq!(history.len(), 1, "{history:?}");
        assert_eq!(history[0].nzo_id, id);
        assert_eq!(
            history[0].status, "Completed",
            "{}",
            history[0].fail_message
        );
        assert!(engine.list_active_jobs().unwrap().is_empty());
        engine.request_shutdown();
        engine.wait_for_active_flush(Duration::from_secs(5)).await;
        assert!(
            !job.work_dir.exists(),
            "published scratch survived recovery"
        );
        return;
    }
    let added = engine
        .add_nzb_bytes(
            "fixture.nzb",
            &fs::read("input").unwrap(),
            AddJobOptions {
                password: Some(SECRET.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(added.nzo_ids.len(), 1);
    let id = &added.nzo_ids[0];
    fs::write("id", id).unwrap();
    if phase != "queued" {
        assert!(engine.download_next_job().await.unwrap());
        if phase != "downloaded" {
            if phase == "published" {
                engine
                    .faults
                    .fail_after_publish_before_commit
                    .store(true, Ordering::SeqCst);
            }
            engine.run_until_idle().await.unwrap();
            assert!(root.join("complete/recovery/recovery.bin").is_file());
            if phase == "published" {
                let job = engine.get_job(id).unwrap().unwrap();
                assert!(job.published);
                assert!(job.work_dir.join("__nzbrush_job.nzb").is_file());
                assert!(engine.list_all_history().unwrap().is_empty());
            } else {
                assert_eq!(engine.list_all_history().unwrap().len(), 1);
            }
        }
    }
    fs::write("ready", phase).unwrap();
    // Keep the engine, DB and WAL open until the parent kills this exact child.
    std::future::pending::<()>().await;
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl OwnedChild {
    fn start(root: &Path, phase: &str) -> Self {
        Self(
            Command::new(env::current_exe().unwrap())
                .args(["--exact", "process_recovery", "--nocapture"])
                .current_dir(root)
                .env(MODE, phase)
                .spawn()
                .unwrap(),
        )
    }
    async fn finish(mut self) {
        let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "restart exited {status}");
                break;
            }
            assert!(!polling.expired(), "condition did not settle");
            polling.retry().await;
        }
    }
}

async fn exercise(phase: &str, seed: u64) {
    let dir = tempfile::Builder::new()
        .prefix("nzbrush-crash-")
        .tempdir()
        .unwrap();
    let root = dir.path();
    let bytes = deterministic_bytes(1024 * 1024 + 71, seed);
    let archive = zip_entries(&[("recovery.bin", &bytes)]);
    let (xml, articles) = build_nzb_simple("recovery", &[("archive.zip", &archive)], 32768);
    let state = Arc::new(MockNntpState::default());
    let gate = Arc::new(Notify::new());
    let block_at = format!("-s{}@", 17 + seed % 12);
    let mid = articles
        .keys()
        .find(|k| k.contains(&block_at))
        .unwrap()
        .clone();
    let interrupt = matches!(phase, "transfer" | "inflight");
    if interrupt {
        state.push_script(
            &mid,
            ScriptedResponse::BarrierThen {
                barrier: gate.clone(),
                inner: Box::new(ScriptedResponse::Body(articles[&mid].clone())),
            },
        );
    }
    state.insert_articles(articles);
    let server = MockNntpServer::start_plain(state.clone()).await;
    fs::write(root.join("port"), server.addr.port().to_string()).unwrap();
    fs::write(root.join("input"), xml).unwrap();
    let db = || {
        Connection::open_with_flags(
            root.join("admin/nzbrush_state.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    };
    let mut child = OwnedChild::start(root, phase);
    let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
    loop {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "worker exited early in {phase}"
        );
        if interrupt {
            // The first pass interrupts without waiting for the progress writer.
            // The checkpoint pass waits for a committed row, not a fixed sleep.
            if state.requests_for(&mid) > 0
                && (phase == "inflight"
                    || db()
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM job_segments WHERE state='verified')",
                            [],
                            |r| r.get::<_, bool>(0),
                        )
                        .unwrap())
            {
                break;
            }
        } else if root.join("ready").exists() {
            break;
        }
        assert!(!polling.expired(), "condition did not settle");
        polling.retry().await;
    }
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
    gate.notify_one();
    if interrupt {
        assert!(!root.join("complete/recovery").exists());
    }

    let verified: Vec<String> = db()
        .prepare("SELECT message_id FROM job_segments WHERE state='verified'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    if phase == "transfer" {
        assert!(!verified.is_empty(), "no durable segments at kill point");
    }
    let mut requests = state.requested_ids.lock().len();
    let before: Vec<_> = verified.iter().map(|mid| state.requests_for(mid)).collect();
    // Verify idempotence on a second cold start, without re-adding the NZB.
    for restart in 0..2 {
        OwnedChild::start(root, "recover").finish().await;
        assert_eq!(fs::read_dir(root.join("incomplete")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(root.join("complete")).unwrap().count(), 1);
        assert!(
            fs::read(root.join("complete/recovery/recovery.bin")).unwrap() == bytes,
            "published bytes differ after {phase}"
        );
        for (mid, &count) in verified.iter().zip(&before) {
            assert_eq!(
                state.requests_for(mid),
                count,
                "re-fetched verified segment {mid}"
            );
        }
        if restart == 1 || matches!(phase, "downloaded" | "published" | "completed") {
            assert_eq!(state.requested_ids.lock().len(), requests);
        }
        requests = state.requested_ids.lock().len();
        let conn = db();
        assert_eq!(
            conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "ok"
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM jobs", [], |r| r.get::<_, u64>(0))
                .unwrap(),
            1
        );
    }
    server.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_recovery() {
    if let Ok(phase) = env::var(MODE) {
        return worker(&phase).await;
    }
    let repeat = env::var("NZBRUSH_CRASH_EXTRA")
        .map(|v| v.parse::<usize>().unwrap())
        .unwrap_or(0);
    let mut seed = env::var("NZBRUSH_CRASH_SEED")
        .map(|v| v.parse::<u64>().unwrap())
        .unwrap_or(42);
    for i in 0..PHASES.len() + repeat {
        let phase = PHASES
            .get(i)
            .copied()
            .unwrap_or(PHASES[(seed as usize) % PHASES.len()]);
        eprintln!("crash recovery round={i} phase={phase} seed={seed}");
        tokio::time::timeout(Duration::from_secs(45), exercise(phase, seed))
            .await
            .expect("recovery stalled");
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    }
}

const DAEMON_CHILD_ENV: &str = "NZBRUSH_TEST_DAEMON_CHILD";
const DAEMON_API_KEY: &str = "process-recovery-daemon-key";
const DAEMON_ADDR_FILE: &str = "daemon.addr";

#[cfg(unix)]
async fn wait_for_termination_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
        sigterm.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn wait_for_termination_signal() {
    std::future::pending::<()>().await;
}

async fn run_daemon_child() {
    let root = env::current_dir().unwrap();
    assert!(root
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("nzbrush-daemon-"));
    let config_path = root.join("nzbrush.toml");
    let cfg = Config::load_toml(&config_path).unwrap();
    let engine = NzbEngine::with_config_path(cfg, config_path).unwrap();
    engine.queue_repair().unwrap();

    let (addr, mut server_handle) = spawn_http_server(engine.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let bg_loops = engine.spawn_background_loops();

    let tmp_addr = root.join(".daemon.addr.tmp");
    fs::write(&tmp_addr, addr.to_string()).unwrap();
    fs::rename(&tmp_addr, root.join(DAEMON_ADDR_FILE)).unwrap();

    tokio::select! {
        _ = engine.wait_for_shutdown() => {}
        _ = wait_for_termination_signal() => {}
    }

    engine.request_shutdown();
    engine.wait_for_active_flush(Duration::from_secs(5)).await;
    bg_loops.abort_all();
    if tokio::time::timeout(Duration::from_secs(5), &mut server_handle)
        .await
        .is_err()
    {
        server_handle.abort();
        let _ = server_handle.await;
    }
}

struct DaemonProcess {
    child: Child,
    base_url: String,
    client: Client,
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl DaemonProcess {
    async fn start(root: &Path, test_name: &str) -> Self {
        let addr_path = root.join(DAEMON_ADDR_FILE);
        let _ = fs::remove_file(&addr_path);
        let _ = fs::remove_file(root.join(".daemon.addr.tmp"));

        let mut child = Command::new(env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .current_dir(root)
            .env(DAEMON_CHILD_ENV, "1")
            .spawn()
            .unwrap();

        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(15));
        let addr = loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("daemon child exited early before binding: {status}");
            }
            if let Ok(raw) = fs::read_to_string(&addr_path) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    break trimmed.to_string();
                }
            }
            assert!(
                !deadline.expired(),
                "timed out waiting for daemon child to publish listen address"
            );
            deadline.retry().await;
        };

        nzbrush_engine::http_client::ensure_rustls_crypto_provider();
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();

        let daemon = Self {
            child,
            base_url: format!("http://{addr}"),
            client,
        };
        daemon.wait_healthy().await;
        daemon
    }

    async fn wait_healthy(&self) {
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(10));
        let url = format!("{}/healthz", self.base_url);
        loop {
            if let Ok(resp) = self.client.get(&url).send().await {
                if resp.status() == StatusCode::OK {
                    let body: Value = resp.json().await.unwrap();
                    if body["status"] == "ok" && body["service"] == "nzbrush" {
                        return;
                    }
                }
            }
            assert!(
                !deadline.expired(),
                "daemon /healthz did not become healthy at {url}"
            );
            deadline.retry().await;
        }
    }

    async fn assert_healthz_ok(&self) {
        let resp = self
            .client
            .get(format!("{}/healthz", self.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "nzbrush");
    }

    async fn get_api_json(&self, query: &[(&str, &str)]) -> Value {
        let mut params = vec![("apikey", DAEMON_API_KEY), ("output", "json")];
        params.extend_from_slice(query);
        let resp = self
            .client
            .get(format!("{}/api", self.base_url))
            .query(&params)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET query={query:?}");
        resp.json().await.unwrap()
    }

    async fn post_api_form_resp(&self, query: &[(&str, &str)], form: &[(&str, &str)]) -> Response {
        let mut params = vec![("apikey", DAEMON_API_KEY), ("output", "json")];
        params.extend_from_slice(query);
        self.client
            .post(format!("{}/api", self.base_url))
            .query(&params)
            .form(form)
            .send()
            .await
            .unwrap()
    }

    async fn post_api_form_json(&self, query: &[(&str, &str)], form: &[(&str, &str)]) -> Value {
        let resp = self.post_api_form_resp(query, form).await;
        assert_eq!(resp.status(), StatusCode::OK, "POST query={query:?}");
        resp.json().await.unwrap()
    }

    async fn post_api_multipart_json(
        &self,
        query: &[(&str, &str)],
        form: multipart::Form,
    ) -> Value {
        let mut params = vec![("apikey", DAEMON_API_KEY), ("output", "json")];
        params.extend_from_slice(query);
        let resp = self
            .client
            .post(format!("{}/api", self.base_url))
            .query(&params)
            .multipart(form)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "POST multipart query={query:?}"
        );
        resp.json().await.unwrap()
    }

    async fn add_paused_nzb(&self, filename: &str, job_name: &str, tag: &str) -> String {
        let xml = sample_nzb_xml(tag);
        let form = multipart::Form::new().part(
            "name",
            multipart::Part::bytes(xml.into_bytes()).file_name(filename.to_string()),
        );
        let body = self
            .post_api_multipart_json(
                &[
                    ("mode", "addfile"),
                    ("priority", "-2"),
                    ("nzbname", job_name),
                ],
                form,
            )
            .await;
        assert_eq!(body["status"], true, "addfile failed: {body}");
        body["nzo_ids"][0]
            .as_str()
            .expect("missing nzo_id in addfile response")
            .to_string()
    }

    async fn queue_nzo_ids(&self) -> Vec<String> {
        let body = self.get_api_json(&[("mode", "queue")]).await;
        body["queue"]["slots"]
            .as_array()
            .expect("queue.slots array")
            .iter()
            .map(|slot| slot["nzo_id"].as_str().unwrap().to_string())
            .collect()
    }

    async fn delete_job(&self, nzo_id: &str) {
        let body = self
            .post_api_form_json(
                &[("mode", "queue"), ("name", "delete")],
                &[("value", nzo_id)],
            )
            .await;
        assert_eq!(body["status"], true, "delete_job failed: {body}");
    }

    fn kill_abruptly(mut self) {
        self.child.kill().unwrap();
        let status = self.child.wait().unwrap();
        assert!(
            !status.success(),
            "expected SIGKILLed daemon to exit unsuccessfully"
        );
    }

    async fn shutdown_gracefully(mut self) {
        let body = self.post_api_form_json(&[("mode", "shutdown")], &[]).await;
        assert_eq!(body["status"], true, "shutdown failed: {body}");
        let deadline = nzbrush_test_support::Poll::within(Duration::from_secs(10));
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "graceful shutdown exited {status}");
                return;
            }
            assert!(
                !deadline.expired(),
                "timed out waiting for graceful daemon shutdown"
            );
            deadline.retry().await;
        }
    }
}

fn sample_nzb_xml(tag: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester@nzbrush.invalid" date="1700000000" subject="{tag}.bin (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="1024" number="1">{tag}-seg1@nzbrush.invalid</segment></segments>
  </file>
</nzb>"#
    )
}

fn write_daemon_auto_backup_config(root: &Path) {
    let mut cfg = Config::with_base_dir(root);
    cfg.api_key = DAEMON_API_KEY.into();
    cfg.host = "127.0.0.1".into();
    cfg.port = 0;
    cfg.auto_backup.enabled = true;
    cfg.auto_backup.include_config = false;
    cfg.auto_backup.include_state_db = true;
    cfg.save_toml(&root.join("nzbrush.toml")).unwrap();
}

fn assert_sqlite_quick_check_ok(root: &Path) {
    let conn = Connection::open_with_flags(
        root.join("admin/nzbrush_state.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let check: String = conn
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(check, "ok");
}

fn assert_sqlite_storage_metrics(metrics: &Value) {
    assert!(
        metrics.is_object(),
        "expected sqlite_storage object: {metrics}"
    );
    assert!(metrics["main_bytes"].as_u64().unwrap() > 0, "{metrics}");
    assert!(metrics["wal_bytes"].is_u64(), "{metrics}");
    assert!(metrics["page_size"].as_u64().unwrap() > 0, "{metrics}");
    assert!(metrics["page_count"].as_u64().unwrap() > 0, "{metrics}");
    assert!(metrics["freelist_count"].is_u64(), "{metrics}");
    assert!(
        metrics["allocated_bytes"].as_u64().unwrap() > 0,
        "{metrics}"
    );
    assert!(metrics["live_bytes"].as_u64().unwrap() > 0, "{metrics}");
    assert!(metrics["freelist_bytes"].is_u64(), "{metrics}");
    let ratio = metrics["freelist_ratio"].as_f64().unwrap();
    assert!((0.0..=1.0).contains(&ratio), "{metrics}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_backup_restore_survives_sigkill_and_restart() {
    if env::var_os(DAEMON_CHILD_ENV).is_some() {
        return run_daemon_child().await;
    }

    let dir = tempfile::Builder::new()
        .prefix("nzbrush-daemon-sigkill-")
        .tempdir()
        .unwrap();
    let root = dir.path();
    write_daemon_auto_backup_config(root);

    let daemon =
        DaemonProcess::start(root, "auto_backup_restore_survives_sigkill_and_restart").await;

    let job_a = daemon.add_paused_nzb("job_a.nzb", "JobA", "job-a").await;
    assert_eq!(daemon.queue_nzo_ids().await, vec![job_a.clone()]);

    let run = daemon
        .post_api_form_json(&[("mode", "run_auto_backup")], &[])
        .await;
    assert_eq!(run["status"], true, "{run}");
    assert!(run["report"]["config_backup"].is_null(), "{run}");
    let backup_filename = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .expect("state_db_backup.filename")
        .to_string();
    assert!(backup_filename.ends_with(".db"), "{backup_filename}");
    let backup_dir = Path::new(run["report"]["backup_dir"].as_str().unwrap());
    assert!(backup_dir.join(&backup_filename).is_file());
    let expected_last_run_at = run["auto_backup"]["last_run_at"]
        .as_i64()
        .expect("auto_backup.last_run_at");

    // Mutate live state: remove Job A, enqueue Job B, and record a warning.
    daemon.delete_job(&job_a).await;
    let job_b = daemon.add_paused_nzb("job_b.nzb", "JobB", "job-b").await;
    assert_eq!(daemon.queue_nzo_ids().await, vec![job_b.clone()]);
    let warn_trigger = daemon.post_api_form_json(&[("mode", "addfile")], &[]).await;
    assert_eq!(warn_trigger["status"], false);
    let warnings_before = daemon.get_api_json(&[("mode", "warnings")]).await;
    assert!(
        !warnings_before["warnings"].as_array().unwrap().is_empty(),
        "expected warning after mutated state: {warnings_before}"
    );

    // Restore from the retained automatic backup and verify live state rolled back.
    let restore = daemon
        .post_api_form_json(
            &[("mode", "restore_auto_backup")],
            &[("value", backup_filename.as_str())],
        )
        .await;
    assert_eq!(restore["status"], true, "{restore}");
    assert_eq!(restore["restored"]["filename"], backup_filename);
    let ids_after_restore = daemon.queue_nzo_ids().await;
    assert!(ids_after_restore.contains(&job_a), "{ids_after_restore:?}");
    assert!(!ids_after_restore.contains(&job_b), "{ids_after_restore:?}");
    let warnings_after_restore = daemon.get_api_json(&[("mode", "warnings")]).await;
    assert!(
        warnings_after_restore["warnings"]
            .as_array()
            .unwrap()
            .is_empty(),
        "post-backup warning should be absent after restore: {warnings_after_restore}"
    );

    // Abruptly terminate the daemon (SIGKILL) and restart a fresh process on the same data dir.
    daemon.kill_abruptly();

    let restarted =
        DaemonProcess::start(root, "auto_backup_restore_survives_sigkill_and_restart").await;
    restarted.assert_healthz_ok().await;

    let ids_after_restart = restarted.queue_nzo_ids().await;
    assert!(ids_after_restart.contains(&job_a), "{ids_after_restart:?}");
    assert!(!ids_after_restart.contains(&job_b), "{ids_after_restart:?}");

    let status = restarted
        .get_api_json(&[("mode", "auto_backup_status")])
        .await;
    assert_eq!(status["status"], true, "{status}");
    assert_eq!(
        status["auto_backup"]["last_run_at"].as_i64(),
        Some(expected_last_run_at),
        "{status}"
    );
    assert_sqlite_quick_check_ok(root);

    restarted.shutdown_gracefully().await;
    assert_sqlite_quick_check_ok(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploaded_backup_restore_and_sqlite_maintenance_survive_restart() {
    if env::var_os(DAEMON_CHILD_ENV).is_some() {
        return run_daemon_child().await;
    }

    let dir = tempfile::Builder::new()
        .prefix("nzbrush-daemon-upload-")
        .tempdir()
        .unwrap();
    let root = dir.path();
    write_daemon_auto_backup_config(root);

    let daemon = DaemonProcess::start(
        root,
        "uploaded_backup_restore_and_sqlite_maintenance_survive_restart",
    )
    .await;

    let job_x = daemon.add_paused_nzb("job_x.nzb", "JobX", "job-x").await;
    assert_eq!(daemon.queue_nzo_ids().await, vec![job_x.clone()]);

    let run = daemon
        .post_api_form_json(&[("mode", "run_auto_backup")], &[])
        .await;
    assert_eq!(run["status"], true, "{run}");
    let backup_filename = run["report"]["state_db_backup"]["filename"]
        .as_str()
        .expect("state_db_backup.filename")
        .to_string();

    let dl_resp = daemon
        .post_api_form_resp(
            &[("mode", "download_auto_backup")],
            &[("value", backup_filename.as_str())],
        )
        .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let db_bytes = dl_resp.bytes().await.unwrap().to_vec();
    assert!(
        db_bytes.starts_with(b"SQLite format 3\0"),
        "downloaded backup must be a valid SQLite database"
    );

    // Mutate live state: delete Job X and add Job Y.
    daemon.delete_job(&job_x).await;
    let job_y = daemon.add_paused_nzb("job_y.nzb", "JobY", "job-y").await;
    assert_eq!(daemon.queue_nzo_ids().await, vec![job_y.clone()]);

    // Upload the downloaded .db snapshot and restore it over HTTP multipart.
    let upload_form = multipart::Form::new().part(
        "backup_file",
        multipart::Part::bytes(db_bytes.clone()).file_name("uploaded_snapshot.db".to_string()),
    );
    let restored = daemon
        .post_api_multipart_json(&[("mode", "restore_uploaded_backup")], upload_form)
        .await;
    assert_eq!(restored["status"], true, "{restored}");
    assert_eq!(restored["restored"]["filename"], "uploaded_snapshot.db");
    assert_eq!(restored["restored"]["size_bytes"], db_bytes.len() as u64);

    let ids_after_upload = daemon.queue_nzo_ids().await;
    assert!(ids_after_upload.contains(&job_x), "{ids_after_upload:?}");
    assert!(!ids_after_upload.contains(&job_y), "{ids_after_upload:?}");

    // Run SQLite checkpoint and vacuum maintenance via API, then inspect fullstatus metrics.
    let checkpoint = daemon
        .post_api_form_json(
            &[("mode", "sqlite_maintenance")],
            &[("action", "checkpoint")],
        )
        .await;
    assert_eq!(checkpoint["status"], true, "{checkpoint}");
    assert_eq!(checkpoint["report"]["action"], "checkpoint");
    assert_sqlite_storage_metrics(&checkpoint["sqlite_storage"]);

    let vacuum = daemon
        .post_api_form_json(&[("mode", "sqlite_maintenance")], &[("action", "vacuum")])
        .await;
    assert_eq!(vacuum["status"], true, "{vacuum}");
    assert_eq!(vacuum["report"]["action"], "vacuum");
    assert_sqlite_storage_metrics(&vacuum["sqlite_storage"]);
    assert_eq!(vacuum["sqlite_storage"], vacuum["report"]["after"]);

    let fullstatus = daemon.get_api_json(&[("mode", "fullstatus")]).await;
    assert_sqlite_storage_metrics(&fullstatus["status"]["sqlite_storage"]);

    // Cleanly restart the real daemon process and verify persistence and health.
    daemon.shutdown_gracefully().await;

    let restarted = DaemonProcess::start(
        root,
        "uploaded_backup_restore_and_sqlite_maintenance_survive_restart",
    )
    .await;
    restarted.assert_healthz_ok().await;

    let ids_after_restart = restarted.queue_nzo_ids().await;
    assert!(ids_after_restart.contains(&job_x), "{ids_after_restart:?}");
    assert!(!ids_after_restart.contains(&job_y), "{ids_after_restart:?}");

    let restarted_fullstatus = restarted.get_api_json(&[("mode", "fullstatus")]).await;
    assert_sqlite_storage_metrics(&restarted_fullstatus["status"]["sqlite_storage"]);
    assert_sqlite_quick_check_ok(root);

    restarted.shutdown_gracefully().await;
    assert_sqlite_quick_check_ok(root);
}
