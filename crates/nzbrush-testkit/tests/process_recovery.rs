//! Real process-death recovery. Only the parent owns the fixture and loopback server.
//! The child never receives a path to any external config or state database.
use nzbrush_core::config::{Config, PostProcessLevel};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::{
    fixtures::{build_nzb_simple, deterministic_bytes, named_server_cfg, zip_entries},
    mock_nntp::{MockNntpServer, MockNntpState, ScriptedResponse},
};
use rusqlite::{Connection, OpenFlags};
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
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "restart exited {status}");
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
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
        tokio::time::sleep(Duration::from_millis(10)).await;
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
