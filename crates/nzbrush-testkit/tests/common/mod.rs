#![allow(dead_code)]

use nzbrush_api::spawn_http_server;
use nzbrush_core::config::{Config, PostProcessLevel, Priority, ServerConfig};
use nzbrush_core::error::Result;
use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
use nzbrush_core::par2::{Par2RepairReport, Par2VerifyReport};
use nzbrush_core::state::{HistoryRecord, JobRecord, JobSource, JobStatus, StateStore};
use nzbrush_engine::engine::{AddJobOptions, AddJobOutcome, NzbEngine};
use nzbrush_engine::fault::FaultInjector;
use nzbrush_engine::postproc::{
    run_post_processing, Par2RecoveryFetchReport, Par2VolumeFetcher, PostProcResult,
};
use nzbrush_testkit::fixtures::{named_server_cfg, sha256_hex};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::task::JoinHandle;

type ConfigFn = Box<dyn FnOnce(&mut Config) + Send>;
type ServerCfgFn = Box<dyn FnOnce(&mut ServerConfig) + Send>;

pub struct EngineTestHarnessBuilder {
    base_dir: Option<PathBuf>,
    state: Arc<MockNntpState>,
    spawn_primary: bool,
    server_name: String,
    connections: usize,
    priority: u8,
    primary_cfg_tweak: Option<ServerCfgFn>,
    extra_plain_servers: Vec<(Arc<MockNntpState>, ServerCfgFn)>,
    config_tweaks: Vec<ConfigFn>,
}

impl Default for EngineTestHarnessBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineTestHarnessBuilder {
    pub fn new() -> Self {
        Self {
            base_dir: None,
            state: Arc::new(MockNntpState::default()),
            spawn_primary: true,
            server_name: "local".into(),
            connections: 2,
            priority: 0,
            primary_cfg_tweak: None,
            extra_plain_servers: Vec::new(),
            config_tweaks: Vec::new(),
        }
    }

    pub fn base_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(dir.into());
        self
    }

    pub fn with_state(mut self, state: Arc<MockNntpState>) -> Self {
        self.state = state;
        self
    }

    pub fn articles(self, articles: HashMap<String, Vec<u8>>) -> Self {
        self.state.insert_articles(articles);
        self
    }

    pub fn no_primary_server(mut self) -> Self {
        self.spawn_primary = false;
        self
    }

    pub fn server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    pub fn connections(mut self, connections: usize) -> Self {
        self.connections = connections;
        self
    }

    pub fn priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    pub fn primary_server_cfg(
        mut self,
        f: impl FnOnce(&mut ServerConfig) + Send + 'static,
    ) -> Self {
        self.primary_cfg_tweak = Some(Box::new(f));
        self
    }

    pub fn add_plain_server(
        mut self,
        state: Arc<MockNntpState>,
        f: impl FnOnce(&mut ServerConfig) + Send + 'static,
    ) -> Self {
        self.extra_plain_servers.push((state, Box::new(f)));
        self
    }

    pub fn pp(self, level: PostProcessLevel) -> Self {
        self.configure(move |cfg| cfg.default_pp = level)
    }

    pub fn direct_write(self, enabled: bool) -> Self {
        self.configure(move |cfg| cfg.direct_write = enabled)
    }

    pub fn articles_per_request(self, depth: usize) -> Self {
        self.configure(move |cfg| cfg.articles_per_request = depth)
    }

    pub fn configure(mut self, f: impl FnOnce(&mut Config) + Send + 'static) -> Self {
        self.config_tweaks.push(Box::new(f));
        self
    }

    pub async fn build(self) -> EngineTestHarness {
        let dir = TempDir::new().unwrap();
        let base_dir = self.base_dir.unwrap_or_else(|| dir.path().to_path_buf());
        let mut cfg = Config::with_base_dir(&base_dir);

        let mut servers = Vec::new();
        if self.spawn_primary {
            let srv = MockNntpServer::start_plain(Arc::clone(&self.state)).await;
            let mut srv_cfg = named_server_cfg(
                &self.server_name,
                srv.addr.port(),
                self.connections,
                self.priority,
            );
            if let Some(tweak) = self.primary_cfg_tweak {
                tweak(&mut srv_cfg);
            }
            cfg.servers.push(srv_cfg);
            servers.push(srv);
        }

        for (extra_state, tweak) in self.extra_plain_servers {
            let srv = MockNntpServer::start_plain(extra_state).await;
            let mut srv_cfg = named_server_cfg("backup", srv.addr.port(), 2, 1);
            tweak(&mut srv_cfg);
            cfg.servers.push(srv_cfg);
            servers.push(srv);
        }

        for tweak in self.config_tweaks {
            tweak(&mut cfg);
        }

        let engine = NzbEngine::new(cfg).unwrap();
        EngineTestHarness {
            dir,
            base_dir,
            servers,
            state: self.state,
            engine,
        }
    }
}

pub struct EngineTestHarness {
    pub dir: TempDir,
    pub base_dir: PathBuf,
    pub servers: Vec<MockNntpServer>,
    pub state: Arc<MockNntpState>,
    pub engine: Arc<NzbEngine>,
}

impl EngineTestHarness {
    pub fn builder() -> EngineTestHarnessBuilder {
        EngineTestHarnessBuilder::new()
    }

    pub async fn with_articles(articles: HashMap<String, Vec<u8>>) -> Self {
        Self::builder().articles(articles).build().await
    }

    pub fn base_path(&self) -> &Path {
        &self.base_dir
    }

    pub fn complete_dir(&self) -> PathBuf {
        self.base_dir.join("complete")
    }

    pub fn primary_server(&self) -> &MockNntpServer {
        &self.servers[0]
    }

    pub async fn add_nzb(&self, filename: &str, nzb_xml: &str) -> AddJobOutcome {
        self.engine
            .add_nzb_bytes(filename, nzb_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap()
    }

    pub async fn add_nzb_with_opts(
        &self,
        filename: &str,
        nzb_xml: &str,
        opts: AddJobOptions,
    ) -> AddJobOutcome {
        self.engine
            .add_nzb_bytes(filename, nzb_xml.as_bytes(), opts)
            .await
            .unwrap()
    }

    pub async fn run_until_idle(&self) {
        self.engine.run_until_idle().await.unwrap();
    }

    pub async fn run_nzb(&self, filename: &str, nzb_xml: &str) -> (String, JobRecord) {
        self.run_nzb_with_opts(filename, nzb_xml, AddJobOptions::default())
            .await
    }

    pub async fn run_nzb_with_opts(
        &self,
        filename: &str,
        nzb_xml: &str,
        opts: AddJobOptions,
    ) -> (String, JobRecord) {
        let added = self.add_nzb_with_opts(filename, nzb_xml, opts).await;
        let nzo_id = added.nzo_ids[0].clone();
        self.run_until_idle().await;
        let job = self.job(&nzo_id);
        (nzo_id, job)
    }

    pub fn job(&self, nzo_id: &str) -> JobRecord {
        self.engine.get_job(nzo_id).unwrap().unwrap()
    }

    pub fn history(&self, nzo_id: &str) -> HistoryRecord {
        self.engine.get_history_item(nzo_id).unwrap().unwrap()
    }

    pub async fn await_history(&self, nzo_id: &str, timeout: Duration) -> HistoryRecord {
        await_engine_history(&self.engine, nzo_id, timeout).await
    }

    pub async fn add_named_nzb(
        &self,
        filename: &str,
        nzb_xml: &str,
        name: impl Into<String>,
        pp: PostProcessLevel,
    ) -> String {
        self.add_nzb_with_opts(
            filename,
            nzb_xml,
            AddJobOptions {
                name: Some(name.into()),
                pp: Some(pp),
                ..Default::default()
            },
        )
        .await
        .nzo_ids
        .remove(0)
    }

    pub async fn run_named_nzb(
        &self,
        filename: &str,
        nzb_xml: &str,
        name: impl Into<String>,
        pp: PostProcessLevel,
    ) -> (String, JobRecord) {
        self.run_nzb_with_opts(
            filename,
            nzb_xml,
            AddJobOptions {
                name: Some(name.into()),
                pp: Some(pp),
                ..Default::default()
            },
        )
        .await
    }

    pub async fn spawn_api(&self, api_key: impl Into<String>) -> ApiTestServer {
        ApiTestServer::spawn(Arc::clone(&self.engine), api_key).await
    }

    pub async fn expire_timed_pause_and_run(&self) {
        assert!(
            nzbrush_test_support::until(std::time::Duration::from_secs(4), || self
                .engine
                .check_timed_pause_expiry())
            .await
        );
        self.run_until_idle().await;
    }

    pub fn assert_completed_file_sha(
        &self,
        nzo_id: &str,
        rel_file: &str,
        expected_sha: &str,
    ) -> JobRecord {
        let job = self.job(nzo_id);
        assert_job_completed_file_sha(&job, rel_file, expected_sha);
        job
    }

    pub fn shutdown(&self) {
        for srv in &self.servers {
            srv.shutdown();
        }
    }
}

pub fn assert_job_completed_file_sha(job: &JobRecord, rel_file: &str, expected_sha: &str) {
    assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
    let final_dir = job.final_dir.as_ref().expect("final_dir must be set");
    assert_eq!(
        sha256_hex(&std::fs::read(final_dir.join(rel_file)).unwrap()),
        expected_sha
    );
}

pub fn make_nzb_file(
    poster: &str,
    filename: &str,
    group: &str,
    segments: Vec<NzbSegment>,
) -> NzbFile {
    NzbFile {
        poster: poster.into(),
        date: 1_700_000_000,
        subject: format!(r#""{filename}" yEnc (1/{})"#, segments.len()),
        filename: filename.into(),
        groups: vec![group.into()],
        segments,
    }
}

pub fn nzb_doc_xml(title: impl Into<String>, files: Vec<NzbFile>) -> String {
    NzbDocument {
        meta: NzbMeta {
            title: Some(title.into()),
            ..Default::default()
        },
        files,
        content_hash: String::new(),
    }
    .to_xml()
}

pub struct ApiTestServer {
    pub addr: SocketAddr,
    pub base_url: String,
    pub client: reqwest::Client,
    pub api_key: String,
    pub handle: JoinHandle<()>,
}

impl ApiTestServer {
    pub async fn spawn(engine: Arc<NzbEngine>, api_key: impl Into<String>) -> Self {
        Self::spawn_at_path(engine, "/api", api_key).await
    }

    pub async fn spawn_at_path(
        engine: Arc<NzbEngine>,
        api_path: &str,
        api_key: impl Into<String>,
    ) -> Self {
        let (addr, handle) = spawn_http_server(engine, "127.0.0.1:0").await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        Self {
            addr,
            base_url: format!("http://{addr}{api_path}"),
            client,
            api_key: api_key.into(),
            handle,
        }
    }

    pub fn api_url(&self, query: &str) -> String {
        if self.api_key.is_empty() {
            format!("{}?{query}", self.base_url)
        } else {
            format!("{}?{query}&apikey={}", self.base_url, self.api_key)
        }
    }

    pub async fn get_json(&self, query: &str) -> serde_json::Value {
        self.client
            .get(self.api_url(query))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    pub async fn get_unauth(&self, query: &str) -> reqwest::Response {
        self.client
            .get(format!("{}?{query}", self.base_url))
            .send()
            .await
            .unwrap()
    }

    pub async fn get_path(&self, path_and_query: &str) -> reqwest::Response {
        self.client
            .get(format!("http://{}{path_and_query}", self.addr))
            .send()
            .await
            .unwrap()
    }

    pub fn shutdown(&self) {
        self.handle.abort();
    }
}

impl Drop for ApiTestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

pub async fn await_engine_history(
    engine: &NzbEngine,
    nzo_id: &str,
    timeout: Duration,
) -> HistoryRecord {
    let deadline = nzbrush_test_support::Poll::within(timeout);
    loop {
        if let Some(h) = engine.get_history_item(nzo_id).unwrap() {
            return h;
        }
        assert!(
            !deadline.expired(),
            "timed out waiting for history item {nzo_id}"
        );
        deadline.retry().await;
    }
}

pub struct NoopPar2Fetcher;

impl Par2VolumeFetcher for NoopPar2Fetcher {
    async fn fetch_recovery_volumes(
        &self,
        _target_set_id: [u8; 16],
        _needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport> {
        Ok(Par2RecoveryFetchReport::default())
    }
}

/// Compact direct post-processing runner for `fault_tolerance` integration tests.
pub struct PostProcEnv {
    pub cfg: Config,
    pub store: Arc<StateStore>,
    pub job: JobRecord,
    pub faults: FaultInjector,
    pub cancel: Arc<AtomicBool>,
    pub bytes_tried: u64,
    pub indexer_header_pw: Option<String>,
}

impl PostProcEnv {
    pub fn new(base: &Path, name: &str, keep_broken: bool) -> Self {
        let mut cfg = Config::with_base_dir(base);
        cfg.keep_broken_archives = keep_broken;
        cfg.recursive_unpack = true;
        cfg.flat_unpack = false;
        let work_dir = cfg.download_dir.join(name);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();

        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{name}"),
            name: name.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{name}.nzb")),
            },
            category: "Default".to_string(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{name}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files: Vec::new(),
            content_hash: format!("hash_{name}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        Self {
            cfg,
            store,
            job,
            faults: FaultInjector::default(),
            cancel: Arc::new(AtomicBool::new(false)),
            bytes_tried: 1024,
            indexer_header_pw: None,
        }
    }

    pub fn work_dir(&self) -> &Path {
        &self.job.work_dir
    }

    pub fn sync_job(&self) {
        self.store.update_job(&self.job).unwrap();
    }

    pub async fn run(&mut self) -> Result<PostProcResult> {
        self.run_with_fetcher(&NoopPar2Fetcher).await
    }

    pub async fn run_ok(&mut self) -> PostProcResult {
        self.run().await.unwrap()
    }

    pub async fn run_expect_completed(
        &mut self,
        expected_files: &[(&str, &[u8])],
    ) -> (
        PathBuf,
        Vec<PathBuf>,
        Vec<Par2VerifyReport>,
        Vec<Par2RepairReport>,
    ) {
        match self.run_ok().await {
            PostProcResult::Completed {
                final_dir,
                final_files,
                par2_verify,
                par2_repair,
                ..
            } => {
                assert_eq!(final_files.len(), expected_files.len());
                for (rel, expected_bytes) in expected_files {
                    assert_eq!(
                        std::fs::read(final_dir.join(rel)).unwrap(),
                        *expected_bytes,
                        "mismatch for published file '{rel}'"
                    );
                }
                (final_dir, final_files, par2_verify, par2_repair)
            }
            other => panic!("expected Completed for '{}', got {other:?}", self.job.name),
        }
    }

    pub async fn run_with_fetcher<F: Par2VolumeFetcher>(
        &mut self,
        fetcher: &F,
    ) -> Result<PostProcResult> {
        run_post_processing(
            &self.cfg,
            &self.store,
            &mut self.job,
            "alt.binaries.test",
            1,
            100,
            self.bytes_tried,
            None,
            None,
            self.indexer_header_pw.as_deref(),
            fetcher,
            &self.faults,
            Arc::clone(&self.cancel),
        )
        .await
    }
}
