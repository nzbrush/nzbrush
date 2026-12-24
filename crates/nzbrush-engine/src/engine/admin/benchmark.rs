//! Explicit, quota-accounted BODY sampling through the live download transport.
//! The sample contains only article references from a retained, completed job.
use super::*;

const MIB: u64 = 1 << 20;
const MAX_PARTS: usize = 32_768;
const DEADLINE: Duration = Duration::from_secs(90);
type Article = (DynamicWorkItem, Option<i64>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NntpBenchmarkError {
    Busy,
    Invalid,
    Unavailable,
    Quota,
    Locked,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct NntpBenchmarkReport {
    pub id: String,
    pub state: &'static str,
    pub target_bytes: u64,
    pub payload_bytes: u64,
    pub wire_bytes: u64,
    pub elapsed_ms: u64,
    pub first_article_ms: Option<u64>,
    pub bytes_per_sec: Option<u64>,
    pub articles_ok: u64,
    pub articles_missing: u64,
    pub articles_failed: u64,
    pub peak_connections: usize,
    pub max_depth: usize,
    pub max_first_byte_ewma_us: u64,
    pub by_server_bytes: BTreeMap<String, u64>,
}

impl NntpBenchmarkReport {
    fn sample(&mut self, start: Instant, control: &StreamControl) {
        let elapsed = start.elapsed();
        self.elapsed_ms = elapsed.as_millis() as u64;
        self.peak_connections = self.peak_connections.max(control.active_connection_count());
        self.bytes_per_sec = if self.payload_bytes > 0 && self.elapsed_ms > 0 {
            Some((self.payload_bytes as f64 / elapsed.as_secs_f64()) as u64)
        } else {
            None
        };
    }

    fn accept(&mut self, result: FetchWorkResult, start: Instant) -> u64 {
        self.wire_bytes += result.wire_bytes;
        match (result.outcome, result.decoded) {
            (Ok(_), Some(Ok(frame))) => {
                let len = frame.data.len() as u64;
                self.first_article_ms
                    .get_or_insert_with(|| start.elapsed().as_millis() as u64);
                self.articles_ok += 1;
                self.payload_bytes += len;
                *self.by_server_bytes.entry(result.provider_id).or_default() += len;
                len
            }
            (Err(NntpError::ArticleNotFound), _) => {
                self.articles_missing += 1;
                0
            }
            _ => {
                self.articles_failed += 1;
                0
            }
        }
    }
}

struct Slot {
    report: NntpBenchmarkReport,
    stop: Arc<AtomicBool>,
}

#[derive(Default)]
pub(crate) struct BenchmarkSlot(Mutex<Option<Slot>>);

impl BenchmarkSlot {
    pub(crate) fn running(&self) -> bool {
        self.0
            .lock()
            .as_ref()
            .is_some_and(|s| s.report.state == "running")
    }

    fn publish(&self, report: &NntpBenchmarkReport) {
        if let Some(slot) = self.0.lock().as_mut().filter(|s| s.report.id == report.id) {
            slot.report = report.clone();
        }
    }
}

struct Run {
    engine: Arc<NzbEngine>,
    report: NntpBenchmarkReport,
    stop: Arc<AtomicBool>,
    control: StreamControl,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.control.request_abort();
        if self.report.state == "running" {
            self.report.state = "interrupted";
        }
        self.engine.nntp_benchmark.publish(&self.report);
        self.engine.flush_done_notify.notify_waiters();
        self.engine.queue_notify.notify_waiters();
    }
}

impl NzbEngine {
    fn busy_for_benchmark(&self) -> bool {
        self.is_shutdown_requested()
            || !self.active_download_ids.lock().is_empty()
            || !self.active_postproc_ids.lock().is_empty()
    }

    pub fn nntp_benchmark_report(&self, id: &str, cancel: bool) -> Option<NntpBenchmarkReport> {
        let slot = self.nntp_benchmark.0.lock();
        let slot = slot.as_ref().filter(|s| s.report.id == id)?;
        if cancel {
            slot.stop.store(true, Ordering::Release);
        }
        Some(slot.report.clone())
    }

    /// Validate and parse on the blocking pool. No worker is started and no
    /// provider is contacted until the sample and saved settings are valid.
    pub async fn start_nntp_benchmark(
        self: &Arc<Self>,
        id: String,
        server: String,
        connections: usize,
        size_mib: u64,
    ) -> std::result::Result<NntpBenchmarkReport, NntpBenchmarkError> {
        use NntpBenchmarkError::*;
        if id.trim().is_empty()
            || !matches!(size_mib, 100 | 1024 | 10240)
            || (server.is_empty() && connections != 0)
        {
            return Err(Invalid);
        }
        let target_bytes = size_mib * MIB;
        let cfg = self.config_snapshot();
        if cfg.config_lock {
            return Err(Locked);
        }
        if !cfg.servers.iter().any(|s| {
            s.enabled && (server.is_empty() || (s.name == server && connections <= s.connections))
        }) {
            return Err(Invalid);
        }
        let mut run = {
            let _gate = self.restore_gate.read();
            if self.busy_for_benchmark() {
                return Err(Busy);
            }
            let mut slot = self.nntp_benchmark.0.lock();
            if slot.as_ref().is_some_and(|s| s.report.state == "running") {
                return Err(Busy);
            }
            let report = NntpBenchmarkReport {
                id: uuid::Uuid::new_v4().to_string(),
                state: "running",
                target_bytes,
                ..Default::default()
            };
            let stop = Arc::new(AtomicBool::new(false));
            *slot = Some(Slot {
                report: report.clone(),
                stop: stop.clone(),
            });
            Run {
                engine: self.clone(),
                report,
                stop,
                control: StreamControl::new(),
            }
        };
        let engine = self.clone();
        let work = tokio::task::spawn_blocking(move || engine.benchmark_sample(&id, target_bytes))
            .await
            .map_err(|_| Unavailable)??;
        if self.busy_for_benchmark() {
            return Err(Busy);
        }
        let window = cfg.max_inflight_articles.clamp(1, 1024).min(work.len());
        let options = FetchStreamOptions {
            post_date: work.iter().filter_map(|(_, date)| *date).max(),
            excluded_servers: cfg
                .servers
                .iter()
                .filter(|s| !server.is_empty() && s.name != server)
                .map(|s| s.name.clone())
                .collect(),
            decode_yenc: true,
            max_connections: connections,
            max_inflight_hint: Some(window),
            decode_budget: Some(AsyncDecodeBudget::new(
                cfg.article_cache_limit_bytes.clamp(8 << 20, 128 << 20),
            )),
            ..Default::default()
        };
        let report = run.report.clone();
        tokio::spawn(async move {
            let state = run.measure(work, options, window).await;
            run.engine.flush_quota_async().await;
            let engine = run.engine.clone();
            let _ = tokio::task::spawn_blocking(move || engine.sync_pool_server_stats()).await;
            run.report.state = state;
            drop(run);
        });
        Ok(report)
    }

    fn benchmark_sample(
        &self,
        id: &str,
        target: u64,
    ) -> std::result::Result<VecDeque<Article>, NntpBenchmarkError> {
        use NntpBenchmarkError::*;
        self.quota_usage();
        if self.is_quota_paused() {
            return Err(Quota);
        }
        if !self
            .history_job(id)
            .map_err(|_| Unavailable)?
            .is_some_and(|j| j.status == JobStatus::Completed)
        {
            return Err(Unavailable);
        }
        let xml = self
            .store
            .get_job_nzb_xml(id)
            .map_err(|_| Unavailable)?
            .ok_or(Unavailable)?;
        let nzb = parse_nzb(xml.as_bytes(), false)
            .map_err(|_| Unavailable)?
            .document;
        let mut work = VecDeque::new();
        let mut seen = HashSet::new();
        let mut planned = 0;
        for file in nzb.files {
            if nzbrush_core::nzb::is_par2_filename(&file.filename) {
                continue;
            }
            for seg in file.segments {
                // Use whole articles. Never loop over a small sample to fake a larger test.
                let message_id = seg.bracketed_id();
                if seg.bytes == 0 || seg.bytes > 64 * MIB || !seen.insert(message_id.clone()) {
                    continue;
                }
                let item = FetchWorkItem {
                    id: work.len(),
                    message_id,
                    expected_bytes: seg.bytes as usize,
                };
                let group = file.groups.first().cloned();
                work.push_back((
                    DynamicWorkItem {
                        item,
                        group,
                        excluded_servers: Vec::new(),
                    },
                    (file.date > 0).then_some(file.date),
                ));
                planned += seg.bytes;
                if planned >= target + target / 4 || work.len() >= MAX_PARTS {
                    return Ok(work);
                }
            }
        }
        if work.is_empty() {
            Err(Unavailable)
        } else {
            Ok(work)
        }
    }
}

impl Run {
    fn stop_reason(&self, start: Instant) -> Option<&'static str> {
        if self.stop.load(Ordering::Acquire) {
            Some("cancelled")
        } else if self.engine.busy_for_benchmark() || self.engine.config.lock().config_lock {
            Some("interrupted")
        } else if self.engine.is_quota_paused() {
            Some("quota")
        } else if start.elapsed() >= DEADLINE {
            Some("timeout")
        } else {
            None
        }
    }

    async fn measure(
        &mut self,
        mut work: VecDeque<Article>,
        options: FetchStreamOptions,
        window: usize,
    ) -> &'static str {
        let start = Instant::now();
        if let Some(state) = self.stop_reason(start) {
            return state;
        }
        let sizes: Vec<_> = work
            .iter()
            .map(|(w, _)| w.item.expected_bytes as u64)
            .collect();
        let (tx, input) = mpsc::channel(window);
        let (out, mut results) = mpsc::channel(window.min(32));
        let pool = self.engine.pool.clone();
        let stream = pool.fetch_stream_by_file(input, options, out, self.control.clone());
        let mut sender = Some(tx);
        let mut inflight = 0;
        let mut reserved = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(150));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut reason = None;
        let consume = async {
            loop {
                // Keep the declared bytes of outstanding BODY requests in the
                // budget. Only the final article can straddle the sample boundary
                // when the NZB sizes match the decoded payload.
                if let Some(tx) = &sender {
                    while inflight < window
                        && self.report.payload_bytes + reserved < self.report.target_bytes
                    {
                        let Some(next) = work.pop_front() else {
                            break;
                        };
                        let size = sizes[next.0.item.id];
                        if tx.try_send(next).is_err() {
                            work.clear();
                            break;
                        }
                        inflight += 1;
                        reserved += size;
                    }
                }
                if reason.is_some()
                    || work.is_empty()
                    || self.report.payload_bytes >= self.report.target_bytes
                {
                    sender.take();
                }
                tokio::select! {
                    _=tick.tick()=>{
                        self.report.sample(start,&self.control);
                        self.engine.nntp_benchmark.publish(&self.report);
                        if reason.is_none() {reason=self.stop_reason(start);}
                    }
                    reply=results.recv()=>{
                        let Some(result)=reply else { break };
                        inflight-=1;
                        reserved-=sizes[result.id];
                        self.report.peak_connections=self.report.peak_connections.max(self.control.active_connection_count());
                        let bytes=self.report.accept(result,start);
                        if bytes>0 && self.engine.charge_quota(bytes) {reason=Some("quota");}
                    }
                }
                if reason.is_some() {
                    self.control.request_abort();
                }
            }
            self.report.sample(start, &self.control);
        };
        let (summary, ()) = tokio::join!(stream, consume);
        self.report.max_depth = summary.pipeline_telemetry.max_observed_effective_depth;
        self.report.max_first_byte_ewma_us = summary.pipeline_telemetry.max_first_byte_rtt_ewma_us;
        if let Some(reason) = reason {
            reason
        } else if self.report.payload_bytes >= self.report.target_bytes {
            "completed"
        } else if !summary.quota_alerts.is_empty() {
            "quota"
        } else if summary.auth_failure.is_some()
            || summary.required_failure.is_some()
            || summary.temporary_unavailable.is_some()
            || self.report.articles_ok == 0
        {
            "unavailable"
        } else {
            "partial"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::*;

    async fn finished(engine: &NzbEngine, id: &str) -> NntpBenchmarkReport {
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                // Arm before reading so a fast completion cannot race the waiter.
                let finished = engine.wait_queue_notify();
                let r = engine.nntp_benchmark_report(id, false).unwrap();
                if r.state != "running" {
                    return r;
                }
                finished.await;
            }
        })
        .await
        .expect("benchmark did not drain")
    }

    #[tokio::test]
    async fn nntp_benchmark_uses_real_bodies_accounts_quota_and_never_requeues() {
        let data = deterministic_payload(4500, 8 * 65536);
        let (xml, bodies, mids) = build_yenc_nzb("benchmark", &[("payload.bin", &data, 65536)]);
        let source = MockNntpTestServer::spawn(bodies.clone()).await;
        let second = MockNntpTestServer::spawn(bodies.clone()).await;
        let stalled = MockNntpTestServer::builder(bodies)
            .gate_mids(mids[0].clone())
            .spawn()
            .await;
        let engine = TestEngine::builder()
            .server(&source, 2)
            .add_server(second.sim_server("second", 1, 2))
            .add_server(stalled.sim_server("stalled", 2, 1))
            .default_pp(PostProcessLevel::Download)
            .configure(|cfg| {
                cfg.quota_period = nzbrush_core::config::QuotaPeriod::Day;
                cfg.quota_size_bytes = 4 * MIB;
            })
            .build();
        let id = engine
            .add_nzb("example.nzb", &xml, AddJobOptions::default())
            .await;
        assert_eq!(
            engine
                .start_nntp_benchmark(id.clone(), "second".into(), 1, 100)
                .await
                .unwrap_err(),
            NntpBenchmarkError::Unavailable
        );
        engine.run_until_idle().await.unwrap();
        let old = engine.assert_history_completed(&id);
        let quota = engine.quota_usage();
        let first = source.body_calls();
        assert_eq!(
            engine
                .start_nntp_benchmark(id.clone(), "second".into(), 3, 100)
                .await
                .unwrap_err(),
            NntpBenchmarkError::Invalid
        );
        let r = engine
            .start_nntp_benchmark(id.clone(), "second".into(), 1, 100)
            .await
            .unwrap();
        let report = finished(&engine, &r.id).await;
        assert_eq!(report.state, "partial", "{report:?}");
        assert_eq!(source.body_calls(), first);
        assert_eq!(second.body_calls(), 8);
        assert_eq!(report.payload_bytes, data.len() as u64);
        assert_eq!(report.articles_ok, 8);
        assert!(report.wire_bytes >= report.payload_bytes);
        assert_eq!(report.by_server_bytes["second"], report.payload_bytes);
        assert!(report.peak_connections <= 1);
        assert_eq!(engine.quota_usage() - quota, report.payload_bytes);
        assert!(report.first_article_ms.is_some());
        assert_eq!(engine.assert_history_completed(&id).storage, old.storage);
        assert_eq!(engine.list_all_history().unwrap().len(), 1);
        assert_eq!(std::fs::read(&old.storage).unwrap(), data);
        let r = engine
            .start_nntp_benchmark(id.clone(), "stalled".into(), 1, 100)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), stalled.wait_for_hit(&mids[0][0]))
            .await
            .unwrap();
        assert_eq!(
            engine
                .start_nntp_benchmark(id, "second".into(), 1, 100)
                .await
                .unwrap_err(),
            NntpBenchmarkError::Busy
        );
        assert!(engine.nntp_benchmark_report("wrong", true).is_none());
        engine.nntp_benchmark_report(&r.id, true).unwrap();
        assert_eq!(finished(&engine, &r.id).await.state, "cancelled");
        assert!(!engine.nntp_benchmark.running());
        stalled.release_all();
    }
}
