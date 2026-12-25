//! Race a bounded number of stale final BODY requests on the existing pool.
//! Only inline yEnc streams participate: success must be known before handing
//! a single result to the normal decode / assembly / persistence pipeline.
mod selection;

use super::*;

const MAX_TAIL: usize = 16;
const MAX_ACTIVE: usize = 8;
const MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Default)]
pub(super) struct TailHedges {
    delay: Option<Duration>,
    since: Option<Instant>,
    pairs: HashMap<usize, Pair>,
    has_winner: bool,
    pub extra: usize,
    pub extra_bytes: usize,
}

struct Pair {
    sent_at: Instant,
    budget: usize,
    state: Race,
}

enum Race {
    Pending,
    Settled,
    FirstFailed(Box<FetchWorkResult>),
}

impl TailHedges {
    pub fn with_delay(ms: u64) -> Self {
        Self {
            delay: Some(Duration::from_millis(ms.clamp(500, 30000))),
            ..Self::default()
        }
    }
    // Measure a gap in network progress, not time spent in the last 16 articles.
    // Local MD5 completions and disk events must not restart the clock.
    pub fn reset_grace(&mut self) {
        self.since = None;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dispatch(
        &mut self,
        slab: &mut SegmentDispatchSlab,
        control: &StreamControl,
        eligible: bool,
        count: usize,
        total: u64,
        slots: usize,
        bytes: usize,
        mut send: impl FnMut(DynamicWorkItem, Option<i64>) -> bool,
        telemetry: &mut DownloadPipelineTelemetry,
    ) {
        if !eligible || !(1..=MAX_TAIL).contains(&count) || count != slab.live_len {
            return;
        }
        let quota = (total / 100).clamp(1, MAX_TAIL as u64) as usize;
        if telemetry.hedges_sent >= quota
            || self.since.get_or_insert_with(Instant::now).elapsed()
                < self.delay.unwrap_or(Duration::from_secs(2))
            || control.has_retrying_work()
        {
            return;
        }
        let mut available = control
            .idle_connections()
            .min(slots.saturating_sub(self.extra))
            .min(
                MAX_ACTIVE.saturating_sub(
                    self.pairs
                        .values()
                        .filter(|p| matches!(p.state, Race::Pending))
                        .count(),
                ),
            );
        for (id, meta) in slab.slots.iter().enumerate() {
            if available == 0 || telemetry.hedges_sent >= quota {
                break;
            }
            let Some(meta) = meta else { continue };
            if self.pairs.contains_key(&id)
                || meta.awaiting_decode
                || meta.is_retry
                || !(1..=4 * 1024 * 1024).contains(&meta.declared_bytes)
                || meta.budget_bytes + self.extra_bytes > bytes
                || telemetry.hedge_estimated_bytes + meta.budget_bytes > MAX_BYTES
            {
                continue;
            }
            // Dispatch slab IDs are valid Vec indices. The complemented ID
            // lives in the disjoint upper half of the usize address space.
            let work = DynamicWorkItem {
                item: FetchWorkItem {
                    id: !id,
                    message_id: format!("<{}>", meta.message_id.trim_matches(['<', '>'])),
                    expected_bytes: meta.declared_bytes as usize,
                },
                group: meta.group.as_deref().map(str::to_owned),
                excluded_servers: meta.excluded_servers.clone(),
            };
            if !send(work, meta.post_date) {
                continue;
            }
            slab.tail_started = true;
            self.pairs.insert(
                id,
                Pair {
                    budget: meta.budget_bytes,
                    sent_at: Instant::now(),
                    state: Race::Pending,
                },
            );
            self.extra += 1;
            self.extra_bytes += meta.budget_bytes;
            telemetry.hedges_sent += 1;
            telemetry.hedge_estimated_bytes += meta.budget_bytes;
            available -= 1;
        }
    }

    // First failure waits for its peer. Two failures go through normal
    // failover exactly once. Retain the wire charge until the loser drains.
    pub fn accept(
        &mut self,
        mut result: FetchWorkResult,
        slab: &SegmentDispatchSlab,
        streaming: &StreamingPar2Verifier,
        files: &HashMap<usize, ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> Option<FetchWorkResult> {
        if self.pairs.is_empty() {
            return Some(result);
        }
        let duplicate = result.id > isize::MAX as usize;
        if duplicate {
            result.id = !result.id;
        }
        let Some(pair) = self.pairs.get_mut(&result.id) else {
            return (!duplicate).then_some(result);
        };
        let sent_at = pair.sent_at;
        let previous = std::mem::replace(&mut pair.state, Race::Settled);
        if !matches!(previous, Race::Pending) {
            self.extra -= 1;
            self.extra_bytes -= pair.budget;
            self.pairs.remove(&result.id);
            if matches!(previous, Race::Settled) {
                return None;
            }
        }
        let file_index = slab.get(result.id).file_index;
        let spec = files
            .get(&file_index)
            .filter(|af| !af.file.is_par2)
            .and_then(|af| streaming.file_spec(&af.file.filename));
        result.decoded = result
            .decoded
            .take()
            .map(|frame| NzbEngine::validate_frame_against_spec(frame, spec.as_deref()));
        let valid = result.outcome.is_ok() && result.decoded.as_ref().is_some_and(Result::is_ok);
        // Only the original can stop the pool without returning a peer result.
        // A speculative socket's auth/limit error cannot terminate healthy work.
        let stop = !duplicate
            && matches!(
                result.outcome,
                Err(NntpError::AuthFailed(_)
                    | NntpError::ConnectionLimit(_)
                    | NntpError::TemporaryAuthUnavailable(_))
            );
        if !valid && !stop {
            if let Race::FirstFailed(first) = previous {
                if selection::keep_first(
                    matches!(first.outcome, Err(NntpError::ProviderDeferred(_))),
                    matches!(result.outcome, Err(NntpError::ProviderDeferred(_))),
                    duplicate,
                ) {
                    return Some(*first);
                }
            } else {
                // Inline decode failures have no payload. Never hold a budget
                // permit while waiting for a second response.
                result.memory_permit = None;
                if let Ok(body) = &mut result.outcome {
                    nzbrush_core::storage::release_article_buf(std::mem::take(body));
                }
                let pair = self.pairs.get_mut(&result.id).unwrap();
                pair.state = Race::FirstFailed(Box::new(result));
                return None;
            }
        }
        self.has_winner |= valid;
        if valid && duplicate {
            telemetry.hedges_won += 1;
            telemetry
                .hedge_first_win_ms
                .get_or_insert_with(|| sent_at.elapsed().as_millis() as u64);
        }
        Some(result)
    }

    // The pool records JobOnly before sending ProviderDeferred. The losing
    // result may even be dropped at teardown, so check logical completion.
    pub fn reconcile_deferral(
        &self,
        summary: &mut nzbrush_nntp::pool::FetchStreamSummary,
        all_verified: bool,
    ) {
        if self.has_winner
            && all_verified
            && summary.cancelled_items.is_empty()
            && summary.required_failure.is_none()
            && summary.auth_failure.is_none()
            && summary
                .temporary_unavailable
                .as_ref()
                .is_some_and(|u| u.scope == ProviderWaitScope::JobOnly)
        {
            summary.temporary_unavailable = None;
        }
    }

    pub fn redundant(&self, id: usize) -> bool {
        self.pairs
            .get(&id.min(!id))
            .is_some_and(|p| matches!(p.state, Race::Settled))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(id: usize, error: Option<NntpError>) -> FetchWorkResult {
        let decoded = error
            .is_none()
            .then(|| decode_yenc(&nzbrush_core::yenc::encode_yenc(b"ok", "a.bin", 128, None)));
        FetchWorkResult {
            id,
            message_id: String::new(),
            provider_id: "mock".to_owned(),
            outcome: error.map_or_else(|| Ok(Vec::new()), Err),
            decoded,
            wire_bytes: 2,
            tried_providers: Vec::new(),
            memory_permit: None,
        }
    }

    #[test]
    fn failed_pair_preserves_deferral_or_original_in_both_orders() {
        for copy_first in [false, true] {
            for original_waits in [false, true] {
                for copy_waits in [false, true] {
                    let mut slab = SegmentDispatchSlab::new();
                    let id = slab.insert(super::super::tests::make_test_dispatch_meta(0, 1, None));
                    let mut races = TailHedges {
                        extra: 1,
                        extra_bytes: 1024,
                        ..Default::default()
                    };
                    races.pairs.insert(
                        id,
                        Pair {
                            budget: 1024,
                            sent_at: Instant::now(),
                            state: Race::Pending,
                        },
                    );
                    let mut stats = DownloadPipelineTelemetry::default();
                    let streaming = StreamingPar2Verifier::default();
                    let files = HashMap::new();
                    let mut deliver = |copy: bool| {
                        let waits = if copy { copy_waits } else { original_waits };
                        let error = if waits {
                            NntpError::ProviderDeferred("later".into())
                        } else {
                            NntpError::ArticleNotFound
                        };
                        let mut response = reply(if copy { !id } else { id }, Some(error));
                        response.provider_id = if copy { "copy" } else { "original" }.into();
                        races.accept(response, &slab, &streaming, &files, &mut stats)
                    };
                    assert!(deliver(copy_first).is_none());
                    let chosen = deliver(!copy_first).unwrap();
                    assert_eq!(chosen.id, id);
                    assert_eq!(
                        matches!(chosen.outcome, Err(NntpError::ProviderDeferred(_))),
                        original_waits || copy_waits
                    );
                    let expect_copy = copy_waits && (copy_first || !original_waits);
                    assert_eq!(
                        chosen.provider_id,
                        if expect_copy { "copy" } else { "original" }
                    );
                    assert!(races.pairs.is_empty());
                    assert_eq!((races.extra, races.extra_bytes), (0, 0));
                }
            }
        }
    }

    #[test]
    fn hedged_tail_job_only_deferral_needs_unsatisfied_work() {
        for first_is_copy in [true, false] {
            for succeeds in [true, false] {
                let mut slab = SegmentDispatchSlab::new();
                let id = slab.insert(super::super::tests::make_test_dispatch_meta(0, 1, None));
                let mut races = TailHedges {
                    extra: 1,
                    extra_bytes: 1024,
                    ..Default::default()
                };
                races.pairs.insert(
                    id,
                    Pair {
                        budget: 1024,
                        sent_at: Instant::now(),
                        state: Race::Pending,
                    },
                );
                let mut stats = DownloadPipelineTelemetry::default();
                let streaming = StreamingPar2Verifier::default();
                let files = HashMap::new();
                let first = if first_is_copy { !id } else { id };
                let deferred = reply(first, Some(NntpError::ProviderDeferred("later".into())));
                assert!(races
                    .accept(deferred, &slab, &streaming, &files, &mut stats)
                    .is_none());
                // If shutdown cancels the peer now, the stream summary must
                // retain the unfinished logical article for resume.
                assert!(!races.redundant(!first));
                let second = reply(!first, (!succeeds).then_some(NntpError::ArticleNotFound));
                let settled = races
                    .accept(second, &slab, &streaming, &files, &mut stats)
                    .unwrap();
                if succeeds {
                    assert!(settled.outcome.is_ok());
                } else {
                    assert!(matches!(
                        settled.outcome,
                        Err(NntpError::ProviderDeferred(_))
                    ));
                }
                for scope in [ProviderWaitScope::GlobalQueue, ProviderWaitScope::JobOnly] {
                    let mut summary = nzbrush_nntp::pool::FetchStreamSummary {
                        temporary_unavailable: Some(TemporaryProviderUnavailable {
                            server_name: "mock".into(),
                            reason: "later".into(),
                            scope,
                            retry_after_secs: 5,
                            manual_resume_required: false,
                            wave_id: 1,
                            from_active_backoff: false,
                            success_epoch_at_failure: 0,
                            single_retry_only: false,
                        }),
                        ..Default::default()
                    };
                    races.reconcile_deferral(&mut summary, false);
                    assert!(summary.temporary_unavailable.is_some());
                    races.reconcile_deferral(&mut summary, true);
                    assert_eq!(
                        summary.temporary_unavailable.is_none(),
                        succeeds && scope == ProviderWaitScope::JobOnly
                    );
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hedged_tail_copy_quota_error_does_not_discard_original() {
        use crate::engine::tests::{
            build_yenc_nzb, deterministic_payload, MockNntpHookOutcome, MockNntpTestServer,
            TestEngine,
        };
        let data = deterministic_payload(571, 128 * 16384);
        let (xml, bodies, mids) = build_yenc_nzb("quotahedge", &[("hedge.bin", &data, 16384)]);
        let last = mids[0].last().unwrap();
        let target = last.to_ascii_uppercase();
        let attempted = Arc::new(tokio::sync::Notify::new());
        let sent = attempted.clone();
        let seen = std::sync::atomic::AtomicBool::new(false);
        let srv = MockNntpTestServer::builder(bodies)
            .gate_mid_once(last.clone())
            .delay(Duration::from_millis(4))
            .on_command(move |ctx| {
                if ctx.cmd_upper().starts_with("BODY ")
                    && ctx.cmd_upper().contains(&target)
                    && seen.swap(true, Ordering::SeqCst)
                {
                    sent.notify_one();
                    return MockNntpHookOutcome::ReplyAndClose(
                        b"502 Download quota limit exceeded\r\n".to_vec(),
                    );
                }
                MockNntpHookOutcome::Continue
            })
            .spawn()
            .await;
        let eng = TestEngine::builder()
            .direct_write(true)
            .direct_unpack(false)
            .default_pp(PostProcessLevel::Download)
            .server(&srv, 4)
            .configure(|c| {
                c.max_inflight_articles = 4;
                c.articles_per_request = 2;
                c.servers[0].articles_per_request = Some(2);
            })
            .build();
        let run = eng.add_and_run_idle("quotahedge.nzb", &xml, AddJobOptions::default());
        let release = async {
            attempted.notified().await;
            nzbrush_test_support::Pacer::latency(Duration::from_millis(150)).await;

            srv.release_all();
        };
        let (id, _) =
            tokio::time::timeout(Duration::from_secs(9), async { tokio::join!(run, release) })
                .await
                .unwrap();
        let hist = eng.assert_history_completed(&id);
        assert_eq!(std::fs::read(hist.storage).unwrap(), data);
    }

    #[test]
    fn hedged_tail_accepts_one_valid_result_and_preserves_provider_pauses() {
        for first_is_copy in [false, true] {
            for (error, forward_first) in [
                (None, true),
                (Some(NntpError::ArticleNotFound), false),
                (Some(NntpError::QuotaExceeded("quota".into())), false),
                (Some(NntpError::ProviderDeferred("later".into())), false),
                (Some(NntpError::AuthFailed("mock".into())), !first_is_copy),
                (
                    Some(NntpError::ConnectionLimit("mock".into())),
                    !first_is_copy,
                ),
            ] {
                let mut slab = SegmentDispatchSlab::new();
                let id = slab.insert(super::super::tests::make_test_dispatch_meta(0, 1, None));
                slab.tail_started = true;
                let mut races = TailHedges::default();
                races.pairs.insert(
                    id,
                    Pair {
                        budget: 1024,
                        sent_at: Instant::now(),
                        state: Race::Pending,
                    },
                );
                races.extra = 1;
                races.extra_bytes = 1024;
                let mut stats = DownloadPipelineTelemetry::default();
                let streaming = StreamingPar2Verifier::default();
                let files = HashMap::new();
                let first = if first_is_copy { !id } else { id };
                let result = reply(first, error);
                assert_eq!(
                    races
                        .accept(result, &slab, &streaming, &files, &mut stats)
                        .map(|r| r.id),
                    forward_first.then_some(id)
                );
                if forward_first {
                    slab.remove(id);
                    assert_ne!(
                        slab.insert(super::super::tests::make_test_dispatch_meta(1, 2, None)),
                        id
                    );
                    assert!(races.redundant(!first));
                }
                let other = reply(!first, None);
                assert_eq!(
                    races
                        .accept(other, &slab, &streaming, &files, &mut stats)
                        .map(|r| r.id),
                    (!forward_first).then_some(id)
                );
                let copy_won = first_is_copy == forward_first;
                assert_eq!(stats.hedges_won, usize::from(copy_won));
                assert_eq!(stats.hedge_first_win_ms.is_some(), copy_won);
                assert_eq!((races.extra, races.extra_bytes), (0, 0));
            }
        }
    }
}
