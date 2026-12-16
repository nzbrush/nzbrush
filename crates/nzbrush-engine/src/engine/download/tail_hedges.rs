//! Race a bounded number of stale final BODY requests on the existing pool.
//! Only inline yEnc streams participate: success must be known before handing
//! a single result to the normal decode / assembly / persistence pipeline.
use super::*;

const MAX_TAIL: usize = 16;
const MAX_ACTIVE: usize = 8;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const GRACE: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct TailHedges {
    since: Option<Instant>,
    pairs: HashMap<usize, Pair>,
    pub extra: usize,
    pub extra_bytes: usize,
}

struct Pair {
    budget: usize,
    state: Race,
}

#[derive(PartialEq)]
enum Race {
    Pending,
    Settled,
    FirstFailed,
}

impl TailHedges {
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
            || self.since.get_or_insert_with(Instant::now).elapsed() < GRACE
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
                        .filter(|p| p.state == Race::Pending)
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
                break;
            }
            slab.tail_started = true;
            self.pairs.insert(
                id,
                Pair {
                    budget: meta.budget_bytes,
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
        result: &mut FetchWorkResult,
        slab: &SegmentDispatchSlab,
        streaming: &StreamingPar2Verifier,
        files: &HashMap<usize, ActiveFileState>,
        telemetry: &mut DownloadPipelineTelemetry,
    ) -> bool {
        if self.pairs.is_empty() {
            return true;
        }
        let duplicate = result.id > isize::MAX as usize;
        if duplicate {
            result.id = !result.id;
        }
        let Some(pair) = self.pairs.get_mut(&result.id) else {
            return !duplicate;
        };
        if pair.state != Race::Pending {
            self.extra -= 1;
            self.extra_bytes -= pair.budget;
            let won = pair.state == Race::Settled;
            self.pairs.remove(&result.id);
            if won {
                return false;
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
        // A pool-wide failure can stop the peer without returning a result.
        // Preserve normal auth / quota / backoff handling immediately.
        let stop = result.outcome.as_ref().is_err_and(|e| {
            e.is_temporary_provider_backoff()
                || matches!(e, NntpError::AuthFailed(_) | NntpError::QuotaExceeded(_))
        });
        if let Some(pair) = self.pairs.get_mut(&result.id) {
            if !valid && !stop {
                pair.state = Race::FirstFailed;
                return false;
            }
            pair.state = Race::Settled;
        }
        if valid && duplicate {
            telemetry.hedges_won += 1;
        }
        true
    }

    pub fn redundant(&self, id: usize) -> bool {
        self.pairs
            .get(&id.min(!id))
            .is_some_and(|p| p.state == Race::Settled)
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
    fn hedged_tail_accepts_one_valid_result_and_preserves_provider_pauses() {
        for first_is_copy in [false, true] {
            for (error, forward_first) in [
                (None, true),
                (Some(NntpError::ArticleNotFound), false),
                (Some(NntpError::AuthFailed("mock".into())), true),
                (Some(NntpError::ConnectionLimit("mock".into())), true),
            ] {
                let mut slab = SegmentDispatchSlab::new();
                let id = slab.insert(super::super::tests::make_test_dispatch_meta(0, 1, None));
                slab.tail_started = true;
                let mut races = TailHedges::default();
                races.pairs.insert(
                    id,
                    Pair {
                        budget: 1024,
                        state: Race::Pending,
                    },
                );
                races.extra = 1;
                races.extra_bytes = 1024;
                let mut stats = DownloadPipelineTelemetry::default();
                let streaming = StreamingPar2Verifier::default();
                let files = HashMap::new();
                let first = if first_is_copy { !id } else { id };
                let mut result = reply(first, error);
                assert_eq!(
                    races.accept(&mut result, &slab, &streaming, &files, &mut stats),
                    forward_first
                );
                assert_eq!(result.id, id);
                if forward_first {
                    slab.remove(id);
                    assert_ne!(
                        slab.insert(super::super::tests::make_test_dispatch_meta(1, 2, None)),
                        id
                    );
                    assert!(races.redundant(!first));
                }
                let mut other = reply(!first, None);
                assert_eq!(
                    races.accept(&mut other, &slab, &streaming, &files, &mut stats),
                    !forward_first
                );
                assert_eq!(other.id, id);
                assert_eq!((races.extra, races.extra_bytes), (0, 0));
            }
        }
    }
}
