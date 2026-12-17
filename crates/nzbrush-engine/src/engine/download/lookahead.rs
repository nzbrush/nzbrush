//! Network look-ahead for small pending files.
//!
//! File admission is capped by the storage profile (`max_active_files`, 32 on SSD) because every
//! admitted file may hold a write stream and an open-handle permit. For one-segment files that
//! cap is also the number of articles on the wire (`cap / RTT` articles per second), far below
//! `connections x pipeline depth`.
//!
//! The look-ahead decouples the two: segments of the next *unadmitted* small files are requested
//! early, and their results are stashed (decoded payload plus its decode-memory permit) without
//! creating an `ActiveFileState`, claiming an open-handle permit or touching the disk. When the
//! normal admission policy later admits such a file, the stashed results are replayed through the
//! regular result path, so every write, checkpoint, PAR2 and direct-unpack decision is unchanged.
//!
//! Bounds: the look-ahead covers a strict prefix of `pending_files` (admission order is kept),
//! at most `3/4` of the wire request window and `1/2` of the decoded in-flight byte budget are
//! used, only files of at most [`LOOKAHEAD_MAX_FILE_SEGMENTS`] untouched segments qualify, and it
//! is limited to SSD admission (`max_draining_files == 0`).

use super::super::*;
use super::{DownloadPipelineTelemetry, SegmentDispatchSlab, TelemetryEvent};
use nzbrush_core::state::SegmentState;
use nzbrush_nntp::pool::FetchWorkResult;
use std::collections::HashMap;
use std::time::Instant;

/// Largest segment count of a file that may be fetched ahead of its admission.
pub(super) const LOOKAHEAD_MAX_FILE_SEGMENTS: usize = 8;

/// Smallest wire request window for which a look-ahead is worthwhile.
const LOOKAHEAD_MIN_WIRE_WINDOW: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LookaheadLimits {
    max_segments: usize,
    max_bytes: usize,
}

impl LookaheadLimits {
    pub(super) fn new(wire_max_inflight: usize, inflight_byte_budget: usize) -> Self {
        Self {
            // Keep a quarter of the wire window for files that are already admitted.
            max_segments: wire_max_inflight.saturating_mul(3) / 4,
            // Stashed payloads stay resident, so keep half of the decode budget available.
            max_bytes: inflight_byte_budget / 2,
        }
    }

    pub(super) fn enabled(self) -> bool {
        self.max_segments >= LOOKAHEAD_MIN_WIRE_WINDOW && self.max_bytes > 0
    }
}

/// Why the scan stopped at a given pending file, so it is not re-evaluated every loop turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stall {
    /// File can never be fetched ahead (PAR2, resumed, too many segments, ...).
    Ineligible { file_index: usize },
    /// File fits the policy but not the currently free look-ahead budget.
    NoRoom {
        file_index: usize,
        segments: usize,
        bytes: usize,
    },
}

/// One unadmitted file whose segments are queued, in flight or stashed.
pub(super) struct PrefetchedFile {
    /// Segment numbers that already own a work item.
    seg_numbers: Vec<u32>,
    /// Work items still waiting in `ready_to_send`.
    unsent: usize,
    bytes: usize,
    stashed: Vec<(Instant, FetchWorkResult)>,
    /// Actual resident bytes of `stashed` (not the NZB-declared estimate).
    stashed_bytes: usize,
    /// Segments whose result was discarded under memory pressure. They stay counted against the
    /// look-ahead segment budget until the file is admitted, so a discard never makes room for
    /// fetching (and possibly wasting) more articles.
    dropped: usize,
}

/// A file taken out of the look-ahead at admission.
pub(super) struct AdmittedPrefetch {
    pub(super) seg_numbers: Vec<u32>,
    pub(super) unsent: usize,
    pub(super) stashed: Vec<(Instant, FetchWorkResult)>,
}

#[derive(Default)]
pub(super) struct FileLookahead {
    files: HashMap<usize, PrefetchedFile>,
    segments: usize,
    bytes: usize,
    /// Actual resident bytes of all stashed results, bounded by `LookaheadLimits::max_bytes`.
    stashed_bytes: usize,
    /// Set by any rejected stash; no further files are fetched ahead for the rest of the job,
    /// so discards can waste at most the requests that were already in flight.
    backoff: bool,
    stall: Option<Stall>,
}

impl FileLookahead {
    /// Number of leading `pending_files` entries covered by the look-ahead.
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.files.len()
    }

    #[inline]
    pub(super) fn contains(&self, file_index: usize) -> bool {
        self.files.contains_key(&file_index)
    }

    #[cfg(test)]
    pub(super) fn outstanding_segments(&self) -> usize {
        self.segments
    }

    /// Whether more files may be requested ahead: not while memory is under pressure, the stash
    /// is full, or a result was ever discarded. This bounds wasted bandwidth to the
    /// requests already in flight when pressure first hits (at most the segment cap), per job.
    pub(super) fn may_extend(
        &self,
        limits: LookaheadLimits,
        decode_used: usize,
        decode_capacity: usize,
    ) -> bool {
        !self.backoff
            && decode_used.saturating_mul(2) <= decode_capacity
            && self.stashed_bytes < limits.max_bytes
    }

    fn has_room(&self, limits: LookaheadLimits, segments: usize, bytes: usize) -> bool {
        self.segments + segments <= limits.max_segments && self.bytes + bytes <= limits.max_bytes
    }

    /// True when the scan would stop at `file_index` again without new information.
    pub(super) fn is_stalled_at(&self, file_index: usize, limits: LookaheadLimits) -> bool {
        match self.stall {
            Some(Stall::Ineligible { file_index: f }) => f == file_index,
            Some(Stall::NoRoom {
                file_index: f,
                segments,
                bytes,
            }) => f == file_index && !self.has_room(limits, segments, bytes),
            None => false,
        }
    }

    pub(super) fn mark_ineligible(&mut self, file_index: usize) {
        self.stall = Some(Stall::Ineligible { file_index });
    }

    /// Reserves budget for a file of `segments` / `bytes`, or records why it does not fit.
    pub(super) fn try_reserve(
        &mut self,
        limits: LookaheadLimits,
        file_index: usize,
        segments: usize,
        bytes: usize,
    ) -> bool {
        if !self.has_room(limits, segments, bytes) {
            self.stall = Some(Stall::NoRoom {
                file_index,
                segments,
                bytes,
            });
            return false;
        }
        self.stall = None;
        true
    }

    /// Registers a file whose work items were just queued (budget reserved via `try_reserve`).
    pub(super) fn register(&mut self, file_index: usize, seg_numbers: Vec<u32>, bytes: usize) {
        self.segments += seg_numbers.len();
        self.bytes += bytes;
        self.files.insert(
            file_index,
            PrefetchedFile {
                unsent: seg_numbers.len(),
                seg_numbers,
                bytes,
                stashed: Vec::new(),
                stashed_bytes: 0,
                dropped: 0,
            },
        );
    }

    /// A work item of `file_index` left `ready_to_send`; returns true if it was a look-ahead file.
    pub(super) fn note_dispatched(&mut self, file_index: usize) -> bool {
        match self.files.get_mut(&file_index) {
            Some(f) => {
                f.unsent = f.unsent.saturating_sub(1);
                true
            }
            None => false,
        }
    }

    /// Keeps a result of a not-yet-admitted file, bounded by its *actual* resident size.
    ///
    /// NZB-declared sizes can be missing or wrong, so the byte cap is enforced on what the
    /// result really holds. When it does not fit (or the shared decode budget is already close
    /// to full, which would starve retries of admitted files), the result is returned (`Some`) and the
    /// segment is un-prefetched: it leaves the file's prefetched set so admission queues it again
    /// through the normal path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_stash(
        &mut self,
        limits: LookaheadLimits,
        decode_used: usize,
        decode_capacity: usize,
        file_index: usize,
        seg_number: u32,
        received_at: Instant,
        res: FetchWorkResult,
    ) -> Option<FetchWorkResult> {
        let resident = resident_bytes(&res);
        let decode_pressure = decode_used > decode_capacity.saturating_mul(3) / 4;
        let Some(f) = self.files.get_mut(&file_index) else {
            return Some(res);
        };
        if decode_pressure || self.stashed_bytes.saturating_add(resident) > limits.max_bytes {
            if let Some(pos) = f.seg_numbers.iter().position(|&n| n == seg_number) {
                f.seg_numbers.remove(pos);
                f.dropped += 1;
            }
            self.backoff = true;
            return Some(res);
        }
        f.stashed_bytes += resident;
        self.stashed_bytes += resident;
        f.stashed.push((received_at, res));
        None
    }

    /// Removes a file at admission and hands its bookkeeping to the admission path.
    pub(super) fn take(&mut self, file_index: usize) -> Option<AdmittedPrefetch> {
        let f = self.files.remove(&file_index)?;
        self.segments = self
            .segments
            .saturating_sub(f.seg_numbers.len() + f.dropped);
        self.bytes = self.bytes.saturating_sub(f.bytes);
        self.stashed_bytes = self.stashed_bytes.saturating_sub(f.stashed_bytes);
        Some(AdmittedPrefetch {
            seg_numbers: f.seg_numbers,
            unsent: f.unsent,
            stashed: f.stashed,
        })
    }

    /// Takes every stashed result (pause/shutdown/abort). The file entries stay so that late
    /// arrivals for them are still recognised and discarded instead of reaching the file path.
    pub(super) fn drain_stashed(&mut self) -> Vec<FetchWorkResult> {
        self.stashed_bytes = 0;
        self.files
            .values_mut()
            .flat_map(|f| {
                f.stashed_bytes = 0;
                f.stashed.drain(..).map(|(_, r)| r)
            })
            .collect()
    }
}

/// Resident memory held by a result: its decode permit, or else the buffers it carries.
fn resident_bytes(res: &FetchWorkResult) -> usize {
    let held = res.outcome.as_ref().map_or(0, Vec::len)
        + res
            .decoded
            .as_ref()
            .and_then(|d| d.as_ref().ok())
            .map_or(0, |f| f.data.len());
    held.max(res.memory_permit.as_ref().map_or(0, |p| p.bytes()))
}

/// Conservative per-article charge when the NZB declares no usable size.
const UNDECLARED_ARTICLE_BYTES: u64 = 768 * 1024;

/// Reservation estimate for one article; an absent (0) declared size is charged conservatively.
pub(super) fn estimated_article_bytes(declared_bytes: u64) -> usize {
    let declared = if declared_bytes == 0 {
        UNDECLARED_ARTICLE_BYTES
    } else {
        declared_bytes
    };
    declared.min(nzbrush_nntp::protocol::MAX_BODY_BYTES as u64) as usize
}

/// Returns the in-flight accounting held by a result that will never be processed.
pub(super) fn discard_result(
    res: FetchWorkResult,
    dispatch_meta: &mut SegmentDispatchSlab,
    in_flight_segments: &mut usize,
    in_flight_budget_bytes: &mut usize,
    telemetry: &mut DownloadPipelineTelemetry,
) {
    let meta = dispatch_meta.remove(res.id);
    *in_flight_budget_bytes = in_flight_budget_bytes.saturating_sub(meta.budget_bytes);
    *in_flight_segments = in_flight_segments.saturating_sub(1);
    telemetry.record(TelemetryEvent::Inflight(
        *in_flight_segments,
        *in_flight_budget_bytes,
    ));
    drop(res);
}

/// True when a segment list qualifies for look-ahead: small, untouched, never attempted.
pub(super) fn segments_are_untouched(segments: &[nzbrush_core::state::JobSegmentRecord]) -> bool {
    !segments.is_empty()
        && segments.len() <= LOOKAHEAD_MAX_FILE_SEGMENTS
        && segments.iter().all(|s| {
            s.state == SegmentState::Pending
                && s.offset.is_none()
                && s.decoded_len.is_none()
                && s.crc32.is_none()
        })
}

impl NzbEngine {
    /// Queues the segments of the next small, untouched pending files (a strict prefix of
    /// `pending_files`, in admission order) while the look-ahead budget has room.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn extend_lookahead(
        &self,
        job: &JobRecord,
        pending_files: &VecDeque<(usize, JobFileRecord)>,
        lookahead: &mut FileLookahead,
        limits: LookaheadLimits,
        ready_queue_cap: usize,
        dispatch_meta: &mut SegmentDispatchSlab,
        ready_to_send: &mut VecDeque<(DynamicWorkItem, usize)>,
    ) -> Result<()> {
        while ready_to_send.len() < ready_queue_cap {
            let Some((_, file)) = pending_files.get(lookahead.len()) else {
                break;
            };
            if lookahead.is_stalled_at(file.file_index, limits) {
                break;
            }
            // PAR2 files keep their strict "first" ordering and are never fetched early.
            if file.is_par2 || file.is_par2_recovery {
                lookahead.mark_ineligible(file.file_index);
                break;
            }
            let segments = self.store.get_file_segments(&job.nzo_id, file.file_index)?;
            if !segments_are_untouched(&segments) {
                lookahead.mark_ineligible(file.file_index);
                break;
            }
            let bytes: usize = segments
                .iter()
                .map(|s| estimated_article_bytes(s.declared_bytes))
                .sum();
            if !lookahead.try_reserve(limits, file.file_index, segments.len(), bytes) {
                break;
            }
            let seg_numbers: Vec<u32> = segments.iter().map(|s| s.seg_number).collect();
            let group_arc: Option<Arc<str>> = file.groups.first().map(|g| Arc::from(g.as_str()));
            for seg in segments {
                Self::queue_segment_work(
                    dispatch_meta,
                    ready_to_send,
                    file,
                    group_arc.as_ref(),
                    seg,
                );
            }
            lookahead.register(file.file_index, seg_numbers, bytes);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> LookaheadLimits {
        // 256-request wire window, 32 MiB decode budget.
        LookaheadLimits::new(256, 32 * 1024 * 1024)
    }

    #[test]
    fn limits_reserve_a_quarter_window_and_half_the_decode_budget() {
        let l = limits();
        assert_eq!(l.max_segments, 192);
        assert_eq!(l.max_bytes, 16 * 1024 * 1024);
        assert!(l.enabled());
        assert!(!LookaheadLimits::new(4, 32 * 1024 * 1024).enabled());
        assert!(!LookaheadLimits::new(1, 32 * 1024 * 1024).enabled());
    }

    #[test]
    fn reservation_respects_segment_and_byte_caps() {
        let l = limits();
        let mut la = FileLookahead::default();
        for f in 0..192 {
            assert!(la.try_reserve(l, f, 1, 4096));
            la.register(f, vec![1], 4096);
        }
        assert_eq!(la.len(), 192);
        assert_eq!(la.outstanding_segments(), 192);
        assert!(!la.try_reserve(l, 192, 1, 4096), "segment cap reached");

        let mut la = FileLookahead::default();
        assert!(la.try_reserve(l, 0, 1, 16 * 1024 * 1024));
        la.register(0, vec![1], 16 * 1024 * 1024);
        assert!(!la.try_reserve(l, 1, 1, 1), "byte cap reached");
    }

    #[test]
    fn stall_is_remembered_until_budget_frees_or_file_changes() {
        let l = limits();
        let mut la = FileLookahead::default();
        la.register(0, vec![1; 190], 190 * 4096);
        assert!(!la.try_reserve(l, 7, 4, 4 * 4096));
        assert!(la.is_stalled_at(7, l));
        assert!(
            !la.is_stalled_at(8, l),
            "a different candidate is re-evaluated"
        );
        la.take(0).unwrap();
        assert!(!la.is_stalled_at(7, l), "freed budget lifts a NoRoom stall");

        la.mark_ineligible(9);
        assert!(la.is_stalled_at(9, l));
        assert!(!la.is_stalled_at(10, l));
    }

    #[test]
    fn dispatch_and_take_track_unsent_items_and_release_budget() {
        let l = limits();
        let mut la = FileLookahead::default();
        assert!(la.try_reserve(l, 5, 3, 3 * 4096));
        la.register(5, vec![1, 2, 3], 3 * 4096);
        assert!(la.note_dispatched(5));
        assert!(
            !la.note_dispatched(6),
            "unknown files are not look-ahead files"
        );
        let taken = la.take(5).unwrap();
        assert_eq!(taken.seg_numbers, vec![1, 2, 3]);
        assert_eq!(taken.unsent, 2);
        assert!(taken.stashed.is_empty());
        assert_eq!(la.outstanding_segments(), 0);
        assert!(!la.contains(5));
        assert!(la.take(5).is_none());
    }

    #[test]
    fn rejected_segments_keep_their_slot_and_stop_extension_for_the_job() {
        let l = limits();
        let mut la = FileLookahead::default();
        assert!(la.may_extend(l, 0, 100));
        assert!(!la.may_extend(l, 51, 100), "decode pressure above 1/2");
        la.register(3, vec![1, 2], 8192);
        // Simulate a reject (mirrors try_stash without needing a FetchWorkResult).
        la.backoff = true;
        la.files.get_mut(&3).unwrap().dropped = 1;
        assert!(!la.may_extend(l, 0, 100), "back-off after a reject");
        assert_eq!(la.outstanding_segments(), 2, "dropped slot is not released");
        la.take(3).unwrap();
        assert_eq!(la.outstanding_segments(), 0);
        assert!(
            !la.may_extend(l, 0, 100),
            "a discard disables look-ahead for the job"
        );
    }

    #[test]
    fn undeclared_article_size_is_charged_conservatively() {
        assert_eq!(estimated_article_bytes(0), 768 * 1024);
        assert_eq!(estimated_article_bytes(4096), 4096);
        assert_eq!(
            estimated_article_bytes(u64::MAX),
            nzbrush_nntp::protocol::MAX_BODY_BYTES
        );
    }

    #[test]
    fn eligibility_requires_small_untouched_pending_files() {
        use nzbrush_core::state::JobSegmentRecord;
        let seg = |n: u32, state: SegmentState| JobSegmentRecord {
            nzo_id: "n".into(),
            file_index: 0,
            seg_number: n,
            message_id: format!("m{n}"),
            declared_bytes: 4096,
            state,
            offset: None,
            decoded_len: None,
            crc32: None,
            attempts: 0,
        };
        let pending: Vec<_> = (1..=8).map(|n| seg(n, SegmentState::Pending)).collect();
        assert!(segments_are_untouched(&pending));
        let too_many: Vec<_> = (1..=9).map(|n| seg(n, SegmentState::Pending)).collect();
        assert!(!segments_are_untouched(&too_many));
        assert!(!segments_are_untouched(&[]));
        assert!(!segments_are_untouched(&[
            seg(1, SegmentState::Pending),
            seg(2, SegmentState::Verified)
        ]));
        assert!(!segments_are_untouched(&[seg(1, SegmentState::Missing)]));
        assert!(!segments_are_untouched(&[seg(1, SegmentState::Failed)]));
    }
}
