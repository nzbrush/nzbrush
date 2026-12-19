use super::super::checkpoint::ActiveFileState;
use super::{DownloadPipelineTelemetry, SegmentDispatchSlab, TelemetryEvent};
use nzbrush_nntp::pool::{DynamicWorkItem, StarvationPhase, StreamControl};
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

/// Remaining-segment threshold at or below which an active file may enter `Draining` state,
/// releasing a normal active file slot on HDD while waiting on tail straggler segments.
pub(super) const DRAINING_REMAINING_SEGS_THRESHOLD: usize = 2;

/// Maximum un-flushed in-memory cached bytes an active file may hold while classified as
/// `Draining`, preserving HDD write locality by preventing heavily buffered files from
/// unlocking extra admissions.
pub(super) const DRAINING_MAX_CACHED_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileAdmissionPolicy {
    pub(super) max_active_files: usize,
    pub(super) max_draining_files: usize,
    pub(super) open_handles_cap: usize,
}

impl FileAdmissionPolicy {
    /// Only narrow future admissions during a slow write-pressure episode.
    /// Keep a full NNTP window available while reducing the distance between
    /// writing a large volume and reading its warm pages for DirectUnpack.
    pub(super) fn limit_for_unpack(&mut self, (volumes, bytes): (usize, u64)) {
        if self.max_draining_files > 0 && volumes >= 2 && bytes >= 256 * 1024 * 1024 {
            self.max_active_files = self.max_active_files.min(4);
        }
    }

    #[inline]
    pub(super) fn max_total_files(self) -> usize {
        self.max_active_files
            .saturating_add(self.max_draining_files)
            .min(self.open_handles_cap)
            .max(1)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct FileAdmissionSnapshot {
    pub(super) normal_active: usize,
    pub(super) draining: usize,
    pub(super) total_files: usize,
}

#[inline]
pub(super) fn is_file_draining_fields(
    remaining_segments: usize,
    undispatched_segments: usize,
    pending_retry_segments: usize,
    cached_bytes: usize,
    awaiting_finalize_op: bool,
) -> bool {
    awaiting_finalize_op
        || (remaining_segments <= DRAINING_REMAINING_SEGS_THRESHOLD
            && undispatched_segments == 0
            && pending_retry_segments == 0
            && cached_bytes <= DRAINING_MAX_CACHED_BYTES)
}

#[inline]
pub(super) fn is_file_draining(af: &ActiveFileState, has_nntp_retry: bool) -> bool {
    let total_pending_retries = af.pending_retry_segments + usize::from(has_nntp_retry);
    is_file_draining_fields(
        af.remaining_segments,
        af.undispatched_segments,
        total_pending_retries,
        af.assembler.cached_bytes(),
        af.awaiting_finalize_op.is_some(),
    )
}

pub(super) fn classify_active_files(
    active_files: &HashMap<usize, ActiveFileState>,
    dispatch_meta: &SegmentDispatchSlab,
    control: &StreamControl,
    waiting_order: Option<usize>,
) -> (FileAdmissionSnapshot, bool) {
    let mut nntp_retrying_files: Vec<usize> = Vec::new();
    if control.has_retrying_work() {
        control.for_each_retrying_work_id(|work_id| {
            if let Some(meta) = dispatch_meta.try_get(work_id) {
                nntp_retrying_files.push(meta.file_index);
            }
        });
    }
    let mut draining = 0usize;
    let mut unpack_credit = false;
    for af in active_files.values() {
        let has_nntp_retry =
            !nntp_retrying_files.is_empty() && nntp_retrying_files.contains(&af.file.file_index);
        // At most one additional tail can qualify: the exact gap in the
        // unpack feed. Keep the normal retry, RAM and admission limits.
        let unpack_tail = waiting_order == Some(af.order_idx)
            && (3..=4).contains(&af.remaining_segments)
            && af.undispatched_segments == 0
            && af.pending_retry_segments == 0
            && !has_nntp_retry
            && af.assembler.cached_bytes() <= DRAINING_MAX_CACHED_BYTES
            && !af.file.is_par2
            && nzbrush_core::archive::parse_rar_volume_name(&af.file.filename).is_some();
        if is_file_draining(af, has_nntp_retry) {
            draining += 1;
        } else if unpack_tail {
            unpack_credit = true;
            draining += 1;
        }
    }
    let total_files = active_files.len();
    (
        FileAdmissionSnapshot {
            normal_active: total_files.saturating_sub(draining),
            draining,
            total_files,
        },
        unpack_credit,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_wait_admission_telemetry(
    control: &StreamControl,
    work_tx_open: bool,
    has_pending_files: bool,
    par2_barrier_active: bool,
    ready_to_send_empty: bool,
    budget_blocked: bool,
    has_dispatch_budget_headroom: bool,
    disk_backpressured: bool,
    handle_permits_available: bool,
    post_snapshot: FileAdmissionSnapshot,
    policy: FileAdmissionPolicy,
    file_admission_blocked_since: &mut Option<Instant>,
    telemetry: &mut DownloadPipelineTelemetry,
) {
    let active_sending = !control.is_stop_sending() && work_tx_open;
    let admission_blocked_now = active_sending
        && is_file_admission_blocked(
            has_pending_files,
            par2_barrier_active,
            ready_to_send_empty,
            has_dispatch_budget_headroom,
            disk_backpressured,
            post_snapshot,
            policy,
            handle_permits_available,
        );
    if admission_blocked_now {
        file_admission_blocked_since.get_or_insert_with(Instant::now);
    } else if let Some(since) = file_admission_blocked_since.take() {
        telemetry.record(TelemetryEvent::FileAdmissionBlocked(since.elapsed()));
    }
    let extra_suppressed =
        is_extra_admission_suppressed_by_disk_bp(post_snapshot, policy, disk_backpressured);
    control.set_starvation_phase(classify_starvation_phase(
        !active_sending,
        has_pending_files,
        ready_to_send_empty,
        budget_blocked,
        has_dispatch_budget_headroom,
        extra_suppressed,
    ));
}

#[inline]
pub(super) fn can_admit_next_file(
    snapshot: FileAdmissionSnapshot,
    policy: FileAdmissionPolicy,
    disk_backpressured: bool,
) -> bool {
    let max_total = policy.max_total_files();
    if snapshot.total_files >= max_total {
        return false;
    }
    if snapshot.total_files < policy.max_active_files {
        return true;
    }
    policy.max_draining_files > 0
        && !disk_backpressured
        && snapshot.normal_active < policy.max_active_files
}

/// True iff `disk_backpressured` is actively suppressing an extra `Draining`-slot admission
/// that would otherwise have been permitted by `policy`. Always `false` on SSD (`max_draining_files == 0`)
/// and whenever `normal_active >= max_active_files` or `total_files >= max_total_files`.
#[inline]
pub(super) fn is_extra_admission_suppressed_by_disk_bp(
    snapshot: FileAdmissionSnapshot,
    policy: FileAdmissionPolicy,
    disk_backpressured: bool,
) -> bool {
    disk_backpressured
        && !can_admit_next_file(snapshot, policy, true)
        && can_admit_next_file(snapshot, policy, false)
}

#[allow(clippy::too_many_arguments)]
#[inline]
pub(super) fn is_file_admission_blocked(
    has_pending_files: bool,
    par2_barrier_active: bool,
    ready_to_send_empty: bool,
    has_dispatch_budget_headroom: bool,
    disk_backpressured: bool,
    snapshot: FileAdmissionSnapshot,
    policy: FileAdmissionPolicy,
    handle_permits_available: bool,
) -> bool {
    let suppressed_by_disk_bp =
        is_extra_admission_suppressed_by_disk_bp(snapshot, policy, disk_backpressured);
    has_pending_files
        && !par2_barrier_active
        && ready_to_send_empty
        && has_dispatch_budget_headroom
        && !suppressed_by_disk_bp
        && (!can_admit_next_file(snapshot, policy, disk_backpressured) || !handle_permits_available)
}

#[inline]
pub(super) fn classify_starvation_phase(
    is_stopping_or_closed: bool,
    has_pending_files: bool,
    ready_to_send_empty: bool,
    budget_blocked: bool,
    has_dispatch_budget_headroom: bool,
    extra_admission_suppressed_by_disk_bp: bool,
) -> StarvationPhase {
    if is_stopping_or_closed || (!has_pending_files && ready_to_send_empty) {
        return StarvationPhase::TailDrain;
    }
    if budget_blocked
        || !has_dispatch_budget_headroom
        || (extra_admission_suppressed_by_disk_bp && ready_to_send_empty)
    {
        return StarvationPhase::BudgetBlocked;
    }
    StarvationPhase::Runnable
}

/// Drain `ready_to_send` on cancel/pause/fatal error while decrementing each active file's
/// `undispatched_segments` and `pending_retry_segments` counters cleanly.
pub(super) fn clear_ready_to_send(
    ready_to_send: &mut VecDeque<(DynamicWorkItem, usize)>,
    dispatch_meta: &mut SegmentDispatchSlab,
    active_files: &mut HashMap<usize, ActiveFileState>,
) {
    for (work, _) in ready_to_send.drain(..) {
        let meta = dispatch_meta.remove(work.item.id);
        if let Some(af) = active_files.get_mut(&meta.file_index) {
            af.undispatched_segments = af.undispatched_segments.saturating_sub(1);
            if meta.is_retry {
                af.pending_retry_segments = af.pending_retry_segments.saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HDD_POLICY: FileAdmissionPolicy = FileAdmissionPolicy {
        max_active_files: 6,
        max_draining_files: 10,
        open_handles_cap: 32,
    };

    const SSD_POLICY: FileAdmissionPolicy = FileAdmissionPolicy {
        max_active_files: 32,
        max_draining_files: 0,
        open_handles_cap: 32,
    };

    #[test]
    fn draining_predicate_enforces_all_locality_and_retry_guardrails() {
        // Tail-draining file with <=2 remaining, 0 undispatched, 0 retries, <=4 MiB cache.
        assert!(is_file_draining_fields(
            2,
            0,
            0,
            DRAINING_MAX_CACHED_BYTES,
            false
        ));
        assert!(is_file_draining_fields(1, 0, 0, 0, false));
        assert!(is_file_draining_fields(0, 0, 0, 0, false));

        // Guardrail 1: Remaining > 2 MUST stay Normal Active even when all segments are dispatched
        // (e.g. 100-segment file with 90 segments still on the wire).
        assert!(!is_file_draining_fields(90, 0, 0, 0, false));
        assert!(!is_file_draining_fields(3, 0, 0, 0, false));

        // Guardrail 2: Undispatched segments still in ready_to_send MUST stay Normal Active
        // (prevents burst-admitting unlimited tiny 1-2 segment files in a single tick).
        assert!(!is_file_draining_fields(2, 1, 0, 0, false));
        assert!(!is_file_draining_fields(1, 1, 0, 0, false));

        // Guardrail 3: Active corrupt failover retry demotes Draining back to Normal Active.
        assert!(!is_file_draining_fields(1, 0, 1, 0, false));

        // Guardrail 4: Unflushed cache > 4 MiB keeps file Normal Active to protect HDD locality.
        assert!(!is_file_draining_fields(
            2,
            0,
            0,
            DRAINING_MAX_CACHED_BYTES + 1,
            false
        ));

        // Already queued FlushBarrier (`awaiting_finalize_op = true`) is always Draining.
        assert!(is_file_draining_fields(0, 0, 0, 0, true));
    }

    #[test]
    fn admission_policy_respects_hdd_draining_cap_disk_bp_open_handles_and_ssd_ceiling() {
        // Normal HDD fill: < 6 files always admitted even under disk backpressure.
        let snap_5 = FileAdmissionSnapshot {
            normal_active: 5,
            draining: 0,
            total_files: 5,
        };
        assert!(can_admit_next_file(snap_5, HDD_POLICY, false));
        assert!(can_admit_next_file(snap_5, HDD_POLICY, true));

        // 6 normal active, 0 draining -> blocked.
        let snap_6_normal = FileAdmissionSnapshot {
            normal_active: 6,
            draining: 0,
            total_files: 6,
        };
        assert!(!can_admit_next_file(snap_6_normal, HDD_POLICY, false));

        // 5 normal active + 1 draining = 6 total -> extra admission allowed iff !disk_backpressured.
        let snap_5n_1d = FileAdmissionSnapshot {
            normal_active: 5,
            draining: 1,
            total_files: 6,
        };
        assert!(can_admit_next_file(snap_5n_1d, HDD_POLICY, false));
        assert!(!can_admit_next_file(snap_5n_1d, HDD_POLICY, true));

        // Retry demotion: 7 normal active + 0 draining = 7 total -> no further admission.
        let snap_demoted = FileAdmissionSnapshot {
            normal_active: 7,
            draining: 0,
            total_files: 7,
        };
        assert!(!can_admit_next_file(snap_demoted, HDD_POLICY, false));

        // Hard HDD total ceiling (6 + 10 = 16): 5 normal + 11 draining = 16 total -> blocked.
        let snap_16 = FileAdmissionSnapshot {
            normal_active: 5,
            draining: 11,
            total_files: 16,
        };
        assert!(!can_admit_next_file(snap_16, HDD_POLICY, false));

        // Lower `open_handles_cap` clamps max_total_files strictly.
        let tight_handles = FileAdmissionPolicy {
            max_active_files: 6,
            max_draining_files: 10,
            open_handles_cap: 8,
        };
        assert_eq!(tight_handles.max_total_files(), 8);
        let snap_8 = FileAdmissionSnapshot {
            normal_active: 4,
            draining: 4,
            total_files: 8,
        };
        assert!(!can_admit_next_file(snap_8, tight_handles, false));

        // SSD (`max_draining_files = 0`) never exceeds 32.
        let snap_ssd_full = FileAdmissionSnapshot {
            normal_active: 20,
            draining: 12,
            total_files: 32,
        };
        assert!(!can_admit_next_file(snap_ssd_full, SSD_POLICY, false));
    }

    #[test]
    fn admission_blocked_and_starvation_phase_split_accurately() {
        let snap_full = FileAdmissionSnapshot {
            normal_active: 6,
            draining: 0,
            total_files: 6,
        };

        // True file admission HoL: pending files exist, no PAR2 barrier, ready_to_send empty,
        // budget open, disk healthy, cannot admit another file.
        assert!(is_file_admission_blocked(
            true, false, true, true, false, snap_full, HDD_POLICY, true
        ));

        // PAR2-first serialization must NOT be charged as file_admission_blocked_ms.
        assert!(!is_file_admission_blocked(
            true, true, true, true, false, snap_full, HDD_POLICY, true
        ));

        // Budget saturation must NOT be charged as file_admission_blocked_ms.
        assert!(!is_file_admission_blocked(
            true, false, true, false, false, snap_full, HDD_POLICY, true
        ));

        // When 6 normal active files hold the HDD cap (no draining files), moderate disk queue
        // occupancy (`disk_backpressured = true` while `has_dispatch_budget_headroom = true`)
        // is NOT what blocked admission — the 6-file cap itself is still blocking!
        assert!(!is_extra_admission_suppressed_by_disk_bp(
            snap_full, HDD_POLICY, true
        ));
        assert!(is_file_admission_blocked(
            true, false, true, true, true, snap_full, HDD_POLICY, true
        ));

        // By contrast, when a draining file WOULD have unlocked an extra HDD slot,
        // `disk_backpressured = true` actively suppresses extra admission and must NOT be
        // misattributed to file_admission_blocked_ms.
        let snap_draining_suppressed = FileAdmissionSnapshot {
            normal_active: 5,
            draining: 1,
            total_files: 6,
        };
        assert!(is_extra_admission_suppressed_by_disk_bp(
            snap_draining_suppressed,
            HDD_POLICY,
            true
        ));
        assert!(!is_file_admission_blocked(
            true,
            false,
            true,
            true,
            true,
            snap_draining_suppressed,
            HDD_POLICY,
            true
        ));

        // On SSD (`max_draining_files = 0`), `disk_backpressured` never gates extra admission.
        let snap_ssd_full = FileAdmissionSnapshot {
            normal_active: 20,
            draining: 12,
            total_files: 32,
        };
        assert!(!is_extra_admission_suppressed_by_disk_bp(
            snap_ssd_full,
            SSD_POLICY,
            true
        ));
        assert!(is_file_admission_blocked(
            true,
            false,
            true,
            true,
            true,
            snap_ssd_full,
            SSD_POLICY,
            true
        ));

        // Starvation phase classification.
        assert_eq!(
            classify_starvation_phase(false, true, true, false, true, false),
            StarvationPhase::Runnable
        );
        assert_eq!(
            classify_starvation_phase(false, true, false, true, false, false),
            StarvationPhase::BudgetBlocked
        );
        assert_eq!(
            classify_starvation_phase(false, true, true, false, true, true),
            StarvationPhase::BudgetBlocked
        );
        assert_eq!(
            classify_starvation_phase(false, false, true, false, true, false),
            StarvationPhase::TailDrain
        );
        assert_eq!(
            classify_starvation_phase(true, true, false, false, true, false),
            StarvationPhase::TailDrain
        );
    }
}

#[test]
fn slow_writer_only_narrows_large_rotational_backlogs() {
    for (draining, active, vols, mib, expected) in [
        (10, 6, 1, 512, 6),
        (10, 6, 4, 16, 6),
        (10, 6, 2, 300, 4),
        (0, 32, 4, 900, 32),
        (10, 2, 4, 900, 2),
    ] {
        let mut p = FileAdmissionPolicy {
            max_active_files: active,
            max_draining_files: draining,
            open_handles_cap: active,
        };
        p.limit_for_unpack((vols, mib * 1024 * 1024));
        assert_eq!(p.max_active_files, expected);
        assert!(p.max_total_files() <= active);
    }
}
