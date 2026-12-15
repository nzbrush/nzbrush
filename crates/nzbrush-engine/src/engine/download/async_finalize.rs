use super::super::checkpoint::{ActiveFileState, DeferredTentativeFile, DownloadPhaseOutcome};
use super::super::*;
use super::{
    DirectUnpackSession, DiskWriteCoordinator, DownloadDbWriter, DownloadPipelineTelemetry,
    TelemetryEvent,
};
use nzbrush_core::storage::{DiskFinalizeResult, StagedFinalizePlan};

pub(super) struct PendingFinalizingFile {
    pub(super) af: ActiveFileState,
    pub(super) plan: StagedFinalizePlan,
    pub(super) pre_check_file_len: Option<u64>,
    pub(super) has_dedup_sibling: bool,
    pub(super) is_ignorable_aux: bool,
}

impl NzbEngine {
    /// Attempt to start non-blocking background `FinalizeFile` on `DiskWriter` for a normal
    /// verified data file; falls back transparently to `complete_barriered_active_file` for PAR2
    /// files, incomplete/missing-segment files, or files requiring PAR2 truncation/deferral.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn complete_or_enqueue_barriered_file(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        mut af: ActiveFileState,
        flushed_len: Option<u64>,
        has_more_pending_files: bool,
        par2_pending_files: &mut usize,
        active_files: &mut HashMap<usize, ActiveFileState>,
        pending_finalizations: &mut HashMap<u64, PendingFinalizingFile>,
        persisted_clean_files: &mut HashMap<usize, CleanRestartFileRecord>,
        persisted_clean_crc_flags: &mut HashMap<usize, (bool, bool)>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: &mut StreamingPar2Verifier,
        du_session: &mut DirectUnpackSession,
        disk_coord: &mut DiskWriteCoordinator,
        db_writer: &mut DownloadDbWriter,
        telemetry: &mut DownloadPipelineTelemetry,
        missing_data_segments: &mut usize,
        has_confirmed_recovery: &mut bool,
        uninspected_recovery_candidates: &mut HashSet<usize>,
        dedup_sibling_indices: &HashSet<usize>,
        ignorable_aux_indices: &HashSet<usize>,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let verified_non_par2 = NzbEngine::verified_non_par2_in_memory(&af);
        if af.deferred_segments == 0 && af.assembler.cached_bytes() == 0 && verified_non_par2 {
            let prep_started = Instant::now();
            let pre_check_file_len = flushed_len.or_else(|| {
                af.fpath
                    .metadata()
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
            });
            if pre_check_file_len.is_some() {
                let af_idx = af.file.file_index;
                let is_ignorable_aux = ignorable_aux_indices.contains(&af_idx);
                let has_more_files = has_more_pending_files
                    || !active_files.is_empty()
                    || !pending_finalizations.is_empty();

                let late_par2_spec = if af.assembler.authoritative_size().is_none() {
                    let exact_short = (af.total_segments == 1 && af.verified_segment_count == 1)
                        .then(|| af.assembler.contiguous_verified_prefix());
                    NzbEngine::resolve_par2_spec_with_gen_cache(
                        streaming_par2,
                        &af.file.filename,
                        &mut af.assembler,
                        af.file.declared_bytes,
                        af.total_segments,
                        exact_short,
                        None,
                        &mut af.cached_prefix_16k_md5,
                        &mut af.last_bind_attempt_key,
                        &mut af.detected_par2_payload,
                    )
                } else {
                    None
                };

                let would_defer = !is_ignorable_aux
                    && af.assembler.authoritative_size().is_none()
                    && (af.assembler.has_tentative_size_conflict()
                        || af.assembler.overlap_conflict().is_some())
                    && has_more_files;

                if late_par2_spec.is_none() && !would_defer && !af.detected_par2_payload {
                    if let Ok(plan) = af.assembler.prepare_staged_finalize() {
                        uninspected_recovery_candidates.remove(&af_idx);
                        let op_id = disk_coord.enqueue_finalize_file(
                            af_idx,
                            af.file.filename.clone(),
                            af.fpath.clone(),
                            plan.total_size,
                            plan.prealloc_target,
                            plan.need_disk_crc32,
                        )?;
                        pending_finalizations.insert(
                            op_id,
                            PendingFinalizingFile {
                                af,
                                plan,
                                pre_check_file_len,
                                has_dedup_sibling: dedup_sibling_indices.contains(&af_idx),
                                is_ignorable_aux,
                            },
                        );
                        telemetry.record(TelemetryEvent::FileFinalize(prep_started.elapsed()));
                        return Ok(None);
                    }
                }
            }
        }

        // If this file might be a PAR2 file (which can register new PAR2 sets and trigger
        // reconciliation), drain any in-flight fast finalizations first so state is settled.
        if (!verified_non_par2 || af.detected_par2_payload) && !pending_finalizations.is_empty() {
            if let Some(fail_out) = NzbEngine::drain_pending_finalizations(
                job,
                cfg,
                active_files,
                pending_finalizations,
                persisted_clean_files,
                persisted_clean_crc_flags,
                deferred_tentative,
                streaming_par2,
                du_session,
                disk_coord,
                db_writer,
                telemetry,
                missing_data_segments,
                &self.limiter.metrics,
                has_confirmed_recovery,
                uninspected_recovery_candidates,
                segments_missing,
                file_missing_segs,
                file_total_segs,
            )
            .await?
            {
                return Ok(Some(fail_out));
            }
        }

        let extra_unflushed_ram: u64 = pending_finalizations
            .values()
            .map(|pf| pf.af.accepted_unflushed_bytes)
            .sum();
        self.complete_barriered_active_file(
            job,
            cfg,
            af,
            flushed_len,
            has_more_pending_files || !pending_finalizations.is_empty(),
            extra_unflushed_ram,
            par2_pending_files,
            active_files,
            persisted_clean_files,
            persisted_clean_crc_flags,
            deferred_tentative,
            streaming_par2,
            du_session,
            disk_coord,
            db_writer,
            telemetry,
            missing_data_segments,
            has_confirmed_recovery,
            uninspected_recovery_candidates,
            dedup_sibling_indices,
            ignorable_aux_indices,
            segments_missing,
            file_missing_segs,
            file_total_segs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn complete_pending_async_finalization(
        job: &mut JobRecord,
        cfg: &Config,
        mut pending: PendingFinalizingFile,
        disk_outcome: Result<DiskFinalizeResult>,
        active_files: &mut HashMap<usize, ActiveFileState>,
        persisted_clean_files: &mut HashMap<usize, CleanRestartFileRecord>,
        persisted_clean_crc_flags: &mut HashMap<usize, (bool, bool)>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: &mut StreamingPar2Verifier,
        du_session: &mut DirectUnpackSession,
        disk_coord: &mut DiskWriteCoordinator,
        db_writer: &mut DownloadDbWriter,
        telemetry: &mut DownloadPipelineTelemetry,
        missing_data_segments: &mut usize,
        metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
        has_confirmed_recovery: &mut bool,
        uninspected_recovery_candidates: &HashSet<usize>,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let finish_started = Instant::now();
        let mut disk_elapsed = Duration::ZERO;
        let staged_fin = match disk_outcome {
            Ok(disk_res) => {
                disk_elapsed = disk_res.elapsed;
                if disk_res.did_write_op {
                    telemetry.record(TelemetryEvent::DiskWriteOp(disk_res.elapsed));
                }
                pending
                    .af
                    .assembler
                    .complete_staged_finalize(pending.plan, disk_res.disk_crc32)
            }
            Err(e) => Err(e),
        };

        let af_idx = pending.af.file.file_index;
        let af_name = pending.af.file.filename.clone();
        let af_is_par2 = pending.af.file.is_par2;
        let af_verified = pending.af.verified_segment_count;
        let af_size = pending
            .af
            .assembler
            .total_size()
            .or(pending.af.last_total_size);
        let af_crc = pending
            .af
            .assembler
            .declared_file_crc32()
            .or(pending.af.last_declared_crc32);
        let missing_before = *missing_data_segments;
        let par2_verify_enabled = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
        let effective_has_recovery = par2_verify_enabled
            && (*has_confirmed_recovery || !uninspected_recovery_candidates.is_empty());

        let fin_res = NzbEngine::finish_staged_active_file_finalize(
            job,
            cfg,
            pending.af,
            staged_fin,
            pending.pre_check_file_len,
            true,
            false,
            None,
            effective_has_recovery,
            active_files,
            persisted_clean_files,
            persisted_clean_crc_flags,
            deferred_tentative,
            streaming_par2,
            du_session,
            disk_coord,
            db_writer,
            telemetry,
            missing_data_segments,
            metrics,
            has_confirmed_recovery,
            pending.has_dedup_sibling,
            pending.is_ignorable_aux,
        )
        .await;
        telemetry.record(TelemetryEvent::FileFinalize(
            disk_elapsed.saturating_add(finish_started.elapsed()),
        ));
        let fin_res = fin_res?;
        NzbEngine::record_completed_file_accounting(
            &job.nzo_id,
            af_idx,
            &af_name,
            af_is_par2,
            af_size,
            af_crc,
            af_verified,
            missing_before,
            *missing_data_segments,
            segments_missing,
            file_missing_segs,
            file_total_segs,
        );
        Ok(fin_res)
    }

    /// Drain all in-flight non-blocking file finalizations before PAR2 registration reconciliation
    /// or phase teardown so no finalizing file is ever orphaned.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn drain_pending_finalizations(
        job: &mut JobRecord,
        cfg: &Config,
        active_files: &mut HashMap<usize, ActiveFileState>,
        pending_finalizations: &mut HashMap<u64, PendingFinalizingFile>,
        persisted_clean_files: &mut HashMap<usize, CleanRestartFileRecord>,
        persisted_clean_crc_flags: &mut HashMap<usize, (bool, bool)>,
        deferred_tentative: &mut Vec<DeferredTentativeFile>,
        streaming_par2: &mut StreamingPar2Verifier,
        du_session: &mut DirectUnpackSession,
        disk_coord: &mut DiskWriteCoordinator,
        db_writer: &mut DownloadDbWriter,
        telemetry: &mut DownloadPipelineTelemetry,
        missing_data_segments: &mut usize,
        metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
        has_confirmed_recovery: &mut bool,
        uninspected_recovery_candidates: &HashSet<usize>,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        loop {
            let ready_batch = disk_coord.take_completed_finalizations();
            for (op_id, _fidx, disk_outcome) in ready_batch {
                if let Some(pending) = pending_finalizations.remove(&op_id) {
                    if let Some(fail_out) = NzbEngine::complete_pending_async_finalization(
                        job,
                        cfg,
                        pending,
                        disk_outcome,
                        active_files,
                        persisted_clean_files,
                        persisted_clean_crc_flags,
                        deferred_tentative,
                        streaming_par2,
                        du_session,
                        disk_coord,
                        db_writer,
                        telemetry,
                        missing_data_segments,
                        metrics,
                        has_confirmed_recovery,
                        uninspected_recovery_candidates,
                        segments_missing,
                        file_missing_segs,
                        file_total_segs,
                    )
                    .await?
                    {
                        return Ok(Some(fail_out));
                    }
                }
            }
            if pending_finalizations.is_empty() {
                break;
            }
            if !disk_coord
                .wait_next_finalization(active_files, telemetry)
                .await?
            {
                break;
            }
        }
        Ok(None)
    }
}
