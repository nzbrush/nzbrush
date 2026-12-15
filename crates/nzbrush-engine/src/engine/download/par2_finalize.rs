use super::super::checkpoint::{
    file_has_par2_recovery_slices_with_scan, ActiveFileState, DeferredTentativeFile,
    DownloadPhaseOutcome,
};
use super::super::*;
use super::{
    check_rar_volume, DirectUnpackSession, DirectUnpackVolume, DiskFileOp, DiskFileOpResult,
    DiskWriteCoordinator, DownloadDbWriter, DownloadPipelineTelemetry, OwnedDownloadDbFlush,
    OwnedFileDbFlush, TelemetryEvent,
};
use nzbrush_core::storage::{FileAssembler, FileFinalizeReport};

impl NzbEngine {
    pub(super) fn is_par2_file_on_disk(
        declared_is_par2: bool,
        path: &Path,
        has_verified_prefix: bool,
    ) -> bool {
        declared_is_par2
            || if has_verified_prefix {
                crate::postproc::is_primary_par2_file_path(path)
            } else {
                crate::postproc::is_par2_file_path(path)
            }
    }

    pub(super) fn assembler_has_flushed_verified_prefix(assembler: &FileAssembler) -> bool {
        assembler.contiguous_verified_prefix() >= 8
            && assembler
                .resume_checkpoint()
                .and_then(|cp| cp.ranges.first().copied())
                .is_some_and(|(start, len)| start == 0 && len >= 8)
    }

    /// Pure in-memory check proving a file is NOT a PAR2 file without opening disk:
    /// neither declared nor payload-detected as PAR2, no `.par2` extension, byte range `[0..>=8)`
    /// verified and flushed to disk, and cached leading 8 bytes in RAM do not match `PAR2\0PKT`.
    pub(super) fn verified_non_par2_in_memory(af: &ActiveFileState) -> bool {
        !af.file.is_par2
            && !af.detected_par2_payload
            && !af.file.filename.to_ascii_lowercase().ends_with(".par2")
            && NzbEngine::assembler_has_flushed_verified_prefix(&af.assembler)
            && af
                .assembler
                .cached_verified_prefix(8)
                .is_some_and(|hdr| hdr.len() >= 8 && &hdr[..8] != b"PAR2\0PKT")
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_completed_file_accounting(
        nzo_id: &str,
        af_idx: usize,
        af_name: &str,
        af_is_par2: bool,
        af_size: Option<u64>,
        af_crc: Option<u32>,
        af_verified: usize,
        missing_before: usize,
        missing_after: usize,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
    ) {
        let missing_delta = missing_after.saturating_sub(missing_before) as u64;
        if missing_delta > 0 {
            *segments_missing = segments_missing.saturating_add(missing_delta);
            NzbEngine::record_file_missing(
                file_missing_segs,
                file_total_segs,
                af_idx,
                af_name,
                missing_delta,
            );
        }
        NzbEngine::log_file_completed(
            nzo_id,
            af_idx,
            af_name,
            af_is_par2,
            af_size,
            af_crc,
            af_verified,
            file_missing_segs
                .get(&af_idx)
                .map(|(_, m, _)| *m)
                .unwrap_or(0),
        );
    }

    pub(super) fn assembler_rar_volume_hint(
        assembler: &FileAssembler,
        fpath: &Path,
    ) -> Option<bool> {
        assembler
            .cached_verified_prefix(8)
            .map(|hdr| check_rar_volume(fpath, Some(hdr)))
    }

    async fn truncate_active_file(
        disk_coord: &mut super::disk_write_coord::DiskWriteCoordinator,
        af: &mut ActiveFileState,
        active_files: Option<&mut HashMap<usize, ActiveFileState>>,
        telemetry: &mut DownloadPipelineTelemetry,
        authoritative_len: u64,
    ) -> Result<()> {
        let fidx = af.file.file_index;
        let fpath = af.fpath.clone();
        let prealloc_target = NzbEngine::effective_truncate_prealloc(&af.assembler);
        disk_coord
            .run_file_op(
                DiskFileOp::Truncate {
                    file_index: fidx,
                    path: fpath,
                    authoritative_len,
                    prealloc_target,
                },
                Some(af),
                active_files,
                telemetry,
            )
            .await?;
        Ok(())
    }

    fn effective_truncate_prealloc(assembler: &FileAssembler) -> Option<u64> {
        if assembler.direct_write() || assembler.contiguous_verified_prefix() > 0 {
            assembler.preallocation_target()
        } else {
            None
        }
    }

    /// Compute `(consistent_declared_size, non_conflicting_max_end)` for safe PAR2 prefix-alias
    /// binding of an in-progress [`FileAssembler`].
    ///
    /// Returns `(None, None)` when yEnc segment headers already exhibit a tentative size conflict
    /// or segment overlap conflict so genuine obfuscated PAR2-covered files with bogus/conflicting
    /// `=ybegin size` values still bind by `hash_16k` and apply the authoritative PAR2 length.
    /// Otherwise, returns a trustworthy `consistent_declared_size` when the assembler's observed
    /// `=ybegin size` agrees with both verified ranges and the NZB declared wire size (when known).
    fn alias_size_hint_for_assembler(
        assembler: &FileAssembler,
        nzb_declared_bytes: u64,
        total_segments: u64,
        single_part_exact_len: Option<u64>,
    ) -> (Option<u64>, Option<u64>) {
        if assembler.has_tentative_size_conflict() || assembler.overlap_conflict().is_some() {
            return (None, None);
        }

        let observed_max_end = assembler.max_verified_end();
        let non_conflicting_max_end = (observed_max_end > 0).then_some(observed_max_end);

        if total_segments <= 1 {
            if let Some(exact_len) = single_part_exact_len {
                if exact_len > 0 {
                    return (Some(exact_len), non_conflicting_max_end.or(Some(exact_len)));
                }
            }
        }

        let Some(ys) = assembler.total_size() else {
            return (None, non_conflicting_max_end);
        };
        if ys == 0 || observed_max_end > ys {
            return (None, non_conflicting_max_end);
        }

        if nzb_declared_bytes > 0 {
            let segs = total_segments.max(1);
            // Worst-case yEnc wire expansion is ~2.03x (all bytes escaped + CRLF/128) plus
            // per-segment yEnc/NNTP framing overhead. Conversely, yEnc never compresses, so a
            // complete NZB wire size cannot sit far below `ys` (allow small per-segment slack for
            // synthetic or rounded NZB `bytes` attributes).
            let max_plausible_wire = ys
                .saturating_mul(2)
                .saturating_add(ys / 8)
                .saturating_add(segs.saturating_mul(4096));
            let min_plausible_wire = ys.saturating_sub(segs.saturating_mul(2048));
            if nzb_declared_bytes > max_plausible_wire || nzb_declared_bytes < min_plausible_wire {
                return (None, non_conflicting_max_end);
            }
        }

        (Some(ys), non_conflicting_max_end)
    }

    pub(super) fn resolve_par2_spec_for_assembler(
        streaming_par2: &mut StreamingPar2Verifier,
        filename: &str,
        assembler: &mut FileAssembler,
        nzb_declared_bytes: u64,
        total_segments: u64,
        exact_len_if_short: Option<u64>,
    ) -> Option<Arc<Par2FileSpec>> {
        let mut cached_md5 = None;
        let mut last_key = None;
        let mut detected_par2 = false;
        NzbEngine::resolve_par2_spec_with_gen_cache(
            streaming_par2,
            filename,
            assembler,
            nzb_declared_bytes,
            total_segments,
            exact_len_if_short,
            None,
            &mut cached_md5,
            &mut last_key,
            &mut detected_par2,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn resolve_par2_spec_with_gen_cache(
        streaming_par2: &mut StreamingPar2Verifier,
        filename: &str,
        assembler: &mut FileAssembler,
        nzb_declared_bytes: u64,
        total_segments: u64,
        exact_len_if_short: Option<u64>,
        single_part_exact_len: Option<u64>,
        cached_prefix_16k_md5: &mut Option<[u8; 16]>,
        last_bind_attempt_key: &mut Option<(u64, Option<u64>)>,
        detected_par2_payload: &mut bool,
    ) -> Option<Arc<Par2FileSpec>> {
        if *detected_par2_payload {
            return None;
        }
        if let Some(spec) = streaming_par2.file_spec(filename) {
            return Some(spec);
        }
        if !streaming_par2.has_registered_specs() {
            return None;
        }
        let cur_gen = streaming_par2.registration_generation();
        let (consistent_declared_size, non_conflicting_max_end) =
            NzbEngine::alias_size_hint_for_assembler(
                assembler,
                nzb_declared_bytes,
                total_segments,
                single_part_exact_len,
            );
        let attempt_key = (cur_gen, consistent_declared_size);
        if let Some(digest) = *cached_prefix_16k_md5 {
            if *last_bind_attempt_key == Some(attempt_key) {
                return None;
            }
            *last_bind_attempt_key = Some(attempt_key);
            return streaming_par2.try_bind_by_digest_16k_with_size_hint(
                filename,
                digest,
                consistent_declared_size,
                non_conflicting_max_end,
            );
        }

        let contig = assembler.contiguous_verified_prefix();
        let can_hash_16k = contig >= 16384;
        let can_hash_short = exact_len_if_short.is_some_and(|len| len < 16384 && contig >= len);
        if !can_hash_16k && !can_hash_short {
            return None;
        }
        if !can_hash_16k && *last_bind_attempt_key == Some(attempt_key) {
            return None;
        }

        let Ok(Some(prefix)) = assembler.read_verified_prefix(16384) else {
            return None;
        };
        if prefix.len() >= 8 && &prefix[..8] == b"PAR2\0PKT" {
            *detected_par2_payload = true;
            return None;
        }
        if let Some(digest) = StreamingPar2Verifier::compute_prefix_16k_md5(&prefix) {
            *cached_prefix_16k_md5 = Some(digest);
            *last_bind_attempt_key = Some(attempt_key);
            return streaming_par2.try_bind_by_digest_16k_with_size_hint(
                filename,
                digest,
                consistent_declared_size,
                non_conflicting_max_end,
            );
        }
        *last_bind_attempt_key = Some(attempt_key);
        streaming_par2.try_bind_by_prefix_with_size_hint(
            filename,
            &prefix,
            exact_len_if_short,
            consistent_declared_size,
            non_conflicting_max_end,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn backfill_par2_for_assembler_async(
        nzo_id: &str,
        assembler: &FileAssembler,
        fpath: &Path,
        spec: &Arc<Par2FileSpec>,
        filename: &str,
        streaming_par2: &mut StreamingPar2Verifier,
        full_md5_verify: bool,
        metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
    ) -> Result<()> {
        let disk_reads =
            assembler.prepare_backfill_par2(spec, filename, streaming_par2, full_md5_verify);
        if disk_reads.is_empty() {
            return Ok(());
        }
        let path_owned = fpath.to_path_buf();
        let spec_owned = Arc::clone(spec);
        let metrics_owned = Arc::clone(metrics);
        let span = tracing::error_span!("checkpoint", nzo_id = %nzo_id);
        type Par2BackfillScan = (Vec<(usize, bool)>, Vec<Par2SliceCrcFragment>);
        let (hits, frags) = tokio::task::spawn_blocking(move || -> Result<Par2BackfillScan> {
            let _enter = span.enter();
            use std::io::{Read, Seek, SeekFrom};
            let mut out_hits = Vec::new();
            let mut out_frags = Vec::new();
            let Ok(mut f) = std::fs::File::open(&path_owned) else {
                return Ok((out_hits, out_frags));
            };
            let mut scratch = Vec::new();
            for (start, len, pre_crc) in disk_reads {
                if scratch.len() < len {
                    scratch.resize(len, 0);
                }
                if f.seek(SeekFrom::Start(start)).is_err()
                    || f.read_exact(&mut scratch[..len]).is_err()
                {
                    continue;
                }
                metrics_owned.record_read(len as u64);
                if full_md5_verify {
                    out_hits.extend(verify_par2_range_fast(
                        &spec_owned,
                        start,
                        &scratch[..len],
                        spec_owned.length,
                        pre_crc,
                        true,
                    ));
                } else {
                    out_frags.extend(compute_par2_range_crc_fragments(
                        &spec_owned,
                        start,
                        &scratch[..len],
                        spec_owned.length,
                        pre_crc,
                    ));
                }
            }
            Ok((out_hits, out_frags))
        })
        .await
        .map_err(|je| NzbError::Storage(format!("PAR2 backfill worker panicked: {je}")))??;

        if !hits.is_empty() {
            streaming_par2.record_verified_slices(filename, &hits);
        }
        if !frags.is_empty() {
            streaming_par2.record_slice_crc_fragments(filename, &frags);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn apply_par2_spec_to_active_file(
        job: &mut JobRecord,
        cfg: &Config,
        af: &mut ActiveFileState,
        spec: &Arc<Par2FileSpec>,
        other_unflushed_ram_bytes: u64,
        streaming_par2: &mut StreamingPar2Verifier,
        disk_coord: &mut DiskWriteCoordinator,
        db_writer: &mut DownloadDbWriter,
        telemetry: &mut DownloadPipelineTelemetry,
        missing_data_segments: &mut usize,
        metrics: &Arc<nzbrush_core::storage::StorageMetrics>,
    ) -> Result<()> {
        let already_auth = af.assembler.authoritative_size() == Some(spec.length);
        let rep = af.assembler.apply_authoritative_size_in_memory(spec.length);
        af.accepted_unflushed_bytes = af
            .accepted_unflushed_bytes
            .saturating_sub(rep.evicted_unflushed_bytes);

        // Barrier prior in-flight batches for this file and truncate any post-EOF bytes on
        // `DiskWriter` before updating SQLite or running off-thread PAR2 disk backfill reads.
        Self::truncate_active_file(disk_coord, af, None, telemetry, spec.length).await?;

        let mut file_flush = DownloadDbWriter::harvest_single_file(af, false);
        let mut job_progress = None;

        if !rep.evicted_segments.is_empty() {
            af.verified_segment_count = af
                .verified_segment_count
                .saturating_sub(rep.evicted_segments.len());
            // Roll back valid file assembly progress only; do NOT refund `quota_bytes_used` because
            // evicted out-of-bounds articles genuinely consumed network bandwidth.
            job.bytes_downloaded = job.bytes_downloaded.saturating_sub(rep.evicted_bytes);
            *missing_data_segments += rep.evicted_segments.len();

            // Mid-download evicted segments already passed yEnc CRC32 with an out-of-bounds `=ypart`,
            // so they are marked `Failed` here (whereas crash/restart disk reconciliation resets
            // truncated/invalid disk segments to `Pending` so incomplete disk flushes are re-fetched).
            for &seg_num in &rep.evicted_segments {
                file_flush
                    .segment_states
                    .push((seg_num, SegmentState::Failed, 1));
                job.warnings.push(format!(
                    "Segment {seg_num} of '{}' exceeded authoritative PAR2 file size ({}) and was invalidated",
                    af.file.filename, spec.length
                ));
            }
            let total_unflushed =
                other_unflushed_ram_bytes.saturating_add(af.accepted_unflushed_bytes);
            let durable = job.bytes_downloaded.saturating_sub(total_unflushed);
            let mut snap = job.clone();
            snap.bytes_downloaded = if job.bytes_total > 0 {
                durable.min(job.bytes_total)
            } else {
                durable
            };
            job_progress = Some(snap);
            streaming_par2.clear_file_state(&af.file.filename);
        }

        let effective_crc = af.assembler.declared_file_crc32();
        if af.last_total_size != Some(spec.length) || af.last_declared_crc32 != effective_crc {
            af.last_total_size = Some(spec.length);
            af.last_declared_crc32 = effective_crc;
            file_flush.update_meta = true;
            file_flush.actual_total_size = af.last_total_size;
            file_flush.declared_crc32 = af.last_declared_crc32;
            file_flush.completed = false;
            file_flush.has_unverified_part_crc |= af.last_has_unverified_part_crc;
            file_flush.declared_file_crc_conflicted |= af.last_declared_file_crc_conflicted;
            af.file_meta_dirty = false;
        }

        db_writer
            .enqueue_flush(
                OwnedDownloadDbFlush {
                    nzo_id: job.nzo_id.clone(),
                    files: if file_flush.is_empty() {
                        Vec::new()
                    } else {
                        vec![file_flush]
                    },
                    job_progress,
                    server_stats: Vec::new(),
                },
                telemetry,
            )
            .await?;

        if cfg.par2_streaming_verify && (!already_auth || !rep.evicted_segments.is_empty()) {
            NzbEngine::backfill_par2_for_assembler_async(
                &job.nzo_id,
                &af.assembler,
                &af.fpath,
                spec,
                &af.file.filename,
                streaming_par2,
                cfg.par2_full_md5_verify,
                metrics,
            )
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reconcile_newly_registered_par2(
        job: &mut JobRecord,
        cfg: &Config,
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
        has_par2_recovery: bool,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let mut total_unflushed: u64 = active_files
            .values()
            .map(|af| af.accepted_unflushed_bytes)
            .sum();
        for af in active_files.values_mut() {
            if af.file.is_par2 || af.detected_par2_payload || af.awaiting_finalize_op.is_some() {
                continue;
            }
            let exact_short = (af.total_segments == 1
                && af.verified_segment_count == 1
                && af.remaining_segments == 0)
                .then(|| af.assembler.contiguous_verified_prefix());
            if let Some(spec) = NzbEngine::resolve_par2_spec_with_gen_cache(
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
            ) {
                if af.assembler.authoritative_size() != Some(spec.length) {
                    let prev_af_unflushed = af.accepted_unflushed_bytes;
                    let other_unflushed = total_unflushed.saturating_sub(prev_af_unflushed);
                    NzbEngine::apply_par2_spec_to_active_file(
                        job,
                        cfg,
                        af,
                        &spec,
                        other_unflushed,
                        streaming_par2,
                        disk_coord,
                        db_writer,
                        telemetry,
                        missing_data_segments,
                        metrics,
                    )
                    .await?;
                    total_unflushed = other_unflushed.saturating_add(af.accepted_unflushed_bytes);
                }
            }
        }
        let _ = disk_coord
            .run_file_op(
                DiskFileOp::DrainDeferred,
                None,
                Some(active_files),
                telemetry,
            )
            .await;

        let mut drained = std::mem::take(deferred_tentative).into_iter();
        let mut still_deferred = Vec::new();
        while let Some(mut df) = drained.next() {
            let exact_short = (df.total_segments == 1 && df.verified_segment_count == 1)
                .then(|| df.assembler.contiguous_verified_prefix());
            let mut detected_par2 = false;
            let Some(spec) = NzbEngine::resolve_par2_spec_with_gen_cache(
                streaming_par2,
                &df.file.filename,
                &mut df.assembler,
                df.file.declared_bytes,
                df.total_segments,
                exact_short,
                None,
                &mut df.cached_prefix_16k_md5,
                &mut df.last_bind_attempt_key,
                &mut detected_par2,
            ) else {
                still_deferred.push(df);
                continue;
            };

            let rep = df.assembler.apply_authoritative_size_in_memory(spec.length);
            disk_coord
                .run_file_op(
                    DiskFileOp::Truncate {
                        file_index: df.file.file_index,
                        path: df.fpath.clone(),
                        authoritative_len: spec.length,
                        prealloc_target: NzbEngine::effective_truncate_prealloc(&df.assembler),
                    },
                    None,
                    Some(active_files),
                    telemetry,
                )
                .await?;
            if !rep.evicted_segments.is_empty() {
                df.verified_segment_count = df
                    .verified_segment_count
                    .saturating_sub(rep.evicted_segments.len());
                job.bytes_downloaded = job.bytes_downloaded.saturating_sub(rep.evicted_bytes);
                *missing_data_segments += rep.evicted_segments.len();
                let bad_batch: Vec<(u32, SegmentState, u32)> = rep
                    .evicted_segments
                    .iter()
                    .map(|&seg_num| (seg_num, SegmentState::Failed, 1))
                    .collect();
                for seg_num in &rep.evicted_segments {
                    job.warnings.push(format!(
                        "Segment {seg_num} of '{}' exceeded authoritative PAR2 file size ({}) and was invalidated",
                        df.file.filename, spec.length
                    ));
                }
                let unflushed_now: u64 = active_files
                    .values()
                    .map(|af| af.accepted_unflushed_bytes)
                    .sum();
                let durable = job.bytes_downloaded.saturating_sub(unflushed_now);
                let mut snap = job.clone();
                snap.bytes_downloaded = if job.bytes_total > 0 {
                    durable.min(job.bytes_total)
                } else {
                    durable
                };
                db_writer
                    .enqueue_flush(
                        OwnedDownloadDbFlush {
                            nzo_id: job.nzo_id.clone(),
                            files: vec![OwnedFileDbFlush {
                                file_index: df.file.file_index,
                                segment_states: bad_batch,
                                ..Default::default()
                            }],
                            job_progress: Some(snap),
                            server_stats: Vec::new(),
                        },
                        telemetry,
                    )
                    .await?;
                streaming_par2.clear_file_state(&df.file.filename);
            }
            if cfg.par2_streaming_verify {
                NzbEngine::backfill_par2_for_assembler_async(
                    &job.nzo_id,
                    &df.assembler,
                    &df.fpath,
                    &spec,
                    &df.file.filename,
                    streaming_par2,
                    cfg.par2_full_md5_verify,
                    metrics,
                )
                .await?;
            }
            let staged_fin = match df.assembler.prepare_staged_finalize() {
                Ok(plan) => match disk_coord
                    .run_file_op(
                        DiskFileOp::Finalize {
                            file_index: df.file.file_index,
                            filename: df.file.filename.clone(),
                            path: df.fpath.clone(),
                            total_size: plan.total_size,
                            prealloc_target: plan.prealloc_target,
                            need_disk_crc32: plan.need_disk_crc32,
                        },
                        None,
                        Some(active_files),
                        telemetry,
                    )
                    .await
                {
                    Ok(DiskFileOpResult::Finalized(disk_res)) => {
                        if disk_res.did_write_op {
                            telemetry.record(TelemetryEvent::DiskWriteOp(disk_res.elapsed));
                        }
                        df.assembler
                            .complete_staged_finalize(plan, disk_res.disk_crc32)
                    }
                    Ok(_) => Err(NzbError::Storage(
                        "Unexpected disk writer outcome for FinalizeFile".into(),
                    )),
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };

            match staged_fin {
                Ok(_fin) => {
                    persisted_clean_files.remove(&df.file.file_index);
                    persisted_clean_crc_flags.remove(&df.file.file_index);
                    db_writer
                        .enqueue_file_completed(
                            df.file.file_index,
                            df.assembler.total_size(),
                            df.assembler.declared_file_crc32(),
                            df.assembler.has_unverified_part_crc(),
                            df.assembler.declared_file_crc_conflicted(),
                            telemetry,
                        )
                        .await?;
                    let known_len = df.assembler.total_size().or(df.last_total_size);
                    streaming_par2.record_file_disk_signature(&df.file.filename, &df.fpath);
                    let mut rar_hint =
                        NzbEngine::assembler_rar_volume_hint(&df.assembler, &df.fpath);
                    if rar_hint.is_none() && du_session.is_enabled() {
                        let p = df.fpath.clone();
                        rar_hint = tokio::task::spawn_blocking(move || check_rar_volume(&p, None))
                            .await
                            .ok();
                    }
                    du_session.record_volume(
                        df.order_idx,
                        &df.file.filename,
                        DirectUnpackVolume::Completed {
                            path: df.fpath,
                            known_bytes: known_len,
                            is_rar_hint: rar_hint,
                        },
                    );
                }
                Err(NzbError::DiskFull(msg)) => {
                    streaming_par2.clear_file_state(&df.file.filename);
                    df.assembler.close_open_file();
                    still_deferred.extend(drained);
                    *deferred_tentative = still_deferred;
                    return Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg)));
                }
                Err(e @ NzbError::Io(_)) | Err(e @ NzbError::Storage(_)) => {
                    let fname = df.file.filename.clone();
                    streaming_par2.clear_file_state(&fname);
                    df.assembler.close_open_file();
                    still_deferred.extend(drained);
                    *deferred_tentative = still_deferred;
                    return Ok(Some(DownloadPhaseOutcome::InterruptedForRecovery(format!(
                        "Storage I/O error writing '{fname}': {e}"
                    ))));
                }
                Err(_e) => {
                    df.assembler.close_open_file();
                    let par2_verify_enabled =
                        job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
                    let had_overlap = df.assembler.overlap_conflict().is_some();
                    let full_auth_verify = par2_verify_enabled
                        && df.assembler.has_complete_written_coverage(spec.length);
                    if df.overlap_reject_count > 0 && !full_auth_verify {
                        *missing_data_segments += df.overlap_reject_count;
                    }
                    db_writer
                        .enqueue_flush(
                            OwnedDownloadDbFlush {
                                nzo_id: job.nzo_id.clone(),
                                files: vec![OwnedFileDbFlush {
                                    file_index: df.file.file_index,
                                    update_meta: true,
                                    actual_total_size: Some(spec.length),
                                    declared_crc32: df.assembler.declared_file_crc32(),
                                    completed: false,
                                    has_unverified_part_crc: df.assembler.has_unverified_part_crc(),
                                    declared_file_crc_conflicted: df
                                        .assembler
                                        .declared_file_crc_conflicted(),
                                    ..Default::default()
                                }],
                                job_progress: None,
                                server_stats: Vec::new(),
                            },
                            telemetry,
                        )
                        .await?;
                    if df.fpath.exists() {
                        let _ = disk_coord
                            .run_file_op(
                                DiskFileOp::SetLenAndClose {
                                    file_index: df.file.file_index,
                                    path: df.fpath.clone(),
                                    target_len: spec.length,
                                    only_if_shorter: false,
                                },
                                None,
                                Some(active_files),
                                telemetry,
                            )
                            .await;
                        streaming_par2.record_file_disk_signature(&df.file.filename, &df.fpath);
                    }
                    du_session.record_volume(
                        df.order_idx,
                        &df.file.filename,
                        DirectUnpackVolume::Failed {
                            abort_reason: Some("Incomplete/corrupt volume requires PAR2 repair"),
                        },
                    );
                    if !(par2_verify_enabled && has_par2_recovery)
                        && !(had_overlap && full_auth_verify)
                    {
                        still_deferred.extend(drained);
                        *deferred_tentative = still_deferred;
                        return Ok(Some(DownloadPhaseOutcome::Failed(
                            super::ARTICLES_MISSING.to_string(),
                        )));
                    }
                }
            }
        }
        *deferred_tentative = still_deferred;
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn finalize_or_defer_active_file(
        job: &mut JobRecord,
        cfg: &Config,
        mut af: ActiveFileState,
        flushed_file_len: Option<Option<u64>>,
        extra_unflushed_ram_bytes: u64,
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
        uninspected_recovery_candidates: &mut HashSet<usize>,
        has_more_files: bool,
        has_dedup_sibling: bool,
        is_ignorable_aux: bool,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        // Ensure all buffered and in-flight bytes for `af` have physically completed on `DiskWriter`
        // BEFORE committing verified segment rows to SQLite so an I/O or disk-full error never
        // records unwritten segments as Verified or leaves zero-filled holes masked by PAR2.
        let pre_check_file_len = if let Some(known_opt) =
            flushed_file_len.filter(|_| af.assembler.cached_bytes() == 0)
        {
            known_opt.or_else(|| {
                af.fpath
                    .metadata()
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len())
            })
        } else {
            let flush_res = disk_coord
                .run_file_op(
                    DiskFileOp::FlushActive,
                    Some(&mut af),
                    Some(active_files),
                    telemetry,
                )
                .await;
            match flush_res {
                Ok(DiskFileOpResult::Flushed(opt_len)) => opt_len.or_else(|| {
                    af.fpath
                        .metadata()
                        .ok()
                        .filter(|m| m.is_file())
                        .map(|m| m.len())
                }),
                Ok(_) => None,
                Err(err @ (NzbError::DiskFull(_) | NzbError::Io(_) | NzbError::Storage(_))) => {
                    let fname = af.file.filename.clone();
                    let outcome = match err {
                        NzbError::DiskFull(msg) => DownloadPhaseOutcome::PausedByDiskFull(msg),
                        e => DownloadPhaseOutcome::InterruptedForRecovery(format!(
                            "Storage I/O error writing '{fname}': {e}"
                        )),
                    };
                    job.bytes_downloaded = job
                        .bytes_downloaded
                        .saturating_sub(af.accepted_unflushed_bytes);
                    af.accepted_unflushed_bytes = 0;
                    db_writer
                        .enqueue_single_file(&mut af, false, telemetry)
                        .await?;
                    streaming_par2.clear_file_state(&fname);
                    let fidx = af.file.file_index;
                    let _ = disk_coord
                        .run_file_op(
                            DiskFileOp::Close { file_index: fidx },
                            Some(&mut af),
                            Some(active_files),
                            telemetry,
                        )
                        .await;
                    af.assembler.close_open_file();
                    return Ok(Some(outcome));
                }
                Err(_) => None,
            }
        };
        let pre_flush_ok = pre_check_file_len.is_some() || af.verified_segment_count == 0;

        db_writer
            .enqueue_single_file(&mut af, false, telemetry)
            .await?;

        // Fast-skip redundant disk PAR2 probe whenever verified in-memory prefix `[0..>=8)`
        // already proved this file does not begin with `PAR2\0PKT` and is not declared `.par2`.
        let known_par2 = af.detected_par2_payload || af.file.is_par2;
        let (is_par2_on_disk, loaded_par2_sets, file_has_recovery_slices) = if pre_check_file_len
            .is_none()
        {
            (known_par2, None, false)
        } else if NzbEngine::verified_non_par2_in_memory(&af) {
            (false, None, false)
        } else {
            let p = af.fpath.clone();
            let has_verified_prefix =
                NzbEngine::assembler_has_flushed_verified_prefix(&af.assembler);
            let deep_scan = known_par2 || !has_verified_prefix;
            let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
            tokio::task::spawn_blocking(move || {
                let _enter = span.enter();
                if !known_par2 && !NzbEngine::is_par2_file_on_disk(false, &p, has_verified_prefix) {
                    return (false, None, false);
                }
                let sets = load_par2_metadata_files(std::slice::from_ref(&p)).ok();
                let has_recovery = sets
                    .as_ref()
                    .is_some_and(|s| s.values().any(|set| !set.recovery_slices.is_empty()))
                    || file_has_par2_recovery_slices_with_scan(&p, true, deep_scan);
                (true, sets, has_recovery)
            })
            .await
            .unwrap_or((known_par2, None, false))
        };
        let par2_verify_enabled = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
        if is_par2_on_disk && af.counted_missing_data_segs > 0 {
            *missing_data_segments =
                missing_data_segments.saturating_sub(af.counted_missing_data_segs);
            af.counted_missing_data_segs = 0;
        }
        if par2_verify_enabled && file_has_recovery_slices {
            *has_confirmed_recovery = true;
        }
        uninspected_recovery_candidates.remove(&af.file.file_index);
        let effective_has_recovery = par2_verify_enabled
            && (*has_confirmed_recovery || !uninspected_recovery_candidates.is_empty());

        if is_par2_on_disk
            && af.assembler.has_tentative_size_conflict()
            && af.assembler.overlap_conflict().is_none()
        {
            if let Some(contig) = af.assembler.contiguous_complete_len() {
                if loaded_par2_sets
                    .as_ref()
                    .is_some_and(|sets| !sets.is_empty())
                {
                    let _ = af.assembler.apply_authoritative_size_in_memory(contig);
                    Self::truncate_active_file(
                        disk_coord,
                        &mut af,
                        Some(active_files),
                        telemetry,
                        contig,
                    )
                    .await?;
                }
            }
        } else if !is_par2_on_disk && af.assembler.authoritative_size().is_none() {
            let exact_short = (af.total_segments == 1 && af.verified_segment_count == 1)
                .then(|| af.assembler.contiguous_verified_prefix());
            if let Some(spec) = NzbEngine::resolve_par2_spec_with_gen_cache(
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
            ) {
                let other_unflushed: u64 = active_files
                    .values()
                    .map(|a| a.accepted_unflushed_bytes)
                    .sum::<u64>()
                    .saturating_add(extra_unflushed_ram_bytes);
                NzbEngine::apply_par2_spec_to_active_file(
                    job,
                    cfg,
                    &mut af,
                    &spec,
                    other_unflushed,
                    streaming_par2,
                    disk_coord,
                    db_writer,
                    telemetry,
                    missing_data_segments,
                    metrics,
                )
                .await?;
                let _ = disk_coord
                    .run_file_op(
                        DiskFileOp::DrainDeferred,
                        None,
                        Some(active_files),
                        telemetry,
                    )
                    .await;
            }
        }

        if !is_par2_on_disk
            && !is_ignorable_aux
            && af.assembler.authoritative_size().is_none()
            && (af.assembler.has_tentative_size_conflict()
                || af.assembler.overlap_conflict().is_some())
            && has_more_files
        {
            let fidx = af.file.file_index;
            let _ = disk_coord
                .run_file_op(
                    DiskFileOp::Close { file_index: fidx },
                    Some(&mut af),
                    Some(active_files),
                    telemetry,
                )
                .await;
            af.assembler.close_open_file();
            deferred_tentative.push(DeferredTentativeFile {
                order_idx: af.order_idx,
                file: af.file,
                fpath: af.fpath,
                assembler: af.assembler,
                verified_segment_count: af.verified_segment_count,
                total_segments: af.total_segments,
                last_total_size: af.last_total_size,
                last_declared_crc32: af.last_declared_crc32,
                cached_prefix_16k_md5: af.cached_prefix_16k_md5,
                last_bind_attempt_key: af.last_bind_attempt_key,
                overlap_reject_count: af.overlap_reject_count,
            });
            return Ok(None);
        }

        let staged_fin = match af.assembler.prepare_staged_finalize() {
            Ok(plan) => {
                let fidx = af.file.file_index;
                let fname = af.file.filename.clone();
                let fpath = af.fpath.clone();
                match disk_coord
                    .run_file_op(
                        DiskFileOp::Finalize {
                            file_index: fidx,
                            filename: fname,
                            path: fpath,
                            total_size: plan.total_size,
                            prealloc_target: plan.prealloc_target,
                            need_disk_crc32: plan.need_disk_crc32,
                        },
                        Some(&mut af),
                        Some(active_files),
                        telemetry,
                    )
                    .await
                {
                    Ok(DiskFileOpResult::Finalized(disk_res)) => {
                        if disk_res.did_write_op {
                            telemetry.record(TelemetryEvent::DiskWriteOp(disk_res.elapsed));
                        }
                        af.assembler
                            .complete_staged_finalize(plan, disk_res.disk_crc32)
                    }
                    Ok(_) => Err(NzbError::Storage(
                        "Unexpected disk writer outcome for FinalizeFile".into(),
                    )),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        };

        NzbEngine::finish_staged_active_file_finalize(
            job,
            cfg,
            af,
            staged_fin,
            pre_check_file_len,
            pre_flush_ok,
            is_par2_on_disk,
            loaded_par2_sets,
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
            has_dedup_sibling,
            is_ignorable_aux,
        )
        .await
    }

    /// Unified post-`staged_fin` completion handler shared by both fast non-blocking finalization
    /// and inline fallback finalization so behavior can never diverge.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn finish_staged_active_file_finalize(
        job: &mut JobRecord,
        cfg: &Config,
        mut af: ActiveFileState,
        staged_fin: Result<FileFinalizeReport>,
        pre_check_file_len: Option<u64>,
        pre_flush_ok: bool,
        mut is_par2_on_disk: bool,
        mut loaded_par2_sets: Option<HashMap<[u8; 16], nzbrush_core::par2::Par2Set>>,
        mut effective_has_recovery: bool,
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
        has_dedup_sibling: bool,
        is_ignorable_aux: bool,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let par2_verify_enabled = job.pp_level.as_i32() >= PostProcessLevel::Repair.as_i32();
        let register_loaded_par2 =
            async |sets_opt: Option<&HashMap<[u8; 16], nzbrush_core::par2::Par2Set>>,
                   effective_has_recovery: bool,
                   streaming_par2: &mut StreamingPar2Verifier,
                   job: &mut JobRecord,
                   active_files: &mut HashMap<usize, ActiveFileState>,
                   persisted_clean_files: &mut HashMap<usize, CleanRestartFileRecord>,
                   persisted_clean_crc_flags: &mut HashMap<usize, (bool, bool)>,
                   deferred_tentative: &mut Vec<DeferredTentativeFile>,
                   du_session: &mut DirectUnpackSession,
                   disk_coord: &mut DiskWriteCoordinator,
                   db_writer: &mut DownloadDbWriter,
                   telemetry: &mut DownloadPipelineTelemetry,
                   missing_data_segments: &mut usize|
                   -> Result<Option<DownloadPhaseOutcome>> {
                if let Some(sets) = sets_opt {
                    let mut registered_any = false;
                    for set in sets.values() {
                        streaming_par2.register_set(set);
                        registered_any = true;
                    }
                    if registered_any {
                        db_writer.barrier(telemetry).await?;
                        return NzbEngine::reconcile_newly_registered_par2(
                            job,
                            cfg,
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
                            effective_has_recovery,
                        )
                        .await;
                    }
                }
                Ok(None)
            };

        match staged_fin {
            Ok(_fin) => {
                persisted_clean_files.remove(&af.file.file_index);
                persisted_clean_crc_flags.remove(&af.file.file_index);
                db_writer
                    .enqueue_single_file(&mut af, true, telemetry)
                    .await?;
                if is_par2_on_disk {
                    if let Some(fail_out) = register_loaded_par2(
                        loaded_par2_sets.as_ref(),
                        effective_has_recovery,
                        streaming_par2,
                        job,
                        active_files,
                        persisted_clean_files,
                        persisted_clean_crc_flags,
                        deferred_tentative,
                        du_session,
                        disk_coord,
                        db_writer,
                        telemetry,
                        missing_data_segments,
                    )
                    .await?
                    {
                        return Ok(Some(fail_out));
                    }
                }
                let known_len = af.assembler.total_size().or(af.last_total_size);
                if !is_par2_on_disk {
                    streaming_par2.record_file_disk_signature(&af.file.filename, &af.fpath);
                }
                let mut rar_hint = if is_par2_on_disk {
                    Some(false)
                } else {
                    NzbEngine::assembler_rar_volume_hint(&af.assembler, &af.fpath)
                };
                if rar_hint.is_none() && du_session.is_enabled() {
                    let p = af.fpath.clone();
                    rar_hint = tokio::task::spawn_blocking(move || check_rar_volume(&p, None))
                        .await
                        .ok();
                }
                du_session.record_volume(
                    af.order_idx,
                    &af.file.filename,
                    DirectUnpackVolume::Completed {
                        path: af.fpath,
                        known_bytes: known_len,
                        is_rar_hint: rar_hint,
                    },
                );
                Ok(None)
            }
            Err(NzbError::Cancelled) => {
                af.assembler.close_open_file();
                Ok(Some(DownloadPhaseOutcome::Cancelled))
            }
            Err(NzbError::DiskFull(msg)) => {
                let _ = db_writer
                    .enqueue_single_file(&mut af, false, telemetry)
                    .await;
                streaming_par2.clear_file_state(&af.file.filename);
                let fidx = af.file.file_index;
                let _ = disk_coord
                    .run_file_op(
                        DiskFileOp::Close { file_index: fidx },
                        Some(&mut af),
                        Some(active_files),
                        telemetry,
                    )
                    .await;
                af.assembler.close_open_file();
                Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg)))
            }
            Err(e @ NzbError::Io(_)) | Err(e @ NzbError::Storage(_)) => {
                let _ = db_writer
                    .enqueue_single_file(&mut af, false, telemetry)
                    .await;
                let fname = af.file.filename.clone();
                streaming_par2.clear_file_state(&fname);
                let fidx = af.file.file_index;
                let _ = disk_coord
                    .run_file_op(
                        DiskFileOp::Close { file_index: fidx },
                        Some(&mut af),
                        Some(active_files),
                        telemetry,
                    )
                    .await;
                af.assembler.close_open_file();
                Ok(Some(DownloadPhaseOutcome::InterruptedForRecovery(format!(
                    "Storage I/O error writing '{fname}': {e}"
                ))))
            }
            Err(e) => {
                db_writer
                    .enqueue_single_file(&mut af, false, telemetry)
                    .await?;
                let had_tentative_conflict = af.assembler.has_tentative_size_conflict();
                let had_overlap_conflict = af.assembler.overlap_conflict().is_some();
                let had_pending_before_err_flush = af.assembler.cached_bytes() > 0;
                if had_pending_before_err_flush {
                    match disk_coord
                        .run_file_op(
                            DiskFileOp::FlushActive,
                            Some(&mut af),
                            Some(active_files),
                            telemetry,
                        )
                        .await
                    {
                        Ok(_) => {}
                        Err(NzbError::DiskFull(msg)) => {
                            streaming_par2.clear_file_state(&af.file.filename);
                            let fidx = af.file.file_index;
                            let _ = disk_coord
                                .run_file_op(
                                    DiskFileOp::Close { file_index: fidx },
                                    Some(&mut af),
                                    Some(active_files),
                                    telemetry,
                                )
                                .await;
                            af.assembler.close_open_file();
                            return Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg)));
                        }
                        Err(io_err @ NzbError::Io(_)) | Err(io_err @ NzbError::Storage(_)) => {
                            let fname = af.file.filename.clone();
                            streaming_par2.clear_file_state(&fname);
                            let fidx = af.file.file_index;
                            let _ = disk_coord
                                .run_file_op(
                                    DiskFileOp::Close { file_index: fidx },
                                    Some(&mut af),
                                    Some(active_files),
                                    telemetry,
                                )
                                .await;
                            af.assembler.close_open_file();
                            return Ok(Some(DownloadPhaseOutcome::InterruptedForRecovery(
                                format!("Storage I/O error writing '{fname}': {io_err}"),
                            )));
                        }
                        Err(_) => {}
                    }
                }
                let fidx = af.file.file_index;
                let _ = disk_coord
                    .run_file_op(
                        DiskFileOp::Close { file_index: fidx },
                        Some(&mut af),
                        Some(active_files),
                        telemetry,
                    )
                    .await;
                af.assembler.close_open_file();

                let post_flush_file_len = af
                    .fpath
                    .metadata()
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| m.len());
                if !is_par2_on_disk
                    && post_flush_file_len.is_some()
                    && !NzbEngine::verified_non_par2_in_memory(&af)
                    && (!pre_flush_ok
                        || had_pending_before_err_flush
                        || post_flush_file_len != pre_check_file_len)
                {
                    let p = af.fpath.clone();
                    let declared_is_par2 = af.file.is_par2;
                    let has_verified_prefix =
                        NzbEngine::assembler_has_flushed_verified_prefix(&af.assembler);
                    let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
                    let (detected_now, sets_now, has_rec_now) =
                        tokio::task::spawn_blocking(move || {
                            let _enter = span.enter();
                            if !NzbEngine::is_par2_file_on_disk(
                                declared_is_par2,
                                &p,
                                has_verified_prefix,
                            ) {
                                return (false, None, false);
                            }
                            let sets = load_par2_metadata_files(std::slice::from_ref(&p)).ok();
                            let has_recovery = sets.as_ref().is_some_and(|s| {
                                s.values().any(|set| !set.recovery_slices.is_empty())
                            }) || file_has_par2_recovery_slices_with_scan(
                                &p,
                                true,
                                !has_verified_prefix,
                            );
                            (true, sets, has_recovery)
                        })
                        .await
                        .unwrap_or((false, None, false));
                    if detected_now {
                        is_par2_on_disk = true;
                        loaded_par2_sets = sets_now;
                        if par2_verify_enabled && has_rec_now {
                            *has_confirmed_recovery = true;
                            effective_has_recovery = true;
                        }
                        if af.counted_missing_data_segs > 0 {
                            *missing_data_segments =
                                missing_data_segments.saturating_sub(af.counted_missing_data_segs);
                            af.counted_missing_data_segs = 0;
                        }
                    }
                }

                if (had_tentative_conflict || had_overlap_conflict) && !is_par2_on_disk {
                    job.warnings.push(format!(
                        "File '{}' failed assembly verification: {e}",
                        af.file.filename
                    ));
                }

                if is_par2_on_disk {
                    if let Some(fail_out) = register_loaded_par2(
                        loaded_par2_sets.as_ref(),
                        effective_has_recovery,
                        streaming_par2,
                        job,
                        active_files,
                        persisted_clean_files,
                        persisted_clean_crc_flags,
                        deferred_tentative,
                        du_session,
                        disk_coord,
                        db_writer,
                        telemetry,
                        missing_data_segments,
                    )
                    .await?
                    {
                        return Ok(Some(fail_out));
                    }
                }

                let auth_size = af.assembler.authoritative_size();
                let full_auth_verify = par2_verify_enabled
                    && auth_size.is_some_and(|len| af.assembler.has_complete_written_coverage(len));
                if af.overlap_reject_count > 0
                    && !(is_par2_on_disk || is_ignorable_aux || full_auth_verify)
                {
                    *missing_data_segments += af.overlap_reject_count;
                }

                if !is_par2_on_disk {
                    if let Some(auth_total) = auth_size {
                        if af.fpath.exists() {
                            let fidx = af.file.file_index;
                            let fpath = af.fpath.clone();
                            let _ = disk_coord
                                .run_file_op(
                                    DiskFileOp::SetLenAndClose {
                                        file_index: fidx,
                                        path: fpath,
                                        target_len: auth_total,
                                        only_if_shorter: false,
                                    },
                                    Some(&mut af),
                                    Some(active_files),
                                    telemetry,
                                )
                                .await;
                        }
                    } else if !had_tentative_conflict {
                        if let Some(total) = af.assembler.total_size() {
                            if af.fpath.exists() {
                                let fidx = af.file.file_index;
                                let fpath = af.fpath.clone();
                                let _ = disk_coord
                                    .run_file_op(
                                        DiskFileOp::SetLenAndClose {
                                            file_index: fidx,
                                            path: fpath,
                                            target_len: total,
                                            only_if_shorter: true,
                                        },
                                        Some(&mut af),
                                        Some(active_files),
                                        telemetry,
                                    )
                                    .await;
                            }
                        }
                    }
                    streaming_par2.record_file_disk_signature(&af.file.filename, &af.fpath);
                }
                let abort_reason = (!is_par2_on_disk
                    && (!is_ignorable_aux
                        || nzbrush_core::archive::parse_rar_volume_name(&af.file.filename)
                            .is_some()))
                .then_some("Incomplete/corrupt volume requires PAR2 repair");
                du_session.record_volume(
                    af.order_idx,
                    &af.file.filename,
                    DirectUnpackVolume::Failed { abort_reason },
                );

                let file_missing_hash16k_prefix = af.assembler.contiguous_verified_prefix() < 16384
                    && af.verified_segment_count > 0;
                let can_attempt_par2_rolling_rescue = file_missing_hash16k_prefix
                    && effective_has_recovery
                    && streaming_par2.has_registered_specs();
                if !is_par2_on_disk
                    && !is_ignorable_aux
                    && auth_size.is_none()
                    && (had_tentative_conflict || had_overlap_conflict)
                    && !can_attempt_par2_rolling_rescue
                {
                    return Ok(Some(DownloadPhaseOutcome::Failed(format!(
                        "Download failed - {e}"
                    ))));
                }
                if is_par2_on_disk
                    || af.file.is_par2_recovery
                    || is_ignorable_aux
                    || effective_has_recovery
                    || (had_overlap_conflict && full_auth_verify)
                    || (par2_verify_enabled && has_dedup_sibling)
                {
                    Ok(None)
                } else {
                    let has_file_embedded_rr = if par2_verify_enabled && af.fpath.is_file() {
                        let p = af.fpath.clone();
                        let span = tracing::error_span!("checkpoint", nzo_id = %job.nzo_id);
                        tokio::task::spawn_blocking(move || {
                            let _enter = span.enter();
                            nzbrush_core::rar_recovery::file_has_embedded_rar_recovery_record(&p)
                        })
                        .await
                        .unwrap_or(false)
                    } else {
                        false
                    };
                    if has_file_embedded_rr {
                        Ok(None)
                    } else {
                        Ok(Some(DownloadPhaseOutcome::Failed(
                            super::ARTICLES_MISSING.to_string(),
                        )))
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn complete_barriered_active_file(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        mut af: ActiveFileState,
        flushed_len: Option<u64>,
        has_more_pending_files: bool,
        extra_unflushed_ram_bytes: u64,
        par2_pending_files: &mut usize,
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
        has_confirmed_recovery: &mut bool,
        uninspected_recovery_candidates: &mut HashSet<usize>,
        dedup_sibling_indices: &HashSet<usize>,
        ignorable_aux_indices: &HashSet<usize>,
        segments_missing: &mut u64,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let file_idx = af.file.file_index;
        if af.deferred_segments > 0 {
            db_writer
                .enqueue_single_file(&mut af, false, telemetry)
                .await?;
            db_writer.barrier(telemetry).await?;
            let is_par2 = af.file.is_par2;
            self.save_clean_resume_state_for_file(
                &job.nzo_id,
                file_idx,
                af,
                cfg.direct_write,
                cfg.article_cache_limit_bytes,
            );
            if is_par2 {
                *par2_pending_files = par2_pending_files.saturating_sub(1);
            }
            return Ok(None);
        }

        if af.file.is_par2 {
            *par2_pending_files = par2_pending_files.saturating_sub(1);
        }
        let has_more_files = has_more_pending_files || !active_files.is_empty();
        let af_idx = af.file.file_index;
        let af_name = af.file.filename.clone();
        let af_is_par2 = af.file.is_par2;
        let af_verified = af.verified_segment_count;
        let af_size = af.assembler.total_size().or(af.last_total_size);
        let af_crc = af
            .assembler
            .declared_file_crc32()
            .or(af.last_declared_crc32);
        let missing_before = *missing_data_segments;
        let finalize_started = Instant::now();
        let fin_res = NzbEngine::finalize_or_defer_active_file(
            job,
            cfg,
            af,
            Some(flushed_len),
            extra_unflushed_ram_bytes,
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
            &self.limiter.metrics,
            has_confirmed_recovery,
            uninspected_recovery_candidates,
            has_more_files,
            dedup_sibling_indices.contains(&af_idx),
            ignorable_aux_indices.contains(&af_idx),
        )
        .await;
        telemetry.record(TelemetryEvent::FileFinalize(finalize_started.elapsed()));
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
}
