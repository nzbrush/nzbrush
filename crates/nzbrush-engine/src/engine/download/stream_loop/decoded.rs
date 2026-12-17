use super::super::super::checkpoint::{ActiveFileState, DownloadPhaseOutcome};
use super::super::super::ingest::sanitize_log_filename;
use super::super::super::*;
use super::super::tail_metrics::TailMetrics;
use super::super::{
    CorruptWarnTracker, DiskWriteCoordinator, DownloadDbWriter, DownloadPipelineTelemetry,
    PendingFinalizingFile, SegmentDispatchSlab, ServerDownloadStats, StreamingPar2Work,
    TelemetryEvent,
};

impl NzbEngine {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_decoded_segment(
        &self,
        job: &mut JobRecord,
        cfg: &Config,
        control: &StreamControl,
        work_tx_open: bool,
        decoded: (
            usize,
            String,
            Instant,
            Result<YencFrame>,
            StreamingPar2Work,
            Option<DecodeMemoryPermit>,
        ),
        dispatch_meta: &mut SegmentDispatchSlab,
        active_files: &mut HashMap<usize, ActiveFileState>,
        pending_finalizations: &HashMap<u64, PendingFinalizingFile>,
        ready_to_send: &mut VecDeque<(DynamicWorkItem, usize)>,
        streaming_par2: &mut StreamingPar2Verifier,
        disk_coord: &mut DiskWriteCoordinator,
        db_writer: &mut DownloadDbWriter,
        telemetry: &mut DownloadPipelineTelemetry,
        tail_metrics: &mut TailMetrics,
        per_server: &mut BTreeMap<String, ServerDownloadStats>,
        file_missing_segs: &mut BTreeMap<usize, (String, u64, u64)>,
        file_total_segs: &HashMap<usize, (String, u64)>,
        ignorable_aux_indices: &HashSet<usize>,
        corrupt_warns: &mut CorruptWarnTracker,
        in_flight_budget_bytes: &mut usize,
        in_flight_segments: &mut usize,
        segments_ok: &mut u64,
        segments_missing: &mut u64,
        segments_total: u64,
        missing_data_segments: &mut usize,
        stats_dirty_segs: &mut usize,
        last_flushed_warnings_len: &mut usize,
        last_db_flush: &mut Instant,
        inflight_byte_budget: usize,
        db_batch_size: usize,
        db_flush_interval: Duration,
    ) -> Result<Option<DownloadPhaseOutcome>> {
        let (work_id, first_srv, received_at, decoded_res, mut par2_work, mut memory_permit) =
            decoded;

        let (budget_bytes, file_index, post_date, seg_number) = {
            let meta_ref = dispatch_meta.get_mut(work_id);
            meta_ref.awaiting_decode = false;
            (
                meta_ref.budget_bytes,
                meta_ref.file_index,
                meta_ref.post_date,
                meta_ref.seg_number,
            )
        };
        *in_flight_budget_bytes = in_flight_budget_bytes.saturating_sub(budget_bytes);
        *in_flight_segments = in_flight_segments.saturating_sub(1);
        telemetry.record(TelemetryEvent::Inflight(
            *in_flight_segments,
            *in_flight_budget_bytes,
        ));

        let current_spec = active_files
            .get(&file_index)
            .filter(|af| !af.file.is_par2)
            .and_then(|af| streaming_par2.file_spec(&af.file.filename));
        let checked_decoded =
            NzbEngine::validate_frame_against_spec(decoded_res, current_spec.as_deref());

        // On corrupt yEnc / CRC mismatch / PAR2 boundary violation, re-inject ONLY this
        // segment into the live dynamic stream with failed providers excluded rather than
        // blocking the consumer loop on a separate `fetch_batch_excluding` call.
        let (final_decoded, meta) = match checked_decoded {
            Ok(frame) => (Ok(frame), dispatch_meta.remove(work_id)),
            Err(first_err) => {
                drop(memory_permit.take());
                let failover_fname = active_files
                    .get(&file_index)
                    .map(|af| sanitize_log_filename(&af.file.filename))
                    .unwrap_or_else(|| "unknown".to_string());
                {
                    let meta_mut = dispatch_meta.get_mut(work_id);
                    if !first_srv.is_empty() {
                        let entry = per_server.entry(first_srv.clone()).or_default();
                        entry.ok = entry.ok.saturating_sub(1);
                        entry.err = entry.err.saturating_add(1);
                        if !meta_mut.excluded_servers.iter().any(|s| s == &first_srv) {
                            meta_mut.excluded_servers.push(first_srv.clone());
                        }
                    }
                    meta_mut.last_corrupt_err = Some(first_err.to_string());
                }
                let has_remaining_provider = self.pool.has_configured_provider_excluding(
                    post_date,
                    &dispatch_meta.get(work_id).excluded_servers,
                );
                if corrupt_warns.allow_warn() {
                    tracing::warn!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        server = %first_srv,
                        file = %failover_fname,
                        segment = seg_number,
                        reason = %first_err,
                        has_remaining_provider,
                        excluded_servers = ?dispatch_meta.get(work_id).excluded_servers,
                        "yEnc decode/CRC/boundary check failed; evaluating provider failover"
                    );
                } else {
                    tracing::debug!(
                        component = "download",
                        nzo_id = %job.nzo_id,
                        server = %first_srv,
                        file = %failover_fname,
                        segment = seg_number,
                        reason = %first_err,
                        has_remaining_provider,
                        excluded_servers = ?dispatch_meta.get(work_id).excluded_servers,
                        "yEnc decode/CRC/boundary check failed; evaluating provider failover"
                    );
                }
                if has_remaining_provider {
                    if control.is_stop_sending() || !work_tx_open {
                        let meta = dispatch_meta.remove(work_id);
                        if meta.is_retry {
                            if let Some(af) = active_files.get_mut(&meta.file_index) {
                                af.pending_retry_segments =
                                    af.pending_retry_segments.saturating_sub(1);
                            }
                        }
                        return Ok(None);
                    }
                    let was_retry = {
                        let meta_mut = dispatch_meta.get_mut(work_id);
                        let prev = meta_mut.is_retry;
                        meta_mut.is_retry = true;
                        prev
                    };
                    if let Some(af) = active_files.get_mut(&file_index) {
                        af.undispatched_segments += 1;
                        if !was_retry {
                            af.pending_retry_segments += 1;
                        }
                    }
                    let work_item = {
                        let meta_ref = dispatch_meta.get(work_id);
                        let bid = format!(
                            "<{}>",
                            meta_ref.message_id.trim_matches(|c| c == '<' || c == '>')
                        );
                        DynamicWorkItem {
                            item: FetchWorkItem {
                                id: work_id,
                                message_id: bid,
                                expected_bytes: meta_ref
                                    .declared_bytes
                                    .min(nzbrush_nntp::protocol::MAX_BODY_BYTES as u64)
                                    as usize,
                            },
                            group: meta_ref.group.as_deref().map(str::to_owned),
                            excluded_servers: meta_ref.excluded_servers.clone(),
                        }
                    };
                    ready_to_send.push_front((work_item, budget_bytes));
                    return Ok(None);
                }
                (Err(first_err), dispatch_meta.remove(work_id))
            }
        };

        let file_idx = meta.file_index;
        if meta.is_retry {
            if let Some(af) = active_files.get_mut(&file_idx) {
                af.pending_retry_segments = af.pending_retry_segments.saturating_sub(1);
            }
        }
        let pre_caching_files = active_files
            .values()
            .filter(|af| af.assembler.cached_bytes() > 0)
            .count();
        let pre_had_cache = active_files
            .get(&file_idx)
            .is_some_and(|af| af.assembler.cached_bytes() > 0);
        let other_unflushed_ram_bytes: u64 = active_files
            .iter()
            .filter(|(&idx, _)| idx != file_idx)
            .map(|(_, af)| af.accepted_unflushed_bytes)
            .sum::<u64>()
            .saturating_add(
                pending_finalizations
                    .values()
                    .map(|pf| pf.af.accepted_unflushed_bytes)
                    .sum::<u64>(),
            );
        let mut accepted_caching_now = None;
        let mut stop_for_quota = false;
        let mut active_file_present = false;

        if let Some(af) = active_files.get_mut(&file_idx) {
            active_file_present = true;
            match final_decoded {
                Ok(frame) => {
                    let decoded_len = frame.data.len() as u64;
                    let frame_offset = frame.offset;
                    let frame_crc32 = frame.actual_crc32;
                    let single_part_exact_len = frame.part.is_none().then_some(decoded_len);
                    let starts_with_par2_magic = frame_offset == 0
                        && frame.data.len() >= 8
                        && &frame.data[..8] == b"PAR2\0PKT";
                    // If PAR2 metadata arrived while this segment was decoding in parallel,
                    // compute slice verification against the current authoritative boundary.
                    if cfg.par2_streaming_verify
                        && !af.file.is_par2
                        && matches!(par2_work, StreamingPar2Work::None)
                    {
                        if let Some(ref spec) = current_spec {
                            par2_work = NzbEngine::compute_streaming_par2_slice_work(
                                spec,
                                frame_offset,
                                &frame.data,
                                frame_crc32,
                                cfg.par2_full_md5_verify,
                            );
                        }
                    }

                    let missing_part_crc = frame.declared_part_crc32.is_none();
                    let write_seg_res = af.assembler.accept_segment_staged_with_permit(
                        meta.seg_number,
                        frame_offset,
                        frame.data,
                        frame_crc32,
                        frame.total_size,
                        frame.declared_file_crc32,
                        memory_permit.take(),
                    );
                    match write_seg_res {
                        Ok(accepted_new) => {
                            telemetry.record(TelemetryEvent::PrimaryArticleReceived(received_at));
                            if missing_part_crc {
                                af.assembler.mark_missing_part_crc();
                            }
                            if starts_with_par2_magic && !af.detected_par2_payload {
                                af.detected_par2_payload = true;
                                if af.counted_missing_data_segs > 0 {
                                    *missing_data_segments = missing_data_segments
                                        .saturating_sub(af.counted_missing_data_segs);
                                    af.counted_missing_data_segs = 0;
                                }
                            }
                            // Only accepted, non-conflicting ranges count toward verified PAR2 slices.
                            if accepted_new && cfg.par2_streaming_verify && !af.file.is_par2 {
                                match par2_work {
                                    StreamingPar2Work::None => {}
                                    StreamingPar2Work::Verified(hits) => {
                                        streaming_par2
                                            .record_verified_slices(&af.file.filename, &hits);
                                    }
                                    StreamingPar2Work::Fragments(frags) => {
                                        streaming_par2
                                            .record_slice_crc_fragments(&af.file.filename, &frags);
                                    }
                                }
                            }

                            let effective_total = af.assembler.total_size();
                            let effective_crc = af.assembler.declared_file_crc32();
                            let effective_unverified = af.assembler.has_unverified_part_crc();
                            let effective_crc_conflicted =
                                af.assembler.declared_file_crc_conflicted();
                            if af.last_total_size != effective_total
                                || af.last_declared_crc32 != effective_crc
                                || af.last_has_unverified_part_crc != effective_unverified
                                || af.last_declared_file_crc_conflicted != effective_crc_conflicted
                            {
                                af.last_total_size = effective_total;
                                af.last_declared_crc32 = effective_crc;
                                af.last_has_unverified_part_crc = effective_unverified;
                                af.last_declared_file_crc_conflicted = effective_crc_conflicted;
                                af.file_meta_dirty = true;
                            }

                            let mut quota_exceeded = false;
                            if accepted_new {
                                // NOTE: SQLite `pending_db_verified` / `pending_delta_bytes`
                                // MUST NOT be recorded here while bytes sit only in RAM;
                                // they are populated exclusively upon `DiskWriteEvent::BatchFlushed`.
                                af.verified_segment_count += 1;
                                *segments_ok = segments_ok.saturating_add(1);
                                if let Some(sent) = meta.first_dispatched_at {
                                    tail_metrics
                                        .record(received_at.saturating_duration_since(sent));
                                }
                                tail_metrics.terminal(
                                    segments_total,
                                    *segments_ok,
                                    *segments_missing,
                                    received_at,
                                );
                                job.bytes_downloaded += decoded_len;
                                telemetry.record(TelemetryEvent::AcceptedBytes(decoded_len));
                                af.accepted_unflushed_bytes += decoded_len;
                                quota_exceeded = self.charge_quota(decoded_len);
                            } else if af.assembler.is_range_written(frame_offset, decoded_len) {
                                af.pending_db_verified.push((
                                    meta.seg_number,
                                    frame_offset,
                                    decoded_len,
                                    frame_crc32,
                                ));
                                *stats_dirty_segs += 1;
                            } else {
                                af.pending_dup_verified.push((
                                    meta.seg_number,
                                    frame_offset,
                                    decoded_len,
                                    frame_crc32,
                                ));
                            }

                            // Generation-gated `hash_16k` binding: served from in-memory
                            // 16 KiB prefix cache without blocking on disk or `DiskWriter`.
                            if !af.file.is_par2
                                && !af.detected_par2_payload
                                && af.assembler.authoritative_size().is_none()
                            {
                                if let Some(bound_spec) =
                                    NzbEngine::resolve_par2_spec_with_gen_cache(
                                        streaming_par2,
                                        &af.file.filename,
                                        &mut af.assembler,
                                        af.file.declared_bytes,
                                        af.total_segments,
                                        single_part_exact_len,
                                        single_part_exact_len,
                                        &mut af.cached_prefix_16k_md5,
                                        &mut af.last_bind_attempt_key,
                                        &mut af.detected_par2_payload,
                                    )
                                {
                                    let missing_before = *missing_data_segments;
                                    NzbEngine::apply_par2_spec_to_active_file(
                                        job,
                                        cfg,
                                        af,
                                        &bound_spec,
                                        other_unflushed_ram_bytes,
                                        streaming_par2,
                                        disk_coord,
                                        db_writer,
                                        telemetry,
                                        missing_data_segments,
                                        &self.limiter.metrics,
                                    )
                                    .await?;
                                    let evicted =
                                        missing_data_segments.saturating_sub(missing_before) as u64;
                                    if evicted > 0 {
                                        *segments_ok = segments_ok.saturating_sub(evicted);
                                        *segments_missing =
                                            segments_missing.saturating_add(evicted);
                                        NzbEngine::record_file_missing(
                                            file_missing_segs,
                                            file_total_segs,
                                            af.file.file_index,
                                            &af.file.filename,
                                            evicted,
                                        );
                                    }
                                }
                            }

                            accepted_caching_now =
                                Some((pre_caching_files + usize::from(!pre_had_cache)).max(1));
                            stop_for_quota = quota_exceeded;
                        }
                        Err(NzbError::Integrity(e)) => {
                            if cfg.par2_streaming_verify && !af.file.is_par2 {
                                streaming_par2.invalidate_byte_range(
                                    &af.file.filename,
                                    frame_offset,
                                    decoded_len,
                                );
                            }
                            af.pending_db_states.push((
                                meta.seg_number,
                                SegmentState::Failed,
                                meta.attempts + 1,
                            ));
                            let is_overlap_err = e.contains("overlapping")
                                || e.contains("Conflicting duplicate segment");
                            job.warnings.push(format!(
                                "Segment {} of '{}' failed integrity check: {e}",
                                meta.seg_number, af.file.filename
                            ));
                            if is_overlap_err {
                                af.overlap_reject_count += 1;
                            } else {
                                if !(af.file.is_par2
                                    || af.file.is_par2_recovery
                                    || af.detected_par2_payload
                                    || ignorable_aux_indices.contains(&af.file.file_index))
                                {
                                    *missing_data_segments += 1;
                                    af.counted_missing_data_segs += 1;
                                }
                                *segments_missing = segments_missing.saturating_add(1);
                                tail_metrics.terminal(
                                    segments_total,
                                    *segments_ok,
                                    *segments_missing,
                                    received_at,
                                );
                                NzbEngine::record_file_missing(
                                    file_missing_segs,
                                    file_total_segs,
                                    af.file.file_index,
                                    &af.file.filename,
                                    1,
                                );
                            }
                        }
                        Err(NzbError::DiskFull(msg)) => {
                            control.request_abort();
                            return Ok(Some(DownloadPhaseOutcome::PausedByDiskFull(msg)));
                        }
                        Err(e) => {
                            control.request_abort();
                            return Ok(Some(DownloadPhaseOutcome::InterruptedForRecovery(
                                e.to_string(),
                            )));
                        }
                    }
                }
                Err(e) => {
                    af.pending_db_states.push((
                        meta.seg_number,
                        SegmentState::Failed,
                        meta.attempts + 1,
                    ));
                    job.warnings.push(format!(
                        "Segment {} of '{}' failed integrity check: {e}",
                        meta.seg_number, af.file.filename
                    ));
                    if !(af.file.is_par2
                        || af.file.is_par2_recovery
                        || af.detected_par2_payload
                        || ignorable_aux_indices.contains(&af.file.file_index))
                    {
                        *missing_data_segments += 1;
                        af.counted_missing_data_segs += 1;
                    }
                    *segments_missing = segments_missing.saturating_add(1);
                    tail_metrics.terminal(
                        segments_total,
                        *segments_ok,
                        *segments_missing,
                        received_at,
                    );
                    NzbEngine::record_file_missing(
                        file_missing_segs,
                        file_total_segs,
                        af.file.file_index,
                        &af.file.filename,
                        1,
                    );
                }
            }

            if !stop_for_quota {
                af.remaining_segments = af.remaining_segments.saturating_sub(1);
            }
        } else {
            if let Ok(frame) = final_decoded {
                nzbrush_core::storage::release_article_buf(frame.data);
            }
            drop(memory_permit);
        }

        if active_file_present {
            disk_coord.flush_assembler_batches(
                file_idx,
                active_files,
                cfg,
                accepted_caching_now,
                inflight_byte_budget,
                !stop_for_quota,
            )?;
            disk_coord
                .spill_assemblers_under_memory_pressure(active_files, inflight_byte_budget)?;
        }
        if stop_for_quota {
            control.request_abort();
            return Ok(Some(DownloadPhaseOutcome::PausedByQuota(format!(
                "Global download quota ({} bytes) reached",
                self.config.lock().download_quota_limit()
            ))));
        }

        let total_dirty_rows: usize = active_files
            .values()
            .map(|af| af.pending_db_verified.len() + af.pending_db_states.len())
            .sum();
        if total_dirty_rows >= db_batch_size || last_db_flush.elapsed() >= db_flush_interval {
            let extra_unflushed: u64 = pending_finalizations
                .values()
                .map(|pf| pf.af.accepted_unflushed_bytes)
                .sum();
            db_writer
                .flush_dirty_active_files(
                    job,
                    active_files,
                    extra_unflushed,
                    &self.pool,
                    stats_dirty_segs,
                    db_batch_size,
                    !control.is_stop_sending(),
                    last_flushed_warnings_len,
                    telemetry,
                )
                .await?;
            *last_db_flush = Instant::now();
        }
        Ok(None)
    }
}
