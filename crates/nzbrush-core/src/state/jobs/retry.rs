use super::super::retry_merge::{
    archive_member_key, evict_planned_files_in_tx, evict_stale_par2_for_replaced_files_in_tx,
    load_pre_retry_job_meta, load_retry_disk_inputs, plan_archive_group_evictions,
    reconcile_retry_password_and_nzb_in_tx, record_replaced_non_par2, scan_retry_disk_context,
    ArchiveMemberKey, DiskRetryContext, RetryPasswordReconcileCtx,
};
use super::super::sql::{
    canonical_message_id_set, db_err, deduplicate_job_filename, insert_job_file_row,
    is_archive_or_split_member_filename, is_same_source_compatible, is_sorted_subset,
    job_file_from_nzb, normalize_message_id, normalized_filename_key, nzb_file_message_id_set,
    pending_segment_infos, query_rows, refresh_file_metadata_in_tx, row_to_job_file,
    select_non_redundant_nzb_file_indices, upsert_file_segments, ExistingSegmentInfo,
    JOB_FILE_SELECT_COLS,
};
use super::super::*;
use std::collections::HashSet;

enum FileResume {
    WholeGroup,
    Queue { include_recovery: bool },
    Preserve,
}

impl StateStore {
    fn check_retry_eligible_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        allowed_statuses: &[&str],
    ) -> Result<std::result::Result<String, String>> {
        let row: Option<(String, i32)> = tx
            .query_row(
                "SELECT status, published FROM jobs WHERE nzo_id = ?1",
                params![nzo_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((status, published)) = row else {
            return Ok(Err("No such job".into()));
        };
        if published != 0 {
            return Ok(Err(
                "Files were already published; retry with a replacement NZB".into(),
            ));
        }
        if !allowed_statuses.contains(&status.as_str()) {
            return Ok(Err(format!("Job is {status}, not a failed attempt")));
        }
        Ok(Ok(status))
    }

    fn load_retry_disk_context(&self, nzo_id: &str) -> Result<DiskRetryContext> {
        let inputs = {
            let conn = self.read_conn();
            load_retry_disk_inputs(&conn, nzo_id)?
        };
        Ok(match inputs {
            Some((work_dir, existing_files)) => scan_retry_disk_context(&work_dir, &existing_files),
            None => DiskRetryContext::empty(),
        })
    }

    fn merge_retry_nzb_in_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
        clear_postproc_checkpoint: bool,
        disk_ctx: &DiskRetryContext,
    ) -> Result<(usize, Vec<String>, Vec<String>)> {
        let secret_store = self.secret_store.as_deref();
        let mut reclaim_candidates = Vec::new();
        let files_sql = format!(
            "SELECT {JOB_FILE_SELECT_COLS} FROM job_files
             WHERE nzo_id = ?1 ORDER BY file_order ASC, file_index ASC"
        );
        let existing_files: Vec<JobFileRecord> =
            query_rows(tx, &files_sql, params![nzo_id], row_to_job_file)?;
        let pre_meta = load_pre_retry_job_meta(tx, nzo_id, secret_store)?;
        let mut existing_files_by_fidx: HashMap<usize, JobFileRecord> = existing_files
            .iter()
            .cloned()
            .map(|f| (f.file_index, f))
            .collect();
        let kept_new_indices = select_non_redundant_nzb_file_indices(&new_nzb.files);
        let mut new_nzb_used_lower: HashSet<String> =
            HashSet::with_capacity(kept_new_indices.len());
        let existing_segment_rows: Vec<(usize, ExistingSegmentInfo)> = query_rows(
            tx,
            "SELECT file_index, seg_number, message_id, declared_bytes, state
             FROM job_segments
             WHERE nzo_id = ?1
             ORDER BY file_index ASC, seg_number ASC",
            params![nzo_id],
            |r| {
                let st: String = r.get(4)?;
                Ok((
                    r.get::<_, i64>(0)? as usize,
                    ExistingSegmentInfo {
                        seg_number: r.get::<_, i64>(1)? as u32,
                        message_id: r.get(2)?,
                        declared_bytes: r.get::<_, i64>(3)? as u64,
                        state: SegmentState::parse(&st),
                    },
                ))
            },
        )?;
        let mut existing_segs_by_fidx: HashMap<usize, Vec<ExistingSegmentInfo>> = HashMap::new();
        for (fidx, seg_info) in existing_segment_rows {
            existing_segs_by_fidx
                .entry(fidx)
                .or_default()
                .push(seg_info);
        }

        let eviction_plan = plan_archive_group_evictions(
            disk_ctx,
            &existing_files,
            &existing_segs_by_fidx,
            new_nzb,
            &kept_new_indices,
        );
        let mut replaced_non_par2_names: HashSet<String> = HashSet::new();
        let mut replaced_non_par2_stems: HashSet<String> = HashSet::new();
        for ef in &existing_files {
            if !ef.deleted
                && eviction_plan.evicted_fidxs.contains(&ef.file_index)
                && !disk_ctx.is_par2(ef)
            {
                record_replaced_non_par2(
                    &ef.filename,
                    &mut replaced_non_par2_names,
                    &mut replaced_non_par2_stems,
                );
            }
        }
        let mut replaced_filenames = evict_planned_files_in_tx(
            tx,
            nzo_id,
            &existing_files,
            &eviction_plan.evicted_fidxs,
            &mut existing_files_by_fidx,
            &mut existing_segs_by_fidx,
        )?;
        if eviction_plan.all_active_existing_replaced && !new_nzb.content_hash.is_empty() {
            tx.execute(
                "UPDATE jobs SET content_hash = ?2 WHERE nzo_id = ?1",
                params![nzo_id, new_nzb.content_hash],
            )
            .map_err(db_err)?;
        }

        let mut by_name: HashMap<String, usize> =
            HashMap::with_capacity(existing_files_by_fidx.len());
        let mut by_name_lower: HashMap<String, usize> =
            HashMap::with_capacity(existing_files_by_fidx.len());
        let mut by_member_key: HashMap<ArchiveMemberKey, usize> =
            HashMap::with_capacity(existing_files_by_fidx.len());
        let mut used_lower: HashSet<String> = HashSet::with_capacity(existing_files_by_fidx.len());
        for f in &existing_files {
            if eviction_plan.evicted_fidxs.contains(&f.file_index) {
                continue;
            }
            let key = normalized_filename_key(&f.filename);
            used_lower.insert(key.clone());
            if !f.deleted || !by_name.contains_key(&f.filename) {
                by_name.insert(f.filename.clone(), f.file_index);
            }
            if !f.deleted || !by_name_lower.contains_key(&key) {
                by_name_lower.insert(key, f.file_index);
            }
            if !f.deleted {
                let mkey = archive_member_key(&f.filename);
                if mkey.is_structured() {
                    by_member_key.entry(mkey).or_insert(f.file_index);
                }
            }
        }
        let mut existing_msg_id_sets: Vec<(Vec<String>, usize, String)> =
            Vec::with_capacity(existing_segs_by_fidx.len());
        for f in &existing_files {
            if f.deleted || eviction_plan.evicted_fidxs.contains(&f.file_index) {
                continue;
            }
            if let Some(segs) = existing_segs_by_fidx.get(&f.file_index) {
                if let Some(sig) =
                    canonical_message_id_set(segs.iter().map(|s| s.message_id.as_str()))
                {
                    existing_msg_id_sets.push((sig, f.file_index, f.filename.clone()));
                }
            }
        }
        let existing_total_ids: usize = existing_msg_id_sets.iter().map(|(s, _, _)| s.len()).sum();
        let mut existing_by_msg_id: HashMap<&str, Vec<usize>> =
            HashMap::with_capacity(existing_total_ids);
        for (entry_idx, (sig, _, _)) in existing_msg_id_sets.iter().enumerate() {
            for id in sig {
                existing_by_msg_id
                    .entry(id.as_str())
                    .or_default()
                    .push(entry_idx);
            }
        }
        let mut next_fidx = existing_files_by_fidx
            .keys()
            .copied()
            .map(|i| i + 1)
            .max()
            .unwrap_or(0);

        let (kept_par2_indices, kept_non_par2_indices): (Vec<usize>, Vec<usize>) = kept_new_indices
            .iter()
            .copied()
            .partition(|&idx| new_nzb.files[idx].is_par2());

        let mut added_segments = 0usize;
        {
            let mut upsert_seg_stmt = tx
                .prepare_cached(
                    "INSERT INTO job_segments (
                        nzo_id, file_index, seg_number, message_id, declared_bytes, state
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending')
                     ON CONFLICT(nzo_id, file_index, seg_number) DO UPDATE SET
                        message_id = excluded.message_id,
                        declared_bytes = excluded.declared_bytes,
                        state = 'pending',
                        attempts = 0
                     WHERE job_segments.state != 'verified'",
                )
                .map_err(db_err)?;

            for (pass_indices, is_par2_pass) in
                [(&kept_non_par2_indices, false), (&kept_par2_indices, true)]
            {
                if is_par2_pass
                    && (!replaced_non_par2_names.is_empty() || !replaced_non_par2_stems.is_empty())
                {
                    let incoming_par2_msg_ids: HashSet<&str> = kept_par2_indices
                        .iter()
                        .flat_map(|&idx| new_nzb.files[idx].segments.iter())
                        .map(|s| normalize_message_id(&s.message_id))
                        .filter(|m| !m.is_empty())
                        .collect();
                    let (stale_par2_fidxs, stale_par2_names) =
                        evict_stale_par2_for_replaced_files_in_tx(
                            tx,
                            nzo_id,
                            &existing_files,
                            disk_ctx,
                            &replaced_non_par2_names,
                            &replaced_non_par2_stems,
                            &incoming_par2_msg_ids,
                            &mut existing_files_by_fidx,
                            &mut existing_segs_by_fidx,
                        )?;
                    if !stale_par2_fidxs.is_empty() {
                        for name in stale_par2_names {
                            if !replaced_filenames.contains(&name) {
                                replaced_filenames.push(name);
                            }
                        }
                        by_name.retain(|_, fidx| !stale_par2_fidxs.contains(fidx));
                        by_name_lower.retain(|_, fidx| !stale_par2_fidxs.contains(fidx));
                        by_member_key.retain(|_, fidx| !stale_par2_fidxs.contains(fidx));
                        used_lower = existing_files_by_fidx
                            .values()
                            .map(|f| normalized_filename_key(&f.filename))
                            .collect();
                    }
                }

                for &idx in pass_indices {
                    let file = &new_nzb.files[idx];
                    if let Some(msg_id_set) = nzb_file_message_id_set(file) {
                        if let Some((matched_fidx, existing_filename)) = msg_id_set
                            .first()
                            .and_then(|first_id| existing_by_msg_id.get(first_id.as_str()))
                            .and_then(|candidates| {
                                candidates.iter().find_map(|&entry_idx| {
                                    let (existing_sig, existing_fidx, existing_name) =
                                        &existing_msg_id_sets[entry_idx];
                                    (existing_files_by_fidx.contains_key(existing_fidx)
                                        && is_sorted_subset(&msg_id_set, existing_sig))
                                    .then_some((*existing_fidx, existing_name.as_str()))
                                })
                            })
                        {
                            if let Some(ef) = existing_files_by_fidx.get_mut(&matched_fidx) {
                                refresh_file_metadata_in_tx(tx, nzo_id, ef, file, None)?;
                            }
                            // Already covered (exact or strict subset) by a non-deleted file in this
                            // job. Reserve its existing filename in `new_nzb_used_lower` so any
                            // distinct later same-named file in `new_nzb` maps to the next dedup slot.
                            new_nzb_used_lower.insert(normalized_filename_key(existing_filename));
                            continue;
                        }
                    }
                    let candidate_name =
                        deduplicate_job_filename(&file.filename, &mut new_nzb_used_lower);
                    let candidate_key = normalized_filename_key(&candidate_name);
                    let file_member_key = archive_member_key(&candidate_name);
                    let matched_existing = by_name
                        .get(&candidate_name)
                        .copied()
                        .or_else(|| {
                            file_member_key
                                .is_structured()
                                .then(|| by_member_key.get(&file_member_key).copied())
                                .flatten()
                        })
                        .or_else(|| {
                            (file.is_par2() || is_archive_or_split_member_filename(&file.filename))
                                .then(|| by_name_lower.get(&candidate_key).copied())
                                .flatten()
                        });

                    if let Some(existing_fidx) = matched_existing {
                        let existing_file = existing_files_by_fidx.get(&existing_fidx).cloned();
                        let existing_segs = existing_segs_by_fidx
                            .get(&existing_fidx)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);

                        let is_deleted = existing_file.as_ref().is_some_and(|f| f.deleted);
                        let all_existing_verified = !existing_segs.is_empty()
                            && existing_segs
                                .iter()
                                .all(|s| s.state == SegmentState::Verified);
                        let is_complete_verified = all_existing_verified
                            || existing_file
                                .as_ref()
                                .is_some_and(|f| f.completed && existing_segs.is_empty());
                        let existing_was_par2 =
                            existing_file.as_ref().is_some_and(|f| disk_ctx.is_par2(f));
                        let is_par2 = existing_was_par2 || file.is_par2();
                        let same_source_ok =
                            !is_deleted && is_same_source_compatible(existing_segs, file);

                        if same_source_ok {
                            // Case 2: Same-source compatible merge — preserve verified segments,
                            // upsert missing/non-verified segments as pending, and refresh metadata.
                            let file_changed = upsert_file_segments(
                                &mut upsert_seg_stmt,
                                nzo_id,
                                existing_fidx,
                                &file.segments,
                            )?;
                            added_segments += file_changed;
                            let sum_declared_bytes: i64 = tx
                                .query_row(
                                    "SELECT COALESCE(SUM(declared_bytes), 0)
                                     FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
                                    params![nzo_id, existing_fidx as i64],
                                    |r| r.get(0),
                                )
                                .map_err(db_err)?;
                            if let Some(ef) = existing_files_by_fidx.get_mut(&existing_fidx) {
                                refresh_file_metadata_in_tx(
                                    tx,
                                    nzo_id,
                                    ef,
                                    file,
                                    Some((sum_declared_bytes, file_changed > 0)),
                                )?;
                            }
                            let seg_entry = existing_segs_by_fidx.entry(existing_fidx).or_default();
                            for seg in &file.segments {
                                if let Some(es) =
                                    seg_entry.iter_mut().find(|s| s.seg_number == seg.number)
                                {
                                    if es.state != SegmentState::Verified {
                                        es.message_id = seg.message_id.clone();
                                        es.declared_bytes = seg.bytes;
                                        es.state = SegmentState::Pending;
                                    }
                                } else {
                                    seg_entry.push(ExistingSegmentInfo {
                                        seg_number: seg.number,
                                        message_id: seg.message_id.clone(),
                                        declared_bytes: seg.bytes,
                                        state: SegmentState::Pending,
                                    });
                                }
                            }
                            continue;
                        } else if is_deleted || (is_complete_verified && is_par2) {
                            // Case 1: Deleted file, or an already-complete verified PAR2 file
                            // that survived Pass-1 stale-PAR2 eviction — preserve it and fall
                            // through to allocate a fresh file_index.
                        } else {
                            // Case 3: Incompatible replacement of any non-deleted non-PAR2 file
                            // (incomplete or already completed) or incomplete PAR2 file — cleanly
                            // replace segments and metadata in place, mark the stale file for
                            // on-disk deletion, and record replaced non-PAR2 names/stems so
                            // decoupled PAR2 eviction drops any stale PAR2 before Pass 2.
                            let fidx_i64 = existing_fidx as i64;
                            let old_fname = existing_file
                                .as_ref()
                                .map(|ef| ef.filename.clone())
                                .unwrap_or_else(|| candidate_name.clone());
                            let old_key = normalized_filename_key(&old_fname);
                            let new_fname = if candidate_key != old_key
                                && !used_lower.contains(&candidate_key)
                            {
                                candidate_name.clone()
                            } else {
                                old_fname.clone()
                            };

                            tx.execute(
                                "DELETE FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
                                params![nzo_id, fidx_i64],
                            )
                            .map_err(db_err)?;
                            tx.execute(
                                "DELETE FROM clean_restart_files WHERE nzo_id = ?1 AND file_index = ?2",
                                params![nzo_id, fidx_i64],
                            )
                            .map_err(db_err)?;
                            added_segments += upsert_file_segments(
                                &mut upsert_seg_stmt,
                                nzo_id,
                                existing_fidx,
                                &file.segments,
                            )?;
                            let sum_declared_bytes: i64 = tx
                                .query_row(
                                    "SELECT COALESCE(SUM(declared_bytes), 0)
                                     FROM job_segments WHERE nzo_id = ?1 AND file_index = ?2",
                                    params![nzo_id, fidx_i64],
                                    |r| r.get(0),
                                )
                                .map_err(db_err)?;
                            let groups_json =
                                serde_json::to_string(&file.groups).unwrap_or_else(|_| "[]".into());
                            tx.execute(
                                "UPDATE job_files
                                 SET filename = ?10, subject = ?3, poster = ?4, post_date = ?5,
                                     declared_bytes = ?6, actual_total_size = NULL,
                                     declared_crc32 = NULL, groups_json = ?7, is_par2 = ?8,
                                     is_par2_recovery = ?9, completed = 0, deleted = 0,
                                     has_unverified_part_crc = 0, declared_file_crc_conflicted = 0
                                 WHERE nzo_id = ?1 AND file_index = ?2",
                                params![
                                    nzo_id,
                                    fidx_i64,
                                    file.subject,
                                    file.poster,
                                    file.date,
                                    sum_declared_bytes,
                                    groups_json,
                                    file.is_par2() as i32,
                                    file.is_par2_recovery_volume() as i32,
                                    new_fname,
                                ],
                            )
                            .map_err(db_err)?;

                            if !replaced_filenames.contains(&old_fname) {
                                replaced_filenames.push(old_fname.clone());
                            }
                            if !is_par2 {
                                record_replaced_non_par2(
                                    &old_fname,
                                    &mut replaced_non_par2_names,
                                    &mut replaced_non_par2_stems,
                                );
                                record_replaced_non_par2(
                                    &new_fname,
                                    &mut replaced_non_par2_names,
                                    &mut replaced_non_par2_stems,
                                );
                            }
                            if new_fname != old_fname {
                                if by_name.get(&old_fname) == Some(&existing_fidx) {
                                    by_name.remove(&old_fname);
                                }
                                if by_name_lower.get(&old_key) == Some(&existing_fidx) {
                                    by_name_lower.remove(&old_key);
                                }
                                used_lower.remove(&old_key);
                                by_name.insert(new_fname.clone(), existing_fidx);
                                by_name_lower
                                    .insert(normalized_filename_key(&new_fname), existing_fidx);
                                used_lower.insert(normalized_filename_key(&new_fname));
                            }
                            if let Some(ef) = existing_files_by_fidx.get_mut(&existing_fidx) {
                                *ef = job_file_from_nzb(
                                    nzo_id,
                                    existing_fidx,
                                    new_fname,
                                    file,
                                    sum_declared_bytes as u64,
                                );
                            }
                            existing_segs_by_fidx
                                .insert(existing_fidx, pending_segment_infos(file));
                            continue;
                        }
                    }

                    // New file (or Case 1 fresh allocation for deleted / already-verified PAR2 file).
                    let final_name = deduplicate_job_filename(&candidate_name, &mut used_lower);
                    let new_fidx = next_fidx;
                    next_fidx += 1;
                    by_name.insert(final_name.clone(), new_fidx);
                    by_name_lower.insert(normalized_filename_key(&final_name), new_fidx);
                    let new_mkey = archive_member_key(&final_name);
                    if new_mkey.is_structured() {
                        by_member_key.entry(new_mkey).or_insert(new_fidx);
                    }
                    insert_job_file_row(tx, nzo_id, new_fidx, file, &final_name)?;
                    added_segments += upsert_file_segments(
                        &mut upsert_seg_stmt,
                        nzo_id,
                        new_fidx,
                        &file.segments,
                    )?;
                    existing_files_by_fidx.insert(
                        new_fidx,
                        job_file_from_nzb(
                            nzo_id,
                            new_fidx,
                            final_name,
                            file,
                            file.declared_bytes(),
                        ),
                    );
                    existing_segs_by_fidx.insert(new_fidx, pending_segment_infos(file));
                }
            }
        }

        if !replaced_filenames.is_empty() {
            tx.execute(
                "DELETE FROM clean_restart_par2 WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        Self::reconcile_and_reset_retry_segments_in_tx(
            tx,
            nzo_id,
            clear_postproc_checkpoint || added_segments > 0 || !replaced_filenames.is_empty(),
        )?;

        let total: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(declared_bytes), 0) FROM job_segments WHERE nzo_id = ?1",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;

        let downloaded: i64 = tx
            .query_row(
                "SELECT COALESCE(SUM(COALESCE(decoded_len, declared_bytes)), 0)
                 FROM job_segments WHERE nzo_id = ?1 AND state = 'verified'",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;

        let refreshed_post_date: Option<i64> = tx
            .query_row(
                "SELECT MIN(post_date) FROM job_files
                 WHERE nzo_id = ?1 AND deleted = 0 AND post_date > 0",
                params![nzo_id],
                |r| r.get(0),
            )
            .map_err(db_err)?;

        reconcile_retry_password_and_nzb_in_tx(
            tx,
            &RetryPasswordReconcileCtx {
                nzo_id,
                pre_meta: &pre_meta,
                new_nzb,
                explicit_password: new_password,
                plan: &eviction_plan,
                any_replaced_or_evicted: !replaced_filenames.is_empty() || added_segments > 0,
                secret_store,
            },
            &mut reclaim_candidates,
        )?;

        tx.execute(
            "UPDATE jobs SET bytes_total = ?2, bytes_downloaded = MIN(?3, ?2),
                             post_date = COALESCE(?4, post_date)
             WHERE nzo_id = ?1 AND published = 0",
            params![nzo_id, total, downloaded, refreshed_post_date],
        )
        .map_err(db_err)?;

        Self::finalize_retry_queue_reset_in_tx(
            tx,
            nzo_id,
            None,
            "Queued",
            secret_store,
            &mut reclaim_candidates,
        )?;

        Ok((added_segments, replaced_filenames, reclaim_candidates))
    }

    /// Reconcile PAR2 recovery flags, reset non-verified segments back to `pending`, and
    /// drop stale post-processing checkpoints when segments changed or `force_clear_checkpoint` is set.
    fn reconcile_and_reset_retry_segments_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        force_clear_checkpoint: bool,
    ) -> Result<usize> {
        Self::reconcile_par2_recovery_flags_on_conn(tx, Some(nzo_id))?;
        let reset_count = tx
            .execute(
                "UPDATE job_segments SET state = 'pending', attempts = 0
                 WHERE nzo_id = ?1 AND state != 'verified'",
                params![nzo_id],
            )
            .map_err(db_err)?;
        if force_clear_checkpoint || reset_count > 0 {
            tx.execute(
                "DELETE FROM postproc_checkpoints WHERE nzo_id = ?1",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }
        Ok(reset_count)
    }

    /// Apply optional retry password override, transition an unpublished job to `target_status`
    /// while bumping `retry_count`, clear enqueue-only `Paused` priority, and remove stale history.
    pub(super) fn finalize_retry_queue_reset_in_tx(
        tx: &rusqlite::Transaction<'_>,
        nzo_id: &str,
        new_password: Option<&str>,
        target_status: &str,
        secret_store: Option<&SecretStore>,
        reclaim_candidates: &mut Vec<String>,
    ) -> Result<()> {
        if let Some(pw) = new_password {
            let existing_pw = secret_lifecycle::query_job_opt_col(
                tx,
                "SELECT password FROM jobs WHERE nzo_id = ?1",
                nzo_id,
            )?
            .flatten();
            let protected = secret_lifecycle::protect_password_reusing(
                secret_store,
                existing_pw.as_deref(),
                Some(pw),
                reclaim_candidates,
            )?;
            tx.execute(
                "UPDATE jobs SET password = ?2 WHERE nzo_id = ?1",
                params![nzo_id, protected],
            )
            .map_err(db_err)?;
        }
        tx.execute(
            "UPDATE jobs SET status = ?2, paused = 0, fail_message = '',
                             completed_at = NULL, published = 0, retry_count = retry_count + 1
             WHERE nzo_id = ?1 AND published = 0",
            params![nzo_id, target_status],
        )
        .map_err(db_err)?;
        Self::clear_paused_priority(tx, nzo_id)?;
        if secret_store.is_some() {
            secret_lifecycle::collect_history_secret_refs_on_conn(tx, nzo_id, reclaim_candidates)?;
        }
        tx.execute("DELETE FROM history WHERE nzo_id = ?1", params![nzo_id])
            .map_err(db_err)?;
        Ok(())
    }

    /// Paused is an enqueue-only priority. A resumed job must be schedulable
    /// even if it was saved as Queued with priority -2 by an older version.
    fn clear_paused_priority(tx: &rusqlite::Transaction<'_>, nzo_id: &str) -> Result<()> {
        tx.execute(
            "UPDATE jobs SET priority = ?2 WHERE nzo_id = ?1 AND priority = ?3",
            params![nzo_id, Priority::Normal.as_i32(), Priority::Paused.as_i32()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Merge missing files/segments from a supplemental NZB into an existing retryable job.
    /// Already-verified segments from the same Usenet source are preserved untouched;
    /// incompatible replacements cleanly replace non-deleted non-PAR2 files (incomplete or
    /// already completed) and incomplete PAR2 files in place.
    pub fn merge_retry_nzb(&self, nzo_id: &str, new_nzb: &NzbDocument) -> Result<usize> {
        self.merge_retry_nzb_detailed(nzo_id, new_nzb)
            .map(|(added, _)| added)
    }

    /// Like [`Self::merge_retry_nzb`], also returning the filenames of files whose segments
    /// were incompatibly replaced or evicted so the caller can remove stale on-disk files.
    pub fn merge_retry_nzb_detailed(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
    ) -> Result<(usize, Vec<String>)> {
        let disk_ctx = self.load_retry_disk_context(nzo_id)?;
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            if let Err(reason) =
                Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Failed", "Queued", "Paused"])?
            {
                return Err(NzbError::Database(reason));
            }
            let (added, replaced, candidates) =
                self.merge_retry_nzb_in_tx(&tx, nzo_id, new_nzb, None, false, &disk_ctx)?;
            reclaim.extend(candidates);
            tx.commit().map_err(db_err)?;
            Ok((added, replaced))
        })
    }

    /// Atomically validate that `nzo_id` is still in `Queued` or `Paused` (and unpublished)
    /// inside a single SQLite transaction, merge a supplemental NZB, clear any stale postproc
    /// checkpoint, update optional password, and remove any stale history row.
    pub fn merge_retry_nzb_in_place_tx(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
    ) -> Result<std::result::Result<usize, String>> {
        self.merge_retry_nzb_in_place_detailed_tx(nzo_id, new_nzb, new_password)
            .map(|res| res.map(|(added, _)| added))
    }

    /// Like [`Self::merge_retry_nzb_in_place_tx`], also returning replaced filenames for
    /// post-commit on-disk cleanup.
    pub fn merge_retry_nzb_in_place_detailed_tx(
        &self,
        nzo_id: &str,
        new_nzb: &NzbDocument,
        new_password: Option<&str>,
    ) -> Result<std::result::Result<(usize, Vec<String>), String>> {
        let disk_ctx = self.load_retry_disk_context(nzo_id)?;
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            if let Err(reason) =
                Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Queued", "Paused"])?
            {
                return Ok(Err(reason));
            }
            let (added, replaced, candidates) =
                self.merge_retry_nzb_in_tx(&tx, nzo_id, new_nzb, new_password, true, &disk_ctx)?;
            reclaim.extend(candidates);
            tx.commit().map_err(db_err)?;
            Ok(Ok((added, replaced)))
        })
    }

    /// Reset only missing/failed segments back to pending for missing-only retry.
    /// Refuses published or non-retryable jobs inside the same SQLite transaction.
    pub fn reset_missing_segments_for_retry(
        &self,
        nzo_id: &str,
        new_password: Option<String>,
    ) -> Result<usize> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            if let Err(reason) =
                Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Failed", "Queued", "Paused"])?
            {
                return Err(NzbError::Database(reason));
            }
            let reset_count = Self::reconcile_and_reset_retry_segments_in_tx(&tx, nzo_id, false)?;
            Self::finalize_retry_queue_reset_in_tx(
                &tx,
                nzo_id,
                new_password.as_deref(),
                "Queued",
                self.secret_store.as_deref(),
                reclaim,
            )?;
            tx.commit().map_err(db_err)?;
            Ok(reset_count)
        })
    }

    /// Atomically validate inside one SQLite transaction that `nzo_id` is still `Queued` or
    /// `Paused` (and unpublished) before transitioning it for an in-place retry (either directly
    /// to `Verifying` when `resume_in_postproc && status == 'Paused'` or resetting missing
    /// segments back to `Queued`). Prevents concurrent completion/publish from being overwritten.
    pub fn retry_in_place_tx(
        &self,
        nzo_id: &str,
        new_password: Option<String>,
        resume_in_postproc: bool,
    ) -> Result<std::result::Result<(), String>> {
        self.with_secret_reclaim(|reclaim| {
            let mut conn = self.conn.lock();
            let tx = conn.transaction().map_err(db_err)?;
            let current_status =
                match Self::check_retry_eligible_in_tx(&tx, nzo_id, &["Queued", "Paused"])? {
                    Ok(st) => st,
                    Err(reason) => return Ok(Err(reason)),
                };
            let target_status = if resume_in_postproc && current_status == "Paused" {
                "Verifying"
            } else {
                Self::reconcile_and_reset_retry_segments_in_tx(&tx, nzo_id, true)?;
                "Queued"
            };
            Self::finalize_retry_queue_reset_in_tx(
                &tx,
                nzo_id,
                new_password.as_deref(),
                target_status,
                self.secret_store.as_deref(),
                reclaim,
            )?;
            tx.commit().map_err(db_err)?;
            Ok(Ok(()))
        })
    }

    /// Atomically resume a non-terminal job inside one SQLite transaction. Leaves `Completed`,
    /// `Failed`, and `Deleted` rows untouched and returns `Ok(false)` for them or missing rows.
    pub fn resume_job_tx(&self, nzo_id: &str, resume_in_postproc: bool) -> Result<bool> {
        self.resume_if_unchanged(nzo_id, resume_in_postproc, None)
    }

    /// A queue resume should start the remaining runnable files without
    /// silently undoing file selections made while the job was paused.
    pub fn resume_queue_job_tx(
        &self,
        id: &str,
        resume_in_postproc: bool,
        include_recovery: bool,
    ) -> Result<bool> {
        self.resume_impl(
            id,
            resume_in_postproc,
            None,
            FileResume::Queue { include_recovery },
        )
    }

    pub fn resume_after_file_edit(&self, id: &str) -> Result<bool> {
        self.resume_impl(id, false, None, FileResume::Preserve)
    }

    /// Automatic recovery must not override a manual pause, cancellation, or category edit
    /// committed while probing the filesystem.
    pub fn resume_if_unchanged(
        &self,
        nzo_id: &str,
        resume_in_postproc: bool,
        expected: Option<(&str, &str)>,
    ) -> Result<bool> {
        self.resume_impl(
            nzo_id,
            resume_in_postproc,
            expected,
            if expected.is_some() {
                FileResume::Preserve
            } else {
                FileResume::WholeGroup
            },
        )
    }

    fn resume_impl(
        &self,
        nzo_id: &str,
        resume_in_postproc: bool,
        expected: Option<(&str, &str)>,
        files: FileResume,
    ) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;

        let status: Option<String> = tx
            .query_row(
                "SELECT status FROM jobs WHERE nzo_id = ?1 AND
                 (?2 IS NULL OR (status = 'Paused' AND paused = 1 AND fail_message = ?2 AND category = ?3))",
                params![nzo_id, expected.map(|p| p.0), expected.map(|p| p.1)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;

        let Some(status) = status else {
            return Ok(false);
        };
        if matches!(status.as_str(), "Completed" | "Failed" | "Deleted") {
            return Ok(false);
        }

        let mut resume_in_postproc = resume_in_postproc;
        let release_files = match files {
            FileResume::WholeGroup => true,
            FileResume::Preserve => false,
            FileResume::Queue { include_recovery } => {
                // Check holds and runnable siblings under the same lock as the
                // status change. A group stalled solely on held files must
                // still be resumable with the normal queue button.
                let held: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM rpc_file_ids WHERE nzo_id=?1 AND paused<>0)",
                        [nzo_id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?;
                resume_in_postproc &= !held;
                let runnable = "SELECT EXISTS(SELECT 1 FROM job_files f
                    WHERE f.nzo_id=?1 AND f.deleted=0 AND f.completed=0
                      AND (?2 OR f.is_par2_recovery=0)
                      AND NOT EXISTS(SELECT 1 FROM rpc_file_ids r
                          WHERE r.nzo_id=f.nzo_id AND r.file_index=f.file_index AND r.paused<>0))";
                held && !tx
                    .query_row(runnable, params![nzo_id, include_recovery], |r| {
                        r.get::<_, bool>(0)
                    })
                    .map_err(db_err)?
            }
        };
        if !release_files && expected.is_none() {
            tx.execute(
                "UPDATE rpc_file_ids SET paused=1 WHERE nzo_id=? AND paused=2",
                [nzo_id],
            )
            .map_err(db_err)?;
        }
        let released = release_files
            && tx
                .execute(
                    "UPDATE rpc_file_ids SET paused=0 WHERE nzo_id=? AND paused<>0",
                    [nzo_id],
                )
                .map_err(db_err)?
                > 0;
        if status == "Paused" {
            let next_status = if resume_in_postproc && !released {
                "Verifying"
            } else {
                "Queued"
            };
            tx.execute(
                "UPDATE jobs SET paused = 0, status = ?2, fail_message = ''
                 WHERE nzo_id = ?1 AND status = 'Paused'",
                params![nzo_id, next_status],
            )
            .map_err(db_err)?;
        } else {
            tx.execute(
                "UPDATE jobs SET paused = 0
                 WHERE nzo_id = ?1 AND status NOT IN ('Completed', 'Failed', 'Deleted')",
                params![nzo_id],
            )
            .map_err(db_err)?;
        }

        Self::clear_paused_priority(&tx, nzo_id)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
}
