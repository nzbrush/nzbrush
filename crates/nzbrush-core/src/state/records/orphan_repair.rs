use super::super::sql::{build_orphan_job_record, db_err, query_rows};
use super::super::*;

impl StateStore {
    /// Check whether `dir` (after canonical/lexical normalization) is still owned by an active
    /// or retryable `Failed` job in `jobs`, optionally excluding `excluding_nzo_id`.
    pub fn is_work_dir_owned(&self, dir: &Path, excluding_nzo_id: Option<&str>) -> Result<bool> {
        let target = sql::normalize_work_dir_path(dir);
        let owners = self.list_work_dir_owner_jobs()?;
        for job in owners {
            if excluding_nzo_id.is_some_and(|ex| ex == job.nzo_id) {
                continue;
            }
            if sql::job_owned_work_dirs(&job)
                .into_iter()
                .any(|owned| owned == target)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Detect orphaned job directories in `download_dir` not owned by any active or retryable `Failed` job.
    pub fn find_orphan_dirs(&self, download_dir: &Path) -> Result<Vec<PathBuf>> {
        if !download_dir.exists() {
            return Ok(Vec::new());
        }
        let owners: Vec<JobRecord> = self.list_work_dir_owner_jobs()?;
        let mut owned_dirs: std::collections::HashSet<PathBuf> =
            std::collections::HashSet::with_capacity(owners.len() * 2);
        for j in &owners {
            for d in sql::job_owned_work_dirs(j) {
                owned_dirs.insert(d);
            }
            owned_dirs.insert(j.work_dir.clone());
        }

        // Manual completion leaves the failed download intact. Do not turn it
        // back into a paused orphan on restart while its history is retained.
        for work in query_rows(
            &self.read_conn(),
            "SELECT j.work_dir FROM jobs j JOIN history h USING(nzo_id)
             WHERE j.status='Completed' AND j.published=0 AND h.status='Completed'",
            [],
            |row| row.get::<_, String>(0),
        )? {
            owned_dirs.insert(sql::normalize_work_dir_path(Path::new(&work)));
        }
        let mut orphans = Vec::new();
        for entry in std::fs::read_dir(download_dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || fname.starts_with("_UNPACK_") {
                continue;
            }
            if owned_dirs.contains(&path) {
                continue;
            }
            let normalized = sql::normalize_work_dir_path(&path);
            if owned_dirs.contains(&normalized) {
                continue;
            }
            // Retry rekeys the job but keeps its original scratch directory.
            // Check the published path directly, retaining the ID lookup for
            // aliases (e.g. the download root changed from a symlink).
            let published_dirs = query_rows(
                &self.read_conn(),
                "SELECT work_dir FROM jobs WHERE published=1 AND status='Completed'
                 AND work_dir IN (?1, ?2)
                 UNION ALL
                 SELECT work_dir FROM jobs WHERE nzo_id=?3 AND published=1 AND status='Completed'",
                params![path.to_string_lossy(), normalized.to_string_lossy(), fname],
                |row| row.get::<_, String>(0),
            )?;
            if published_dirs.iter().any(|dir| {
                Path::new(dir) == path || sql::normalize_work_dir_path(Path::new(dir)) == normalized
            }) {
                continue;
            }
            orphans.push(path);
        }
        orphans.sort();
        Ok(orphans)
    }

    /// Remove redundant zero-progress `orphan_recovery` rows that point to the exact same
    /// normalized working directory as an existing retryable `Failed` job.
    /// Deletes ONLY the redundant DB row; never modifies disk files or the original job/history.
    fn prune_redundant_orphan_recovery_jobs(&self) -> Result<Vec<String>> {
        let owners = self.list_work_dir_owner_jobs()?;
        let mut by_dir: HashMap<PathBuf, Vec<JobRecord>> = HashMap::new();
        for job in owners {
            by_dir
                .entry(sql::normalize_work_dir_path(&job.work_dir))
                .or_default()
                .push(job);
        }

        let mut pruned = Vec::new();
        for group in by_dir.into_values() {
            if group.len() < 2 {
                continue;
            }
            let has_original_failed_owner = group
                .iter()
                .any(|j| j.status == JobStatus::Failed && j.source.kind != "orphan_recovery");
            if !has_original_failed_owner {
                continue;
            }
            for dup in &group {
                if dup.source.kind != "orphan_recovery"
                    || dup.status != JobStatus::Paused
                    || dup.bytes_downloaded != 0
                    || dup.retry_count != 0
                {
                    continue;
                }
                let verified_segs: i64 = {
                    let conn = self.read_conn();
                    conn.query_row(
                        "SELECT COUNT(*) FROM job_segments WHERE nzo_id = ?1 AND state = 'verified'",
                        params![dup.nzo_id],
                        |r| r.get(0),
                    )
                    .map_err(db_err)?
                };
                if verified_segs == 0 && self.delete_job(&dup.nzo_id)? {
                    pruned.push(dup.nzo_id.clone());
                }
            }
        }
        pruned.sort();
        Ok(pruned)
    }

    /// Resolve a safe display name and original `.nzb` filename for an orphan directory.
    ///
    /// Resolution order:
    /// 1. If the directory basename matches a prior `jobs` or `history` record (`nzo_id`) AND
    ///    the parsed NZB `content_hash` matches that record, restore that record's display name
    ///    (preserving user renames) and original `.nzb` filename. Never matches unrelated rows
    ///    solely by `content_hash`.
    /// 2. Otherwise (true orphan or ID/hash mismatch), fall back safely to:
    ///    a) trusted `<meta type="title">` when unambiguous (`!title_conflict`),
    ///    b) non-internal `.nzb` filename stem inside the orphan directory,
    ///    c) unanimous bracketed release name across multiple `<file subject="...">` entries,
    ///    d) safe sanitized folder basename, or `"orphan_job"`.
    pub fn resolve_orphan_metadata(
        &self,
        orphan_dir: &Path,
        nzb_path: &Path,
        parsed: &NzbDocument,
    ) -> Result<ResolvedOrphanMetadata> {
        let folder_name = orphan_dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let nzb_basename = nzb_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        // Tier 1: Exact ID lookup in `jobs` / `history` cross-checked against NZB `content_hash`.
        if !folder_name.is_empty() && !parsed.content_hash.is_empty() {
            if let Some(old_job) = self.get_job(&folder_name)? {
                if !old_job.content_hash.is_empty() && old_job.content_hash == parsed.content_hash {
                    if let Some(restored_name) = crate::nzb::sanitize_safe_job_name(&old_job.name)
                        .filter(|n| !crate::nzb::is_internal_job_id(n))
                    {
                        let mut orig_nzb = old_job
                            .source
                            .original_filename
                            .as_deref()
                            .and_then(crate::nzb::sanitize_safe_job_name)
                            .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
                        if orig_nzb.is_none() {
                            if let Some(old_hist) = self.get_history_item(&folder_name)? {
                                if old_hist.content_hash == parsed.content_hash {
                                    orig_nzb =
                                        crate::nzb::sanitize_safe_job_name(&old_hist.nzb_name)
                                            .filter(|f| {
                                                !crate::nzb::is_internal_saved_nzb_filename(f)
                                            });
                                }
                            }
                        }
                        let original_filename =
                            orig_nzb.or_else(|| Some(format!("{restored_name}.nzb")));
                        return Ok(ResolvedOrphanMetadata {
                            name: restored_name,
                            original_filename,
                            matched_previous_nzo_id: Some(old_job.nzo_id),
                        });
                    }
                }
            } else if let Some(old_hist) = self.get_history_item(&folder_name)? {
                if !old_hist.content_hash.is_empty() && old_hist.content_hash == parsed.content_hash
                {
                    if let Some(restored_name) = crate::nzb::sanitize_safe_job_name(&old_hist.name)
                        .filter(|n| !crate::nzb::is_internal_job_id(n))
                    {
                        let orig_nzb = crate::nzb::sanitize_safe_job_name(&old_hist.nzb_name)
                            .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
                        let original_filename =
                            orig_nzb.or_else(|| Some(format!("{restored_name}.nzb")));
                        return Ok(ResolvedOrphanMetadata {
                            name: restored_name,
                            original_filename,
                            matched_previous_nzo_id: Some(old_hist.nzo_id),
                        });
                    }
                }
            }
        }

        // Tier 2: Safe orphan fallbacks (never matching unrelated records solely by content_hash).
        let explicit_nzb_file = crate::nzb::sanitize_safe_job_name(&nzb_basename)
            .filter(|f| !crate::nzb::is_internal_saved_nzb_filename(f));
        let explicit_nzb_stem = explicit_nzb_file.as_deref().and_then(|f| {
            let stem = f
                .strip_suffix(".nzb")
                .or_else(|| f.strip_suffix(".NZB"))
                .unwrap_or(f);
            crate::nzb::is_trusted_orphan_title(stem)
        });
        let trusted_meta_title = if !parsed.meta.title_conflict {
            parsed
                .meta
                .title
                .as_deref()
                .and_then(crate::nzb::is_trusted_orphan_title)
        } else {
            None
        };
        let consistent_subject_name =
            crate::nzb::extract_consistent_subject_release_name(&parsed.files);
        let safe_folder_name = crate::nzb::sanitize_safe_job_name(&folder_name);

        let (name, derived_meaningful_name) = if let Some(title) = trusted_meta_title {
            (title, true)
        } else if let Some(stem) = explicit_nzb_stem {
            (stem, true)
        } else if let Some(subj_release) = consistent_subject_name {
            (subj_release, true)
        } else if let Some(folder) = safe_folder_name {
            let meaningful = !crate::nzb::is_internal_job_id(&folder);
            (folder, meaningful)
        } else {
            ("orphan_job".to_string(), false)
        };

        let original_filename = if let Some(real_nzb) = explicit_nzb_file {
            Some(real_nzb)
        } else if derived_meaningful_name {
            Some(format!("{name}.nzb"))
        } else if !nzb_basename.is_empty() {
            Some(nzb_basename)
        } else {
            Some("__nzbrush_job.nzb".to_string())
        };

        Ok(ResolvedOrphanMetadata {
            name,
            original_filename,
            matched_previous_nzo_id: None,
        })
    }

    /// Perform Queue Repair: reset interrupted jobs to Queued/Paused, reconcile disk, recover orphans.
    pub fn queue_repair(&self, download_dir: &Path) -> Result<QueueRepairReport> {
        self.queue_repair_with(download_dir, &std::collections::HashSet::new(), false)
    }

    /// [`Self::queue_repair`] for a running engine: jobs in `busy` are owned by a live worker
    /// and left alone. An interrupted unpublished job past its transfer goes back to waiting
    /// post-processing. A published job whose script started without an exit record keeps
    /// its files; with `script_can_fail` its result is Failed, otherwise Completed.
    pub fn queue_repair_with(
        &self,
        download_dir: &Path,
        busy: &std::collections::HashSet<String>,
        script_can_fail: bool,
    ) -> Result<QueueRepairReport> {
        let _ = self.reconcile_par2_recovery_flags(None)?;
        let mut report = QueueRepairReport {
            pruned_duplicate_orphans: self.prune_redundant_orphan_recovery_jobs()?,
            ..Default::default()
        };
        let active = self.list_active_jobs()?;

        for mut job in active {
            if busy.contains(&job.nzo_id) {
                continue;
            }
            if job.published {
                // Already published before crash/shutdown: finalize as Completed without re-publishing!
                job.status = if job.status == JobStatus::RunningScript {
                    // The script may or may not have run to its end; nothing records it.
                    job.stage_log.push(StageLogEntry {
                        name: "Script".into(),
                        actions: vec![
                            "Script result unknown: interrupted before it exited; published files kept"
                                .into(),
                        ],
                    });
                    report.script_result_unknown_ids.push(job.nzo_id.clone());
                    if script_can_fail {
                        job.fail_message = "Files published; script result unknown".into();
                        JobStatus::Failed
                    } else {
                        JobStatus::Completed
                    }
                } else {
                    JobStatus::Completed
                };
                job.completed_at = Some(Timestamp::now().as_second());
                self.update_job(&job)?;
                report.finalized_published_jobs += 1;
                report.finalized_published_ids.push(job.nzo_id.clone());
                continue;
            }
            if job.status.is_postproc() && !job.paused {
                // Only resume directly into post-processing when `work_dir` still exists and
                // holds either an intact post-processing checkpoint, an explicitly fileless job,
                // or at least one non-internal file/directory on disk; if scratch files vanished
                // while `job_files` expects files, reset back to `Queued` so they re-download.
                let has_checkpoint_intact = match self.get_postproc_checkpoint(&job.nzo_id)? {
                    Some(cp) => {
                        let intact = job.work_dir.is_dir()
                            && matches!(cp.stage.as_str(), "unpack" | "cleanup" | "unwanted_ext")
                            && !cp.files.is_empty()
                            && cp.files.iter().all(|entry| {
                                crate::archive::safe_join_extract_path(
                                    &job.work_dir,
                                    &entry.relative_path,
                                    false,
                                )
                                .ok()
                                .and_then(|p| crate::par2::compute_file_prefix_16k_md5(&p).ok())
                                .is_some_and(|(len, md5)| {
                                    len == entry.file_len && md5 == entry.prefix_16k_md5
                                })
                            });
                        if !intact {
                            let _ = self.clear_postproc_checkpoint(&job.nzo_id);
                        }
                        intact
                    }
                    None => false,
                };
                let has_active_job_files =
                    self.get_job_files(&job.nzo_id)?.iter().any(|f| !f.deleted);
                let has_work_dir_payload = job.work_dir.is_dir()
                    && std::fs::read_dir(&job.work_dir).ok().is_some_and(|rd| {
                        rd.flatten().any(|e| {
                            let name = e.file_name();
                            let s = name.to_string_lossy();
                            !s.starts_with("__nzbrush_") && !s.starts_with("._nzbrush_")
                        })
                    });
                if !has_active_job_files
                    || (job.work_dir.is_dir() && (has_checkpoint_intact || has_work_dir_payload))
                {
                    if job.status != JobStatus::Verifying {
                        job.status = JobStatus::Verifying;
                        self.update_job(&job)?;
                    }
                    report.resumed_postproc_ids.push(job.nzo_id.clone());
                    continue;
                }
            }
            if matches!(
                job.status,
                JobStatus::Downloading
                    | JobStatus::Verifying
                    | JobStatus::Repairing
                    | JobStatus::Unpacking
                    | JobStatus::RunningScript
                    | JobStatus::Moving
            ) {
                job.status = if job.paused {
                    JobStatus::Paused
                } else {
                    JobStatus::Queued
                };
                self.update_job(&job)?;
                report.reset_jobs += 1;
            }
        }

        // Check orphan dirs containing a saved `__nzbrush_job.nzb` for recovery
        let orphans = match self.find_orphan_dirs(download_dir) {
            Ok(dirs) => dirs,
            Err(NzbError::Io(err)) => {
                // Preserve the repair results, especially the list of published jobs
                // the engine still needs to finalize in history.
                const MSG: &str = "Could not scan orphaned downloads. Check the download directory permissions and mount, then run queue repair.";
                tracing::warn!(kind = ?err.kind(), "{MSG}");
                let _ = self.record_warning("WARNING", MSG);
                report.orphan_scan_failed = true;
                return Ok(report);
            }
            Err(err) => return Err(err),
        };
        for orphan in orphans {
            if self.is_work_dir_owned(&orphan, None)? {
                continue;
            }
            let nzb_path = orphan.join("__nzbrush_job.nzb");
            if nzb_path.exists() {
                if let Ok(bytes) = std::fs::read(&nzb_path) {
                    if let Ok(parsed) = crate::nzb::parse_nzb(&bytes, true) {
                        if self.is_work_dir_owned(&orphan, None)? {
                            continue;
                        }
                        let resolved =
                            self.resolve_orphan_metadata(&orphan, &nzb_path, &parsed.document)?;
                        let order = self.next_queue_order()?;
                        let rec = build_orphan_job_record(&orphan, resolved, &parsed, order);
                        self.insert_job(&rec, &parsed.document)?;
                        report.recovered_orphans.push(rec.nzo_id);
                    }
                }
            } else {
                report.unrecoverable_orphans.push(orphan);
            }
        }

        Ok(report)
    }
}
