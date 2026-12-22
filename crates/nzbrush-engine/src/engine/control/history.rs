use super::*;

impl NzbEngine {
    pub(crate) fn record_history_entry(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
    ) -> Result<()> {
        self.record_history_entry_with_perf(job, download_time, postproc_time, None, None)
    }

    pub(crate) fn record_history_entry_with_perf(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
        perf_telemetry: Option<nzbrush_core::state::JobPerfTelemetry>,
        stage_timings: Option<nzbrush_core::state::StageTimings>,
    ) -> Result<()> {
        let mut rec = self.history_record_for(job, download_time, postproc_time);
        rec.perf_telemetry = perf_telemetry;
        rec.stage_timings = stage_timings;
        self.store.upsert_history(&rec)?;
        self.count_finished_job(job.status);
        Ok(())
    }

    pub(in crate::engine) fn count_finished_job(&self, status: JobStatus) {
        let slot = match status {
            JobStatus::Completed => 0,
            JobStatus::Failed => 1,
            _ => return,
        };
        self.jobs_finished[slot].fetch_add(1, Ordering::Relaxed);
    }

    /// Jobs that reached History as completed and as failed since the process started.
    pub fn finished_job_counts(&self) -> (u64, u64) {
        (
            self.jobs_finished[0].load(Ordering::Relaxed),
            self.jobs_finished[1].load(Ordering::Relaxed),
        )
    }

    /// Jobs owned by post-processing, projected as active History rows. A job that has
    /// finished its transfer but holds no PP slot yet reads `Queued`; claimed jobs carry
    /// their current stage under the public History names.
    pub fn active_postproc_history(&self) -> Result<Vec<ActiveHistoryRow>> {
        let running = self.active_postproc_ids.lock().clone();
        let fetching = self.par2_fetch_progress();
        let mut out = Vec::new();
        for job in self.store.list_active_jobs()? {
            if !job.status.is_postproc() || fetching.contains_key(&job.nzo_id) {
                continue;
            }
            let running = running.contains(&job.nzo_id);
            let status = match job.status {
                JobStatus::Verifying if !running => "Queued",
                JobStatus::Unpacking => "Extracting",
                JobStatus::RunningScript => "Running",
                other => other.as_str(),
            };
            let action_line = match job.status {
                JobStatus::RunningScript if running => format!("Running script: {}", job.script),
                _ => String::new(),
            };
            let progress = running
                .then(|| self.postproc_progress(&job.nzo_id))
                .flatten();
            let elapsed = progress.as_ref().map_or(0, |p| p.total_ms / 1000);
            let mut record = self.history_record_for(&job, 0, elapsed);
            record.status = status.to_string();
            // Not finished yet: no completion time.
            record.completed = 0;
            out.push(ActiveHistoryRow {
                record,
                running,
                progress,
                action_line,
                time_added: job.created_at,
            });
        }
        Ok(out)
    }

    pub(in crate::engine) fn history_record_for(
        &self,
        job: &JobRecord,
        download_time: u64,
        postproc_time: u64,
    ) -> HistoryRecord {
        let dir_path = job.final_dir.as_ref().unwrap_or(&job.work_dir);
        let path_str = dir_path.to_string_lossy().into_owned();
        let storage_str = if job.status == JobStatus::Completed {
            if let Some(ref fdir) = job.final_dir {
                single_file_storage_path(fdir)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path_str.clone())
            } else {
                path_str.clone()
            }
        } else {
            path_str.clone()
        };
        let total_bytes = if job.bytes_downloaded > 0 {
            job.bytes_downloaded
        } else {
            job.bytes_total
        };
        let cfg_snap = self.config_snapshot();
        let secrets = collect_config_secrets(&cfg_snap);
        let safe_fail_message = scrub_secrets_in_text(
            &sanitize_error_paths_for_config(&job.fail_message, &cfg_snap),
            &secrets,
        );
        let safe_stage_log: Vec<StageLogEntry> = job
            .stage_log
            .iter()
            .map(|e| StageLogEntry {
                name: e.name.clone(),
                actions: e
                    .actions
                    .iter()
                    .map(|a| scrub_secrets_in_text(a, &secrets))
                    .collect(),
            })
            .collect();
        HistoryRecord {
            nzo_id: job.nzo_id.clone(),
            name: scrub_secrets_in_text(&job.name, &secrets),
            nzb_name: job
                .source
                .original_filename
                .clone()
                .unwrap_or_else(|| format!("{}.nzb", job.name)),
            category: job.category.clone(),
            pp: match job.pp_level {
                PostProcessLevel::Download => "D".into(),
                PostProcessLevel::Repair => "R".into(),
                PostProcessLevel::Unpack => "U".into(),
                PostProcessLevel::Delete => "D".into(),
            },
            script: job.script.clone(),
            status: job.status.as_str().to_string(),
            fail_message: safe_fail_message,
            bytes: total_bytes,
            storage: storage_str,
            path: path_str,
            completed: job
                .completed_at
                .unwrap_or_else(|| Timestamp::now().as_second()),
            download_time,
            postproc_time,
            archived: false,
            stage_log: safe_stage_log,
            retry_count: job.retry_count,
            password: job.password.clone(),
            failure_url: job.failure_url.clone(),
            content_hash: job.content_hash.clone(),
            perf_telemetry: None,
            stage_timings: None,
        }
    }
}
