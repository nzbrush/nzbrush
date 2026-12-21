use super::*;

fn selection(id: &str, csv: &str) -> Option<Vec<usize>> {
    let mut seen = std::collections::HashSet::new();
    let prefix = format!("{id}_");
    csv.split(',')
        .map(|t| {
            let token = t.trim();
            let digits = token.strip_prefix(&prefix).unwrap_or(token);
            let idx = digits.parse::<usize>().ok()?;
            (idx <= i64::MAX as usize && seen.insert(idx)).then_some(idx)
        })
        .collect()
}

impl NzbEngine {
    /// Mirror the authoritative edit checks without bringing message IDs or
    /// the full NZB into the file drawer's refresh path.
    pub fn queue_file_details(
        &self,
        id: &str,
        job: Option<&JobRecord>,
    ) -> Result<(bool, Vec<nzbrush_core::state::QueueFileDetail>)> {
        let editable = job.is_some_and(|j| {
            j.nzo_id == id
                && !j.published
                && matches!(
                    j.status,
                    JobStatus::Queued | JobStatus::Paused | JobStatus::Downloading
                )
        }) && self.store.get_postproc_checkpoint(id)?.is_none();
        Ok((editable, self.store.queue_file_details(id)?))
    }

    /// Quiesce just this download before changing the file admission list.
    /// A dropped/expired drain never consumes an explicit user pause.
    pub fn edit_download_files(
        &self,
        id: &str,
        csv: &str,
        action: &str,
        step: usize,
    ) -> Result<bool> {
        let Some(indices) = selection(id, csv) else {
            return Ok(false);
        };
        let _editing = self.rpc_edit_guard();
        if !self.store.get_job(id)?.is_some_and(|j| {
            !j.published
                && matches!(
                    j.status,
                    JobStatus::Downloading | JobStatus::Paused | JobStatus::Queued
                )
        }) {
            return Ok(false);
        }
        let Some(_drain) = self.rpc_drain(id) else {
            return Ok(false);
        };
        let Some(job) = self.store.get_job(id)? else {
            return Ok(false);
        };
        if job.published
            || !matches!(job.status, JobStatus::Paused | JobStatus::Queued)
            || self.store.get_postproc_checkpoint(id)?.is_some()
        {
            return Ok(false);
        }
        let files = self.store.get_job_files(id)?;
        let by_index: HashMap<_, _> = files
            .iter()
            .filter(|f| !f.deleted)
            .map(|f| (f.file_index, f))
            .collect();
        if indices.iter().any(|idx| !by_index.contains_key(idx)) {
            return Ok(false);
        }
        let held = self.store.rpc_paused_files(id)?;
        let restart = matches!(action, "resume_nzf" | "retry_nzf" | "delete_nzf")
            && (action == "retry_nzf" || indices.iter().any(|i| held.contains(i)))
            && self.store.rpc_file_stop(id)?;
        let changed = match action {
            "pause_nzf" | "resume_nzf" => {
                if indices.iter().any(|idx| {
                    by_index[idx].completed
                        || (action == "pause_nzf"
                            && (by_index[idx].is_par2_recovery || held.contains(idx)))
                        || (action == "resume_nzf" && !held.contains(idx))
                }) {
                    return Ok(false);
                }
                self.store.rpc_file_ids(id)?;
                self.rpc_edit_files(
                    id,
                    &indices,
                    if action == "pause_nzf" {
                        "filepause"
                    } else {
                        "fileresume"
                    },
                    0,
                )?
            }
            "delete_nzf" => {
                if indices.len() == by_index.len() {
                    return Ok(false);
                }
                self.rpc_edit_files(id, &indices, "filedelete", 0)?
            }
            "retry_nzf" if indices.len() == 1 => {
                self.restart_download_file(&job, by_index[&indices[0]])?
            }
            "retry_nzf" => false,
            dir if matches!(dir, "top" | "bottom" | "up" | "down")
                || dir.parse::<usize>().is_ok() =>
            {
                self.move_job_files_direction(id, csv, dir, step.min(by_index.len()))?
            }
            _ => false,
        };
        if changed {
            // A cached DirectUnpack session refers to the previous admission order.
            self.discard_paused_unpack(id);
            if restart
                && self
                    .store
                    .get_job(id)?
                    .is_some_and(|j| j.status == JobStatus::Paused)
            {
                self.resume_after_file_edit(id)?;
            }
        }
        Ok(changed)
    }

    fn restart_download_file(&self, job: &JobRecord, file: &JobFileRecord) -> Result<bool> {
        let id = &job.nzo_id;
        let cfg = self.config_snapshot();
        let root = &job.work_dir;
        if file.is_par2_recovery
            || Path::new(id).file_name() != Some(id.as_ref())
            || root != &cfg.download_dir.join(id)
            || root.is_symlink()
            || file.filename.is_empty()
            || Path::new(&file.filename).file_name() != Some(file.filename.as_ref())
        {
            return Ok(false);
        }
        let dir = canonical_or_normalized(root);
        if is_protected_root_dir(&dir, &cfg)
            || dir.starts_with(canonical_or_normalized(&cfg.admin_dir))
            || self.is_dir_shared_with_other_records(&dir, id)
        {
            return Ok(false);
        }
        let path = root.join(&file.filename);
        let present = match path.symlink_metadata() {
            Ok(m) if m.is_file() => true,
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        if !self
            .store
            .reset_download_file(id, file.file_index, &file.filename)?
        {
            return Ok(false);
        }
        self.clean_resume_cache
            .lock()
            .remove(&(id.clone(), file.file_index));
        self.clean_par2_cache.lock().remove(id);
        self.discard_paused_unpack(id);
        if present {
            std::fs::remove_file(path)?;
        }
        Ok(true)
    }
}
