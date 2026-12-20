use super::*;

struct DrainGuard<'a> {
    engine: &'a NzbEngine,
    id: String,
}

impl Drop for DrainGuard<'_> {
    fn drop(&mut self) {
        self.engine.rpc_draining.lock().remove(&self.id);
        self.engine.notify_queue();
    }
}

impl NzbEngine {
    /// Pin the live database from numeric-ID resolution to the final write.
    /// Do not hold a recursive read lock across nested helpers or awaits.
    pub fn rpc_edit_guard(&self) -> impl Drop + '_ {
        let _gate = self.restore_gate.read();
        ActiveWorkerGuard::enter(&self.active_rpc_edits, &self.queue_notify)
    }

    /// Temporary admission barrier, deliberately independent of user pauses.
    /// A timeout, competing edit, or failed validation cannot consume a real
    /// pause or leave a job flagged as paused in SQLite.
    pub fn rpc_drain<'a>(&'a self, id: &str) -> Option<impl Drop + 'a> {
        self.rpc_drain_for(id, std::time::Duration::from_secs(5))
    }

    fn rpc_drain_for(&self, id: &str, timeout: std::time::Duration) -> Option<DrainGuard<'_>> {
        if !self.rpc_draining.lock().insert(id.to_string()) {
            return None;
        }
        let guard = DrainGuard {
            engine: self,
            id: id.to_owned(),
        };
        let start = std::time::Instant::now();
        while self.active_download_ids.lock().contains(id) {
            self.stop_active_streams_for_job(id);
            if start.elapsed() >= timeout {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Some(guard)
    }
    pub fn rpc_delete_group(&self, id: &str, cmd: &str) -> Result<bool> {
        let Some(_drain) = self.rpc_drain(id) else {
            return Ok(false);
        };
        let _gate = self.restore_gate.read();
        let Some(job) = self.store.get_job(id)? else {
            return Ok(false);
        };
        if !matches!(
            job.status,
            JobStatus::Paused | JobStatus::Queued | JobStatus::Fetching
        ) {
            return Ok(false);
        }
        if cmd == "groupfinaldelete" {
            if job.published
                || job.work_dir.is_symlink()
                || job.work_dir != self.config_snapshot().download_dir.join(id)
                || Path::new(id).file_name() != Some(id.as_ref())
            {
                return Ok(false);
            }
            let removed = self.delete_job(id, true)?;
            if removed && job.status == JobStatus::Fetching {
                self.rpc_fetch_changed.notify_waiters();
            }
            return Ok(removed);
        }
        let done = self.store.rpc_soft_delete(id, cmd)?;
        if done {
            if job.status == JobStatus::Fetching {
                self.rpc_fetch_changed.notify_waiters();
            }
            self.clear_resume_pause_state(id);
            self.clear_clean_resume_cache_for_job(id);
            self.notify_queue();
        }
        Ok(done)
    }
    pub fn rpc_final_history_delete(&self, id: &str) -> Result<bool> {
        let _gate = self.restore_gate.read();
        let Some(record) = self.store.get_history_item(id)? else {
            return Ok(false);
        };
        if !self.store.delete_history_item(id)? {
            return Ok(false);
        }
        if record.status == "Deleted" {
            self.sweep_rpc_retired()?;
        }
        Ok(true)
    }

    pub(in crate::engine) fn sweep_rpc_retired(&self) -> Result<()> {
        let cfg = self.config_snapshot();
        for id in self.store.rpc_retired_jobs()? {
            let Some(job) = self.store.get_job(&id)? else {
                continue;
            };
            if job.status != JobStatus::Deleted
                || job.published
                || !id
                    .strip_prefix("NZBrush_nzo_")
                    .is_some_and(|x| x.len() == 32 && x.bytes().all(|b| b.is_ascii_hexdigit()))
                || job.work_dir != cfg.download_dir.join(&id)
                || job.work_dir.is_symlink()
            {
                continue;
            }
            if self
                .delete_record_target_fs(&cfg, &id, Some(&job.work_dir), None)
                .0
            {
                self.store.delete_job(&id)?;
            }
        }
        Ok(())
    }

    pub fn rpc_return_deleted(self: &Arc<Self>, id: &str) -> Result<bool> {
        let Some(_drain) = self.rpc_drain(id) else {
            return Ok(false);
        };
        let _gate = self.restore_gate.read();
        if let Some(pf) = self.store.rpc_fetch_tombstone(id)? {
            return self.rpc_resume_fetch(id, pf);
        }
        let done = self.store.rpc_return_deleted(id, false)?;
        if done {
            self.clear_resume_pause_state(id);
            self.notify_queue()
        }
        Ok(done)
    }
    pub fn rpc_metadata(&self, id: &str, history: bool, field: &str, val: &str) -> Result<bool> {
        self.store.rpc_metadata(id, history, field, val)
    }
    pub fn rpc_edit_files(
        &self,
        id: &str,
        files: &[usize],
        cmd: &str,
        offset: i32,
    ) -> Result<bool> {
        let _gate = self.restore_gate.read();
        let active = self.active_download_ids.lock();
        if active.contains(id) {
            return Ok(false);
        }
        let Some(job) = self.store.get_job(id)? else {
            return Ok(false);
        };
        if !matches!(job.status, JobStatus::Paused | JobStatus::Queued) {
            return Ok(false);
        }
        let size = offset.unsigned_abs().min(10000) as usize;
        match cmd {
            "filepause" | "fileresume" => self.store.rpc_pause_files(id, files, cmd == "filepause"),
            "filedelete" => {
                let cfg = self.config_snapshot();
                let dir = canonical_or_normalized(&job.work_dir);
                if job.work_dir != cfg.download_dir.join(id)
                    || job.published
                    || !dir.starts_with(canonical_or_normalized(&cfg.download_dir))
                    || is_protected_root_dir(&dir, &cfg)
                    || dir.starts_with(canonical_or_normalized(&cfg.admin_dir))
                    || self.is_dir_shared_with_other_records(&dir, id)
                    || job.work_dir.is_symlink()
                {
                    return Ok(false);
                }
                let rows = self.store.get_job_files(id)?;
                for &idx in files {
                    if !rows.iter().any(|f| {
                        f.file_index == idx
                            && !f.completed
                            && !f.deleted
                            && Path::new(&f.filename).file_name() == Some(f.filename.as_ref())
                    }) {
                        return Ok(false);
                    }
                }
                for &idx in files {
                    if !self.delete_job_file(id, idx)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            "filereorder" => self.store.rpc_reorder_files(id, files),
            "filemovetop" => self.store.reorder_job_files(id, files, 0),
            "filemovebottom" => self.store.reorder_job_files(id, files, usize::MAX),
            "filemoveoffset" if size > 0 => self.store.move_job_files_direction(
                id,
                files,
                if offset < 0 { "up" } else { "down" },
                size,
            ),
            _ => Ok(false),
        }
    }
    pub fn rpc_post_delete(&self, id: &str) -> Result<bool> {
        let _gate = self.restore_gate.read();
        let _claim = self.postproc_claim_lock.lock();
        if self.active_postproc_ids.lock().contains(id) {
            return Ok(self.cancel_postproc(id));
        }
        if self.active_download_ids.lock().contains(id) {
            return Ok(false);
        }
        let deleted = self.store.rpc_soft_delete(id, "postdelete")?;
        if deleted {
            self.pending_postproc.lock().remove(id);
            self.notify_queue();
        }
        Ok(deleted)
    }

    /// PostMove* and their GroupMove* replacements reorder only pending PP
    /// slots. A running worker or a download in an intervening slot stays put.
    pub fn rpc_post_order(&self, ids: &[String], cmd: &str, param: &str) -> Result<bool> {
        let offset = match cmd {
            "postmovetop" | "groupmovetop" => i32::MIN,
            "postmovebottom" | "groupmovebottom" => i32::MAX,
            "postmoveoffset" | "groupmoveoffset" => match param.parse::<i32>() {
                Ok(n) => n,
                Err(_) => return Ok(false),
            },
            _ => return Ok(false),
        };
        let _gate = self.restore_gate.read();
        let _claim = self.postproc_claim_lock.lock();
        let mut jobs = self.store.list_active_jobs()?;
        let mut busy = self.active_download_ids.lock().clone();
        busy.extend(self.active_postproc_ids.lock().iter().cloned());
        let selected: HashSet<_> = ids.iter().collect();
        let slots: Vec<_> = jobs
            .iter()
            .enumerate()
            .filter_map(|(i, j)| {
                (j.status == JobStatus::Verifying && !busy.contains(&j.nzo_id)).then_some(i)
            })
            .collect();
        if selected.is_empty()
            || slots
                .iter()
                .filter(|&&i| selected.contains(&jobs[i].nzo_id))
                .count()
                != ids.len()
        {
            return Ok(false);
        }
        for same_priority in slots
            .chunk_by(|&a, &b| jobs[a].priority == jobs[b].priority)
            .map(<[_]>::to_vec)
            .collect::<Vec<_>>()
        {
            // Keep selected IDs in queue order, shifting by the requested
            // number of unselected neighbours. No loops proportional to offset.
            let mut order = same_priority;
            if offset > 0 {
                order.reverse()
            }
            let mut target = vec![None; order.len()];
            let mut remaining = Vec::new();
            let mut taken = 0;
            for (pos, &idx) in order.iter().enumerate() {
                if selected.contains(&jobs[idx].nzo_id) {
                    target[taken.max(pos.saturating_sub(offset.unsigned_abs() as usize))] =
                        Some(jobs[idx].clone());
                    taken += 1;
                } else {
                    remaining.push(jobs[idx].clone());
                }
            }
            let mut remaining = remaining.into_iter();
            for (idx, job) in order.into_iter().zip(target) {
                jobs[idx] =
                    job.unwrap_or_else(|| remaining.next().expect("one output per pending job"));
            }
        }
        self.store.persist_queue_order(&jobs)?;
        self.notify_queue();
        Ok(true)
    }

    pub fn rpc_order(&self, ids: &[String], cmd: &str, param: &str) -> Result<bool> {
        let _gate = self.restore_gate.read();
        let mut jobs = self.list_active_jobs()?;
        let positions: Vec<_> = jobs
            .iter()
            .enumerate()
            .filter(|(_, j)| !j.status.is_postproc() && (ids.is_empty() || ids.contains(&j.nzo_id)))
            .map(|(i, _)| i)
            .collect();
        if !ids.is_empty() && positions.len() != ids.len() {
            return Ok(false);
        }
        if cmd == "groupsort" {
            let mut selected: Vec<_> = positions.iter().map(|&i| jobs[i].clone()).collect();
            let prop = param.trim_end_matches(['+', '-']);
            if !matches!(prop, "name" | "size" | "left" | "priority" | "category") {
                return Ok(false);
            }
            let mut reverse = param.ends_with('-');
            for _ in 0..2 {
                selected.sort_by(|a, b| {
                    let ord = match prop {
                        "name" => a.name.cmp(&b.name),
                        "category" => a.category.cmp(&b.category),
                        "size" => a.bytes_total.cmp(&b.bytes_total),
                        "left" => a
                            .bytes_total
                            .saturating_sub(a.bytes_downloaded)
                            .cmp(&b.bytes_total.saturating_sub(b.bytes_downloaded)),
                        _ => a.priority.as_i32().cmp(&b.priority.as_i32()),
                    };
                    b.priority
                        .as_i32()
                        .cmp(&a.priority.as_i32())
                        .then(if reverse { ord.reverse() } else { ord })
                });
                if reverse
                    || param.ends_with('+')
                    || positions
                        .iter()
                        .zip(&selected)
                        .any(|(&i, j)| jobs[i].nzo_id != j.nzo_id)
                {
                    break;
                }
                reverse = true;
            }
            for (i, j) in positions.into_iter().zip(selected) {
                jobs[i] = j
            }
        } else {
            let Ok(offset) = param.parse::<i32>() else {
                return Ok(false);
            };
            let selected: HashSet<_> = ids.iter().collect();
            for _ in 0..jobs.len().min(offset.unsigned_abs() as usize) {
                let mut changed = false;
                for x in 1..jobs.len() {
                    let i = if offset < 0 { x } else { jobs.len() - x };
                    let (a, b) = if offset < 0 { (i, i - 1) } else { (i - 1, i) };
                    if selected.contains(&jobs[a].nzo_id)
                        && !selected.contains(&jobs[b].nzo_id)
                        && jobs[a].priority == jobs[b].priority
                        && !jobs[b].status.is_postproc()
                    {
                        jobs.swap(a, b);
                        changed = true;
                    }
                }
                if !changed {
                    break;
                }
            }
        }
        self.store.persist_queue_order(&jobs)?;
        self.notify_queue();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rpc_drain_timeout_and_final_delete_do_not_steal_pauses_or_deadlock() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config::with_base_dir(tmp.path().join("data"));
        let e = NzbEngine::new(cfg.clone()).unwrap();
        let edit = e.rpc_edit_guard();
        assert!(e.run_sqlite_maintenance(true).is_err());
        drop(edit);
        assert!(e.run_sqlite_maintenance(true).is_ok());
        let xml=br#"<nzb><file poster="u" date="1700000000" subject="sample.bin yEnc (1/1)"><groups><group>alt.test</group></groups><segments><segment bytes="128" number="1">a@test</segment></segments></file></nzb>"#;
        let id = e
            .add_nzb_bytes("sample.nzb", xml, Default::default())
            .await
            .unwrap()
            .nzo_ids
            .remove(0);
        let (_, worker) = e.claim_next_downloadable_job().unwrap().unwrap();
        assert!(e.rpc_drain_for(&id, std::time::Duration::ZERO).is_none());
        assert!(!e.is_job_paused(&id));
        assert!(!e.rpc_draining.contains(&id));
        assert!(!e.get_job(&id).unwrap().unwrap().paused);
        e.pause_job(&id).unwrap();
        assert!(e.rpc_drain_for(&id, std::time::Duration::ZERO).is_none());
        assert!(e.is_job_paused(&id));
        drop(worker);
        let edit = e.rpc_drain(&id).unwrap();
        assert!(e.rpc_drain(&id).is_none());
        assert!(e.is_job_paused(&id));
        e.resume_job(&id).unwrap();
        assert!(e.claim_next_downloadable_job().unwrap().is_none());
        drop(edit);
        assert!(e.claim_next_downloadable_job().unwrap().is_some());
        let staging = cfg.complete_dir.join(format!(".nzbrush_unpack_{id}"));
        std::fs::create_dir_all(&staging).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(e.rpc_delete_group(&id, "groupfinaldelete"));
        });
        assert!(rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("staging cleanup tried to re-lock active downloads")
            .unwrap());
        assert!(!staging.exists());
    }
}
