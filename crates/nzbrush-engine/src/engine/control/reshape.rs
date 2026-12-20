use super::*;
use std::fs;

const MARKER: &str = "__nzbrush_job.nzb";
fn conflict() -> NzbError {
    NzbError::Storage("Queue selection cannot be split or merged".into())
}

// Hide only the original recovery markers before replacing the rows, otherwise
// queue repair can resurrect the consumed jobs. Never remove a directory tree.
struct Marker {
    original: PathBuf,
    hidden: PathBuf,
    consumed: bool,
}
impl Drop for Marker {
    fn drop(&mut self) {
        if self.consumed {
            let _ = fs::remove_file(&self.hidden);
            if let Some(dir) = self.hidden.parent() {
                let _ = fs::remove_dir(dir);
            }
        } else if !self.original.exists() {
            let _ = fs::rename(&self.hidden, &self.original);
        }
    }
}

impl NzbEngine {
    pub fn reshape_queue(&self, ids: &[String], split: Option<&[usize]>) -> Result<Vec<String>> {
        let _restore = self.restore_gate.read();
        let root = self.config_snapshot().download_dir;
        if ids.len() > 32
            || self
                .active_streams
                .lock()
                .iter()
                .any(|s| ids.contains(&s.nzo_id))
        {
            return Err(conflict());
        }
        let mut sources = Vec::new();
        let mut markers = Vec::new();
        let mut bytes = 0;
        for id in ids {
            if !id.strip_prefix("NZBrush_nzo_").is_some_and(|suffix| {
                suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
            }) {
                return Err(conflict());
            }
            let job = self.store.get_job(id)?.ok_or_else(conflict)?;
            let dir = &job.work_dir;
            if job.status != JobStatus::Paused
                || !job.paused
                || job.password.is_some()
                || *dir != root.join(id)
                || !dir.symlink_metadata()?.is_dir()
                || fs::read_dir(dir)?.count() != 1
            {
                return Err(conflict());
            }
            let original = dir.join(MARKER);
            let info = original.symlink_metadata()?;
            if !info.is_file() || info.len() > 16 * 1024 * 1024 - bytes {
                return Err(conflict());
            }
            bytes += info.len();
            let xml = self.store.get_job_nzb_xml(id)?.ok_or_else(conflict)?;
            if fs::read(&original)? != xml.as_bytes() {
                return Err(conflict());
            }
            let hidden = dir.join(format!(".retiring-{}", uuid::Uuid::new_v4()));
            fs::rename(&original, &hidden)?;
            markers.push(Marker {
                original,
                hidden,
                consumed: false,
            });
            sources.push((job, xml));
        }
        // Write new recovery copies before the transaction, hidden from orphan
        // discovery. On failure the guard removes only its own staged file.
        let mut staged = Vec::new();
        let created = self
            .store
            .reshape_paused_jobs(&sources, split, |job, xml| {
                fs::create_dir(&job.work_dir)?;
                let marker = Marker {
                    original: job.work_dir.join(MARKER),
                    hidden: job.work_dir.join(".pending"),
                    consumed: true,
                };
                use std::io::Write;
                let mut out = fs::File::create_new(&marker.hidden)?;
                out.write_all(xml.as_bytes())?;
                out.sync_data()?;
                staged.push(marker);
                Ok(())
            })?;
        for marker in &mut markers {
            marker.consumed = true;
        }
        for marker in &mut staged {
            marker.consumed = false;
        }
        drop(staged);
        drop(markers);
        self.paused_jobs.lock().retain(|id| !ids.contains(id));
        self.notify_queue();
        Ok(created)
    }
}
