use super::*;
use std::collections::HashSet;

fn conflict() -> NzbError {
    NzbError::Storage("Queue selection changed or not safe to split or merge".into())
}

fn independent(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.rsplit_once('.').map(|(_, s)| s),
        Some(
            "mp4"
                | "mkv"
                | "avi"
                | "mov"
                | "webm"
                | "m4v"
                | "mp3"
                | "m4a"
                | "flac"
                | "wav"
                | "ogg"
                | "pdf"
                | "epub"
                | "txt"
                | "jpg"
                | "png"
                | "jpeg"
        )
    )
}

fn validate(job: &JobRecord, first: &JobRecord) -> Result<()> {
    if job.status != JobStatus::Paused
        || !job.paused
        || job.bytes_downloaded != 0
        || job.published
        || job.pre_check_done
        || job.recovered_incomplete
        || !job.fail_message.is_empty()
        || job.retry_count != 0
        || job.duplicate_of.is_some()
        || job.password.is_some()
        || job.failure_url.is_some()
        || job.final_dir.is_some()
        || !job.stage_log.is_empty()
        || job.category != first.category
        || job.priority != first.priority
        || job.script != first.script
        || job.pp_level != first.pp_level
    {
        return Err(conflict());
    }
    Ok(())
}

fn check_source(tx: &Connection, job: &JobRecord, xml: &str, doc: &NzbDocument) -> Result<()> {
    let id = &job.nzo_id;
    let query = format!("SELECT {JOB_SELECT_COLS} FROM jobs WHERE nzo_id=?1
     AND COALESCE(indexer_password,'')=''
     AND NOT EXISTS (SELECT 1 FROM job_payload_secret_refs WHERE nzo_id=?1)
     AND NOT EXISTS (SELECT 1 FROM postproc_checkpoints WHERE nzo_id=?1)
     AND NOT EXISTS (SELECT 1 FROM history WHERE nzo_id=?1)
     AND NOT EXISTS (SELECT 1 FROM dupe_candidates WHERE nzo_id=?1)
     AND NOT EXISTS (SELECT 1 FROM job_segments WHERE nzo_id=?1 AND (state!='pending' OR attempts!=0))");
    let current = tx
        .query_row(&query, params![id], row_to_job)
        .map_err(db_err)?;
    let stored = tx
        .query_row(
            "SELECT nzb_xml FROM job_payloads WHERE nzo_id=?1",
            params![id],
            |row| row.get::<_, payload::Xml>(0),
        )
        .map_err(db_err)?;
    if stored.0 != xml
        || serde_json::to_value(&current).map_err(|_| conflict())?
            != serde_json::to_value(job).map_err(|_| conflict())?
    {
        return Err(conflict());
    }
    let query = format!("SELECT {JOB_FILE_SELECT_COLS} FROM job_files WHERE nzo_id=?1 ORDER BY file_order,file_index");
    let files = query_rows(tx, &query, params![id], row_to_job_file)?;
    if files.len() != doc.files.len()
        || files
            .iter()
            .zip(&doc.files)
            .enumerate()
            .any(|(i, (db, file))| {
                db.file_index != i
                    || db.filename != file.filename
                    || db.subject != file.subject
                    || db.completed
                    || db.deleted
                    || db.actual_total_size.is_some()
            })
    {
        return Err(conflict());
    }
    Ok(())
}

impl StateStore {
    /// Replace a pristine selection as a single transaction. Input order picks the merge name.
    pub fn reshape_paused_jobs(
        &self,
        inputs: &[(JobRecord, String)],
        split: Option<&[usize]>,
        mut stage: impl FnMut(&JobRecord, &str) -> Result<()>,
    ) -> Result<Vec<String>> {
        let first = &inputs.first().ok_or_else(conflict)?.0;
        if (split.is_some() && inputs.len() != 1) || (split.is_none() && inputs.len() < 2) {
            return Err(conflict());
        }
        let chosen: HashSet<usize> = split.unwrap_or_default().iter().copied().collect();
        let mut names = HashSet::new();
        let mut segments = HashSet::new();
        let mut docs = Vec::new();
        let mut parts = [Vec::new(), Vec::new()];
        for (job, xml) in inputs {
            validate(job, first)?;
            let doc = crate::nzb::parse_nzb(xml.as_bytes(), false)?.document;
            if doc.meta.password.is_some()
                || doc
                    .meta
                    .extra
                    .keys()
                    .any(|k| k.to_lowercase().contains("password"))
                || doc.content_hash != job.content_hash
            {
                return Err(conflict());
            }
            for (i, file) in doc.files.iter().enumerate() {
                if !independent(&file.filename)
                    || !names.insert(file.filename.to_lowercase())
                    || file
                        .segments
                        .iter()
                        .any(|s| !segments.insert(s.message_id.clone()))
                {
                    return Err(conflict());
                }
                parts[usize::from(chosen.contains(&i))].push(file.clone());
            }
            docs.push(doc);
        }
        if parts[0].is_empty() || split.is_some_and(|s| s.is_empty() || parts[1].len() != s.len()) {
            return Err(conflict());
        }
        let mut outputs = Vec::new();
        for (index, files) in parts.into_iter().filter(|p| !p.is_empty()).enumerate() {
            let mut job = first.clone();
            job.nzo_id = format!("NZBrush_nzo_{}", uuid::Uuid::new_v4().simple());
            job.work_dir.set_file_name(&job.nzo_id);
            if index == 1 {
                job.name.push_str(" (2)");
            }
            job.source = JobSource {
                kind: if split.is_some() { "split" } else { "merge" }.into(),
                origin: String::new(),
                original_filename: None,
            };
            job.created_at = Timestamp::now().as_second();
            job.content_hash = NzbDocument::compute_content_hash(&files);
            let doc = NzbDocument {
                meta: crate::nzb::NzbMeta {
                    title: Some(job.name.clone()),
                    ..Default::default()
                },
                files,
                content_hash: job.content_hash.clone(),
            };
            job.bytes_total = doc.total_declared_bytes();
            job.post_date = doc.oldest_post_date();
            let xml = doc.to_xml();
            let encoded = payload::encode(&xml)?;
            stage(&job, &xml)?;
            outputs.push((job, doc, xml, encoded));
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        for ((job, xml), doc) in inputs.iter().zip(&docs) {
            check_source(&tx, job, xml, doc)?;
            tx.execute("DELETE FROM jobs WHERE nzo_id=?1", params![job.nzo_id])
                .map_err(db_err)?;
        }
        let mut result = Vec::new();
        for (mut job, doc, xml, encoded) in outputs {
            if has_active_content_hash(&tx, &job.content_hash)? {
                return Err(conflict());
            }
            if !result.is_empty() {
                job.queue_order = tx
                    .query_row("SELECT MAX(queue_order)+1 FROM jobs", [], |r| r.get(0))
                    .map_err(db_err)?;
            }
            insert_job_row(&tx, &EncodedJob::new(&job, None))?;
            sql::store_encoded_payload(&tx, &job.nzo_id, &xml, encoded)?;
            if insert_nzb_files_and_segments(&tx, &job, &doc)?.dropped_duplicate_files > 0 {
                return Err(conflict());
            }
            result.push(job.nzo_id);
        }
        tx.commit().map_err(db_err)?;
        Ok(result)
    }
}
