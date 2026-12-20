use super::*;

impl StateStore {
    /// History deletion commits before filesystem cleanup. Keep ownership until
    /// cleanup succeeds so a crash cannot resurrect an orphaned NZB marker.
    pub fn rpc_retired_jobs(&self) -> Result<Vec<String>> {
        query_rows(
            &self.read_conn(),
            "SELECT nzo_id FROM jobs j WHERE status='Deleted' AND published=0
            AND NOT EXISTS(SELECT 1 FROM history h WHERE h.nzo_id=j.nzo_id)
            AND NOT EXISTS(SELECT 1 FROM job_payloads p WHERE p.nzo_id=j.nzo_id)",
            [],
            |r| r.get(0),
        )
    }

    pub fn rpc_pp_params(&self, id: &str) -> Result<Vec<(String, String)>> {
        query_rows(
            &self.read_conn(),
            "SELECT name,value FROM rpc_pp_params WHERE nzo_id=? ORDER BY name LIMIT 32",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    }

    /// Public parameters only. Credentials use edit_job_options and never enter
    /// this table, the list response or the script parameter environment.
    pub fn rpc_set_parameter(&self, id: &str, name: &str, value: &str) -> Result<bool> {
        let lower = name.to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 96
            || value.len() > 1024
            || value.chars().any(char::is_control)
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_:*".contains(&b))
            || [
                "password",
                "passphrase",
                "secret",
                "token",
                "apikey",
                "api_key",
                "api-key",
                "credential",
                "cookie",
                "auth",
            ]
            .iter()
            .any(|p| lower.contains(p))
            || value.contains("://")
        {
            return Ok(false);
        }
        let mut conn = self.conn.lock();
        if lower == "drone" {
            if value.len() > 128
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return Ok(false);
            }
            return conn
                .execute(
                    "UPDATE rpc_job_ids SET drone=NULLIF(?2,'') WHERE nzo_id=?1",
                    params![id, value],
                )
                .map(|n| n == 1)
                .map_err(db_err);
        }
        let tx = conn.transaction().map_err(db_err)?;
        if value.is_empty() {
            tx.execute(
                "DELETE FROM rpc_pp_params WHERE nzo_id=? AND name=?",
                params![id, name],
            )
            .map_err(db_err)?;
        } else {
            if tx
                .execute(
                    "INSERT INTO rpc_pp_params(nzo_id,name,value) SELECT ?1,?2,?3
                WHERE (SELECT COUNT(*) FROM rpc_pp_params WHERE nzo_id=?1 AND name<>?2)<32
                ON CONFLICT(nzo_id,name) DO UPDATE SET value=excluded.value",
                    params![id, name, value],
                )
                .map_err(db_err)?
                != 1
            {
                return Ok(false);
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(true)
    }

    /// Tombstones keep the original XML, segment map and working directory until
    /// Return or FinalDelete. Never expose the working directory as published output.
    pub fn rpc_soft_delete(&self, id: &str, command: &str) -> Result<bool> {
        let dupe = command == "groupdupedelete";
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let changed = tx
            .execute(
                "UPDATE jobs SET status='Deleted',paused=0,completed_at=unixepoch()
             WHERE nzo_id=?1 AND published=0 AND
                ((?2 AND status='Verifying') OR
                 (NOT ?2 AND (status IN ('Queued','Paused') OR
                  (status='Fetching' AND EXISTS(SELECT 1 FROM pending_fetches WHERE nzo_id=?1)))))",
                params![id, command == "postdelete"],
            )
            .map_err(db_err)?;
        if changed != 1 {
            return Ok(false);
        }
        tx.execute("INSERT INTO history(nzo_id,name,nzb_name,category,pp,script,status,fail_message,bytes,storage,path,completed,download_time,postproc_time,content_hash)
        SELECT nzo_id,name,name,category,cast(pp_level as text),script,'Deleted',?2,bytes_total,'','',completed_at,0,0,content_hash FROM jobs WHERE nzo_id=?1",params![id,if dupe{"DUPE"}else{""}]).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
    pub fn rpc_fetch_tombstone(&self, id: &str) -> Result<Option<PendingFetch>> {
        self.read_conn().query_row("SELECT p.raw_url,p.opts_json FROM pending_fetches p JOIN jobs j USING(nzo_id)
            JOIN history h USING(nzo_id) WHERE p.nzo_id=? AND j.status='Deleted' AND h.status='Deleted'",[id],
            |r|Ok(PendingFetch{raw_url:r.get(0)?,opts_json:r.get(1)?})).optional().map_err(db_err)
    }
    pub fn is_pending_fetch(&self, id: &str) -> Result<bool> {
        self.read_conn()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM jobs WHERE nzo_id=? AND status='Fetching')",
                [id],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    pub fn rpc_return_deleted(&self, id: &str, fetching: bool) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if tx
            .execute(
                "UPDATE jobs SET status=CASE WHEN ?2 THEN 'Fetching' ELSE 'Queued' END,
            paused=0,completed_at=NULL,priority=CASE WHEN priority=-2 THEN 0 ELSE priority END
            WHERE nzo_id=?1 AND status='Deleted' AND published=0
            AND ((?2 AND EXISTS(SELECT 1 FROM pending_fetches WHERE nzo_id=?1))
                OR (NOT ?2 AND EXISTS(SELECT 1 FROM job_payloads WHERE nzo_id=?1)))",
                params![id, fetching],
            )
            .map_err(db_err)?
            != 1
        {
            return Ok(false);
        }
        if tx
            .execute(
                "DELETE FROM history WHERE nzo_id=? AND status='Deleted'",
                [id],
            )
            .map_err(db_err)?
            != 1
        {
            return Ok(false);
        }
        tx.execute("UPDATE dupe_candidates SET backup=0 WHERE nzo_id=?", [id])
            .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
    pub fn rpc_metadata(&self, id: &str, history: bool, field: &str, value: &str) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if !matches!(field, "name" | "category") {
            return Ok(false);
        }
        let status = if history { "IN" } else { "NOT IN" };
        let n=tx.execute(&format!("UPDATE jobs SET {field}=?2 WHERE nzo_id=?1 AND status {status} ('Deleted','Completed','Failed')"),params![id,value]).map_err(db_err)?;
        if history {
            if tx
                .execute(
                    &format!("UPDATE history SET {field}=?2 WHERE nzo_id=?1"),
                    params![id, value],
                )
                .map_err(db_err)?
                != 1
            {
                return Ok(false);
            }
        } else if n != 1 {
            return Ok(false);
        }
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
    // Level two distinguishes an automatic stop on the last held file
    // from an explicit pause, which a later FileResume must not override.
    pub fn rpc_set_file_stop(&self, id: &str, automatic: bool) -> Result<()> {
        self.conn
            .lock()
            .execute(
                "UPDATE rpc_file_ids SET paused=?2 WHERE nzo_id=?1 AND paused<>0",
                params![id, if automatic { 2 } else { 1 }],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn rpc_file_stop(&self, id: &str) -> Result<bool> {
        self.read_conn()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM rpc_file_ids WHERE nzo_id=? AND paused=2)",
                [id],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    pub fn rpc_paused_files(&self, id: &str) -> Result<std::collections::HashSet<usize>> {
        Ok(query_rows(&self.read_conn(),"SELECT file_index FROM rpc_file_ids JOIN job_files USING(nzo_id,file_index) WHERE nzo_id=? AND paused<>0 AND deleted=0 AND completed=0",[id],|r|r.get(0))?.into_iter().collect())
    }
    pub fn rpc_pause_files(&self, id: &str, indices: &[usize], pause: bool) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        for idx in indices {
            if tx.execute("UPDATE rpc_file_ids SET paused=?3 WHERE nzo_id=?1 AND file_index=?2 AND EXISTS(SELECT 1 FROM jobs WHERE nzo_id=?1 AND status IN ('Queued','Paused'))",params![id,idx,pause]).map_err(db_err)?!=1{return Ok(false)}
        }
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
    pub fn rpc_reorder_files(&self, id: &str, selected: &[usize]) -> Result<bool> {
        let mut conn = self.conn.lock();
        let mut files:Vec<usize>=query_rows(&conn,"SELECT file_index FROM job_files WHERE nzo_id=? AND deleted=0 ORDER BY file_order,file_index",[id],|r|r.get(0))?;
        let set: std::collections::HashSet<_> = selected.iter().copied().collect();
        if set.len() != selected.len()
            || files.iter().filter(|i| set.contains(*i)).count() != selected.len()
        {
            return Ok(false);
        }
        for (slot, new) in files.iter_mut().filter(|i| set.contains(*i)).zip(selected) {
            *slot = *new
        }
        persist_job_file_order(&mut conn, id, &files)?;
        Ok(true)
    }
}
