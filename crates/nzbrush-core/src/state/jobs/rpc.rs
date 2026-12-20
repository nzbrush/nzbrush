use super::*;

impl StateStore {
    /// Tombstones keep the original XML, segment map and working directory until
    /// Return or FinalDelete. Never expose the working directory as published output.
    pub fn rpc_soft_delete(&self, id: &str, dupe: bool) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        let changed=tx.execute("UPDATE jobs SET status='Deleted',paused=0,completed_at=unixepoch() WHERE nzo_id=? AND status IN ('Queued','Paused') AND published=0",[id]).map_err(db_err)?;
        if changed != 1 {
            return Ok(false);
        }
        tx.execute("INSERT INTO history(nzo_id,name,nzb_name,category,pp,script,status,fail_message,bytes,storage,path,completed,download_time,postproc_time,content_hash)
        SELECT nzo_id,name,name,category,cast(pp_level as text),script,'Deleted',?2,bytes_total,'','',completed_at,0,0,content_hash FROM jobs WHERE nzo_id=?1",params![id,if dupe{"DUPE"}else{""}]).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
    pub fn rpc_return_deleted(&self, id: &str) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if tx.execute("UPDATE jobs SET status='Queued',paused=0,completed_at=NULL,priority=CASE WHEN priority=-2 THEN 0 ELSE priority END WHERE nzo_id=?1 AND status='Deleted' AND published=0 AND EXISTS(SELECT 1 FROM job_payloads WHERE nzo_id=?1)",[id]).map_err(db_err)?!=1{return Ok(false)}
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
    pub fn rpc_paused_files(&self, id: &str) -> Result<std::collections::HashSet<usize>> {
        Ok(query_rows(&self.read_conn(),"SELECT file_index FROM rpc_file_ids JOIN job_files USING(nzo_id,file_index) WHERE nzo_id=? AND paused=1 AND deleted=0 AND completed=0",[id],|r|r.get(0))?.into_iter().collect())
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
