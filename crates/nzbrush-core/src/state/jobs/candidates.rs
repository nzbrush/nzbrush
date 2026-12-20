use super::*;

pub(super) fn register(
    tx: &Connection,
    id: &str,
    rank: Option<(&str, i32, crate::config::DupeMode)>,
) -> Result<()> {
    if let Some((key, score, mode)) = rank {
        let digest = ring::digest::digest(&ring::digest::SHA256, key.trim().as_bytes());
        // Both uploads and URL placeholders have their real hash by this
        // point. Check and register in the same writer transaction.
        let redundant:bool=tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM dupe_candidates c JOIN jobs j USING(nzo_id)
             WHERE c.bucket=?1 AND c.rejected=0 AND c.mode!='FORCE'
             AND (c.mark='GOOD' OR (?3='SCORE' AND (j.status='Completed' OR c.mark='SUCCESS') AND c.score>=?4)))
             OR EXISTS(SELECT 1 FROM jobs j WHERE j.nzo_id<>?2 AND j.status NOT IN ('Failed','Deleted','Fetching')
             AND j.content_hash<>'' AND j.content_hash=(SELECT content_hash FROM jobs WHERE nzo_id=?2))",
            params![digest.as_ref(),id,mode.as_str(),score],|row|row.get(0)).map_err(db_err)?;
        if redundant && mode != crate::config::DupeMode::Force {
            return Err(NzbError::DuplicateCandidate);
        }
        tx.execute(
            "INSERT INTO dupe_candidates(nzo_id,bucket,score,mode) VALUES (?1,?2,?3,?4)",
            params![id, digest.as_ref(), score, mode.as_str()],
        )
        .map_err(db_err)?;
    }
    Ok(())
}

impl StateStore {
    /// Reserve the highest score until a job starts. A running, paused, partially
    /// downloaded or successful release owns its group until failure or rejection.
    pub fn standby_candidates(&self) -> Result<std::collections::HashSet<String>> {
        let db = self.read_conn();
        let rows: Vec<String> = query_rows(
            &db,
            "SELECT c.nzo_id FROM dupe_candidates c JOIN jobs j USING(nzo_id)
          WHERE j.status='Queued' AND c.mode!='FORCE' AND EXISTS (
            SELECT 1 FROM dupe_candidates d JOIN jobs k USING(nzo_id)
            WHERE d.bucket=c.bucket AND d.nzo_id<>c.nzo_id AND d.rejected=0
              AND d.mode!='FORCE' AND (d.mark='GOOD' OR
              (c.mode='SCORE' AND (
               ((k.status='Completed' OR d.mark='SUCCESS') AND d.score>=c.score) OR
               (k.status NOT IN ('Deleted','Failed','Completed') AND (k.status NOT IN ('Queued','Paused') OR
              (k.bytes_downloaded>0,d.score,-k.queue_order,d.nzo_id)>
              (j.bytes_downloaded>0,c.score,-j.queue_order,c.nzo_id)))))))",
            [],
            |r| r.get(0),
        )?;
        Ok(rows.into_iter().collect())
    }

    pub fn mark_candidate_bad(&self, id: &str) -> Result<bool> {
        let db = self.conn.lock();
        Ok(db.execute("UPDATE dupe_candidates SET rejected=1,mark='BAD' WHERE nzo_id=?1 AND rejected=0
          AND EXISTS (SELECT 1 FROM jobs j JOIN history h USING(nzo_id) WHERE j.nzo_id=?1 AND j.status='Completed')",[id]).map_err(db_err)?==1)
    }

    pub fn ranked_siblings(&self, id: &str) -> Result<Vec<String>> {
        let db = self.read_conn();
        query_rows(&db,"SELECT d.nzo_id FROM dupe_candidates c JOIN dupe_candidates d USING(bucket) WHERE c.mode='SCORE' AND d.mode='SCORE' AND c.nzo_id=?1",[id],|r|r.get(0))
    }

    pub fn candidate_in_use(
        &self,
        id: &str,
        active: &std::collections::HashSet<String>,
    ) -> Result<bool> {
        if active.is_empty() {
            return Ok(false);
        }
        let siblings = self.ranked_siblings(id)?;
        Ok(siblings.iter().any(|x| active.contains(x)))
    }
}

impl StateStore {
    pub fn winning_candidates(&self) -> Result<std::collections::HashSet<String>> {
        let db = self.read_conn();
        let rows:Vec<String>=query_rows(&db,"SELECT c.nzo_id FROM dupe_candidates c JOIN jobs j USING(nzo_id) WHERE j.status='Completed' AND c.rejected=0",[],|r|r.get(0))?;
        Ok(rows.into_iter().collect())
    }
    pub fn has_ranked_alternative(&self, id: &str) -> Result<bool> {
        self.read_conn().query_row("SELECT EXISTS (SELECT 1 FROM dupe_candidates c JOIN dupe_candidates d USING(bucket) JOIN jobs j ON j.nzo_id=d.nzo_id WHERE c.mode='SCORE' AND d.mode='SCORE' AND c.nzo_id=?1 AND d.nzo_id<>c.nzo_id AND j.status NOT IN ('Failed','Deleted') AND d.rejected=0)",[id],|r|r.get(0)).map_err(db_err)
    }
}
