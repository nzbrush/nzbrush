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
             AND (c.mark='GOOD' OR (?3='SCORE' AND c.score>=?4 AND (j.status='Completed' OR c.mark='SUCCESS'))))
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
    /// downloaded release finishes first. Success blocks only equal or lower scores.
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
               (d.score>=c.score AND (k.status='Completed' OR d.mark='SUCCESS')) OR
               (k.status NOT IN ('Deleted','Failed','Completed') AND (k.status NOT IN ('Queued','Paused') OR
              (k.bytes_downloaded>0,d.score,-k.queue_order,d.nzo_id)>
              (j.bytes_downloaded>0,c.score,-j.queue_order,c.nzo_id)))))))",
            [],
            |r| r.get(0),
        )?;
        Ok(rows.into_iter().collect())
    }

    pub fn mark_candidate_bad(&self, id: &str) -> Result<bool> {
        let mut db = self.conn.lock();
        let tx = db.transaction().map_err(db_err)?;
        let changed = tx.execute("UPDATE dupe_candidates SET rejected=1,mark='BAD' WHERE nzo_id=?1 AND rejected=0
          AND EXISTS (SELECT 1 FROM jobs j JOIN history h USING(nzo_id) WHERE j.nzo_id=?1 AND j.status='Completed')",[id]).map_err(db_err)?==1;
        if changed {
            Self::promote_dupe_backup(&tx, id)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(changed)
    }

    /// Release one retained backup only after the last live alternative fails.
    /// A normal delete or an archived backup must never repopulate the queue.
    pub(in crate::state) fn promote_dupe_backup(tx: &Connection, id: &str) -> Result<()> {
        let best=tx.query_row("SELECT d.nzo_id FROM dupe_candidates c JOIN dupe_candidates d USING(bucket)
            JOIN history h ON h.nzo_id=d.nzo_id JOIN jobs j ON j.nzo_id=d.nzo_id
            JOIN job_payloads p ON p.nzo_id=d.nzo_id
            WHERE c.nzo_id=? AND c.mode!='FORCE' AND d.rejected=0 AND j.status='Deleted' AND j.published=0
            AND h.status='Deleted' AND h.fail_message='DUPE' AND h.archived=0
            AND NOT EXISTS (SELECT 1 FROM dupe_candidates v JOIN jobs k USING(nzo_id)
              WHERE v.bucket=c.bucket AND v.mode!='FORCE' AND v.rejected=0
              AND (k.status NOT IN ('Deleted','Failed','Completed') OR v.mark='GOOD'
                OR ((k.status='Completed' OR v.mark='SUCCESS') AND v.score>=d.score)))
            ORDER BY d.score DESC,j.queue_order,d.nzo_id LIMIT 1",[id],|r|r.get::<_,String>(0)).optional().map_err(db_err)?;
        if let Some(next) = best {
            tx.execute("UPDATE jobs SET status='Queued',paused=0,completed_at=NULL,priority=CASE WHEN priority=-2 THEN 0 ELSE priority END WHERE nzo_id=?",[&next]).map_err(db_err)?;
            tx.execute(
                "UPDATE dupe_candidates SET backup=0 WHERE nzo_id=?",
                [&next],
            )
            .map_err(db_err)?;
            tx.execute("DELETE FROM history WHERE nzo_id=?", [&next])
                .map_err(db_err)?;
        }
        Ok(())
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

impl StateStore {
    pub fn edit_candidate(&self, id: &str, cmd: &str, param: &str) -> Result<bool> {
        let mut db = self.conn.lock();
        let tx = db.transaction().map_err(db_err)?;
        let Some((name, status)) = tx
            .query_row("SELECT name,status FROM jobs WHERE nzo_id=?", [id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .optional()
            .map_err(db_err)?
        else {
            return Ok(false);
        };
        let history = cmd.starts_with("history");
        if history {
            if !matches!(status.as_str(), "Completed" | "Failed" | "Deleted")
                || !tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM history WHERE nzo_id=?)",
                        [id],
                        |r| r.get::<_, bool>(0),
                    )
                    .map_err(db_err)?
            {
                return Ok(false);
            }
        } else if !matches!(status.as_str(), "Queued" | "Paused" | "Downloading") {
            return Ok(false);
        }
        let digest = |key: &str| ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
        let fallback = name.to_lowercase();
        tx.execute(
            "INSERT OR IGNORE INTO dupe_candidates(nzo_id,bucket,score) VALUES (?1,?2,0)",
            params![id, digest(&fallback).as_ref()],
        )
        .map_err(db_err)?;
        let val = param.trim();
        match cmd {
            "groupsetdupekey" | "historysetdupekey"
                if val.len() <= 256 && !param.chars().any(char::is_control) =>
            {
                let key = if val.is_empty() { &fallback } else { val };
                tx.execute(
                    "UPDATE dupe_candidates SET bucket=?2 WHERE nzo_id=?1",
                    params![id, digest(key).as_ref()],
                )
                .map_err(db_err)?;
            }
            "groupsetdupemode" | "historysetdupemode" => {
                let Some(mode) = crate::config::DupeMode::parse(val) else {
                    return Ok(false);
                };
                tx.execute(
                    "UPDATE dupe_candidates SET mode=?2 WHERE nzo_id=?1",
                    params![id, mode.as_str()],
                )
                .map_err(db_err)?;
            }
            "groupsetdupescore" | "historysetdupescore" => {
                let Ok(score) = val.parse::<i32>() else {
                    return Ok(false);
                };
                tx.execute(
                    "UPDATE dupe_candidates SET score=?2 WHERE nzo_id=?1",
                    params![id, score],
                )
                .map_err(db_err)?;
            }
            "historysetdupebackup" if matches!(val, "1" | "0") && status == "Deleted" => {
                tx.execute(
                    "UPDATE dupe_candidates SET backup=?2 WHERE nzo_id=?1",
                    params![id, val == "1"],
                )
                .map_err(db_err)?;
                tx.execute(
                    "UPDATE history SET fail_message=?2 WHERE nzo_id=?1",
                    params![id, if val == "1" { "DUPE" } else { "" }],
                )
                .map_err(db_err)?;
            }
            "historymarkgood" | "historymarkbad" | "historymarksuccess" => {
                let mark = match cmd {
                    "historymarkgood" if status == "Completed" => "GOOD",
                    "historymarkbad" if status == "Completed" => "BAD",
                    "historymarksuccess" if status != "Deleted" => "SUCCESS",
                    _ => return Ok(false),
                };
                tx.execute(
                    "UPDATE dupe_candidates SET mark=?2,rejected=?3 WHERE nzo_id=?1",
                    params![id, mark, mark == "BAD"],
                )
                .map_err(db_err)?;
                if mark == "BAD" {
                    Self::promote_dupe_backup(&tx, id)?;
                }
            }
            _ => return Ok(false),
        }
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
}
