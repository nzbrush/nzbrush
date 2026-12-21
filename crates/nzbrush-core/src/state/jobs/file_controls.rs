use super::*;

/// One snapshot for the files drawer, without loading any message IDs or NZB XML.
#[derive(Debug)]
pub struct QueueFileDetail {
    pub file: JobFileRecord,
    pub held: bool,
    pub total: u64,
    pub verified: u64,
    pub missing: u64,
    pub failed: u64,
    pub attempts: u64,
    pub verified_bytes: u64,
}

impl StateStore {
    pub fn queue_file_details(&self, id: &str) -> Result<Vec<QueueFileDetail>> {
        let conn = self.read_conn();
        // Aggregate once per job rather than materializing all segments on every refresh.
        let sql = format!(
            "WITH counts AS (
                 SELECT file_index AS idx, COUNT(*) AS total, SUM(state='verified') AS verified,
                        SUM(state='missing') AS missing, SUM(state='failed') AS failed,
                        SUM(attempts) AS attempts,
                        SUM(CASE WHEN state='verified' THEN COALESCE(decoded_len,declared_bytes) ELSE 0 END) AS done
                 FROM job_segments WHERE nzo_id=?1 GROUP BY file_index
             )
             SELECT {JOB_FILE_SELECT_COLS},
                    EXISTS(SELECT 1 FROM rpc_file_ids r WHERE r.nzo_id=?1 AND r.file_index=f.file_index AND r.paused<>0) AS held,
                    COALESCE(total,0) AS parts, COALESCE(verified,0) AS good,
                    COALESCE(missing,0) AS absent, COALESCE(failed,0) AS errors,
                    COALESCE(attempts,0) AS tries, COALESCE(done,0) AS downloaded
             FROM job_files f LEFT JOIN counts ON f.file_index=idx
             WHERE f.nzo_id=?1 AND f.deleted=0 ORDER BY file_order,file_index"
        );
        query_rows(&conn, &sql, [id], |r| {
            Ok(QueueFileDetail {
                file: row_to_job_file(r)?,
                held: r.get("held")?,
                total: r.get("parts")?,
                verified: r.get("good")?,
                missing: r.get("absent")?,
                failed: r.get("errors")?,
                attempts: r.get("tries")?,
                verified_bytes: r.get("downloaded")?,
            })
        })
    }

    /// The engine owns the admission barrier and checks the work directory. Do
    /// not drop the file on disk until this durable invalidation has committed.
    pub fn reset_download_file(&self, id: &str, index: usize, filename: &str) -> Result<bool> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(db_err)?;
        if tx.execute(
            "UPDATE job_files SET actual_total_size=NULL, declared_crc32=NULL, completed=0,
                 has_unverified_part_crc=0, declared_file_crc_conflicted=0
             WHERE nzo_id=?1 AND file_index=?2 AND filename=?3 AND deleted=0 AND is_par2_recovery=0
               AND EXISTS(SELECT 1 FROM jobs WHERE nzo_id=?1 AND published=0 AND status IN ('Paused','Queued'))
               AND NOT EXISTS(SELECT 1 FROM postproc_checkpoints WHERE nzo_id=?1)",
            params![id,index,filename],
        ).map_err(db_err)? != 1 {
            return Ok(false);
        }
        if tx.execute(
            "UPDATE job_segments SET state='pending', offset=NULL, decoded_len=NULL, crc32=NULL, attempts=0
             WHERE nzo_id=?1 AND file_index=?2", params![id,index],
        ).map_err(db_err)? == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM clean_restart_files WHERE nzo_id=? AND file_index=?",
            params![id, index],
        )
        .map_err(db_err)?;
        tx.execute("DELETE FROM clean_restart_par2 WHERE nzo_id=?", [id])
            .map_err(db_err)?;
        tx.execute(
            "UPDATE rpc_file_ids SET paused=0 WHERE nzo_id=? AND file_index=?",
            params![id, index],
        )
        .map_err(db_err)?;
        tx.execute(
            "UPDATE jobs SET bytes_downloaded=MIN(bytes_total, (
                 SELECT COALESCE(SUM(COALESCE(s.decoded_len,s.declared_bytes)),0)
                 FROM job_segments s JOIN job_files f USING(nzo_id,file_index)
                 WHERE s.nzo_id=?1 AND s.state='verified' AND f.deleted=0))
             WHERE nzo_id=?1",
            [id],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(true)
    }
}
