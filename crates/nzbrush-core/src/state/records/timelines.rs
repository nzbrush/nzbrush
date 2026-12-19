use super::*;

const MAX_TRACE: usize = 512 * 1024;
pub(super) fn encode(points: &[DownloadInterval]) -> Result<Vec<u8>> {
    let data = serde_json::to_vec(points).map_err(|e| NzbError::Storage(e.to_string()))?;
    if data.len() > MAX_TRACE {
        return Err(NzbError::Storage("Oversized history timeline".into()));
    }
    Ok(zstd::bulk::compress(&data, 1)?)
}

pub(super) fn split(perf: Option<JobPerfTelemetry>) -> Result<(String, Option<Vec<u8>>)> {
    let Some(mut perf) = perf else {
        return Ok((String::new(), None));
    };
    let points = std::mem::take(&mut perf.timeline);
    let trace = (!points.is_empty()).then(|| encode(&points)).transpose()?;
    Ok((
        serde_json::to_string(&perf).map_err(|e| NzbError::Storage(e.to_string()))?,
        trace,
    ))
}

pub(super) fn replace(conn: &Connection, id: &str, trace: Option<Vec<u8>>) -> Result<()> {
    if let Some(data) = trace {
        conn.execute(
            "INSERT OR REPLACE INTO history_timelines(nzo_id,timeline) VALUES(?1,?2)",
            params![id, data],
        )
        .map_err(db_err)?;
    } else {
        conn.execute("DELETE FROM history_timelines WHERE nzo_id=?1", [id])
            .map_err(db_err)?;
    }
    Ok(())
}

pub(in crate::state) fn init(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction().map_err(db_err)?;
    let exists: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master
         WHERE type='table' AND name='history_timelines')",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS history_timelines(nzo_id TEXT PRIMARY KEY, timeline BLOB NOT NULL);
        CREATE TRIGGER IF NOT EXISTS history_delete_timeline AFTER DELETE ON history
        BEGIN DELETE FROM history_timelines WHERE nzo_id=OLD.nzo_id; END;").map_err(db_err)?;
    // Table creation and conversion commit together. Advance by key to bound memory
    // and avoid modifying rows under an active cursor.
    if !exists {
        let mut last = String::new();
        loop {
            let mut stmt = tx.prepare(
                r#"SELECT nzo_id,perf_json FROM history
                   WHERE nzo_id > ?1 AND instr(perf_json, '"timeline"')>0 ORDER BY nzo_id LIMIT 32"#,
            ).map_err(db_err)?;
            let rows = stmt
                .query_map([&last], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(db_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db_err)?;
            if rows.is_empty() {
                break;
            }
            for (id, json) in rows {
                if let Ok(perf) = serde_json::from_str::<JobPerfTelemetry>(&json) {
                    let (summary, trace) = split(Some(perf))?;
                    replace(&tx, &id, trace)?;
                    tx.execute(
                        "UPDATE history SET perf_json=?1 WHERE nzo_id=?2",
                        params![summary, id],
                    )
                    .map_err(db_err)?;
                }
                last = id;
            }
        }
    }
    tx.commit().map_err(db_err)
}

impl StateStore {
    pub fn history_timeline(&self, id: &str) -> Result<Option<JobPerfTelemetry>> {
        let Some(data) = self
            .read_conn()
            .query_row(
                "SELECT t.timeline FROM history h LEFT JOIN history_timelines t USING(nzo_id)
             WHERE h.nzo_id=?1",
                [id],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()
            .map_err(db_err)?
        else {
            return Ok(None);
        };
        let mut perf = JobPerfTelemetry::default();
        if let Some(data) = data {
            perf.timeline = serde_json::from_slice(&zstd::bulk::decompress(&data, MAX_TRACE)?)
                .map_err(|e| NzbError::Storage(e.to_string()))?;
        }
        Ok(Some(perf))
    }
}
