//! A completed publication no longer needs a per-article resume journal.
//! History, files and the NZB used for export/rerun are intentionally retained.
use super::{db_err, sql::query_rows_raw, Connection, Result};

const DONE: &str = "published_segments_reclaimed_v1";
const BATCH: usize = 8192;

const SHRUNK: &str = "storage_upgrade_vacuum_v1";

pub(super) fn upgrade(conn: &Connection) -> Result<()> {
    // A restore reuses the live writer. Always reattach its trigger, even if
    // rebuilding the table or migrating a payload fails.
    conn.execute_batch("DROP TRIGGER IF EXISTS temp.reclaim_published_segments")
        .map_err(db_err)?;
    let result = upgrade_inner(conn);
    let installed = install(conn);
    match result {
        Err(e)
            if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull)
                && conn.is_autocommit() =>
        {
            tracing::warn!("Storage migration deferred until more disk space is available");
        }
        other => other.map_err(db_err)?,
    }
    installed
}

fn upgrade_inner(conn: &Connection) -> rusqlite::Result<()> {
    migrate(conn)?;
    super::segments::compact_segment_table(conn)?;
    super::payload::migrate(conn)?;
    let done: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM state_meta WHERE key=?1 AND value=1)",
        [SHRUNK],
        |r| r.get(0),
    )?;
    if !done {
        if let Err(err) = shrink_after_upgrade(conn) {
            tracing::warn!(%err, "SQLite compaction deferred; free pages remain reusable");
            return Ok(());
        }
        conn.execute(
            "INSERT OR REPLACE INTO state_meta(key,value) VALUES(?1,1)",
            [SHRUNK],
        )?;
    }
    Ok(())
}

fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let migrated: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM state_meta WHERE key=?1 AND value=1)",
        [DONE],
        |r| r.get(0),
    )?;
    if migrated {
        return Ok(());
    }

    // Keyset pagination bounds memory. Each capped DELETE commits independently
    // so even a single large legacy job cannot pin the entire migration in WAL.
    // A crash before the final marker only causes the remaining rows to be revisited.
    let mut cursor = 0_i64;
    loop {
        let jobs = query_rows_raw(
            conn,
            "SELECT rowid, nzo_id FROM jobs WHERE rowid>?1 AND published=1
             AND status='Completed' ORDER BY rowid LIMIT 128",
            [cursor],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        )?;
        if jobs.is_empty() {
            break;
        }
        let mut delete = conn.prepare_cached(
            "DELETE FROM job_segments WHERE (nzo_id, file_index, seg_number) IN (
                 SELECT nzo_id, file_index, seg_number FROM job_segments
                 WHERE nzo_id=?1 AND EXISTS (
                     SELECT 1 FROM jobs WHERE nzo_id=?1 AND published=1 AND status='Completed'
                 ) LIMIT ?2
             )",
        )?;
        for (rowid, id) in jobs {
            while delete.execute(rusqlite::params![id, BATCH])? == BATCH {}
            cursor = rowid;
        }
    }
    conn.execute(
        "INSERT OR REPLACE INTO state_meta(key,value) VALUES(?1,1)",
        [DONE],
    )?;
    Ok(())
}

/// Limit startup work. SQLite can reuse free pages without rewriting a large
/// live database. VACUUM runs only after the data migrations have committed.
pub(super) fn shrink_after_upgrade(conn: &Connection) -> rusqlite::Result<()> {
    const MIB: u64 = 1024 * 1024;
    let pragma = |name| conn.pragma_query_value(None, name, |r| r.get::<_, u64>(0));
    let free = pragma("freelist_count")?;
    let page_size = pragma("page_size")?;
    if free * page_size < 16 * MIB {
        return Ok(());
    }
    let live = pragma("page_count")?.saturating_sub(free);
    if free >= live && live * page_size <= 128 * MIB {
        conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
    }
    Ok(())
}

pub(super) fn install(conn: &Connection) -> Result<()> {
    // Every write goes through this connection. Keep the trigger local so a
    // backup does not carry executable schema changes into an older binary.
    conn.execute_batch(
        "CREATE TEMP TRIGGER IF NOT EXISTS reclaim_published_segments
         AFTER UPDATE OF status, published ON main.jobs
         WHEN NEW.status='Completed' AND NEW.published=1
         BEGIN
             DELETE FROM job_segments WHERE nzo_id=NEW.nzo_id;
         END;",
    )
    .map_err(db_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::test_helpers::{nzb_doc, nzb_file};
    use crate::state::{HistoryRecord, JobRecord, JobStatus, StateStore};

    #[test]
    fn full_disk_defers_each_stage_and_keeps_the_live_trigger() {
        for (key, event) in [
            (DONE, "DELETE ON job_segments"),
            ("job_payload_zstd_v1", "UPDATE ON job_payloads"),
        ] {
            let store = StateStore::open("").unwrap();
            let doc = nzb_doc("hash", vec![nzb_file("a.bin", "a", 10, 1024, 123)]);
            for id in ["done", "active"] {
                store
                    .insert_job(&JobRecord::test_new(id, id), &doc)
                    .unwrap();
            }
            let conn = store.conn.lock();
            conn.execute_batch(
                "DROP TRIGGER temp.reclaim_published_segments;
                UPDATE jobs SET status='Completed',published=1 WHERE nzo_id='done';
                CREATE TABLE pressure(data BLOB);",
            )
            .unwrap();
            conn.execute("UPDATE job_payloads SET nzb_xml=?1", [doc.to_xml()])
                .unwrap();
            conn.execute(
                "DELETE FROM state_meta WHERE key IN (?1,?2,?3)",
                [DONE, "job_payload_zstd_v1", SHRUNK],
            )
            .unwrap();
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER pressure_test BEFORE {event}
                BEGIN INSERT INTO pressure VALUES(zeroblob(1048576)); END;
                PRAGMA max_page_count=1;"
            ))
            .unwrap();
            upgrade(&conn).unwrap();
            let marked = |k: &str| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM state_meta WHERE key=?1)",
                    [k],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap()
            };
            assert!(!marked(key) && !marked(SHRUNK));
            assert!(conn.is_autocommit());
            conn.execute_batch(
                "PRAGMA max_page_count=10000; DROP TRIGGER pressure_test;
                UPDATE jobs SET status='Completed',published=1 WHERE nzo_id='active';",
            )
            .unwrap();
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM job_segments WHERE nzo_id='active'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                0
            );
            upgrade(&conn).unwrap();
            assert!(marked(key) && marked(SHRUNK));
            assert_eq!(
                conn.query_row("SELECT count(*) FROM job_segments", [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }

    #[test]
    fn migration_error_does_not_leave_writer_without_trigger() {
        let store = StateStore::open("").unwrap();
        let conn = store.conn.lock();
        conn.execute_batch("DELETE FROM state_meta WHERE key='job_payload_zstd_v1';
            CREATE TEMP TRIGGER fail_meta BEFORE INSERT ON state_meta BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
        assert!(upgrade(&conn).is_err());
        conn.execute_batch("DROP TRIGGER temp.reclaim_published_segments")
            .unwrap();
    }

    #[test]
    fn upgrade_shrinks_large_legacy_payload_once_and_keeps_live_segments() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("legacy.db");
        let store = StateStore::open(&db).unwrap();
        let doc = nzb_doc("active", vec![nzb_file("a.bin", "a", 2, 1024, 123)]);
        let job = JobRecord::test_new("active", "active");
        store.insert_job(&job, &doc).unwrap();
        let xml = format!("<!--{}-->{}", "x".repeat(17 * 1024 * 1024), doc.to_xml());
        {
            let conn = store.conn.lock();
            conn.execute("UPDATE job_payloads SET nzb_xml=?1", [&xml])
                .unwrap();
            conn.execute("DELETE FROM state_meta WHERE key IN ('job_payload_zstd_v1','storage_upgrade_vacuum_v1')", [])
                .unwrap();
        }
        drop(store);
        let before = db.metadata().unwrap().len();
        let store = StateStore::open(&db).unwrap();
        assert!(db.metadata().unwrap().len() < before / 2);
        assert_eq!(store.get_job_nzb_xml("active").unwrap().unwrap(), xml);
        assert_eq!(store.get_file_segments("active", 0).unwrap().len(), 2);
        let mut done = job;
        done.status = JobStatus::Completed;
        done.published = true;
        store.update_job_progress(&done).unwrap();
        assert!(store.get_file_segments("active", 0).unwrap().is_empty());
        assert_eq!(store.get_state_meta_i64(SHRUNK).unwrap(), Some(1));
    }

    #[test]
    fn only_committed_publication_reclaims_resume_rows_and_preserves_rerun() {
        let store = StateStore::open("").unwrap();
        let doc = nzb_doc("hash", vec![nzb_file("a.bin", "a", 3, 1024, 123)]);
        let mut job = JobRecord::test_new("source", "work");
        store.insert_job(&job, &doc).unwrap();
        let imported = JobRecord {
            status: JobStatus::Completed,
            published: true,
            ..JobRecord::test_new("imported", "imported")
        };
        store.insert_job(&imported, &doc).unwrap();
        assert!(store.get_file_segments("imported", 0).unwrap().is_empty());
        assert_eq!(store.get_job_files("imported").unwrap().len(), 1);
        let count = || store.get_file_segments("source", 0).unwrap().len();
        for (status, published) in [
            (JobStatus::Paused, false),
            (JobStatus::Failed, false),
            (JobStatus::Completed, false),
            (JobStatus::RunningScript, true),
            (JobStatus::Failed, true),
        ] {
            job.status = status;
            job.published = published;
            store.update_job_progress(&job).unwrap();
            assert_eq!(count(), 3);
        }
        {
            let mut conn = store.conn.lock();
            let tx = conn.transaction().unwrap();
            tx.execute("UPDATE jobs SET status='Completed'", [])
                .unwrap();
            assert_eq!(
                tx.query_row("SELECT count(*) FROM job_segments", [], |row| row
                    .get::<_, usize>(0))
                    .unwrap(),
                0
            );
            tx.rollback().unwrap();
        }
        assert_eq!(count(), 3);
        job.status = JobStatus::Completed;
        store.update_job(&job).unwrap();
        assert_eq!(count(), 0);
        assert_eq!(store.get_job_files("source").unwrap().len(), 1);
        let xml = store.get_job_nzb_xml("source").unwrap().unwrap();
        let parsed = crate::nzb::parse_nzb(xml.as_bytes(), true)
            .unwrap()
            .document;
        store
            .upsert_history(&HistoryRecord::test_new("source", "fixture", "Completed"))
            .unwrap();
        assert!(store
            .insert_history_rerun("source", &JobRecord::test_new("rerun", "other"), &parsed)
            .unwrap());
        assert_eq!(store.get_file_segments("rerun", 0).unwrap().len(), 3);
    }

    #[test]
    fn legacy_cleanup_is_batched_idempotent_and_leaves_failures_retryable() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.db");
        {
            let store = StateStore::open(&db).unwrap();
            {
                let conn = store.conn.lock();
                conn.execute_batch(
                    "DROP TRIGGER temp.reclaim_published_segments; DROP TABLE job_segments;",
                )
                .unwrap();
                conn.execute_batch(
                    &super::super::segments::CREATE_TABLE.replace(" WITHOUT ROWID", ""),
                )
                .unwrap();
            }
            let doc = nzb_doc(
                "legacy",
                vec![nzb_file("a.bin", "a", (BATCH + 1) as u32, 1024, 123)],
            );
            store
                .insert_job(&JobRecord::test_new("old", "old"), &doc)
                .unwrap();
            store
                .insert_job(&JobRecord::test_new("failed", "failed"), &doc)
                .unwrap();
            let conn = store.conn.lock();
            conn.execute_batch(
                "UPDATE jobs SET status='Completed',published=1 WHERE nzo_id='old';
                UPDATE jobs SET status='Failed' WHERE nzo_id='failed';",
            )
            .unwrap();
            conn.execute("DELETE FROM state_meta WHERE key=?1", [DONE])
                .unwrap();
        }
        // Restore replaces the database on an already-open writer that
        // still has its TEMP trigger from the original schema.
        let restored = StateStore::open("").unwrap();
        restored.restore_from(&db).unwrap();
        assert!(restored.get_file_segments("old", 0).unwrap().is_empty());
        let mut retried = restored.get_job("failed").unwrap().unwrap();
        retried.status = JobStatus::Completed;
        retried.published = true;
        restored.update_job_progress(&retried).unwrap();
        assert!(restored.get_file_segments("failed", 0).unwrap().is_empty());

        for _ in 0..2 {
            let store = StateStore::open(&db).unwrap();
            assert_eq!(store.get_state_meta_i64(DONE).unwrap(), Some(1));
            assert!(store.get_file_segments("old", 0).unwrap().is_empty());
            assert_eq!(
                store.get_file_segments("failed", 0).unwrap().len(),
                BATCH + 1
            );
        }
    }
}
