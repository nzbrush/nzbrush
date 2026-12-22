use super::*;

// One clustered tree serves both exact progress updates and ordered scans of a
// job/file. Keeping the same key also preserves retry rekeys and UPSERT targets.
pub(super) const CREATE_TABLE: &str = "
    CREATE TABLE IF NOT EXISTS job_segments (
        nzo_id TEXT NOT NULL,
        file_index INTEGER NOT NULL,
        seg_number INTEGER NOT NULL,
        message_id TEXT NOT NULL,
        declared_bytes INTEGER NOT NULL,
        state TEXT NOT NULL,
        offset INTEGER,
        decoded_len INTEGER,
        crc32 INTEGER,
        attempts INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (nzo_id, file_index, seg_number),
        FOREIGN KEY (nzo_id) REFERENCES jobs(nzo_id) ON DELETE CASCADE
    ) WITHOUT ROWID;";

fn is_compact(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT wr FROM pragma_table_list WHERE schema='main' AND name='job_segments'",
        [],
        |row| row.get(0),
    )
}

/// Run after retiring completed segments, so SQLite can reuse the freed pages.
/// Both layouts have identical SQL semantics. A full disk can defer this
/// optimization until the next open without losing the resume state.
pub(super) fn compact_segment_table(conn: &Connection) -> rusqlite::Result<()> {
    if is_compact(conn)? {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch("ALTER TABLE job_segments RENAME TO job_segments_with_rowid")?;
    tx.execute_batch(CREATE_TABLE)?;
    tx.execute_batch(
        "INSERT INTO job_segments
             SELECT nzo_id, file_index, seg_number, message_id, declared_bytes,
                    state, offset, decoded_len, crc32, attempts
             FROM job_segments_with_rowid s
             WHERE EXISTS (SELECT 1 FROM jobs j WHERE j.nzo_id = s.nzo_id)
             ORDER BY nzo_id, file_index, seg_number;
             DROP TABLE job_segments_with_rowid;",
    )?;
    tx.commit()
}

/// Per-file segment state counts aggregated in SQLite from `job_segments`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileSegmentSummary {
    pub total_count: usize,
    pub verified_count: usize,
    pub pending_count: usize,
    pub missing_or_failed_count: usize,
    pub has_verified_prefix_8b: bool,
}

impl FileSegmentSummary {
    pub fn all_verified(&self) -> bool {
        self.total_count > 0 && self.verified_count == self.total_count
    }

    pub fn incomplete_segment_count(&self) -> usize {
        self.missing_or_failed_count
            + if self.verified_count > 0 && self.pending_count > 0 {
                self.pending_count
            } else {
                0
            }
    }

    pub fn has_incomplete_assembly(&self, file_completed: bool) -> bool {
        !file_completed && self.all_verified()
    }
}

impl StateStore {
    /// Aggregate segment state counts for every file of `nzo_id` in a single index-ordered SQL scan.
    pub fn get_job_file_segment_summaries(
        &self,
        nzo_id: &str,
    ) -> Result<HashMap<usize, FileSegmentSummary>> {
        let conn = self.read_conn();
        let mut stmt = conn
            .prepare_cached(
                "SELECT
                     file_index,
                     COUNT(*),
                     COALESCE(SUM(CASE WHEN state = 'verified' THEN 1 ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN state = 'pending' THEN 1 ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN state IN ('missing', 'failed') THEN 1 ELSE 0 END), 0),
                     COALESCE(MAX(CASE WHEN state = 'verified' AND offset = 0 AND decoded_len >= 8 THEN 1 ELSE 0 END), 0)
                 FROM job_segments
                 WHERE nzo_id = ?1
                 GROUP BY file_index",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![nzo_id], |r| {
                let file_index = r.get::<_, i64>(0)? as usize;
                let summary = FileSegmentSummary {
                    total_count: r.get::<_, i64>(1)?.max(0) as usize,
                    verified_count: r.get::<_, i64>(2)?.max(0) as usize,
                    pending_count: r.get::<_, i64>(3)?.max(0) as usize,
                    missing_or_failed_count: r.get::<_, i64>(4)?.max(0) as usize,
                    has_verified_prefix_8b: r.get::<_, i64>(5)? != 0,
                };
                if summary.total_count
                    != summary.verified_count
                        + summary.pending_count
                        + summary.missing_or_failed_count
                {
                    return Err(rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Text,
                        "Unknown persisted segment state".into(),
                    ));
                }
                Ok((file_index, summary))
            })
            .map_err(db_err)?;
        let mut out = HashMap::new();
        for row in rows {
            let (file_index, summary) = row.map_err(db_err)?;
            out.insert(file_index, summary);
        }
        Ok(out)
    }

    /// Batch-update `(file_index, actual_total_size, declared_crc32, completed)` rows in `job_files`
    /// within a single SQLite transaction, preserving `COALESCE` semantics of [`Self::update_job_file_meta`].
    pub fn update_job_files_meta_batch(
        &self,
        nzo_id: &str,
        updates: &[(usize, Option<u64>, Option<u32>, bool)],
    ) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock();
        let tx = conn.unchecked_transaction().map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE job_files SET actual_total_size = COALESCE(?3, actual_total_size),
                                          declared_crc32 = COALESCE(?4, declared_crc32),
                                          completed = ?5
                     WHERE nzo_id = ?1 AND file_index = ?2",
                )
                .map_err(db_err)?;
            for &(file_index, actual_total_size, declared_crc32, completed) in updates {
                stmt.execute(params![
                    nzo_id,
                    file_index as i64,
                    actual_total_size.map(|v| v as i64),
                    declared_crc32.map(|v| v as i64),
                    completed as i32,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::{nzb_doc, nzb_file};
    use super::*;
    use tempfile::tempdir;

    fn legacy_segments() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE jobs(nzo_id TEXT PRIMARY KEY);
             INSERT INTO jobs VALUES ('original');",
        )
        .unwrap();
        conn.execute_batch(&CREATE_TABLE.replace(" WITHOUT ROWID", ""))
            .unwrap();
        conn.execute_batch(
            "INSERT INTO job_segments VALUES
             ('original',0,1,'a',100,'verified',0,97,4294967295,1),
             ('original',1,1,'b',200,'missing',NULL,NULL,NULL,3),
             ('original',0,2,'c',300,'pending',NULL,NULL,NULL,0),
             ('original',1,2,'d',400,'failed',NULL,NULL,NULL,4);",
        )
        .unwrap();
        conn
    }

    #[test]
    fn legacy_orphans_do_not_block_compaction() {
        let conn = legacy_segments();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
            INSERT INTO job_segments VALUES ('gone',0,1,'z',1,'pending',NULL,NULL,NULL,0);
            PRAGMA foreign_keys=ON;",
        )
        .unwrap();
        compact_segment_table(&conn).unwrap();
        assert!(is_compact(&conn).unwrap());
        assert_eq!(
            conn.execute("DELETE FROM job_segments WHERE nzo_id='gone'", [])
                .unwrap(),
            0
        );
        assert_eq!(
            conn.execute("DELETE FROM job_segments WHERE nzo_id='original'", [])
                .unwrap(),
            4
        );
    }

    #[test]
    fn segment_compaction_preserves_retry_state_and_constraints() {
        let conn = legacy_segments();
        assert!(!is_compact(&conn).unwrap());
        conn.execute_batch("CREATE TEMP TABLE expected AS SELECT * FROM job_segments")
            .unwrap();
        compact_segment_table(&conn).unwrap();
        assert!(is_compact(&conn).unwrap());
        let changes = conn.total_changes();
        compact_segment_table(&conn).unwrap();
        assert_eq!(conn.total_changes(), changes);
        let identical: bool = conn
            .query_row(
                "SELECT NOT EXISTS(SELECT * FROM expected EXCEPT SELECT * FROM job_segments)
                 AND NOT EXISTS(SELECT * FROM job_segments EXCEPT SELECT * FROM expected)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(identical);
        conn.execute_batch(
            "BEGIN;
             PRAGMA defer_foreign_keys=ON;
             UPDATE jobs SET nzo_id='retry';
             UPDATE job_segments SET nzo_id='retry';
             COMMIT;",
        )
        .unwrap();
        assert_eq!(conn.execute("DELETE FROM jobs", []).unwrap(), 1);
        assert_eq!(conn.execute("DELETE FROM job_segments", []).unwrap(), 0);
    }

    #[test]
    fn segment_compaction_rolls_back_on_disk_full_and_retries() {
        let conn = legacy_segments();
        conn.execute_batch("PRAGMA max_page_count=1").unwrap();
        assert_eq!(
            compact_segment_table(&conn)
                .unwrap_err()
                .sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        assert!(conn.is_autocommit());
        assert!(!is_compact(&conn).unwrap());
        conn.execute_batch("PRAGMA max_page_count=1000").unwrap();
        compact_segment_table(&conn).unwrap();
        assert!(is_compact(&conn).unwrap());
        assert_eq!(conn.execute("DELETE FROM job_segments", []).unwrap(), 4);
    }

    fn make_test_job(nzo_id: &str, work_dir: PathBuf) -> JobRecord {
        JobRecord {
            name: format!("Job_{nzo_id}"),
            category: "Default".into(),
            pp_level: PostProcessLevel::Unpack,
            status: JobStatus::Downloading,
            content_hash: format!("hash_{nzo_id}"),
            bytes_total: 4096,
            post_date: Some(1_700_000_000),
            ..JobRecord::test_new(nzo_id, work_dir)
        }
    }

    fn make_nzb_file(name: &str, seg_count: u32) -> crate::nzb::NzbFile {
        nzb_file(name, name, seg_count, 128, 1_700_000_000)
    }

    #[test]
    fn test_get_job_file_segment_summaries_states_offsets_lengths_and_empty_files() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        let nzb = nzb_doc(
            "h_summaries",
            vec![
                make_nzb_file("f0_all_verified_8b.bin", 2),
                make_nzb_file("f1_short_prefix_7b.bin", 2),
                make_nzb_file("f2_mixed_with_verified.bin", 4),
                make_nzb_file("f3_all_pending.bin", 2),
                make_nzb_file("f4_unverified_missing_failed.bin", 3),
                make_nzb_file("f5_empty_segments.bin", 0),
            ],
        );
        let job = make_test_job("nzo_sum", dir.path().join("work_sum"));
        store.insert_job(&job, &nzb).unwrap();

        // Insert a second job to verify `WHERE nzo_id = ?1` isolation.
        let other_nzb = nzb_doc("h_other", vec![make_nzb_file("other.bin", 2)]);
        let other_job = make_test_job("nzo_other", dir.path().join("work_other"));
        store.insert_job(&other_job, &other_nzb).unwrap();
        store
            .mark_segment_verified(&other_job.nzo_id, 0, 1, 0, 64, 0xAAAA_BBBB)
            .unwrap();

        // File 0: all verified, seg 1 at offset=0 with decoded_len=8 (exact 8-byte boundary).
        store
            .mark_segment_verified(&job.nzo_id, 0, 1, 0, 8, 0x1111_0001)
            .unwrap();
        store
            .mark_segment_verified(&job.nzo_id, 0, 2, 8, 120, 0x1111_0002)
            .unwrap();

        // File 1: all verified, seg 1 at offset=0 with decoded_len=7 (< 8) and seg 2 at offset=7 (>= 8).
        store
            .mark_segment_verified(&job.nzo_id, 1, 1, 0, 7, 0x2222_0001)
            .unwrap();
        store
            .mark_segment_verified(&job.nzo_id, 1, 2, 7, 64, 0x2222_0002)
            .unwrap();

        // File 2: seg 1 pending, seg 2 verified at offset > 0 (decoded_len >= 8), seg 3 missing, seg 4 failed.
        store
            .mark_segment_verified(&job.nzo_id, 2, 2, 128, 64, 0x3333_0002)
            .unwrap();
        store
            .mark_segments_state_batch(
                &job.nzo_id,
                2,
                &[(3, SegmentState::Missing, 1), (4, SegmentState::Failed, 2)],
            )
            .unwrap();

        // File 3: untouched -> all 2 segments remain `pending`.

        // File 4: no verified segments (1 pending, 1 missing, 1 failed); even if a formerly verified
        // row at offset=0, decoded_len=32 was reset to pending/missing, it must not count as verified prefix.
        store
            .mark_segment_verified(&job.nzo_id, 4, 1, 0, 32, 0x4444_0001)
            .unwrap();
        store
            .mark_segments_state_batch(
                &job.nzo_id,
                4,
                &[
                    (1, SegmentState::Pending, 1),
                    (2, SegmentState::Missing, 1),
                    (3, SegmentState::Failed, 1),
                ],
            )
            .unwrap();

        let summaries = store.get_job_file_segment_summaries(&job.nzo_id).unwrap();
        assert_eq!(
            summaries.len(),
            5,
            "file 5 has 0 segments so 5 groups exist"
        );

        let s0 = summaries.get(&0).copied().unwrap();
        assert_eq!(
            s0,
            FileSegmentSummary {
                total_count: 2,
                verified_count: 2,
                pending_count: 0,
                missing_or_failed_count: 0,
                has_verified_prefix_8b: true,
            }
        );
        assert!(s0.all_verified());
        assert_eq!(s0.incomplete_segment_count(), 0);
        assert!(s0.has_incomplete_assembly(false));
        assert!(!s0.has_incomplete_assembly(true));

        let s1 = summaries.get(&1).copied().unwrap();
        assert_eq!(
            s1,
            FileSegmentSummary {
                total_count: 2,
                verified_count: 2,
                pending_count: 0,
                missing_or_failed_count: 0,
                has_verified_prefix_8b: false,
            }
        );
        assert!(s1.all_verified());
        assert_eq!(s1.incomplete_segment_count(), 0);

        let s2 = summaries.get(&2).copied().unwrap();
        assert_eq!(
            s2,
            FileSegmentSummary {
                total_count: 4,
                verified_count: 1,
                pending_count: 1,
                missing_or_failed_count: 2,
                has_verified_prefix_8b: false,
            }
        );
        assert!(!s2.all_verified());
        assert_eq!(s2.incomplete_segment_count(), 3);
        assert!(!s2.has_incomplete_assembly(false));

        let s3 = summaries.get(&3).copied().unwrap();
        assert_eq!(
            s3,
            FileSegmentSummary {
                total_count: 2,
                verified_count: 0,
                pending_count: 2,
                missing_or_failed_count: 0,
                has_verified_prefix_8b: false,
            }
        );
        assert!(!s3.all_verified());
        assert_eq!(s3.incomplete_segment_count(), 0);
        assert!(!s3.has_incomplete_assembly(false));

        let s4 = summaries.get(&4).copied().unwrap();
        assert_eq!(
            s4,
            FileSegmentSummary {
                total_count: 3,
                verified_count: 0,
                pending_count: 1,
                missing_or_failed_count: 2,
                has_verified_prefix_8b: false,
            }
        );
        assert!(!s4.all_verified());
        assert_eq!(s4.incomplete_segment_count(), 2);

        let s5 = summaries.get(&5).copied().unwrap_or_default();
        assert_eq!(s5, FileSegmentSummary::default());
        assert!(!s5.all_verified());
        assert_eq!(s5.incomplete_segment_count(), 0);
        assert!(!s5.has_incomplete_assembly(false));
        assert!(!s5.has_incomplete_assembly(true));
    }

    #[test]
    fn test_update_job_files_meta_batch_updates_and_preserves_coalesce() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        let nzb = nzb_doc(
            "h_meta_batch",
            vec![
                make_nzb_file("a.bin", 1),
                make_nzb_file("b.bin", 1),
                make_nzb_file("c.bin", 1),
            ],
        );
        let job = make_test_job("nzo_meta_batch", dir.path().join("work_meta"));
        store.insert_job(&job, &nzb).unwrap();

        // Empty batch is a fast no-op.
        store.update_job_files_meta_batch(&job.nzo_id, &[]).unwrap();

        // Seed file 1 with non-null size & CRC to verify COALESCE when `None` is passed later.
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(1024), Some(0xDEAD_BEEF), true)
            .unwrap();

        store
            .update_job_files_meta_batch(
                &job.nzo_id,
                &[
                    (0, Some(512), Some(0x1234_5678), true),
                    (1, None, None, false),
                    (2, Some(2048), None, true),
                ],
            )
            .unwrap();

        let files = store.get_job_files(&job.nzo_id).unwrap();
        assert_eq!(files.len(), 3);

        assert_eq!(files[0].actual_total_size, Some(512));
        assert_eq!(files[0].declared_crc32, Some(0x1234_5678));
        assert!(files[0].completed);

        assert_eq!(files[1].actual_total_size, Some(1024));
        assert_eq!(files[1].declared_crc32, Some(0xDEAD_BEEF));
        assert!(!files[1].completed);

        assert_eq!(files[2].actual_total_size, Some(2048));
        assert_eq!(files[2].declared_crc32, None);
        assert!(files[2].completed);
    }
}
