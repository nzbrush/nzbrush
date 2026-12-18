use super::super::*;
use super::test_helpers::{
    nzb_doc, nzb_doc_with_pw, nzb_file, seed_legacy_sqlite, LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL,
};
use rusqlite::{Transaction, TransactionBehavior};
use std::sync::Barrier;
use tempfile::tempdir;

fn count_payload_rows(store: &StateStore) -> i64 {
    store
        .conn
        .lock()
        .query_row("SELECT COUNT(*) FROM job_payloads", [], |r| r.get(0))
        .unwrap()
}

fn count_non_null_inline_xml(store: &StateStore) -> i64 {
    store
        .conn
        .lock()
        .query_row(
            "SELECT COUNT(*) FROM jobs WHERE nzb_xml IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn legacy_inline_nzb_xml_migrates_to_job_payloads_and_preserves_retry_merge() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_payload_mig.db");

    // Build a multi-page (>100 KiB) NZB XML with `<meta type="password">` so legacy `jobs`
    // starts with real SQLite overflow pages.
    let mut big_files = Vec::with_capacity(40);
    for idx in 0..40 {
        big_files.push(nzb_file(
            &format!("archive.part{idx:02}.rar"),
            &format!("legacy-msgid-prefix-{idx:02}-padding-0123456789abcdef"),
            25,
            384_000,
            1_700_000_000,
        ));
    }
    let big_doc = nzb_doc_with_pw("hash_leg_full", "legacy-meta-pw", big_files);
    let big_xml = big_doc.to_xml();
    assert!(
        big_xml.len() > 100_000,
        "expected >100 KiB XML payload, got {} bytes",
        big_xml.len()
    );

    seed_legacy_sqlite(
        &db_path,
        &format!(
            "{LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL}
            CREATE TABLE job_files (
                nzo_id TEXT NOT NULL, file_index INTEGER NOT NULL, file_order INTEGER NOT NULL DEFAULT 0,
                filename TEXT NOT NULL, subject TEXT NOT NULL, poster TEXT NOT NULL,
                post_date INTEGER NOT NULL, declared_bytes INTEGER NOT NULL,
                actual_total_size INTEGER, declared_crc32 INTEGER, groups_json TEXT NOT NULL,
                is_par2 INTEGER NOT NULL, is_par2_recovery INTEGER NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (nzo_id, file_index)
            );
            CREATE TABLE job_segments (
                nzo_id TEXT NOT NULL, file_index INTEGER NOT NULL, seg_number INTEGER NOT NULL,
                message_id TEXT NOT NULL, declared_bytes INTEGER NOT NULL,
                state TEXT NOT NULL DEFAULT 'pending', offset INTEGER, decoded_len INTEGER,
                crc32 INTEGER, attempts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (nzo_id, file_index, seg_number)
            );
            CREATE TABLE history (
                nzo_id TEXT PRIMARY KEY, name TEXT NOT NULL, nzb_name TEXT NOT NULL,
                category TEXT NOT NULL, pp TEXT NOT NULL, script TEXT NOT NULL,
                status TEXT NOT NULL, fail_message TEXT NOT NULL, bytes INTEGER NOT NULL,
                storage TEXT NOT NULL, path TEXT NOT NULL, completed INTEGER NOT NULL,
                download_time INTEGER NOT NULL, postproc_time INTEGER NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0, stage_log_json TEXT NOT NULL DEFAULT '[]',
                retry_count INTEGER NOT NULL DEFAULT 0, password TEXT, failure_url TEXT,
                content_hash TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE server_stats (
                server_name TEXT PRIMARY KEY, bytes_total INTEGER NOT NULL DEFAULT 0,
                bytes_day INTEGER NOT NULL DEFAULT 0, bytes_week INTEGER NOT NULL DEFAULT 0,
                bytes_month INTEGER NOT NULL DEFAULT 0, articles_tried INTEGER NOT NULL DEFAULT 0,
                articles_success INTEGER NOT NULL DEFAULT 0, articles_failed INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            );"
        ),
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let insert_legacy_row = |id: &str, status: &str, xml: Option<&str>| {
            raw.execute(
                "INSERT INTO jobs (
                    nzo_id, name, source_json, category, priority, pp_level, script, password,
                    status, paused, fail_message, recovered_incomplete, recovered_files,
                    recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                    final_dir, queue_order, created_at, completed_at, bytes_total,
                    bytes_downloaded, post_date, retry_count, pre_check_done, duplicate_of,
                    published, stage_log_json, nzb_xml
                ) VALUES (
                    ?1, ?1, '{\"kind\":\"upload\",\"origin\":\"a.nzb\",\"original_filename\":\"a.nzb\"}',
                    '*', 0, 3, '', ?2, ?3, 0, 'failed', 0, 0, 0, '[]', 'hash_leg_full', NULL,
                    ?4, NULL, 1, 1700000000, NULL, 1024, 0, 1700000000, 0, 0, NULL, 0, '[]', ?5
                )",
                params![
                    id,
                    (id == "leg_full").then_some("legacy-meta-pw"),
                    status,
                    dir.path().join(id).to_string_lossy(),
                    xml,
                ],
            )
            .unwrap();
        };
        insert_legacy_row("leg_full", "Failed", Some(&big_xml));
        insert_legacy_row("leg_empty", "Queued", Some(""));
        insert_legacy_row("leg_null", "Queued", None);
    }

    // Save a pre-migration copy to also verify `restore_from` upgrades legacy backups cleanly.
    let legacy_backup_path = dir.path().join("pre_migration_backup.db");
    std::fs::copy(&db_path, &legacy_backup_path).unwrap();

    let store = StateStore::open(&db_path).unwrap();
    assert_eq!(
        count_non_null_inline_xml(&store),
        0,
        "all inline jobs.nzb_xml values must be cleared to NULL after migration"
    );
    assert_eq!(
        count_payload_rows(&store),
        1,
        "only non-empty XML rows should be migrated into job_payloads"
    );
    assert_eq!(
        store.get_job_nzb_xml("leg_full").unwrap().as_deref(),
        Some(big_xml.as_str())
    );
    assert_eq!(store.get_job_nzb_xml("leg_empty").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("leg_null").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("missing").unwrap(), None);

    // Seed file/segment rows for `leg_full` and verify `merge_retry_nzb` reads `old_nzb_xml`
    // from `job_payloads`, preserves `legacy-meta-pw`, records supplemental `supp-pw`, and keeps
    // `jobs.nzb_xml` NULL.
    let base_file = nzb_file("part1.rar", "m-part1", 2, 256, 1_700_000_000);
    {
        let conn = store.conn.lock();
        conn.execute(
            "INSERT INTO job_files (
                nzo_id, file_index, file_order, filename, subject, poster, post_date,
                declared_bytes, groups_json, is_par2, is_par2_recovery
            ) VALUES ('leg_full', 0, 0, ?1, ?2, ?3, ?4, 512, '[\"alt.binaries.test\"]', 0, 0)",
            params![
                base_file.filename,
                base_file.subject,
                base_file.poster,
                base_file.date
            ],
        )
        .unwrap();
        for seg in &base_file.segments {
            conn.execute(
                "INSERT INTO job_segments (
                    nzo_id, file_index, seg_number, message_id, declared_bytes, state
                ) VALUES ('leg_full', 0, ?1, ?2, ?3, 'missing')",
                params![seg.number as i64, seg.message_id, seg.bytes as i64],
            )
            .unwrap();
        }
    }

    let supp_doc = nzb_doc_with_pw(
        "hash_supp",
        "supp-pw",
        vec![
            base_file,
            nzb_file("part2.rar", "m-part2", 1, 256, 1_700_000_000),
        ],
    );
    store.merge_retry_nzb("leg_full", &supp_doc).unwrap();
    assert_eq!(count_non_null_inline_xml(&store), 0);
    let merged_xml = store.get_job_nzb_xml("leg_full").unwrap().unwrap();
    let merged_pws = crate::nzb::extract_nzb_meta_passwords(&merged_xml);
    assert!(
        merged_pws.iter().any(|p| p == "legacy-meta-pw")
            && merged_pws.iter().any(|p| p == "supp-pw"),
        "retry_merge must preserve old_nzb_xml password and record supplemental password, got {merged_pws:?}"
    );

    // New `insert_job` and `replace_placeholder_job_with_nzb` must always keep `jobs.nzb_xml` NULL.
    let fresh_doc = nzb_doc(
        "hash_fresh",
        vec![nzb_file("fresh.bin", "fresh-seg", 1, 128, 1_700_000_000)],
    );
    let fresh_job = JobRecord::test_new("fresh_job", dir.path().join("fresh_work"));
    store.insert_job(&fresh_job, &fresh_doc).unwrap();

    let mut ph_job = JobRecord {
        status: JobStatus::Fetching,
        ..JobRecord::test_new("ph_job", dir.path().join("ph_work"))
    };
    store.insert_placeholder_job(&ph_job).unwrap();
    assert_eq!(store.get_job_nzb_xml("ph_job").unwrap(), None);
    ph_job.status = JobStatus::Queued;
    assert!(store
        .replace_placeholder_job_with_nzb(&ph_job, &fresh_doc)
        .unwrap());
    assert!(store.get_job_nzb_xml("ph_job").unwrap().is_some());
    assert_eq!(count_non_null_inline_xml(&store), 0);

    // Even if a legacy unmigrated inline `jobs.nzb_xml` row exists before startup migration,
    // `LEFT JOIN job_payloads` + `COALESCE(jp.nzb_xml, j.nzb_xml)` serves it seamlessly and
    // `retry_merge` migrates it to `job_payloads` while clearing `jobs.nzb_xml`.
    let inline_doc = nzb_doc_with_pw(
        "hash_inline",
        "inline-old-pw",
        vec![nzb_file("inline.rar", "inl", 1, 128, 1_700_000_000)],
    );
    let inline_xml = inline_doc.to_xml();
    let inline_job =
        JobRecord::test_failed("inline_unmig", dir.path().join("inl_w"), "hash_inline");
    store.insert_job(&inline_job, &inline_doc).unwrap();
    {
        let conn = store.conn.lock();
        conn.execute("DELETE FROM job_payloads WHERE nzo_id = 'inline_unmig'", [])
            .unwrap();
        conn.execute(
            "UPDATE jobs SET nzb_xml = ?1 WHERE nzo_id = 'inline_unmig'",
            params![inline_xml],
        )
        .unwrap();
    }
    assert_eq!(
        store.get_job_nzb_xml("inline_unmig").unwrap().as_deref(),
        Some(inline_xml.as_str())
    );
    let inline_supp = nzb_doc_with_pw(
        "hash_inline_supp",
        "inline-new-pw",
        vec![nzb_file("inline.rar", "inl", 1, 128, 1_700_000_000)],
    );
    store.merge_retry_nzb("inline_unmig", &inline_supp).unwrap();
    assert_eq!(count_non_null_inline_xml(&store), 0);
    let rebuilt_inl = store.get_job_nzb_xml("inline_unmig").unwrap().unwrap();
    let rebuilt_pws = crate::nzb::extract_nzb_meta_passwords(&rebuilt_inl);
    assert!(rebuilt_pws.iter().any(|p| p == "inline-old-pw"));
    assert!(rebuilt_pws.iter().any(|p| p == "inline-new-pw"));

    // Reopening is completely idempotent, and `restore_from` on the pre-migration backup
    // upgrades inline `jobs.nzb_xml` into `job_payloads` immediately.
    drop(store);
    let reopened = StateStore::open(&db_path).unwrap();
    assert_eq!(count_non_null_inline_xml(&reopened), 0);
    reopened.restore_from(&legacy_backup_path).unwrap();
    assert_eq!(count_non_null_inline_xml(&reopened), 0);
    assert_eq!(count_payload_rows(&reopened), 1);
    assert_eq!(
        reopened.get_job_nzb_xml("leg_full").unwrap().as_deref(),
        Some(big_xml.as_str())
    );
}

#[test]
fn job_payloads_cleaned_across_all_delete_rekey_prune_and_history_purge_paths() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("cleanup.db")).unwrap();
    let sample = nzb_doc(
        "hash_clean",
        vec![nzb_file("payload.bin", "seg-clean", 1, 256, 1_700_000_000)],
    );

    // 1. `delete_job`
    let j1 = JobRecord::test_new("del_single", dir.path().join("w1"));
    store.insert_job(&j1, &sample).unwrap();
    assert_eq!(count_payload_rows(&store), 1);
    assert!(store.delete_job("del_single").unwrap());
    assert!(!store.delete_job("del_single").unwrap());
    assert_eq!(count_payload_rows(&store), 0);

    // 2. `delete_jobs_batch`
    assert_eq!(store.delete_jobs_batch::<&str>(&[]).unwrap(), 0);
    for id in ["batch_a", "batch_b", "batch_c"] {
        store
            .insert_job(&JobRecord::test_new(id, dir.path().join(id)), &sample)
            .unwrap();
    }
    assert_eq!(count_payload_rows(&store), 3);
    assert_eq!(
        store
            .delete_jobs_batch(&["batch_a", "batch_missing", "batch_c"])
            .unwrap(),
        2
    );
    assert_eq!(count_payload_rows(&store), 1);
    assert!(store.get_job_nzb_xml("batch_b").unwrap().is_some());
    assert_eq!(store.delete_jobs_batch(&["batch_b"]).unwrap(), 1);
    assert_eq!(count_payload_rows(&store), 0);

    // 3. `take_fetching_placeholder_job` & `take_failed_fetch_placeholder`
    for (id, failed) in [("ph_ok", false), ("ph_fail", true)] {
        let ph = JobRecord {
            status: JobStatus::Fetching,
            ..JobRecord::test_new(id, dir.path().join(id))
        };
        store
            .insert_placeholder_job_with_fetch(&ph, "https://idx.invalid/nzb", "{}")
            .unwrap();
        // Inject a payload row to prove `take_*` explicitly cleans `job_payloads` too.
        store
            .conn
            .lock()
            .execute(
                "INSERT INTO job_payloads (nzo_id, nzb_xml) VALUES (?1, '<nzb/>')",
                params![id],
            )
            .unwrap();
        let taken = if failed {
            store.take_failed_fetch_placeholder(id).unwrap()
        } else {
            store.take_fetching_placeholder_job(id).unwrap()
        };
        assert!(taken.is_some());
    }
    assert_eq!(count_payload_rows(&store), 0);

    // 4. `rekey_failed_job_for_retry` + `delete_job`
    let j_rekey = JobRecord::test_failed("rekey_old", dir.path().join("w_rk"), "hash_clean");
    store.insert_job(&j_rekey, &sample).unwrap();
    store
        .upsert_history(&HistoryRecord::test_new("rekey_old", "rekey_old", "Failed"))
        .unwrap();
    assert!(store
        .rekey_failed_job_for_retry("rekey_old", "rekey_new")
        .unwrap());
    assert_eq!(store.get_job_nzb_xml("rekey_old").unwrap(), None);
    assert!(store.get_job_nzb_xml("rekey_new").unwrap().is_some());
    assert_eq!(count_payload_rows(&store), 1);
    assert!(store.delete_job("rekey_new").unwrap());
    assert_eq!(count_payload_rows(&store), 0);

    // 5. `queue_repair` pruning redundant `orphan_recovery` duplicate job
    let shared_work = dir.path().join("downloads").join("shared_failed_dir");
    std::fs::create_dir_all(&shared_work).unwrap();
    let orig_failed = JobRecord::test_failed("orig_owner", &shared_work, "hash_clean");
    let dup_orphan = JobRecord {
        source: JobSource::test_new("orphan_recovery", &shared_work.to_string_lossy(), None),
        status: JobStatus::Paused,
        paused: true,
        ..JobRecord::test_new("dup_orphan_rec", &shared_work)
    };
    store.insert_job(&orig_failed, &sample).unwrap();
    store.insert_job(&dup_orphan, &sample).unwrap();
    assert_eq!(count_payload_rows(&store), 2);
    let rep = store.queue_repair(&dir.path().join("downloads")).unwrap();
    assert_eq!(rep.pruned_duplicate_orphans, vec!["dup_orphan_rec"]);
    assert_eq!(store.get_job_nzb_xml("dup_orphan_rec").unwrap(), None);
    assert!(store.get_job_nzb_xml("orig_owner").unwrap().is_some());
    assert_eq!(count_payload_rows(&store), 1);
    assert!(store.delete_job("orig_owner").unwrap());
    assert_eq!(count_payload_rows(&store), 0);

    // 6. `delete_history_item` & `purge_history`
    // Seed:
    // - `hist_comp`: Completed terminal job + history row (deleted via `delete_history_item`)
    // - `active_with_stale_hist`: Active Queued job + stale history row (payload MUST survive `delete_history_item` & `purge_history`)
    // - `purge_comp`: Completed unarchived history row (purged by `purge_history`)
    // - `purge_fail_unarch`: Failed unarchived history row (purged by `purge_history`)
    // - `purge_fail_arch`: Failed archived history row (payload MUST survive `purge_history` until unarchived/deleted)
    let mk_job = |id: &str, status: JobStatus| JobRecord {
        status,
        ..JobRecord::test_new(id, dir.path().join(id))
    };
    store
        .insert_job(&mk_job("hist_comp", JobStatus::Completed), &sample)
        .unwrap();
    store
        .upsert_history(&HistoryRecord::test_new(
            "hist_comp",
            "hist_comp",
            "Completed",
        ))
        .unwrap();

    store
        .insert_job(
            &mk_job("active_with_stale_hist", JobStatus::Queued),
            &sample,
        )
        .unwrap();
    store
        .upsert_history(&HistoryRecord::test_new(
            "active_with_stale_hist",
            "active_with_stale_hist",
            "Failed",
        ))
        .unwrap();

    store
        .insert_job(&mk_job("purge_comp", JobStatus::Completed), &sample)
        .unwrap();
    store
        .upsert_history(&HistoryRecord::test_new(
            "purge_comp",
            "purge_comp",
            "Completed",
        ))
        .unwrap();

    store
        .insert_job(&mk_job("purge_fail_unarch", JobStatus::Failed), &sample)
        .unwrap();
    store
        .upsert_history(&HistoryRecord::test_new(
            "purge_fail_unarch",
            "purge_fail_unarch",
            "Failed",
        ))
        .unwrap();

    store
        .insert_job(&mk_job("purge_fail_arch", JobStatus::Failed), &sample)
        .unwrap();
    let mut arch_hist = HistoryRecord::test_new("purge_fail_arch", "purge_fail_arch", "Failed");
    arch_hist.archived = true;
    store.upsert_history(&arch_hist).unwrap();

    assert_eq!(count_payload_rows(&store), 5);

    // Deleting terminal `hist_comp` from history drops its payload; deleting stale history for
    // active `active_with_stale_hist` preserves the active job's payload.
    assert!(store.delete_history_item("hist_comp").unwrap());
    assert_eq!(store.get_job_nzb_xml("hist_comp").unwrap(), None);
    assert!(store.delete_history_item("active_with_stale_hist").unwrap());
    assert!(store
        .get_job_nzb_xml("active_with_stale_hist")
        .unwrap()
        .is_some());
    assert_eq!(count_payload_rows(&store), 4);

    // `purge_history` removes payloads for unarchived terminal history items (`purge_comp`,
    // `purge_fail_unarch`) while keeping `active_with_stale_hist` and archived `purge_fail_arch`.
    assert_eq!(store.purge_history().unwrap(), 2);
    assert_eq!(store.get_job_nzb_xml("purge_comp").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("purge_fail_unarch").unwrap(), None);
    assert!(store
        .get_job_nzb_xml("active_with_stale_hist")
        .unwrap()
        .is_some());
    assert!(store.get_job_nzb_xml("purge_fail_arch").unwrap().is_some());
    assert_eq!(count_payload_rows(&store), 2);

    // Unarchive `purge_fail_arch`, delete the active job, and purge history -> 0 payloads left!
    assert!(store
        .archive_history_item("purge_fail_arch", false)
        .unwrap());
    assert!(store.delete_job("active_with_stale_hist").unwrap());
    assert_eq!(store.purge_history().unwrap(), 1);
    assert_eq!(
        count_payload_rows(&store),
        0,
        "0 orphan rows must remain in job_payloads"
    );
}

#[test]
fn flush_download_progress_batch_short_circuits_unlocked_and_commits_atomically() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("batch_flush.db")).unwrap();

    let nzb = nzb_doc(
        "hash_batch",
        vec![
            nzb_file("f0.rar", "f0-seg", 3, 256, 1_700_000_000),
            nzb_file("f1.rar", "f1-seg", 2, 500, 1_700_000_000),
            nzb_file("f2.rar", "f2-seg", 2, 200, 1_700_000_000),
        ],
    );
    let mut job = JobRecord {
        status: JobStatus::Downloading,
        bytes_total: 2_000,
        bytes_downloaded: 0,
        ..JobRecord::test_new("nzo_flush", dir.path().join("work_flush"))
    };
    store.insert_job(&job, &nzb).unwrap();

    // Empty batches MUST return immediately without acquiring `store.conn` (`parking_lot::Mutex`
    // is non-reentrant, so holding `_held_writer` on the current thread would deadlock if locked).
    {
        let _held_writer = store.conn.lock();
        store
            .flush_download_progress_batch(&DownloadDbFlushBatch::default())
            .unwrap();
        let noop_files = [FileDbFlushUpdate {
            file_index: 0,
            ..Default::default()
        }];
        store
            .flush_download_progress_batch(&DownloadDbFlushBatch {
                nzo_id: &job.nzo_id,
                files: &noop_files,
                job_progress: None,
                server_stats: &[],
            })
            .unwrap();
    }

    // Seed file 1 with non-null size/CRC + `has_unverified_part_crc = true` to verify `COALESCE`
    // and monotonic `MAX(...)` flag preservation inside `flush_download_progress_batch`.
    store
        .update_job_file_meta(&job.nzo_id, 1, Some(1_000), Some(0xAAAA_BBBB), false)
        .unwrap();
    store
        .update_job_file_crc_flags(&job.nzo_id, 1, true, false)
        .unwrap();

    let f0_verified = [(1, 0, 256, 0x1001), (2, 256, 256, 0x1002)];
    let f0_states = [(3, SegmentState::Missing, 1)];
    let f1_verified = [(1, 0, 500, 0x2001), (2, 500, 500, 0x2002)];
    let f2_states = [(1, SegmentState::Failed, 2), (2, SegmentState::Missing, 3)];
    let file_updates = [
        FileDbFlushUpdate {
            file_index: 0,
            update_meta: true,
            actual_total_size: Some(768),
            declared_crc32: Some(0x1111_2222),
            completed: false,
            has_unverified_part_crc: true,
            declared_file_crc_conflicted: false,
            verified_segments: &f0_verified,
            delta_job_bytes: 512,
            segment_states: &f0_states,
        },
        FileDbFlushUpdate {
            file_index: 1,
            update_meta: true,
            actual_total_size: None,
            declared_crc32: None,
            completed: true,
            has_unverified_part_crc: false,
            declared_file_crc_conflicted: true,
            verified_segments: &f1_verified,
            delta_job_bytes: 1_000,
            segment_states: &[],
        },
        FileDbFlushUpdate {
            file_index: 2,
            update_meta: false,
            has_unverified_part_crc: false,
            declared_file_crc_conflicted: true,
            segment_states: &f2_states,
            ..Default::default()
        },
    ];
    let server_updates = [
        ServerStatsRecord {
            server_name: "primary.news".into(),
            bytes_total: 1_512,
            bytes_day: 1_512,
            bytes_week: 1_512,
            bytes_month: 1_512,
            articles_tried: 5,
            articles_success: 4,
            articles_failed: 1,
            quota_baseline_bytes: 100,
            ..Default::default()
        },
        ServerStatsRecord {
            server_name: "fill.news".into(),
            articles_tried: 2,
            articles_failed: 2,
            last_error: Some("430 No Such Article".into()),
            ..Default::default()
        },
    ];

    // Batch 1: without `job_progress` -> accumulates `delta_job_bytes` (`512 + 1000 = 1512`).
    store
        .flush_download_progress_batch(&DownloadDbFlushBatch {
            nzo_id: &job.nzo_id,
            files: &file_updates,
            job_progress: None,
            server_stats: &server_updates,
        })
        .unwrap();

    let loaded_job = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(loaded_job.bytes_downloaded, 1_512);

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(files[0].actual_total_size, Some(768));
    assert_eq!(files[0].declared_crc32, Some(0x1111_2222));
    assert!(!files[0].completed);
    assert_eq!(files[1].actual_total_size, Some(1_000));
    assert_eq!(files[1].declared_crc32, Some(0xAAAA_BBBB));
    assert!(files[1].completed);
    assert_eq!(files[2].actual_total_size, None);
    assert!(!files[2].completed);

    let crc_flags = store.get_job_file_crc_flags(&job.nzo_id).unwrap();
    assert_eq!(crc_flags.get(&0), Some(&(true, false)));
    assert_eq!(crc_flags.get(&1), Some(&(true, true)));
    assert_eq!(crc_flags.get(&2), Some(&(false, true)));

    let f0_segs = store.get_file_segments(&job.nzo_id, 0).unwrap();
    assert_eq!(f0_segs[0].state, SegmentState::Verified);
    assert_eq!(f0_segs[0].offset, Some(0));
    assert_eq!(f0_segs[0].decoded_len, Some(256));
    assert_eq!(f0_segs[0].crc32, Some(0x1001));
    assert_eq!(f0_segs[1].state, SegmentState::Verified);
    assert_eq!(f0_segs[2].state, SegmentState::Missing);
    assert_eq!(f0_segs[2].attempts, 1);

    let f2_segs = store.get_file_segments(&job.nzo_id, 2).unwrap();
    assert_eq!(f2_segs[0].state, SegmentState::Failed);
    assert_eq!(f2_segs[0].attempts, 2);
    assert_eq!(f2_segs[1].state, SegmentState::Missing);
    assert_eq!(f2_segs[1].attempts, 3);

    let stats = store.list_server_stats().unwrap();
    assert_eq!(stats.len(), 2);

    // Batch 2: with `job_progress: Some(&job)` + updated server stats.
    job.status = JobStatus::Verifying;
    job.bytes_downloaded = 1_912;
    job.warnings = vec!["1 missing segment".into()];
    job.stage_log = vec![StageLogEntry {
        name: "Download".into(),
        actions: vec!["Downloaded in 1s".into()],
    }];
    let updated_server = [ServerStatsRecord {
        articles_tried: 7,
        articles_success: 6,
        bytes_total: 1_912,
        ..server_updates[0].clone()
    }];
    store
        .flush_download_progress_batch(&DownloadDbFlushBatch {
            nzo_id: &job.nzo_id,
            files: &[],
            job_progress: Some(&job),
            server_stats: &updated_server,
        })
        .unwrap();

    let after_prog = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(after_prog.status, JobStatus::Verifying);
    assert_eq!(after_prog.bytes_downloaded, 1_912);
    assert_eq!(after_prog.warnings, vec!["1 missing segment"]);
    assert_eq!(after_prog.stage_log.len(), 1);
    let primary = store
        .list_server_stats()
        .unwrap()
        .into_iter()
        .find(|s| s.server_name == "primary.news")
        .unwrap();
    assert_eq!(primary.bytes_total, 1_912);
    assert_eq!(primary.articles_success, 6);
}

#[test]
fn wal_read_pool_serves_concurrent_readers_during_open_writer_tx_and_in_memory_falls_back() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("wal_concurrent.db")).unwrap();

    // Verify writer WAL autocheckpoint = 4000 and secure_delete = 1, and read pool query_only = 1.
    {
        let w = store.conn.lock();
        let autocheckpoint: i64 = w
            .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
            .unwrap();
        let secure_del: i64 = w
            .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(autocheckpoint, 4000);
        assert_eq!(secure_del, 1);

        let r_guards = store.read_pool.as_ref().unwrap().lock_all();
        for rg in &r_guards {
            let qo: i64 = rg
                .query_row("PRAGMA query_only;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(qo, 1);
        }
    }

    // Commit baseline state.
    let nzb = nzb_doc_with_pw(
        "hash_wal",
        "committed-pw",
        vec![nzb_file("data.bin", "wal-seg", 2, 128, 1_700_000_000)],
    );
    let expected_xml = nzb.to_xml();
    let job = JobRecord {
        name: "CommittedName".into(),
        status: JobStatus::Downloading,
        bytes_total: 256,
        bytes_downloaded: 128,
        ..JobRecord::test_new("nzo_wal", dir.path().join("work_wal"))
    };
    store.insert_job(&job, &nzb).unwrap();
    store
        .mark_segment_verified("nzo_wal", 0, 1, 0, 128, 0xCAFE_BABE)
        .unwrap();
    let mut hist = HistoryRecord::test_new("hist_committed", "HistCommitted", "Completed");
    hist.bytes = 4_096;
    store.upsert_history(&hist).unwrap();
    store
        .upsert_server_stats(&ServerStatsRecord {
            server_name: "srv1".into(),
            bytes_total: 128,
            ..Default::default()
        })
        .unwrap();

    // Hold `store.conn.lock()` AND an uncommitted `BEGIN IMMEDIATE` write transaction mutating
    // every hot table, and verify that all routed read methods succeed without blocking (both on
    // the same thread—which would immediately deadlock if `store.conn` were locked—and across
    // 2 concurrent reader threads) while observing the clean committed WAL snapshot.
    let writer_guard = store.conn.lock();
    let uncommitted_tx =
        Transaction::new_unchecked(&writer_guard, TransactionBehavior::Immediate).unwrap();
    uncommitted_tx
        .execute(
            "UPDATE jobs SET name = 'DirtyUncommitted', bytes_downloaded = 256 WHERE nzo_id = 'nzo_wal'",
            [],
        )
        .unwrap();
    uncommitted_tx
        .execute(
            "UPDATE job_payloads SET nzb_xml = '<dirty/>' WHERE nzo_id = 'nzo_wal'",
            [],
        )
        .unwrap();
    uncommitted_tx
        .execute(
            "UPDATE job_segments SET state = 'verified', offset = 128, decoded_len = 128, crc32 = 99
             WHERE nzo_id = 'nzo_wal' AND file_index = 0 AND seg_number = 2",
            [],
        )
        .unwrap();
    uncommitted_tx
        .execute(
            "UPDATE server_stats SET bytes_total = 999999 WHERE server_name = 'srv1'",
            [],
        )
        .unwrap();
    uncommitted_tx
        .execute("DELETE FROM history WHERE nzo_id = 'hist_committed'", [])
        .unwrap();

    let assert_committed_snapshot = |s: &StateStore| {
        let j = s.get_job("nzo_wal").unwrap().unwrap();
        assert_eq!(j.name, "CommittedName");
        assert_eq!(j.bytes_downloaded, 128);
        assert_eq!(
            s.get_job_nzb_xml("nzo_wal").unwrap().as_deref(),
            Some(expected_xml.as_str())
        );
        let active = s.list_active_jobs().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].name, "CommittedName");
        assert!(s.list_fetching_jobs_with_urls().unwrap().is_empty());
        assert_eq!(s.get_job_files("nzo_wal").unwrap().len(), 1);

        let summaries = s.get_job_file_segment_summaries("nzo_wal").unwrap();
        assert_eq!(summaries[&0].verified_count, 1);
        assert_eq!(summaries[&0].pending_count, 1);
        let segs = s.get_file_segments("nzo_wal", 0).unwrap();
        assert_eq!(segs[0].state, SegmentState::Verified);
        assert_eq!(segs[1].state, SegmentState::Pending);
        assert!(s.has_resume_progress("nzo_wal").unwrap());

        let (page, totals) = s.recent_history_page(true, 0, 10, 1_700_000_200).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].nzo_id, "hist_committed");
        assert_eq!(totals.count, 1);
        assert_eq!(totals.bytes, 4_096);
        assert!(s.history_update_seq().unwrap() >= 1);

        let stats = s.list_server_stats().unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].bytes_total, 128);
    };

    // Same-thread check while `writer_guard` + `uncommitted_tx` are held:
    assert_committed_snapshot(&store);

    // Two concurrent reader threads hitting the 2-connection read pool simultaneously:
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                barrier.wait();
                for _ in 0..8 {
                    assert_committed_snapshot(&store);
                }
            });
        }
    });

    // Now commit the writer transaction and release `writer_guard`: readers immediately observe
    // all newly committed changes.
    uncommitted_tx.commit().unwrap();
    drop(writer_guard);

    let updated = store.get_job("nzo_wal").unwrap().unwrap();
    assert_eq!(updated.name, "DirtyUncommitted");
    assert_eq!(updated.bytes_downloaded, 256);
    assert_eq!(
        store.get_job_nzb_xml("nzo_wal").unwrap().as_deref(),
        Some("<dirty/>")
    );
    assert_eq!(
        store.get_job_file_segment_summaries("nzo_wal").unwrap()[&0].verified_count,
        2
    );
    assert!(store
        .recent_history_page(true, 0, 10, 1_700_000_200)
        .unwrap()
        .0
        .is_empty());
    assert_eq!(store.list_server_stats().unwrap()[0].bytes_total, 999_999);

    // Non-blocking passive WAL checkpoint succeeds cleanly.
    store.passive_wal_checkpoint().unwrap();
    assert_eq!(
        store.get_job("nzo_wal").unwrap().unwrap().name,
        "DirtyUncommitted"
    );

    // `:memory:` / `open_in_memory` fallback works transparently on a single shared connection.
    let mem_store = StateStore::open_in_memory().unwrap();
    assert!(mem_store.read_pool.is_none());
    let mem_job = JobRecord {
        bytes_total: 256,
        ..JobRecord::test_new("mem_job", PathBuf::from("/tmp/mem_work"))
    };
    mem_store.insert_job(&mem_job, &nzb).unwrap();
    assert_eq!(
        mem_store.get_job_nzb_xml("mem_job").unwrap().as_deref(),
        Some(expected_xml.as_str())
    );
    mem_store
        .flush_download_progress_batch(&DownloadDbFlushBatch {
            nzo_id: "mem_job",
            files: &[FileDbFlushUpdate {
                file_index: 0,
                verified_segments: &[(1, 0, 128, 0x1234)],
                delta_job_bytes: 128,
                ..Default::default()
            }],
            job_progress: None,
            server_stats: &[],
        })
        .unwrap();
    assert_eq!(
        mem_store
            .get_job("mem_job")
            .unwrap()
            .unwrap()
            .bytes_downloaded,
        128
    );
    mem_store.passive_wal_checkpoint().unwrap();
}

#[test]
fn history_retention_protects_archives_and_retries() {
    use crate::config::HistoryRetention;
    let store = StateStore::open_in_memory().unwrap();
    let sample = nzb_doc(
        "hash_clean",
        vec![nzb_file("payload.bin", "seg-clean", 1, 256, 1_700_000_000)],
    );
    for (id, status, completed) in [
        ("active", JobStatus::Queued, 1),
        ("archived", JobStatus::Completed, 2),
        ("old", JobStatus::Failed, 3),
        ("boundary", JobStatus::Failed, 4),
        ("new", JobStatus::Completed, 5),
        ("latest", JobStatus::Failed, 6),
    ] {
        let mut rec = HistoryRecord::test_new(id, id, status.as_str());
        rec.completed = completed;
        rec.archived = id == "archived";
        store
            .insert_job(
                &JobRecord {
                    status,
                    ..JobRecord::test_new(id, id)
                },
                &sample,
            )
            .unwrap();
        store.upsert_history(&rec).unwrap();
    }
    let apply = |p| {
        store
            .apply_history_retention(HistoryRetention::parse(p).unwrap(), 86404)
            .unwrap()
    };
    assert_eq!(apply("all"), 0);
    assert_eq!(apply("days:1"), 1);
    assert!(store.get_job_nzb_xml("old").unwrap().is_none());
    assert!(store.get_history_item("boundary").unwrap().is_some());
    assert_eq!(apply("keep:2"), 1);
    assert!(store.get_job_nzb_xml("boundary").unwrap().is_none());
    assert_eq!(apply("archive"), 1);
    assert_eq!(apply("archive"), 0);
    for id in ["archived", "active", "new", "latest"] {
        let rec = store.get_history_item(id).unwrap().unwrap();
        assert_eq!(rec.archived, matches!(id, "archived" | "new"));
        assert!(store.get_job_nzb_xml(id).unwrap().is_some());
    }
}

#[test]
fn restore_from_rejects_invalid_and_corrupt_backups_without_mutating_live_db() {
    let dir = tempdir().unwrap();
    let live_db = dir.path().join("live.db");
    let store = StateStore::open(&live_db).unwrap();

    let live_doc = nzb_doc(
        "hash_live",
        vec![nzb_file("live.rar", "live-seg", 3, 256, 1_700_000_000)],
    );
    let live_xml = live_doc.to_xml();
    let live_job = JobRecord {
        name: "LiveJobIntact".into(),
        ..JobRecord::test_new("nzo_live", dir.path().join("live_work"))
    };
    store.insert_job(&live_job, &live_doc).unwrap();
    store
        .upsert_history(&HistoryRecord::test_new(
            "hist_live",
            "LiveHistoryIntact",
            "Completed",
        ))
        .unwrap();

    let assert_live_intact = |case: &str| {
        let job = store
            .get_job("nzo_live")
            .unwrap()
            .unwrap_or_else(|| panic!("{case}: live job wiped"));
        assert_eq!(job.name, "LiveJobIntact", "{case}: live job mutated");
        assert_eq!(
            store.get_job_nzb_xml("nzo_live").unwrap().as_deref(),
            Some(live_xml.as_str()),
            "{case}: live payload mutated"
        );
        let hist = store
            .get_history_item("hist_live")
            .unwrap()
            .unwrap_or_else(|| panic!("{case}: live history wiped"));
        assert_eq!(
            hist.name, "LiveHistoryIntact",
            "{case}: live history mutated"
        );
    };

    // 1. Missing file and directory path
    assert!(store.restore_from(&dir.path().join("missing.db")).is_err());
    assert_live_intact("missing file");
    assert!(store.restore_from(dir.path()).is_err());
    assert_live_intact("directory");

    // 2. 0-byte empty file
    let empty_file = dir.path().join("empty.db");
    std::fs::write(&empty_file, []).unwrap();
    let err = store.restore_from(&empty_file).unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("empty"),
        "expected empty-file error, got: {err}"
    );
    assert_live_intact("0-byte file");

    // 3. Random corrupt non-SQLite bytes
    let garbage = dir.path().join("corrupt.db");
    std::fs::write(&garbage, b"not-a-sqlite-database-header-0123456789abcdef").unwrap();
    assert!(store.restore_from(&garbage).is_err());
    assert_live_intact("corrupt bytes");

    // 4. Blank valid SQLite DB (0 tables)
    let blank_sqlite = dir.path().join("blank_sqlite.db");
    {
        let raw = Connection::open(&blank_sqlite).unwrap();
        raw.execute_batch("PRAGMA user_version = 1;").unwrap();
    }
    assert!(std::fs::metadata(&blank_sqlite).unwrap().len() > 0);
    assert!(store.restore_from(&blank_sqlite).is_err());
    assert_live_intact("blank sqlite db");

    // 5. SQLite DB missing required NZBrush tables (only has `jobs`)
    let partial_sqlite = dir.path().join("partial_sqlite.db");
    seed_legacy_sqlite(&partial_sqlite, LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL);
    assert!(store.restore_from(&partial_sqlite).is_err());
    assert_live_intact("partial sqlite db");

    // 6. SQLite DB with matching table names but missing required columns
    let wrong_cols = dir.path().join("wrong_cols.db");
    seed_legacy_sqlite(
        &wrong_cols,
        "CREATE TABLE jobs (nzo_id TEXT PRIMARY KEY);
         CREATE TABLE job_files (nzo_id TEXT, file_index INT, filename TEXT);
         CREATE TABLE job_segments (nzo_id TEXT, file_index INT, seg_number INT);
         CREATE TABLE history (nzo_id TEXT, status TEXT, name TEXT);
         CREATE TABLE server_stats (server_name TEXT);",
    );
    assert!(store.restore_from(&wrong_cols).is_err());
    assert_live_intact("wrong columns");

    // 7. Backup with corrupt Zstd frame inside `job_payloads.nzb_xml`
    let corrupt_payload_backup = dir.path().join("corrupt_payload.db");
    store.backup_to(&corrupt_payload_backup).unwrap();
    {
        let raw = Connection::open(&corrupt_payload_backup).unwrap();
        raw.execute(
            "UPDATE job_payloads SET nzb_xml = x'1234' WHERE nzo_id = 'nzo_live'",
            [],
        )
        .unwrap();
    }
    assert!(store.restore_from(&corrupt_payload_backup).is_err());
    assert_live_intact("corrupt zstd payload");
}

#[test]
fn backup_scrubs_braced_passwords_from_jobs_history_files_and_nzb_xml() {
    let dir = tempdir().unwrap();
    let live_db = dir.path().join("scrub_braced.db");
    let store = StateStore::open(&live_db).unwrap();

    // Build a >512-byte NZB so `job_payloads.nzb_xml` is stored as a compressed Zstd BLOB,
    // with braced passwords in `<meta type="title">` and `<file subject="...">` plus `<meta type="password">`.
    let mut files = Vec::with_capacity(12);
    for idx in 0..12 {
        let mut f = nzb_file(
            &format!("Release{{{{ArchiveSecret42}}}}.part{idx:02}.rar"),
            &format!("scrub-seg-{idx:02}"),
            4,
            256,
            1_700_000_000,
        );
        f.subject = format!(
            "Release{{{{ArchiveSecret42}}}} \"Release{{{{ArchiveSecret42}}}}.part{idx:02}.rar\" yEnc ({}/12)",
            idx + 1
        );
        files.push(f);
    }
    let mut doc = nzb_doc_with_pw("hash_scrub", "MetaSecret99", files);
    doc.meta.title = Some("Release{{ArchiveSecret42}}".into());
    doc.meta
        .extra
        .insert("comment".into(), "token ExtraSecret77".into());
    let expected_hash = crate::nzb::NzbDocument::compute_content_hash(&doc.files);

    let job = JobRecord {
        name: "Release{{ArchiveSecret42}}".into(),
        source: JobSource::test_new(
            "upload",
            "https://idx.example/dl/Release{{ArchiveSecret42}}.nzb?apikey=ExtraSecret77",
            Some("{{movies}}Release{{ArchiveSecret42}}.nzb"),
        ),
        fail_message: "Unpack failed for Release{{ArchiveSecret42}}".into(),
        ..JobRecord::test_new("nzo_braced", dir.path().join("braced_work"))
    };
    store.insert_job(&job, &doc).unwrap();

    let mut hist = HistoryRecord::test_new("hist_braced", "Release{{ArchiveSecret42}}", "Failed");
    hist.nzb_name = "{{tv}}Release{{ArchiveSecret42}}.nzb".into();
    hist.fail_message = "Wrong password on Release{{ArchiveSecret42}}".into();
    store.upsert_history(&hist).unwrap();

    // Confirm payload is compressed BLOB on live DB before backup.
    let live_payload_type: String = store
        .conn
        .lock()
        .query_row(
            "SELECT typeof(nzb_xml) FROM job_payloads WHERE nzo_id = 'nzo_braced'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(live_payload_type, "blob");

    let backup_path = dir.path().join("scrubbed_backup.db");
    store
        .backup_to_with_secrets(&backup_path, &["ExtraSecret77".into()])
        .unwrap();

    // Raw backup file bytes must not leak any secret.
    let raw_bytes = std::fs::read(&backup_path).unwrap();
    let raw_lossy = String::from_utf8_lossy(&raw_bytes);
    for secret in ["ArchiveSecret42", "MetaSecret99", "ExtraSecret77"] {
        assert!(
            !raw_lossy.contains(secret),
            "raw backup file leaked {secret}"
        );
    }

    // Open backup and inspect all scrubbed columns AND decompressed NZB XML.
    let backup_store = StateStore::open(&backup_path).unwrap();
    let b_job = backup_store.get_job("nzo_braced").unwrap().unwrap();
    assert_eq!(b_job.name, "Release{{**********}}");
    assert_eq!(
        b_job.source.original_filename.as_deref(),
        Some("{{movies}}Release{{**********}}.nzb")
    );
    assert!(!b_job.source.origin.contains("ArchiveSecret42"));
    assert!(!b_job.source.origin.contains("ExtraSecret77"));
    assert!(!b_job.fail_message.contains("ArchiveSecret42"));

    let b_hist = backup_store
        .get_history_item("hist_braced")
        .unwrap()
        .unwrap();
    assert_eq!(b_hist.name, "Release{{**********}}");
    assert_eq!(b_hist.nzb_name, "{{tv}}Release{{**********}}.nzb");
    assert!(!b_hist.fail_message.contains("ArchiveSecret42"));

    let b_files = backup_store.get_job_files("nzo_braced").unwrap();
    assert!(!b_files.is_empty());
    for f in &b_files {
        assert!(!f.filename.contains("ArchiveSecret42"));
        assert!(!f.subject.contains("ArchiveSecret42"));
    }

    let b_xml = backup_store.get_job_nzb_xml("nzo_braced").unwrap().unwrap();
    assert!(!b_xml.contains("ArchiveSecret42"));
    assert!(!b_xml.contains("MetaSecret99"));
    assert!(!b_xml.contains("ExtraSecret77"));
    assert!(b_xml.contains("<meta type=\"title\">Release{{**********}}</meta>"));
    assert!(b_xml.contains("Release{{**********}}"));
    let parsed = crate::nzb::parse_nzb(b_xml.as_bytes(), false)
        .unwrap()
        .document;
    assert_eq!(parsed.meta.password, None);
    assert_eq!(parsed.meta.title.as_deref(), Some("Release{{**********}}"));
    assert_eq!(parsed.files.len(), 12);
    assert_eq!(parsed.content_hash, expected_hash);

    // Live DB must remain untouched by backup scrubbing.
    assert_eq!(
        store.get_job("nzo_braced").unwrap().unwrap().name,
        "Release{{ArchiveSecret42}}"
    );
    assert_eq!(
        store
            .get_history_item("hist_braced")
            .unwrap()
            .unwrap()
            .nzb_name,
        "{{tv}}Release{{ArchiveSecret42}}.nzb"
    );
    assert!(store
        .get_job_nzb_xml("nzo_braced")
        .unwrap()
        .unwrap()
        .contains("ArchiveSecret42"));
}

#[test]
fn restore_from_preserves_live_indexer_api_calls_and_auto_backup_last_run() {
    let dir = tempdir().unwrap();
    let live_db = dir.path().join("quota_restore.db");
    let store = StateStore::open(&live_db).unwrap();

    let sample = nzb_doc(
        "hash_v1",
        vec![nzb_file("v1.bin", "v1-seg", 2, 256, 1_700_000_000)],
    );
    store
        .insert_job(
            &JobRecord::test_new("job_v1", dir.path().join("v1")),
            &sample,
        )
        .unwrap();
    store.set_auto_backup_last_run(1_775_000_000).unwrap();
    store
        .try_reserve_indexer_api_call("idx-1", Some(10), 24, "search", 1_000)
        .unwrap();

    // 1. Take a standard scrubbed backup (which clears `indexer_api_calls`) AND an unscrubbed
    // snapshot containing that initial `idx-1` call.
    let scrubbed_backup = dir.path().join("scrubbed_v1.db");
    store.backup_to(&scrubbed_backup).unwrap();

    let unscrubbed_backup = dir.path().join("unscrubbed_v1.db");
    {
        let conn = store.conn.lock();
        let mut dst = Connection::open(&unscrubbed_backup).unwrap();
        super::super::sql::run_sqlite_backup(&conn, &mut dst).unwrap();
    }

    // 2. Advance live state: add job_v2, newer `auto_backup_last_run`, and two more API calls
    // (including a same-timestamp duplicate on `idx-1` and a separate `"rss"` call on `idx-2`).
    store
        .insert_job(
            &JobRecord::test_new("job_v2", dir.path().join("v2")),
            &sample,
        )
        .unwrap();
    store.set_auto_backup_last_run(1_775_086_400).unwrap();
    store
        .try_reserve_indexer_api_call("idx-1", Some(10), 24, "search", 1_000)
        .unwrap();
    store
        .try_reserve_indexer_api_call("idx-2", Some(5), 24, "rss", 1_200)
        .unwrap();

    // 3. Restoring scrubbed backup rolls back jobs to v1 while preserving ALL live API calls and
    // the newer live `auto_backup_last_run`.
    store.restore_from(&scrubbed_backup).unwrap();
    assert!(store.get_job("job_v1").unwrap().is_some());
    assert!(store.get_job("job_v2").unwrap().is_none());
    assert_eq!(
        store.get_auto_backup_last_run().unwrap(),
        Some(1_775_086_400)
    );
    assert_eq!(
        store
            .indexer_api_quota_status("idx-1", Some(10), 24, 1_500)
            .unwrap()
            .used,
        2
    );
    assert_eq!(
        store
            .indexer_api_quota_status("idx-2", Some(5), 24, 1_500)
            .unwrap()
            .used,
        1
    );

    // Verify `kind` column was preserved accurately.
    let idx2_kind: String = store
        .conn
        .lock()
        .query_row(
            "SELECT kind FROM indexer_api_calls WHERE indexer_id = 'idx-2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx2_kind, "rss");

    // 4. Restoring an unscrubbed backup that already has 1 overlapping `(idx-1, 1000, search)` row
    // must NOT double-count it.
    store.restore_from(&unscrubbed_backup).unwrap();
    assert_eq!(
        store
            .indexer_api_quota_status("idx-1", Some(10), 24, 1_500)
            .unwrap()
            .used,
        2
    );
    assert_eq!(
        store
            .indexer_api_quota_status("idx-2", Some(5), 24, 1_500)
            .unwrap()
            .used,
        1
    );
    assert_eq!(
        store.get_auto_backup_last_run().unwrap(),
        Some(1_775_086_400)
    );

    // 5. Verify `temp.reclaim_published_segments` trigger was reattached after restore.
    let mut job_v1 = store.get_job("job_v1").unwrap().unwrap();
    assert_eq!(store.get_file_segments("job_v1", 0).unwrap().len(), 2);
    job_v1.status = JobStatus::Completed;
    job_v1.published = true;
    store.update_job_progress(&job_v1).unwrap();
    assert!(store.get_file_segments("job_v1", 0).unwrap().is_empty());

    // 6. Restoring onto a DB with an older (or absent) `auto_backup_last_run` keeps the newer
    // timestamp from the backup.
    let fresh_store = StateStore::open(dir.path().join("fresh.db")).unwrap();
    assert_eq!(fresh_store.get_auto_backup_last_run().unwrap(), None);
    fresh_store.restore_from(&scrubbed_backup).unwrap();
    assert_eq!(
        fresh_store.get_auto_backup_last_run().unwrap(),
        Some(1_775_000_000)
    );
    // 7. Restored live DB does not retain backup-only `backup_scrub_version` metadata.
    let live_scrub_ver: Option<i64> = fresh_store
        .conn
        .lock()
        .query_row(
            "SELECT value FROM state_meta WHERE key = 'backup_scrub_version'",
            [],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(live_scrub_ver, None);
}

#[test]
fn legacy_unversioned_backup_db_is_rescrubbed_on_download_without_mutating_file() {
    let dir = tempfile::tempdir().unwrap();
    let live_path = dir.path().join("live.db");
    let store = StateStore::open(&live_path).unwrap();

    // Build a simulated pre-upgrade backup (no `backup_scrub_version` marker) that still holds
    // braced archive passwords in `jobs.name`, `history.nzb_name`, and Zstd `job_payloads.nzb_xml`.
    let legacy_path = dir.path().join("auto_state_20250101_000000.db");
    {
        let legacy_store = StateStore::open(&legacy_path).unwrap();
        let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head><meta type="title">LegacyTitle{{LegacyXmlPass22}}</meta></head>
  <file poster="p@example.test" date="1700000000" subject="Legacy{{LegacyXmlPass22}}.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">legacy-seg@example.invalid</segment></segments>
  </file>
</nzb>"#;
        let doc = crate::nzb::parse_nzb(nzb_xml.as_bytes(), false)
            .unwrap()
            .document;
        let job = JobRecord {
            name: "LegacyRelease{{LegacyJobPass11}}".into(),
            ..JobRecord::test_new("legacy_pw_job", dir.path().join("legacy_work"))
        };
        legacy_store.insert_job(&job, &doc).unwrap();
        let mut hist = HistoryRecord::test_new(
            "legacy_hist_1",
            "LegacyHist{{LegacyHistPass33}}",
            "Completed",
        );
        hist.nzb_name = "LegacyHist{{LegacyHistPass33}}.nzb".into();
        legacy_store.upsert_history(&hist).unwrap();
    }
    let raw_before = std::fs::read(&legacy_path).unwrap();

    // Reading via `read_scrubbed_backup_bytes` transparently re-scrubs the legacy snapshot.
    let downloaded = store
        .read_scrubbed_backup_bytes(&legacy_path, &[], 64 * 1024 * 1024)
        .unwrap();
    // On-disk legacy file is never mutated in place.
    assert_eq!(std::fs::read(&legacy_path).unwrap(), raw_before);

    let inspect_path = dir.path().join("downloaded_legacy.db");
    std::fs::write(&inspect_path, &downloaded).unwrap();
    let inspected = StateStore::open(&inspect_path).unwrap();
    let job = inspected.get_job("legacy_pw_job").unwrap().unwrap();
    let xml = inspected
        .get_job_nzb_xml("legacy_pw_job")
        .unwrap()
        .unwrap_or_default();
    let hist = inspected
        .list_history(false, false, None, None)
        .unwrap()
        .into_iter()
        .find(|h| h.nzo_id == "legacy_hist_1")
        .unwrap();

    for secret in ["LegacyJobPass11", "LegacyXmlPass22", "LegacyHistPass33"] {
        assert!(
            !downloaded
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "downloaded legacy backup raw bytes leaked {secret}"
        );
        assert!(!job.name.contains(secret), "job.name leaked {secret}");
        assert!(
            !xml.contains(secret),
            "decompressed nzb_xml leaked {secret}"
        );
        assert!(!hist.name.contains(secret), "hist.name leaked {secret}");
        assert!(
            !hist.nzb_name.contains(secret),
            "hist.nzb_name leaked {secret}"
        );
    }

    // Current-version backup is stamped with `backup_scrub_version = 2` and served verbatim.
    let v2_path = dir.path().join("auto_state_20260401_000000.db");
    store.backup_to_with_secrets(&v2_path, &[]).unwrap();
    let v2_disk = std::fs::read(&v2_path).unwrap();
    let v2_dl = store
        .read_scrubbed_backup_bytes(&v2_path, &[], 64 * 1024 * 1024)
        .unwrap();
    assert_eq!(v2_dl, v2_disk);
}

#[test]
fn run_sqlite_maintenance_checkpoint_truncates_wal_and_vacuum_reclaims_freelist_and_keeps_trigger()
{
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("maintenance.db");
    let store = StateStore::open(&db_path).unwrap();

    // Seed enough jobs/segments to allocate multiple pages and grow the WAL sidecar.
    let mut seeded_ids = Vec::new();
    for idx in 0..24 {
        let id = format!("maint_job_{idx:02}");
        let doc = nzb_doc(
            &format!("hash_maint_{idx:02}"),
            vec![nzb_file(
                &format!("payload_{idx:02}.bin"),
                &format!("maint-seg-padding-{idx:02}-0123456789abcdef0123456789abcdef"),
                60,
                4096,
                1_700_000_000,
            )],
        );
        store
            .insert_job(&JobRecord::test_new(&id, dir.path().join(&id)), &doc)
            .unwrap();
        seeded_ids.push(id);
    }

    // 1. Checkpoint-only maintenance truncates the WAL without requiring VACUUM.
    let checkpoint_report = store.run_sqlite_maintenance(false).unwrap();
    assert_eq!(checkpoint_report.action, "checkpoint");
    assert!(
        checkpoint_report.before.wal_bytes > 0,
        "expected non-empty WAL before checkpoint, got {checkpoint_report:?}"
    );
    assert_eq!(checkpoint_report.after.wal_bytes, 0);
    assert_eq!(checkpoint_report.wal_busy_frames, 0);
    assert!(!checkpoint_report.checkpoint_busy);
    assert!(checkpoint_report.wal_log_frames >= 0);
    assert_eq!(
        checkpoint_report.wal_checkpointed_frames,
        checkpoint_report.wal_log_frames
    );

    // 2. Delete almost all jobs to create substantial freelist pages, keeping `maint_job_00`
    //    so we can verify read-pool consistency and the `temp.reclaim_published_segments` trigger.
    let keep_id = seeded_ids.remove(0);
    let deleted = store.delete_jobs_batch(&seeded_ids).unwrap();
    assert_eq!(deleted, 23);

    // Warm up reader pool prepared statement caches before VACUUM.
    assert!(store.get_job(&keep_id).unwrap().is_some());
    assert_eq!(store.get_file_segments(&keep_id, 0).unwrap().len(), 60);

    let vacuum_report = store.run_sqlite_maintenance(true).unwrap();
    assert_eq!(vacuum_report.action, "vacuum");
    assert!(
        vacuum_report.before.freelist_count > 0,
        "expected free pages before VACUUM, got {vacuum_report:?}"
    );
    assert_eq!(vacuum_report.after.freelist_count, 0);
    assert!(
        vacuum_report.after.page_count < vacuum_report.before.page_count,
        "expected VACUUM to shrink page_count: {vacuum_report:?}"
    );
    assert!(
        vacuum_report.after.main_bytes < vacuum_report.before.main_bytes,
        "expected VACUUM to shrink main_bytes: {vacuum_report:?}"
    );
    assert_eq!(vacuum_report.after.wal_bytes, 0);
    assert_eq!(vacuum_report.wal_busy_frames, 0);
    assert!(!vacuum_report.checkpoint_busy);

    // Verify JSON round-trip serialization of SqliteMaintenanceReport.
    let encoded = serde_json::to_string(&vacuum_report).unwrap();
    let decoded: SqliteMaintenanceReport = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, vacuum_report);

    // 3. Verify reader connections and `temp.reclaim_published_segments` trigger still work
    //    after VACUUM + prepared-statement cache flush + trigger reinstall.
    let mut kept = store.get_job(&keep_id).unwrap().unwrap();
    assert_eq!(store.get_file_segments(&keep_id, 0).unwrap().len(), 60);
    kept.status = JobStatus::Completed;
    kept.published = true;
    store.update_job_progress(&kept).unwrap();
    assert!(
        store.get_file_segments(&keep_id, 0).unwrap().is_empty(),
        "temp.reclaim_published_segments trigger must remain active after VACUUM"
    );
}

#[test]
fn run_sqlite_maintenance_reports_checkpoint_busy_when_reader_holds_wal_snapshot() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("busy_checkpoint.db");
    let store = StateStore::open(&db_path).unwrap();

    // Seed an initial job so the database and WAL file are initialized.
    let doc0 = nzb_doc(
        "hash_busy_00",
        vec![nzb_file(
            "busy_00.bin",
            "busy-seg-00",
            8,
            4096,
            1_700_000_000,
        )],
    );
    store
        .insert_job(
            &JobRecord::test_new("busy_job_00", dir.path().join("b0")),
            &doc0,
        )
        .unwrap();

    // Hold an open read transaction on a second read-only connection pinned at the earlier WAL frame.
    let reader_conn = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    reader_conn
        .execute_batch("BEGIN; SELECT COUNT(*) FROM jobs;")
        .unwrap();

    // Append new WAL frames while the reader still holds the older snapshot.
    for idx in 1..=6 {
        let id = format!("busy_job_{idx:02}");
        let doc = nzb_doc(
            &format!("hash_busy_{idx:02}"),
            vec![nzb_file(
                &format!("busy_{idx:02}.bin"),
                &format!("busy-seg-{idx:02}-0123456789abcdef"),
                20,
                4096,
                1_700_000_000,
            )],
        );
        store
            .insert_job(&JobRecord::test_new(&id, dir.path().join(&id)), &doc)
            .unwrap();
    }

    // Truncating checkpoint cannot pass the pinned read snapshot and must report checkpoint_busy.
    let busy_report = store.run_sqlite_maintenance(false).unwrap();
    assert_eq!(busy_report.action, "checkpoint");
    assert!(
        busy_report.checkpoint_busy,
        "expected checkpoint_busy=true while reader holds WAL snapshot, got {busy_report:?}"
    );
    assert!(
        busy_report.wal_busy_frames > 0,
        "expected wal_busy_frames > 0 while reader holds WAL snapshot, got {busy_report:?}"
    );

    // Releasing the reader allows the next checkpoint to complete and truncate the WAL.
    reader_conn.execute_batch("ROLLBACK;").unwrap();
    drop(reader_conn);

    let clean_report = store.run_sqlite_maintenance(false).unwrap();
    assert!(!clean_report.checkpoint_busy);
    assert_eq!(clean_report.wal_busy_frames, 0);
    assert_eq!(clean_report.after.wal_bytes, 0);
}

#[test]
fn inspect_restore_from_reports_live_vs_snapshot_diff_detects_legacy_schema_and_leaves_live_untouched(
) {
    let dir = tempdir().unwrap();
    let live_db = dir.path().join("inspect_live.db");
    let store = StateStore::open(&live_db).unwrap();

    // Seed snapshot state: 1 queued, 1 paused, 1 fetching (with URL), 1 completed (terminal).
    let doc_q = nzb_doc(
        "hash_insp_q",
        vec![nzb_file("q.rar", "insp-q-seg", 2, 128, 1_700_000_000)],
    );
    store
        .insert_job(
            &JobRecord::test_new("nzo_snap_queued", dir.path().join("w_q")),
            &doc_q,
        )
        .unwrap();

    let doc_p = nzb_doc(
        "hash_insp_p",
        vec![nzb_file("p.rar", "insp-p-seg", 2, 128, 1_700_000_000)],
    );
    let mut paused_job = JobRecord::test_new("nzo_snap_paused", dir.path().join("w_p"));
    paused_job.status = JobStatus::Paused;
    paused_job.paused = true;
    store.insert_job(&paused_job, &doc_p).unwrap();

    let mut fetch_job = JobRecord::test_new("nzo_snap_fetch", dir.path().join("w_f"));
    fetch_job.status = JobStatus::Fetching;
    store
        .insert_placeholder_job_with_fetch(&fetch_job, "https://example.test/nzb/ok.nzb", "{}")
        .unwrap();

    let doc_done = nzb_doc(
        "hash_insp_done",
        vec![nzb_file("d.rar", "insp-d-seg", 1, 64, 1_700_000_000)],
    );
    let mut done_job = JobRecord::test_new("nzo_snap_done", dir.path().join("w_d"));
    done_job.status = JobStatus::Completed;
    done_job.paused = true; // terminal job with stale paused flag must not count as active/paused
    store.insert_job(&done_job, &doc_done).unwrap();

    let mut h1 = HistoryRecord::test_new("hist_snap_1", "SnapHist1", "Completed");
    h1.completed = 1_700_100_000;
    store.upsert_history(&h1).unwrap();
    let mut h_arch = HistoryRecord::test_new("hist_snap_arch", "SnapArchived", "Completed");
    h_arch.archived = true;
    h_arch.completed = 1_700_050_000;
    store.upsert_history(&h_arch).unwrap();

    store.record_warning("WARNING", "snap warn 1").unwrap();
    store
        .upsert_rss_item(&RssItemRecord {
            feed_name: "feed_a".into(),
            guid: "guid_1".into(),
            title: "Item 1".into(),
            url: "https://example.test/rss/1.nzb".into(),
            pub_date: 1_700_000_000,
            size_bytes: 1024,
            category: "*".into(),
            status: "Downloaded".into(),
            nzo_id: None,
            url_secret_ref: None,
        })
        .unwrap();
    store
        .upsert_server_stats(&ServerStatsRecord {
            server_name: "news.example".into(),
            bytes_total: 4096,
            bytes_day: 4096,
            bytes_week: 4096,
            bytes_month: 4096,
            articles_tried: 10,
            articles_success: 10,
            ..Default::default()
        })
        .unwrap();
    store.set_auto_backup_last_run(1_775_000_000).unwrap();

    let snap_path = dir.path().join("snapshot_modern.db");
    store.backup_to(&snap_path).unwrap();

    // Mutate live DB after snapshot: add another queued job, newer history, extra warning,
    // 2 live indexer API calls, and newer auto_backup_last_run.
    let doc_live = nzb_doc(
        "hash_insp_live",
        vec![nzb_file("l.rar", "insp-l-seg", 1, 64, 1_700_000_000)],
    );
    store
        .insert_job(
            &JobRecord::test_new("nzo_live_extra", dir.path().join("w_live")),
            &doc_live,
        )
        .unwrap();
    let mut h2 = HistoryRecord::test_new("hist_live_2", "LiveHist2", "Completed");
    h2.completed = 1_700_200_000;
    store.upsert_history(&h2).unwrap();
    store.record_warning("WARNING", "live warn 2").unwrap();
    store
        .try_reserve_indexer_api_call("idx-a", Some(10), 24, "search", 1_775_500_001)
        .unwrap();
    store
        .try_reserve_indexer_api_call("idx-a", Some(10), 24, "grab", 1_775_500_002)
        .unwrap();
    store.set_auto_backup_last_run(1_775_500_000).unwrap();

    // 1. Modern snapshot inspection returns exact live vs snapshot diff and preserves live DB.
    let insp = store.inspect_restore_from(&snap_path).unwrap();
    assert!(!insp.schema_migration_needed);
    assert_eq!(insp.snapshot.active_jobs, 3);
    assert_eq!(insp.snapshot.queued_jobs, 1);
    assert_eq!(insp.snapshot.paused_jobs, 1);
    assert_eq!(insp.snapshot.fetching_jobs, 1);
    assert_eq!(insp.snapshot.history_count, 1);
    assert_eq!(insp.snapshot.archived_history_count, 1);
    assert_eq!(insp.snapshot.newest_history_at, Some(1_700_100_000));
    assert_eq!(insp.snapshot.warnings_count, 1);
    assert_eq!(insp.snapshot.rss_items_count, 1);
    assert_eq!(insp.snapshot.server_stats_count, 1);
    assert_eq!(insp.snapshot.auto_backup_last_run, Some(1_775_000_000));
    assert_eq!(
        insp.snapshot_fetching_urls,
        vec![(
            "nzo_snap_fetch".to_string(),
            Some("https://example.test/nzb/ok.nzb".to_string())
        )]
    );

    assert_eq!(insp.live.active_jobs, 4);
    assert_eq!(insp.live.queued_jobs, 2);
    assert_eq!(insp.live.paused_jobs, 1);
    assert_eq!(insp.live.fetching_jobs, 1);
    assert_eq!(insp.live.history_count, 2);
    assert_eq!(insp.live.archived_history_count, 1);
    assert_eq!(insp.live.newest_history_at, Some(1_700_200_000));
    assert_eq!(insp.live.warnings_count, 2);
    assert_eq!(insp.live.rss_items_count, 1);
    assert_eq!(insp.live.server_stats_count, 1);
    assert_eq!(insp.live.auto_backup_last_run, Some(1_775_500_000));
    assert_eq!(insp.preserved_live_quota_calls, 2);

    // Live DB must still contain live-only mutations and zero leftover staging files.
    assert!(store.get_job("nzo_live_extra").unwrap().is_some());
    assert!(store.get_history_item("hist_live_2").unwrap().is_some());
    let leftover_stages = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".nzbrush-restore-stage-")
        })
        .count();
    assert_eq!(leftover_stages, 0);

    // 2. Legacy snapshot missing `job_payloads` and `state_meta` reports schema_migration_needed=true
    //    and leaves both the legacy file and live DB untouched.
    let legacy_path = dir.path().join("legacy_snapshot.db");
    seed_legacy_sqlite(
        &legacy_path,
        &format!(
            "{LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL}
             CREATE TABLE job_files (
                 nzo_id TEXT NOT NULL,
                 file_index INTEGER NOT NULL,
                 filename TEXT NOT NULL,
                 subject TEXT NOT NULL DEFAULT '',
                 poster TEXT NOT NULL DEFAULT '',
                 post_date INTEGER NOT NULL DEFAULT 0,
                 declared_bytes INTEGER NOT NULL DEFAULT 0,
                 groups_json TEXT NOT NULL DEFAULT '[]',
                 is_par2 INTEGER NOT NULL DEFAULT 0,
                 is_par2_recovery INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (nzo_id, file_index)
             );
             CREATE TABLE job_segments (
                 nzo_id TEXT NOT NULL,
                 file_index INTEGER NOT NULL,
                 seg_number INTEGER NOT NULL,
                 message_id TEXT NOT NULL DEFAULT '',
                 declared_bytes INTEGER NOT NULL DEFAULT 0,
                 state TEXT NOT NULL DEFAULT 'pending',
                 offset INTEGER,
                 decoded_len INTEGER,
                 crc32 INTEGER,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (nzo_id, file_index, seg_number)
             );
             CREATE TABLE history (
                 nzo_id TEXT PRIMARY KEY,
                 status TEXT NOT NULL,
                 name TEXT NOT NULL,
                 bytes INTEGER NOT NULL DEFAULT 0,
                 completed INTEGER NOT NULL DEFAULT 1700000000,
                 archived INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE server_stats (server_name TEXT PRIMARY KEY);"
        ),
    );
    let legacy_before = std::fs::read(&legacy_path).unwrap();
    let legacy_insp = store.inspect_restore_from(&legacy_path).unwrap();
    assert!(legacy_insp.schema_migration_needed);
    assert_eq!(legacy_insp.snapshot.active_jobs, 0);
    assert_eq!(legacy_insp.live.active_jobs, 4);
    assert_eq!(std::fs::read(&legacy_path).unwrap(), legacy_before);

    // 3. Empty and corrupt files fail cleanly without mutating live DB.
    let empty_path = dir.path().join("empty_preview.db");
    std::fs::write(&empty_path, []).unwrap();
    assert!(store.inspect_restore_from(&empty_path).is_err());

    let corrupt_path = dir.path().join("corrupt_preview.db");
    std::fs::write(&corrupt_path, b"not-a-valid-sqlite-database").unwrap();
    assert!(store.inspect_restore_from(&corrupt_path).is_err());
    assert!(store.get_job("nzo_live_extra").unwrap().is_some());
}

#[test]
fn inspect_restore_from_never_writes_legacy_secrets_to_live_secret_store() {
    let dir = tempdir().unwrap();
    let live_db = dir.path().join("live_with_secrets.db");
    let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
    let existing_ref = secret_store.put_secret("ExistingLiveSecret99").unwrap();
    let store = StateStore::open_with_secret_store(&live_db, Arc::clone(&secret_store)).unwrap();

    let creds_path = secret_store.file_path().to_path_buf();
    let creds_before = std::fs::read(&creds_path).unwrap();

    let legacy_backup = dir.path().join("legacy_inline_secret.db");
    let legacy_nzb = nzb_doc_with_pw(
        "hash_legacy_preview",
        "LegacyPreviewSecret42",
        vec![nzb_file("secret.rar", "leg-sec-seg", 1, 256, 1_700_000_000)],
    )
    .to_xml();
    assert!(legacy_nzb.contains("<meta type=\"password\">LegacyPreviewSecret42</meta>"));

    seed_legacy_sqlite(
        &legacy_backup,
        &format!(
            "{LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL}
             CREATE TABLE job_files (
                 nzo_id TEXT NOT NULL,
                 file_index INTEGER NOT NULL,
                 filename TEXT NOT NULL,
                 subject TEXT NOT NULL DEFAULT '',
                 poster TEXT NOT NULL DEFAULT '',
                 post_date INTEGER NOT NULL DEFAULT 0,
                 declared_bytes INTEGER NOT NULL DEFAULT 0,
                 groups_json TEXT NOT NULL DEFAULT '[]',
                 is_par2 INTEGER NOT NULL DEFAULT 0,
                 is_par2_recovery INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (nzo_id, file_index)
             );
             CREATE TABLE job_segments (
                 nzo_id TEXT NOT NULL,
                 file_index INTEGER NOT NULL,
                 seg_number INTEGER NOT NULL,
                 message_id TEXT NOT NULL DEFAULT '',
                 declared_bytes INTEGER NOT NULL DEFAULT 0,
                 state TEXT NOT NULL DEFAULT 'pending',
                 offset INTEGER,
                 decoded_len INTEGER,
                 crc32 INTEGER,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (nzo_id, file_index, seg_number)
             );
             CREATE TABLE history (
                 nzo_id TEXT PRIMARY KEY,
                 status TEXT NOT NULL,
                 name TEXT NOT NULL,
                 bytes INTEGER NOT NULL DEFAULT 0,
                 completed INTEGER NOT NULL DEFAULT 1700000000,
                 archived INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE server_stats (server_name TEXT PRIMARY KEY);"
        ),
    );
    {
        let conn = Connection::open(&legacy_backup).unwrap();
        conn.execute(
            "INSERT INTO jobs (
                 nzo_id, name, source_json, category, priority, pp_level, script, password,
                 status, paused, fail_message, recovered_incomplete, recovered_files,
                 recovered_segments, warnings_json, content_hash, failure_url, work_dir,
                 final_dir, queue_order, created_at, completed_at, bytes_total, bytes_downloaded,
                 post_date, nzb_xml
             ) VALUES (
                 'nzo_legacy_secret', 'LegacySecretJob',
                 '{\"kind\":\"upload\",\"origin\":\"legacy.nzb\",\"original_filename\":\"legacy.nzb\"}',
                 '*', 0, 3, '', NULL, 'Queued', 0, '', 0, 0, 0, '[]', 'hash_legacy_preview',
                 NULL, '/tmp/legacy', NULL, 1, 1700000000, NULL, 256, 0, 1700000000, ?1
             )",
            params![legacy_nzb],
        )
        .unwrap();
    }

    for _ in 0..2 {
        let insp = store.inspect_restore_from(&legacy_backup).unwrap();
        assert!(insp.schema_migration_needed);
        assert_eq!(insp.snapshot.active_jobs, 1);
    }

    let corrupt_backup = dir.path().join("corrupt_secret_preview.db");
    std::fs::write(&corrupt_backup, b"not-a-valid-sqlite-db").unwrap();
    assert!(store.inspect_restore_from(&corrupt_backup).is_err());

    let creds_after = std::fs::read(&creds_path).unwrap();
    assert_eq!(
        creds_after, creds_before,
        "read-only inspect_restore_from must never mutate live credentials.json"
    );
    assert!(
        !String::from_utf8_lossy(&creds_after).contains("LegacyPreviewSecret42"),
        "preview must never leak legacy backup secrets into live credentials.json"
    );
    assert_eq!(
        secret_store.get_secret(&existing_ref).unwrap().as_deref(),
        Some("ExistingLiveSecret99")
    );
}

#[test]
fn inspect_restore_from_detects_column_and_index_level_schema_migrations() {
    let dir = tempdir().unwrap();
    let live_db = dir.path().join("schema_diff_live.db");
    let store = StateStore::open(&live_db).unwrap();

    // Fresh current-version backup requires zero schema migrations.
    let current_backup = dir.path().join("current_version.db");
    store.backup_to(&current_backup).unwrap();
    let current_insp = store.inspect_restore_from(&current_backup).unwrap();
    assert!(
        !current_insp.schema_migration_needed,
        "fresh current-version backup must report schema_migration_needed=false"
    );

    // Previous-version DB containing ALL modern tables (including job_payloads,
    // job_payload_secret_refs, clean_restart_files, state_meta, indexer_api_calls,
    // pending_fetches, retry_sources, rss_items, app_warnings, script_logs) EXCEPT
    // `server_stats` lacks `articles_missing` (matching pre-column-upgrade a5d3344 schema).
    let missing_col_backup = dir.path().join("prev_version_missing_articles_missing.db");
    store.backup_to(&missing_col_backup).unwrap();
    {
        let conn = Connection::open(&missing_col_backup).unwrap();
        conn.execute_batch(
            "DROP TABLE server_stats;
             CREATE TABLE server_stats (
                 server_name TEXT PRIMARY KEY,
                 bytes_total INTEGER NOT NULL DEFAULT 0,
                 bytes_day INTEGER NOT NULL DEFAULT 0,
                 bytes_week INTEGER NOT NULL DEFAULT 0,
                 bytes_month INTEGER NOT NULL DEFAULT 0,
                 articles_tried INTEGER NOT NULL DEFAULT 0,
                 articles_success INTEGER NOT NULL DEFAULT 0,
                 articles_failed INTEGER NOT NULL DEFAULT 0,
                 last_error TEXT,
                 quota_baseline_bytes INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();
    }
    let missing_col_insp = store.inspect_restore_from(&missing_col_backup).unwrap();
    assert!(
        missing_col_insp.schema_migration_needed,
        "backup missing `server_stats.articles_missing` must report schema_migration_needed=true"
    );

    // Previous-version DB containing all modern tables and columns EXCEPT missing an index.
    let missing_idx_backup = dir.path().join("prev_version_missing_index.db");
    store.backup_to(&missing_idx_backup).unwrap();
    {
        let conn = Connection::open(&missing_idx_backup).unwrap();
        conn.execute_batch("DROP INDEX idx_script_logs_job;")
            .unwrap();
    }
    let missing_idx_insp = store.inspect_restore_from(&missing_idx_backup).unwrap();
    assert!(
        missing_idx_insp.schema_migration_needed,
        "backup missing `idx_script_logs_job` must report schema_migration_needed=true"
    );
}
