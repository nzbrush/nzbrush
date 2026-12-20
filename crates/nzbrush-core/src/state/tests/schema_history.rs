use super::super::*;
use super::test_helpers::{
    nzb_doc, nzb_file_segs, seed_legacy_sqlite, LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL,
};
use tempfile::tempdir;

#[test]
fn indexer_password_and_nzb_xml_migrate_and_survive_reopen_and_rekey() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_state.db");

    // Create a pre-migration `jobs` table lacking `indexer_password`.
    seed_legacy_sqlite(&db_path, LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL);

    let store = StateStore::open(&db_path).unwrap();
    {
        let conn = store.conn.lock();
        let mut stmt = conn.prepare("PRAGMA table_info(jobs)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert!(cols.iter().any(|c| c == "indexer_password"));
    }

    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
 <head>
  <meta type="password">meta-pw</meta>
 </head>
 <file poster="p" date="1700000000" subject="&quot;archive.rar&quot; yEnc (1/1)">
  <groups><group>alt.test</group></groups>
  <segments>
   <segment bytes="100" number="1">seg1@test.invalid</segment>
  </segments>
 </file>
</nzb>"#;
    let doc = crate::nzb::parse_nzb(xml.as_bytes(), false)
        .unwrap()
        .document;

    let job = JobRecord {
        name: "PasswordJob".into(),
        source: JobSource::test_new("url", "http://idx.invalid/get", Some("pw.nzb")),
        status: JobStatus::Failed,
        fail_message: "Wrong password".into(),
        content_hash: doc.content_hash.clone(),
        completed_at: Some(1_700_000_100),
        bytes_total: 100,
        bytes_downloaded: 100,
        ..JobRecord::test_new("pw_old", dir.path().join("work_pw"))
    };
    store.insert_job(&job, &doc).unwrap();
    assert_eq!(store.get_job_indexer_password("pw_old").unwrap(), None);
    assert_eq!(store.get_job_indexer_password("missing_id").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("missing_id").unwrap(), None);

    let assert_pw_and_xml = |s: &StateStore, id: &str, expected_pw: &str| {
        assert_eq!(
            s.get_job_indexer_password(id).unwrap().as_deref(),
            Some(expected_pw)
        );
        assert!(s
            .get_job_nzb_xml(id)
            .unwrap()
            .expect("nzb_xml should be stored")
            .contains("<meta type=\"password\">meta-pw</meta>"));
    };

    store
        .set_job_indexer_password("pw_old", "header-pw")
        .unwrap();
    assert_pw_and_xml(&store, "pw_old", "header-pw");

    // Replacing a Fetching placeholder populates nzb_xml and preserves indexer_password.
    let mut placeholder = job.clone();
    placeholder.nzo_id = "pw_placeholder".into();
    placeholder.status = JobStatus::Fetching;
    placeholder.queue_order = 2;
    store.insert_placeholder_job(&placeholder).unwrap();
    assert_eq!(store.get_job_nzb_xml("pw_placeholder").unwrap(), None);
    store
        .set_job_indexer_password("pw_placeholder", "placeholder-hdr-pw")
        .unwrap();
    placeholder.status = JobStatus::Queued;
    assert!(store
        .replace_placeholder_job_with_nzb(&placeholder, &doc)
        .unwrap());
    assert_pw_and_xml(&store, "pw_placeholder", "placeholder-hdr-pw");

    // Close and reopen StateStore (also verifies migration is idempotent).
    drop(store);
    let store = StateStore::open(&db_path).unwrap();
    assert_pw_and_xml(&store, "pw_old", "header-pw");

    // Rekeying a failed job for retry preserves both indexer_password and nzb_xml.
    assert!(store
        .rekey_failed_job_for_retry("pw_old", "pw_new")
        .unwrap());
    assert_eq!(store.get_job_indexer_password("pw_old").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("pw_old").unwrap(), None);
    assert_pw_and_xml(&store, "pw_new", "header-pw");

    // Survives another close and reopen after rekey.
    drop(store);
    let store = StateStore::open(&db_path).unwrap();
    assert_pw_and_xml(&store, "pw_new", "header-pw");
}

#[test]
fn test_crc_flags_persistence_and_schema_migration() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("crc_flags.db");

    // Pre-populate legacy schema lacking CRC flag columns to verify idempotent ALTER TABLE upgrade.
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
            CREATE TABLE clean_restart_files (
                nzo_id TEXT NOT NULL, file_index INTEGER NOT NULL, filename TEXT NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0, file_len INTEGER NOT NULL,
                mtime_sec INTEGER, mtime_nsec INTEGER, dev INTEGER, ino INTEGER,
                verified_segment_count INTEGER NOT NULL, total_size INTEGER,
                declared_crc32 INTEGER, ranges_json TEXT NOT NULL,
                PRIMARY KEY (nzo_id, file_index)
            );"
        ),
    );

    let store = StateStore::open(&db_path).unwrap();
    let job = JobRecord {
        name: "CrcFlagsJob".into(),
        source: JobSource::test_new("file", "crc.nzb", Some("crc.nzb")),
        category: "Default".into(),
        script: "None".into(),
        bytes_total: 2048,
        ..JobRecord::test_new("nzo_crc_flags", dir.path().join("work"))
    };
    let nzb = nzb_doc(
        "",
        vec![nzb_file_segs(
            "payload.bin",
            1_700_000_000,
            &[("seg1@ex", 1, 1024)],
        )],
    );
    store.insert_job(&job, &nzb).unwrap();

    assert!(store
        .get_job_file_crc_flags(&job.nzo_id)
        .unwrap()
        .is_empty());

    // Monotonic updates: setting unverified then conflicted retains both.
    store
        .update_job_file_crc_flags(&job.nzo_id, 0, true, false)
        .unwrap();
    assert_eq!(
        store.get_job_file_crc_flags(&job.nzo_id).unwrap().get(&0),
        Some(&(true, false))
    );
    store
        .update_job_file_crc_flags(&job.nzo_id, 0, false, true)
        .unwrap();
    assert_eq!(
        store.get_job_file_crc_flags(&job.nzo_id).unwrap().get(&0),
        Some(&(true, true))
    );

    // Explicit reset clears both flags.
    store.reset_job_file_crc_flags(&job.nzo_id, 0).unwrap();
    assert!(store
        .get_job_file_crc_flags(&job.nzo_id)
        .unwrap()
        .is_empty());

    // Clean restart checkpoint CRC flags roundtrip and one-shot consumption.
    let rec = CleanRestartFileRecord {
        ino: Some(2),
        total_size: Some(2048),
        ..CleanRestartFileRecord::test_new(0, "payload.bin", 1024)
    };
    let mut clean_flags = HashMap::new();
    clean_flags.insert(0usize, (true, false));
    store
        .save_clean_restart_state_with_crc_flags(
            &job.nzo_id,
            std::slice::from_ref(&rec),
            &clean_flags,
            None,
        )
        .unwrap();
    assert_eq!(
        store
            .get_clean_restart_file_crc_flags(&job.nzo_id)
            .unwrap()
            .get(&0),
        Some(&(true, false))
    );

    let (files, taken_flags, _snap) = store
        .take_clean_restart_state_with_crc_flags(&job.nzo_id)
        .unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(taken_flags.get(&0), Some(&(true, false)));
    assert!(store
        .get_clean_restart_file_crc_flags(&job.nzo_id)
        .unwrap()
        .is_empty());
}

#[test]
fn history_perf_telemetry_roundtrip_and_legacy_schema_migration() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_history.db");

    // 1. Pre-migration `history` table lacking `perf_json`.
    seed_legacy_sqlite(
        &db_path,
        "CREATE TABLE history (
            nzo_id TEXT PRIMARY KEY, name TEXT NOT NULL, nzb_name TEXT NOT NULL,
            category TEXT NOT NULL, pp TEXT NOT NULL, script TEXT NOT NULL,
            status TEXT NOT NULL, fail_message TEXT NOT NULL, bytes INTEGER NOT NULL,
            storage TEXT NOT NULL, path TEXT NOT NULL, completed INTEGER NOT NULL,
            download_time INTEGER NOT NULL, postproc_time INTEGER NOT NULL,
            archived INTEGER NOT NULL DEFAULT 0, stage_log_json TEXT NOT NULL DEFAULT '[]',
            retry_count INTEGER NOT NULL DEFAULT 0, password TEXT, failure_url TEXT,
            content_hash TEXT NOT NULL DEFAULT ''
        );
        INSERT INTO history (
            nzo_id, name, nzb_name, category, pp, script, status, fail_message,
            bytes, storage, path, completed, download_time, postproc_time
        ) VALUES (
            'legacy_hist_1', 'LegacyRelease', 'LegacyRelease.nzb', 'tv', 'D', '',
            'Completed', '', 1048576, '/complete/LegacyRelease', '/complete/LegacyRelease',
            1700000500, 3, 1
        );",
    );

    // 2. Opening StateStore runs idempotent ALTER TABLE migration; empty `perf_json` maps to `None`.
    let store = StateStore::open(&db_path).unwrap();
    let legacy = store
        .get_history_item("legacy_hist_1")
        .unwrap()
        .expect("legacy history row");
    assert_eq!(legacy.perf_telemetry, None);
    assert_eq!(legacy.download_time, 3);
    assert_eq!(legacy.postproc_time, 1);

    // 3. Upsert a history record with full `JobPerfTelemetry` and verify lossless round-trip.
    let sample_perf = JobPerfTelemetry {
        timeline: vec![],
        tail: None,
        last_article_received_ms: Some(412),
        last_request_finished_ms: Some(420),
        network_drain_ms: 8,
        download_drain_ms: 8,
        supplemental_par2_download_ms: 95,
        disk_write_wait_ms: 19,
        disk_write_p95_ms: 4,
        db_commit_ms: 6,
        direct_unpack_ms: 140,
        direct_unpack_drain_ms: 35,
        direct_unpack_queued_peak_vols: 3,
        direct_unpack_queued_peak_bytes: 15_728_640,
        direct_unpack_bytes_per_sec: 112_347_428,
        par2_verify_ms: 22,
        par2_reread_bytes: 0,
        par2_repair_ms: 48,
        unpack_ms: 0,
        publish_ms: 3,
        script_ms: 12,
        publish_method: Some("direct_unpack_dir_rename".into()),
        postproc_total_ms: 180,
        time_to_complete_ms: Some(128),
        time_to_complete_wall_ms: Some(223),
    };
    let mut with_perf = legacy.clone();
    with_perf.nzo_id = "perf_hist_2".into();
    with_perf.perf_telemetry = Some(sample_perf.clone());
    store.upsert_history(&with_perf).unwrap();

    drop(store);
    let reopened = StateStore::open(&db_path).unwrap();
    let loaded = reopened
        .get_history_item("perf_hist_2")
        .unwrap()
        .expect("perf history row");
    assert_eq!(loaded.perf_telemetry, Some(sample_perf));

    let (page, _totals) = reopened
        .recent_history_page(false, 0, 10, 1_700_000_600)
        .unwrap();
    assert_eq!(page.len(), 2);
    let legacy_after = reopened.get_history_item("legacy_hist_1").unwrap().unwrap();
    assert_eq!(legacy_after.perf_telemetry, None);
}

#[test]
fn history_stage_timings_roundtrip_and_legacy_schema_migration() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_stage_timings.db");

    // 1. Pre-migration `history` table lacking `stage_timings_json`.
    seed_legacy_sqlite(
        &db_path,
        "CREATE TABLE history (
            nzo_id TEXT PRIMARY KEY, name TEXT NOT NULL, nzb_name TEXT NOT NULL,
            category TEXT NOT NULL, pp TEXT NOT NULL, script TEXT NOT NULL,
            status TEXT NOT NULL, fail_message TEXT NOT NULL, bytes INTEGER NOT NULL,
            storage TEXT NOT NULL, path TEXT NOT NULL, completed INTEGER NOT NULL,
            download_time INTEGER NOT NULL, postproc_time INTEGER NOT NULL,
            archived INTEGER NOT NULL DEFAULT 0, stage_log_json TEXT NOT NULL DEFAULT '[]',
            retry_count INTEGER NOT NULL DEFAULT 0, password TEXT, failure_url TEXT,
            content_hash TEXT NOT NULL DEFAULT '', perf_json TEXT NOT NULL DEFAULT ''
        );
        INSERT INTO history (
            nzo_id, name, nzb_name, category, pp, script, status, fail_message,
            bytes, storage, path, completed, download_time, postproc_time
        ) VALUES (
            'legacy_st_1', 'LegacyStageRelease', 'LegacyStageRelease.nzb', 'movies', 'U', '',
            'Completed', '', 2097152, '/complete/LegacyStageRelease', '/complete/LegacyStageRelease',
            1700001000, 12, 7
        );",
    );

    // 2. Opening StateStore runs idempotent ALTER TABLE migration; NULL `stage_timings_json` maps to `None`.
    let store = StateStore::open(&db_path).unwrap();
    let legacy = store
        .get_history_item("legacy_st_1")
        .unwrap()
        .expect("legacy history row");
    assert_eq!(legacy.stage_timings, None);
    assert_eq!(legacy.download_time, 12);
    assert_eq!(legacy.postproc_time, 7);

    // 3. Upsert a history record with populated `StageTimings` and verify round-trip across reopen.
    let sample_timings = StageTimings {
        download_secs: 12,
        verify_secs: 2,
        repair_secs: 3,
        unpack_secs: 4,
        move_secs: 1,
        script_secs: 5,
    };
    let mut with_timings = legacy.clone();
    with_timings.nzo_id = "stage_timings_2".into();
    with_timings.stage_timings = Some(sample_timings);
    store.upsert_history(&with_timings).unwrap();

    drop(store);
    let reopened = StateStore::open(&db_path).unwrap();
    let loaded = reopened
        .get_history_item("stage_timings_2")
        .unwrap()
        .expect("stage timings history row");
    assert_eq!(loaded.stage_timings, Some(sample_timings));

    let legacy_after = reopened
        .get_history_item("legacy_st_1")
        .unwrap()
        .expect("legacy row after reopen");
    assert_eq!(legacy_after.stage_timings, None);
}

#[test]
fn state_store_protects_and_resolves_passwords_via_secret_store() {
    use crate::config::secret_store::{is_secret_ref, SecretStore};
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    let secret_store = Arc::new(SecretStore::open(dir.path()).unwrap());
    let store = StateStore::open_with_secret_store(&db_path, Arc::clone(&secret_store)).unwrap();

    let pw_main = "ArchivePw_Main_8812!+Sec";
    let pw_edit = "ArchivePw_Edit_9923!+Sec";
    let pw_idx = "IndexerHdrPw_7734!+Sec";
    let pw_hist = "HistoryPw_6645!+Sec";

    let job = JobRecord {
        status: JobStatus::Fetching,
        password: Some(pw_main.into()),
        ..JobRecord::test_new("pw_job_1", dir.path().join("work"))
    };
    store
        .insert_placeholder_job_with_fetch(&job, "http://127.0.0.1/test.nzb", "{}")
        .unwrap();
    store.set_job_indexer_password("pw_job_1", pw_idx).unwrap();

    assert_eq!(
        store
            .get_job("pw_job_1")
            .unwrap()
            .unwrap()
            .password
            .as_deref(),
        Some(pw_main)
    );
    assert_eq!(
        store
            .get_job_indexer_password("pw_job_1")
            .unwrap()
            .as_deref(),
        Some(pw_idx)
    );

    // Edit job password and record history with its own password.
    assert!(store
        .edit_job_options("pw_job_1", None, None, None, Some(pw_edit))
        .unwrap());
    assert_eq!(
        store
            .get_job("pw_job_1")
            .unwrap()
            .unwrap()
            .password
            .as_deref(),
        Some(pw_edit)
    );

    let mut hist = HistoryRecord::test_new("pw_hist_1", "pw_hist_1", "Completed");
    hist.password = Some(pw_hist.into());
    store.upsert_history(&hist).unwrap();
    assert_eq!(
        store
            .get_history_item("pw_hist_1")
            .unwrap()
            .unwrap()
            .password
            .as_deref(),
        Some(pw_hist)
    );

    // Raw SQLite columns must store opaque sec:<uuid> refs, never plaintext!
    {
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        let raw_pw: String = raw_conn
            .query_row(
                "SELECT password FROM jobs WHERE nzo_id = 'pw_job_1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let raw_idx: String = raw_conn
            .query_row(
                "SELECT indexer_password FROM jobs WHERE nzo_id = 'pw_job_1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let raw_hist: String = raw_conn
            .query_row(
                "SELECT password FROM history WHERE nzo_id = 'pw_hist_1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(is_secret_ref(&raw_pw), "raw jobs.password={raw_pw}");
        assert!(
            is_secret_ref(&raw_idx),
            "raw jobs.indexer_password={raw_idx}"
        );
        assert!(is_secret_ref(&raw_hist), "raw history.password={raw_hist}");
    }

    // Raw DB and WAL files must contain ZERO plaintext password bytes.
    for path in [&db_path, &dir.path().join("state.db-wal")] {
        if let Ok(bytes) = std::fs::read(path) {
            let text = String::from_utf8_lossy(&bytes);
            for secret in [pw_main, pw_edit, pw_idx, pw_hist] {
                assert!(
                    !text.contains(secret),
                    "plaintext password '{secret}' leaked into {}",
                    path.display()
                );
            }
        }
    }

    // Reopening with the same SecretStore recovers all passwords transparently.
    drop(store);
    let ss2 = Arc::new(SecretStore::open(dir.path()).unwrap());
    let reopened = StateStore::open_with_secret_store(&db_path, ss2).unwrap();
    assert_eq!(
        reopened
            .get_job("pw_job_1")
            .unwrap()
            .unwrap()
            .password
            .as_deref(),
        Some(pw_edit)
    );
    assert_eq!(
        reopened
            .get_job_indexer_password("pw_job_1")
            .unwrap()
            .as_deref(),
        Some(pw_idx)
    );
    assert_eq!(
        reopened
            .get_history_item("pw_hist_1")
            .unwrap()
            .unwrap()
            .password
            .as_deref(),
        Some(pw_hist)
    );

    // Reopening WITHOUT the matching SecretStore must return None, NEVER raw "sec:<uuid>".
    let empty_dir = tempdir().unwrap();
    let empty_ss = Arc::new(SecretStore::open(empty_dir.path()).unwrap());
    let orphan = StateStore::open_with_secret_store(&db_path, empty_ss).unwrap();
    assert_eq!(orphan.get_job("pw_job_1").unwrap().unwrap().password, None);
    assert_eq!(orphan.get_job_indexer_password("pw_job_1").unwrap(), None);
    assert_eq!(
        orphan
            .get_history_item("pw_hist_1")
            .unwrap()
            .unwrap()
            .password,
        None
    );
}

#[test]
fn history_page_filters_totals_and_off_page_materialization() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    // The off-page log has the wrong SQLite type: decoding even one extra row would fail.
    store
        .conn
        .lock()
        .execute_batch(
            "INSERT INTO history(nzo_id,name,nzb_name,category,pp,script,status,fail_message,
          bytes,storage,path,completed,download_time,postproc_time,archived,stage_log_json)
         VALUES
         ('a','A_100%','','TV','','','Failed','损坏!',1,'','',4000000,0,0,0,'[]'),
         ('b','A_100%','','tv','','','Failed','损坏!',2,'','',4000000,0,0,0,'[]'),
         ('c','A_100%','','tv','','','Failed','损坏!',4,'','',3913600,0,0,0,'[]'),
         ('d','A_100%','','tv','','','Failed','损坏!',8,'','',3395200,0,0,0,x'01'),
         ('e','A_100%','','tv','','','Failed','损坏!',16,'','',1408000,0,0,0,'[]'),
         ('f','A_100%','','tv','','','Failed','损坏!',32,'','',1000000,0,0,0,'[]'),
         ('g','A_100%','','tv','','','Failed','损坏!',64,'','',1000000,0,0,1,'[]'),
         ('h','AB100X','','tv','','','Failed','损坏!',128,'','',4000000,0,0,0,'[]');",
        )
        .unwrap();
    let now = 4_000_000;
    let mut filter = HistoryFilter {
        terms: vec!["a_100%".into(), "损坏".into()],
        categories: Some(vec!["Tv".into()]),
        statuses: Some(vec!["failed".into()]),
        ..Default::default()
    };
    let page = store
        .history_page(Some(false), &filter, &["a".into()], 0, 2, now)
        .unwrap();
    assert_eq!(page.rows[0].nzo_id, "b");
    assert_eq!(page.rows[1].nzo_id, "c");
    assert_eq!(page.unfiltered, 7);
    let t = page.totals;
    assert_eq!(
        (t.count, t.bytes, t.day_bytes, t.week_bytes, t.month_bytes),
        (5, 62, 6, 14, 30)
    );
    let tail = store
        .history_page(None, &filter, &[], usize::MAX, usize::MAX, now)
        .unwrap();
    assert!(tail.rows.is_empty());
    assert_eq!(
        (tail.totals.count, tail.totals.bytes, tail.unfiltered),
        (7, 127, 8)
    );
    filter.terms.extend(vec!["100".into(); 20]);
    filter.ids = Some(vec!["b".into(), "a".into(), "G".into()]);
    let tied = store
        .history_page(None, &filter, &[], 0, usize::MAX, now)
        .unwrap();
    assert_eq!(
        tied.rows
            .iter()
            .map(|r| r.nzo_id.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    filter.ids = None;
    assert_eq!(
        store
            .history_page(Some(true), &filter, &[], 0, 1, now)
            .unwrap()
            .rows[0]
            .nzo_id,
        "g"
    );
}

#[test]
#[ignore = "100k-row local comparison against full history materialization"]
fn history_page_scale_100k() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    store
        .conn
        .lock()
        .execute_batch(
            "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<100000)
         INSERT INTO history(nzo_id,name,nzb_name,category,pp,script,status,fail_message,
          bytes,storage,path,completed,download_time,postproc_time)
         SELECT printf('nzo_%d',i),'Title','','TV','','','Completed','',1024,'','',i,1,0 FROM ids;",
        )
        .unwrap();
    for _ in 0..3 {
        let started = nzbrush_test_support::Stopwatch::start();

        let full = store.list_history(false, false, None, None).unwrap();
        let mut totals = HistoryTotals::default();
        for r in &full {
            totals.record(r.completed, r.bytes, 100000);
        }
        let legacy = started.elapsed();
        let started = nzbrush_test_support::Stopwatch::start();

        let page = store
            .history_page(Some(false), &HistoryFilter::default(), &[], 200, 20, 100000)
            .unwrap();
        let paged = started.elapsed();
        eprintln!("100k history, start 200, limit 20: full={legacy:?}, paged={paged:?}");
        assert_eq!(page.rows.len(), 20);
        assert_eq!(page.rows[0].nzo_id, full[200].nzo_id);
        assert_eq!(page.totals.count, totals.count);
        assert_eq!(page.totals.bytes, totals.bytes);
        assert_eq!(page.totals.day_bytes, totals.day_bytes);
    }
}

fn script_log(nzo_id: &str, output: &str) -> ScriptLogRecord {
    ScriptLogRecord {
        id: 0,
        nzo_id: nzo_id.into(),
        script_name: "post.sh".into(),
        stage: "post".into(),
        exit_code: 0,
        output: output.into(),
        started_at: 1,
        finished_at: 2,
    }
}

#[test]
fn last_script_line_prefers_newest_log_with_content() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    // No logs at all yields an empty string.
    assert_eq!(store.get_last_script_line("job").unwrap(), "");

    store
        .insert_script_log(&script_log("job", "first\nolder last line\n"))
        .unwrap();
    store
        .insert_script_log(&script_log("other", "unrelated\n"))
        .unwrap();
    assert_eq!(
        store.get_last_script_line("job").unwrap(),
        "older last line"
    );

    // Trailing blank lines and surrounding whitespace are ignored.
    store
        .insert_script_log(&script_log("job", "a\n  newest line  \n\n   \n\n"))
        .unwrap();
    assert_eq!(store.get_last_script_line("job").unwrap(), "newest line");

    // A whitespace-only newest log falls back to the previous log.
    store
        .insert_script_log(&script_log("job", " \n\t\n\n"))
        .unwrap();
    store.insert_script_log(&script_log("job", "")).unwrap();
    assert_eq!(store.get_last_script_line("job").unwrap(), "newest line");

    // Only blank logs: nothing to report.
    store
        .insert_script_log(&script_log("blank", " \n\n"))
        .unwrap();
    assert_eq!(store.get_last_script_line("blank").unwrap(), "");
}

fn index_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .unwrap()
        == 1
}

#[test]
fn script_logs_job_index_exists_and_serves_lookup() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let conn = store.conn.lock();
    assert!(index_exists(&conn, "idx_script_logs_job"));

    let plan: String = conn
        .prepare(
            "EXPLAIN QUERY PLAN SELECT output FROM script_logs WHERE nzo_id = ?1 ORDER BY id DESC",
        )
        .unwrap()
        .query_map(["job"], |r| r.get::<_, String>(3))
        .unwrap()
        .map(|r| r.unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(plan.contains("idx_script_logs_job"), "plan: {plan}");
    assert!(!plan.contains("TEMP B-TREE"), "plan: {plan}");
}

#[test]
fn script_logs_job_index_is_added_to_existing_database() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("state.db");
    // A database created before the index existed, already holding log rows.
    seed_legacy_sqlite(
        &db_path,
        "CREATE TABLE script_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nzo_id TEXT NOT NULL,
            script_name TEXT NOT NULL,
            stage TEXT NOT NULL,
            exit_code INTEGER NOT NULL,
            output TEXT NOT NULL,
            started_at INTEGER NOT NULL,
            finished_at INTEGER NOT NULL
        );
        INSERT INTO script_logs (nzo_id, script_name, stage, exit_code, output, started_at, finished_at)
        VALUES ('old', 's', 'post', 0, 'x\nlegacy line\n', 1, 2);",
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        assert!(!index_exists(&raw, "idx_script_logs_job"));
    }

    let store = StateStore::open(&db_path).unwrap();
    assert!(index_exists(&store.conn.lock(), "idx_script_logs_job"));
    assert_eq!(store.get_last_script_line("old").unwrap(), "legacy line");
    drop(store);

    // Reopening is idempotent.
    let store = StateStore::open(&db_path).unwrap();
    assert!(index_exists(&store.conn.lock(), "idx_script_logs_job"));
}

#[test]
fn timeline_migrates_once_and_follows_archive_replace_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    let mut rec = HistoryRecord::test_new("trace", "test", "Completed");
    let perf = JobPerfTelemetry {
        timeline: vec![
            DownloadInterval {
                bytes: 123,
                ms: 1000,
                ..Default::default()
            };
            300
        ],
        ..Default::default()
    };
    let store = StateStore::open(&path).unwrap();
    store.upsert_history(&rec).unwrap();
    {
        let conn = store.conn.lock();
        conn.execute_batch("DROP TABLE history_timelines").unwrap();
        conn.execute(
            "UPDATE history SET perf_json=?1",
            [serde_json::to_string(&perf).unwrap()],
        )
        .unwrap();
    }
    drop(store);
    for _ in 0..2 {
        let store = StateStore::open(&path).unwrap();
        assert!(store
            .get_history_item("trace")
            .unwrap()
            .unwrap()
            .perf_telemetry
            .unwrap()
            .timeline
            .is_empty());
        assert_eq!(
            store.history_timeline("trace").unwrap().unwrap().timeline,
            perf.timeline
        );
        let sizes:(usize,usize)=store.conn.lock().query_row("SELECT length(perf_json),length(timeline) FROM history JOIN history_timelines USING(nzo_id)",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
        assert!(sizes.0 < 2048 && sizes.1 < 2048);
    }
    let store = StateStore::open(&path).unwrap();
    store.upsert_history(&rec).unwrap();
    assert!(store
        .history_timeline("trace")
        .unwrap()
        .unwrap()
        .timeline
        .is_empty());
    rec.perf_telemetry = Some(perf);
    store.upsert_history(&rec).unwrap();
    store.archive_history_item("trace", true).unwrap();
    store.purge_history().unwrap();
    assert_eq!(
        store
            .history_timeline("trace")
            .unwrap()
            .unwrap()
            .timeline
            .len(),
        300
    );
    store.archive_history_item("trace", false).unwrap();
    store.delete_history_item("trace").unwrap();
    assert_eq!(
        store
            .conn
            .lock()
            .query_row("SELECT count(*) FROM history_timelines", [], |r| r
                .get::<_, usize>(0))
            .unwrap(),
        0
    );
}

#[test]
fn trace_only_failure_has_no_persisted_performance_summary() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open(dir.path().join("trace.db")).unwrap();
    let rec = HistoryRecord::test_new("failed", "example", "Failed");
    let points = [DownloadInterval {
        ms: 123,
        bytes: 456,
        ..Default::default()
    }];
    store.upsert_history_trace_only(&rec, &points).unwrap();
    let summary: String = store
        .conn
        .lock()
        .query_row(
            "SELECT perf_json FROM history WHERE nzo_id='failed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(summary.is_empty());
    assert!(store
        .get_history_item("failed")
        .unwrap()
        .unwrap()
        .perf_telemetry
        .is_none());
    assert_eq!(
        store.history_timeline("failed").unwrap().unwrap().timeline,
        points
    );
}
