use super::*;
use tempfile::tempdir;

#[test]
fn test_state_store_enables_secure_delete() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let conn = store.conn.lock();
    let mode: i64 = conn
        .query_row("PRAGMA secure_delete;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, 1);
}

#[test]
fn test_clean_restart_state_roundtrip_is_one_shot() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let job = JobRecord {
        nzo_id: "nzo_clean_restart".into(),
        name: "CleanRestartJob".into(),
        source: JobSource {
            kind: "file".into(),
            origin: "test.nzb".into(),
            original_filename: Some("test.nzb".into()),
        },
        category: "Default".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status: JobStatus::Queued,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: dir.path().join("work"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 1024,
        bytes_downloaded: 512,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    let empty_nzb = crate::nzb::NzbDocument {
        files: Vec::new(),
        meta: Default::default(),
        content_hash: String::new(),
    };
    store.insert_job(&job, &empty_nzb).unwrap();

    let rec = CleanRestartFileRecord {
        file_index: 1,
        filename: "A.bin".into(),
        completed: false,
        file_len: 512,
        mtime_sec: Some(1_700_000_123),
        mtime_nsec: Some(456_789),
        ctime_sec: Some(1_700_000_124),
        ctime_nsec: Some(111_222),
        dev: Some(10),
        ino: Some(20),
        verified_segment_count: 2,
        total_size: Some(1024),
        declared_crc32: Some(0x1234_5678),
        ranges: vec![(0, 512)],
    };
    store
        .save_clean_restart_state(&job.nzo_id, std::slice::from_ref(&rec), Some("{\"ok\":1}"))
        .unwrap();

    let (files, snap) = store.take_clean_restart_state(&job.nzo_id).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files.get(&1), Some(&rec));
    assert_eq!(snap.as_deref(), Some("{\"ok\":1}"));

    // One-shot consumption: a second take returns empty so a subsequent crash won't reuse it.
    let (files2, snap2) = store.take_clean_restart_state(&job.nzo_id).unwrap();
    assert!(files2.is_empty());
    assert!(snap2.is_none());
}

/// Restart repair: an unpublished job past its transfer waits for post-processing again, a
/// paused one returns to the Queue, a job a live worker holds is untouched, and a published
/// job whose script never reported an exit status is Failed when the script must succeed.
/// A second pass changes nothing.
#[test]
fn queue_repair_resumes_postproc_and_flags_unknown_script_results() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let empty_nzb = crate::nzb::NzbDocument {
        files: Vec::new(),
        meta: Default::default(),
        content_hash: String::new(),
    };
    let make = |id: &str, status: JobStatus, paused: bool, published: bool| JobRecord {
        nzo_id: id.into(),
        name: id.into(),
        source: JobSource {
            kind: "file".into(),
            origin: format!("{id}.nzb"),
            original_filename: Some(format!("{id}.nzb")),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "post.sh".into(),
        password: None,
        status,
        paused,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: dir.path().join("downloads").join(id),
        final_dir: published.then(|| dir.path().join("complete").join(id)),
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 1024,
        bytes_downloaded: 1024,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published,
        stage_log: Vec::new(),
    };
    let jobs = [
        make("repairing", JobStatus::Repairing, false, false),
        make("waiting", JobStatus::Verifying, false, false),
        make("paused_pp", JobStatus::Unpacking, true, false),
        make("busy", JobStatus::Unpacking, false, false),
        make("script", JobStatus::RunningScript, false, true),
        make("moving", JobStatus::Moving, false, true),
        make("dl", JobStatus::Downloading, false, false),
    ];
    for job in &jobs {
        store.insert_job(job, &empty_nzb).unwrap();
    }
    let busy: std::collections::HashSet<String> = ["busy".to_string()].into();
    let downloads = dir.path().join("downloads");
    let report = store.queue_repair_with(&downloads, &busy, true).unwrap();
    let status = |id: &str| store.get_job(id).unwrap().unwrap().status;

    assert_eq!(report.resumed_postproc_ids, vec!["repairing", "waiting"]);
    assert_eq!(status("repairing"), JobStatus::Verifying);
    assert_eq!(status("waiting"), JobStatus::Verifying);
    assert_eq!(status("paused_pp"), JobStatus::Paused);
    assert_eq!(status("busy"), JobStatus::Unpacking);
    assert_eq!(status("dl"), JobStatus::Queued);
    assert_eq!(report.script_result_unknown_ids, vec!["script"]);
    let script = store.get_job("script").unwrap().unwrap();
    assert_eq!(script.status, JobStatus::Failed);
    assert_eq!(
        script.fail_message,
        "Files published; script result unknown"
    );
    assert!(script.published);
    assert!(script.stage_log[0].actions[0].starts_with("Script result unknown"));
    assert_eq!(status("moving"), JobStatus::Completed);
    let mut finalized = report.finalized_published_ids.clone();
    finalized.sort();
    assert_eq!(finalized, vec!["moving", "script"]);
    assert!(!store.history_retry_available("script").unwrap());

    let again = store.queue_repair_with(&downloads, &busy, true).unwrap();
    assert!(again.finalized_published_ids.is_empty());
    assert!(again.script_result_unknown_ids.is_empty());
    assert_eq!(again.resumed_postproc_ids, vec!["repairing", "waiting"]);
    assert_eq!(again.reset_jobs, 0);
    assert_eq!(status("repairing"), JobStatus::Verifying);
    assert_eq!(status("busy"), JobStatus::Unpacking);
    assert_eq!(status("paused_pp"), JobStatus::Paused);

    // Without `script_can_fail` the unknown result does not fail the job.
    let other = make("script2", JobStatus::RunningScript, false, true);
    store.insert_job(&other, &empty_nzb).unwrap();
    let report = store.queue_repair_with(&downloads, &busy, false).unwrap();
    assert_eq!(report.script_result_unknown_ids, vec!["script2"]);
    let script2 = store.get_job("script2").unwrap().unwrap();
    assert_eq!(script2.status, JobStatus::Completed);
    assert!(script2.fail_message.is_empty());
}

/// Retry hands a failed job to a new attempt ID in one transaction: files, segment states,
/// script logs and the working directory move with it, and the old History row goes. A
/// published attempt has nothing left to retry from, and a retried attempt never carries
/// `published`, so restart repair cannot finalize it.
#[test]
fn rekey_failed_job_for_retry_moves_rows_and_clears_published() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
 <file poster="p" date="1700000000" subject="&quot;a.bin&quot; yEnc (1/2)">
  <groups><group>alt.test</group></groups>
  <segments>
   <segment bytes="100" number="1">a1@test.invalid</segment>
   <segment bytes="100" number="2">a2@test.invalid</segment>
  </segments>
 </file>
</nzb>"#;
    let doc = crate::nzb::parse_nzb(xml.as_bytes(), false)
        .unwrap()
        .document;
    let job = JobRecord {
        nzo_id: "old_attempt".into(),
        name: "RetryJob".into(),
        source: JobSource {
            kind: "upload".into(),
            origin: String::new(),
            original_filename: Some("a.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Download failed".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: dir.path().join("work"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: Some(1_700_000_100),
        bytes_total: 200,
        bytes_downloaded: 100,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: true,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &doc).unwrap();
    store
        .mark_segment_verified("old_attempt", 0, 1, 0, 100, 7)
        .unwrap();
    store
        .insert_script_log(&ScriptLogRecord {
            id: 0,
            nzo_id: "old_attempt".into(),
            script_name: "s.sh".into(),
            stage: "post".into(),
            exit_code: 1,
            output: "boom".into(),
            started_at: 1,
            finished_at: 2,
        })
        .unwrap();
    let hist = HistoryRecord {
        nzo_id: "old_attempt".into(),
        name: "RetryJob".into(),
        nzb_name: "a.nzb".into(),
        category: "*".into(),
        pp: "D".into(),
        script: String::new(),
        status: "Failed".into(),
        fail_message: "Download failed".into(),
        bytes: 100,
        storage: String::new(),
        path: String::new(),
        completed: 1_700_000_100,
        download_time: 1,
        postproc_time: 0,
        archived: false,
        stage_log: vec![],
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: String::new(),
        perf_telemetry: None,
    };
    store.upsert_history(&hist).unwrap();
    assert!(!store.history_retry_available("old_attempt").unwrap());
    assert!(!store
        .rekey_failed_job_for_retry("old_attempt", "new_attempt")
        .unwrap());
    let mut unpublished = store.get_job("old_attempt").unwrap().unwrap();
    unpublished.published = false;
    store.update_job(&unpublished).unwrap();
    assert!(store.history_retry_available("old_attempt").unwrap());

    // A new ID that is already in use, or a job that is not Failed, changes nothing.
    assert!(!store
        .rekey_failed_job_for_retry("old_attempt", "old_attempt")
        .unwrap());
    assert!(!store
        .rekey_failed_job_for_retry("nope", "new_attempt")
        .unwrap());

    assert!(store
        .rekey_failed_job_for_retry("old_attempt", "new_attempt")
        .unwrap());
    assert!(store.get_job("old_attempt").unwrap().is_none());
    assert!(store.get_history_item("old_attempt").unwrap().is_none());
    assert!(store.get_job_files("old_attempt").unwrap().is_empty());
    let moved = store.get_job("new_attempt").unwrap().unwrap();
    assert_eq!(moved.work_dir, job.work_dir);
    assert_eq!(store.get_job_files("new_attempt").unwrap().len(), 1);
    assert_eq!(store.get_script_logs("new_attempt").unwrap().len(), 1);
    // A second rekey of the old attempt finds nothing to move.
    assert!(!store
        .rekey_failed_job_for_retry("old_attempt", "third_attempt")
        .unwrap());

    store
        .reset_missing_segments_for_retry("new_attempt", None)
        .unwrap();
    let segs = store.get_file_segments("new_attempt", 0).unwrap();
    assert_eq!(segs[0].state, SegmentState::Verified);
    assert_eq!(segs[1].state, SegmentState::Pending);
    let queued = store.get_job("new_attempt").unwrap().unwrap();
    assert_eq!(queued.status, JobStatus::Queued);
    assert!(!queued.published);
    assert_eq!(queued.retry_count, 1);

    // Restart repair keeps the retried attempt queued instead of finalizing it.
    let report = store.queue_repair(&dir.path().join("downloads")).unwrap();
    assert!(report.finalized_published_ids.is_empty());
    assert_eq!(
        store.get_job("new_attempt").unwrap().unwrap().status,
        JobStatus::Queued
    );
}

/// A failed URL fetch keeps its replayable request with the History row; deleting the
/// row drops it.
#[test]
fn failed_fetch_placeholder_keeps_retry_source_until_history_delete() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let mut job = JobRecord {
        nzo_id: "url_attempt".into(),
        name: "Trying to fetch NZB from http://idx.invalid/get".into(),
        source: JobSource {
            kind: "url".into(),
            origin: "http://idx.invalid/get".into(),
            original_filename: None,
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: String::new(),
        password: None,
        status: JobStatus::Fetching,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: dir.path().join("url_attempt"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 0,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store
        .insert_placeholder_job_with_fetch(&job, "http://idx.invalid/get?apikey=SECRET", "{}")
        .unwrap();
    assert!(store
        .take_failed_fetch_placeholder("url_attempt")
        .unwrap()
        .is_some());
    assert!(store.get_job("url_attempt").unwrap().is_none());
    let src = store.retry_source("url_attempt").unwrap().unwrap();
    assert_eq!(src.raw_url, "http://idx.invalid/get?apikey=SECRET");
    assert!(store.history_retry_available("url_attempt").unwrap());

    job.status = JobStatus::Failed;
    let hist = HistoryRecord {
        nzo_id: "url_attempt".into(),
        name: job.name.clone(),
        nzb_name: String::new(),
        category: "*".into(),
        pp: "D".into(),
        script: String::new(),
        status: "Failed".into(),
        fail_message: "URL Fetching failed".into(),
        bytes: 0,
        storage: String::new(),
        path: String::new(),
        completed: 1_700_000_100,
        download_time: 0,
        postproc_time: 0,
        archived: false,
        stage_log: vec![],
        retry_count: 0,
        password: None,
        failure_url: None,
        content_hash: String::new(),
        perf_telemetry: None,
    };
    store.upsert_history(&hist).unwrap();
    // Re-writing the row (INSERT OR REPLACE) keeps the source.
    store.upsert_history(&hist).unwrap();
    assert!(store.retry_source("url_attempt").unwrap().is_some());
    assert!(store.delete_history_item("url_attempt").unwrap());
    assert!(store.retry_source("url_attempt").unwrap().is_none());
    assert!(!store.history_retry_available("url_attempt").unwrap());
}

#[test]
fn indexer_password_and_nzb_xml_migrate_and_survive_reopen_and_rekey() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_state.db");

    // Create a pre-migration `jobs` table lacking `indexer_password`.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE jobs (
                nzo_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                source_json TEXT NOT NULL,
                category TEXT NOT NULL,
                priority INTEGER NOT NULL,
                pp_level INTEGER NOT NULL,
                script TEXT NOT NULL,
                password TEXT,
                status TEXT NOT NULL,
                paused INTEGER NOT NULL,
                fail_message TEXT NOT NULL,
                recovered_incomplete INTEGER NOT NULL,
                recovered_files INTEGER NOT NULL,
                recovered_segments INTEGER NOT NULL,
                warnings_json TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                failure_url TEXT,
                work_dir TEXT NOT NULL,
                final_dir TEXT,
                queue_order INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                completed_at INTEGER,
                bytes_total INTEGER NOT NULL,
                bytes_downloaded INTEGER NOT NULL,
                post_date INTEGER,
                retry_count INTEGER NOT NULL DEFAULT 0,
                pre_check_done INTEGER NOT NULL DEFAULT 0,
                duplicate_of TEXT,
                published INTEGER NOT NULL DEFAULT 0,
                stage_log_json TEXT NOT NULL DEFAULT '[]',
                nzb_xml TEXT
            );
            "#,
        )
        .unwrap();
    }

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
        nzo_id: "pw_old".into(),
        name: "PasswordJob".into(),
        source: JobSource {
            kind: "url".into(),
            origin: "http://idx.invalid/get".into(),
            original_filename: Some("pw.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Wrong password".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: doc.content_hash.clone(),
        failure_url: None,
        work_dir: dir.path().join("work_pw"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: Some(1_700_000_100),
        bytes_total: 100,
        bytes_downloaded: 100,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &doc).unwrap();
    assert_eq!(store.get_job_indexer_password("pw_old").unwrap(), None);
    assert_eq!(store.get_job_indexer_password("missing_id").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("missing_id").unwrap(), None);

    store
        .set_job_indexer_password("pw_old", "header-pw")
        .unwrap();
    assert_eq!(
        store.get_job_indexer_password("pw_old").unwrap().as_deref(),
        Some("header-pw")
    );
    let stored_xml = store
        .get_job_nzb_xml("pw_old")
        .unwrap()
        .expect("nzb_xml should be stored");
    assert!(stored_xml.contains("<meta type=\"password\">meta-pw</meta>"));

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
    assert_eq!(
        store
            .get_job_indexer_password("pw_placeholder")
            .unwrap()
            .as_deref(),
        Some("placeholder-hdr-pw")
    );
    assert!(store
        .get_job_nzb_xml("pw_placeholder")
        .unwrap()
        .unwrap()
        .contains("<meta type=\"password\">meta-pw</meta>"));

    // Close and reopen StateStore (also verifies migration is idempotent).
    drop(store);
    let store = StateStore::open(&db_path).unwrap();
    assert_eq!(
        store.get_job_indexer_password("pw_old").unwrap().as_deref(),
        Some("header-pw")
    );
    assert!(store
        .get_job_nzb_xml("pw_old")
        .unwrap()
        .unwrap()
        .contains("<meta type=\"password\">meta-pw</meta>"));

    // Rekeying a failed job for retry preserves both indexer_password and nzb_xml.
    assert!(store
        .rekey_failed_job_for_retry("pw_old", "pw_new")
        .unwrap());
    assert_eq!(store.get_job_indexer_password("pw_old").unwrap(), None);
    assert_eq!(store.get_job_nzb_xml("pw_old").unwrap(), None);
    assert_eq!(
        store.get_job_indexer_password("pw_new").unwrap().as_deref(),
        Some("header-pw")
    );
    assert!(store
        .get_job_nzb_xml("pw_new")
        .unwrap()
        .unwrap()
        .contains("<meta type=\"password\">meta-pw</meta>"));

    // Survives another close and reopen after rekey.
    drop(store);
    let store = StateStore::open(&db_path).unwrap();
    assert_eq!(
        store.get_job_indexer_password("pw_new").unwrap().as_deref(),
        Some("header-pw")
    );
    assert!(store
        .get_job_nzb_xml("pw_new")
        .unwrap()
        .unwrap()
        .contains("<meta type=\"password\">meta-pw</meta>"));
}

#[test]
fn test_crc_flags_persistence_and_schema_migration() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("crc_flags.db");

    // Pre-populate legacy schema lacking CRC flag columns to verify idempotent ALTER TABLE upgrade.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE jobs (
                nzo_id TEXT PRIMARY KEY, name TEXT NOT NULL, source_json TEXT NOT NULL,
                category TEXT NOT NULL, priority INTEGER NOT NULL, pp_level INTEGER NOT NULL,
                script TEXT NOT NULL, password TEXT, status TEXT NOT NULL, paused INTEGER NOT NULL,
                fail_message TEXT NOT NULL, recovered_incomplete INTEGER NOT NULL,
                recovered_files INTEGER NOT NULL, recovered_segments INTEGER NOT NULL,
                warnings_json TEXT NOT NULL, content_hash TEXT NOT NULL, failure_url TEXT,
                work_dir TEXT NOT NULL, final_dir TEXT, queue_order INTEGER NOT NULL,
                created_at INTEGER NOT NULL, completed_at INTEGER, bytes_total INTEGER NOT NULL,
                bytes_downloaded INTEGER NOT NULL, post_date INTEGER,
                retry_count INTEGER NOT NULL DEFAULT 0, pre_check_done INTEGER NOT NULL DEFAULT 0,
                duplicate_of TEXT, published INTEGER NOT NULL DEFAULT 0,
                stage_log_json TEXT NOT NULL DEFAULT '[]', nzb_xml TEXT
            );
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
            );
            "#,
        )
        .unwrap();
    }

    let store = StateStore::open(&db_path).unwrap();
    let job = JobRecord {
        nzo_id: "nzo_crc_flags".into(),
        name: "CrcFlagsJob".into(),
        source: JobSource {
            kind: "file".into(),
            origin: "crc.nzb".into(),
            original_filename: Some("crc.nzb".into()),
        },
        category: "Default".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status: JobStatus::Queued,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: dir.path().join("work"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 2048,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    let nzb = crate::nzb::NzbDocument {
        files: vec![crate::nzb::NzbFile {
            poster: "p".into(),
            date: 1_700_000_000,
            subject: "\"payload.bin\" (1/2)".into(),
            filename: "payload.bin".into(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![crate::nzb::NzbSegment {
                number: 1,
                bytes: 1024,
                message_id: "seg1@ex".into(),
            }],
        }],
        meta: Default::default(),
        content_hash: String::new(),
    };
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
        file_index: 0,
        filename: "payload.bin".into(),
        completed: false,
        file_len: 1024,
        mtime_sec: Some(1_700_000_123),
        mtime_nsec: Some(0),
        ctime_sec: Some(1_700_000_123),
        ctime_nsec: Some(0),
        dev: Some(1),
        ino: Some(2),
        verified_segment_count: 1,
        total_size: Some(2048),
        declared_crc32: None,
        ranges: vec![(0, 1024)],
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
fn queue_repair_resets_unpaused_postproc_job_when_work_dir_missing_or_empty() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p" date="1700000000" subject="&quot;payload.bin&quot; yEnc (1/1)">
    <groups><group>alt.test</group></groups>
    <segments><segment bytes="128" number="1">seg1@test</segment></segments>
  </file>
</nzb>"#;
    let parsed = crate::nzb::parse_nzb(xml, false).unwrap();

    let make_job = |id: &str, wd: PathBuf| JobRecord {
        nzo_id: id.into(),
        name: id.into(),
        source: JobSource {
            kind: "file".into(),
            origin: "a.nzb".into(),
            original_filename: Some("a.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Unpacking,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: wd,
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 128,
        bytes_downloaded: 128,
        post_date: None,
        retry_count: 0,
        pre_check_done: true,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };

    // 1. Missing work_dir -> resets to Queued (and clears stale checkpoint)
    let wd_missing = dir.path().join("dl/missing_wd");
    store
        .insert_job(&make_job("missing_wd", wd_missing), &parsed.document)
        .unwrap();
    store
        .save_postproc_checkpoint(
            "missing_wd",
            &PostProcCheckpoint {
                stage: "unpack".into(),
                verified_ok: true,
                files: vec![PostProcCheckpointFile {
                    relative_path: "payload.bin".into(),
                    file_len: 4,
                    prefix_16k_md5: [0u8; 16],
                }],
            },
        )
        .unwrap();

    // 2. Empty/internal-only work_dir -> resets to Queued
    let wd_internal_only = dir.path().join("dl/internal_only");
    std::fs::create_dir_all(&wd_internal_only).unwrap();
    std::fs::write(wd_internal_only.join("__nzbrush_job.nzb"), xml).unwrap();
    store
        .insert_job(
            &make_job("internal_only", wd_internal_only),
            &parsed.document,
        )
        .unwrap();

    // 3. Intact work_dir with payload file -> resumes in Verifying
    let wd_intact = dir.path().join("dl/intact_wd");
    std::fs::create_dir_all(&wd_intact).unwrap();
    std::fs::write(wd_intact.join("payload.bin"), b"data").unwrap();
    store
        .insert_job(&make_job("intact_wd", wd_intact), &parsed.document)
        .unwrap();

    let downloads = dir.path().join("dl");
    let rep = store
        .queue_repair_with(&downloads, &std::collections::HashSet::new(), false)
        .unwrap();
    assert_eq!(rep.resumed_postproc_ids, vec!["intact_wd"]);
    assert_eq!(
        store.get_job("missing_wd").unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert!(store
        .get_postproc_checkpoint("missing_wd")
        .unwrap()
        .is_none());
    assert_eq!(
        store.get_job("internal_only").unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert_eq!(
        store.get_job("intact_wd").unwrap().unwrap().status,
        JobStatus::Verifying
    );
}

#[test]
fn state_store_priority_category_guards_resume_progress_and_checkpoint_clears() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head><meta type="password">MetaPass99</meta></head>
  <file poster="p" date="1700000000" subject="&quot;part1.bin&quot; yEnc (1/1)">
    <groups><group>alt.test</group></groups>
    <segments><segment bytes="128" number="1">seg1@test</segment></segments>
  </file>
</nzb>"#;
    let parsed = crate::nzb::parse_nzb(xml, false).unwrap();
    let wd = dir.path().join("work_state");
    std::fs::create_dir_all(&wd).unwrap();

    let mut job = JobRecord {
        nzo_id: "nzo_state_guards".into(),
        name: "StateGuards".into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "t.nzb".into(),
            original_filename: Some("t.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Queued,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: String::new(),
        failure_url: None,
        work_dir: wd.clone(),
        final_dir: None,
        queue_order: 1,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 128,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &parsed.document).unwrap();

    // Initially no resume progress when work_dir only has internal __nzbrush_job.nzb
    std::fs::write(wd.join("__nzbrush_job.nzb"), xml).unwrap();
    assert!(!store.has_resume_progress(&job.nzo_id).unwrap());

    // Orphan-recovered payload file on disk marks `has_resume_progress` true even with pending segs
    std::fs::write(wd.join("part1.bin"), b"partial").unwrap();
    assert!(store.has_resume_progress(&job.nzo_id).unwrap());

    // Category change resolving to Priority::Paused sets paused=true & status=Paused
    job.category = "hold".into();
    job.priority = Priority::Paused;
    assert!(store.update_job_category(&job).unwrap());
    let after_cat = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert!(after_cat.paused);
    assert_eq!(after_cat.status, JobStatus::Paused);
    assert_eq!(after_cat.priority, Priority::Paused);

    // Category change resolving to Priority::Force atomically unpauses in SQLite (Queued or Verifying)
    let mut paused_with_msg = after_cat.clone();
    paused_with_msg.fail_message = "Paused due to disk space".into();
    store.update_job_progress(&paused_with_msg).unwrap();

    job.category = "rush".into();
    job.priority = Priority::Force;
    assert!(store.update_job_category(&job).unwrap());
    let after_force_dl = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert!(!after_force_dl.paused);
    assert_eq!(after_force_dl.status, JobStatus::Queued);
    assert_eq!(after_force_dl.priority, Priority::Force);
    assert!(after_force_dl.fail_message.is_empty());

    // Re-pause and verify `update_job_category_with_resume(..., true)` transitions Paused -> Verifying
    job.category = "hold".into();
    job.priority = Priority::Paused;
    assert!(store.update_job_category(&job).unwrap());
    assert_eq!(
        store.get_job(&job.nzo_id).unwrap().unwrap().status,
        JobStatus::Paused
    );
    job.category = "rush_pp".into();
    job.priority = Priority::Force;
    assert!(store.update_job_category_with_resume(&job, true).unwrap());
    let after_force_pp = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert!(!after_force_pp.paused);
    assert_eq!(after_force_pp.status, JobStatus::Verifying);
    assert_eq!(after_force_pp.priority, Priority::Force);

    // Put back into Paused before testing supplemental merge in-place below
    let mut reset_paused = after_force_pp;
    reset_paused.status = JobStatus::Paused;
    reset_paused.paused = true;
    store.update_job_progress(&reset_paused).unwrap();

    // Supplemental merge in-place clears postproc checkpoint and populates fallback meta password
    store
        .save_postproc_checkpoint(
            &job.nzo_id,
            &PostProcCheckpoint {
                stage: "unpack".into(),
                verified_ok: false,
                files: Vec::new(),
            },
        )
        .unwrap();
    let sup_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head><meta type="password">SuppMetaPw</meta></head>
  <file poster="p" date="1700000000" subject="&quot;part2.bin&quot; yEnc (1/1)">
    <groups><group>alt.test</group></groups>
    <segments><segment bytes="128" number="1">seg2@test</segment></segments>
  </file>
</nzb>"#;
    let sup_parsed = crate::nzb::parse_nzb(sup_xml, false).unwrap();
    let merged = store
        .merge_retry_nzb_in_place_tx(&job.nzo_id, &sup_parsed.document, None)
        .unwrap()
        .unwrap();
    assert_eq!(merged, 1);
    assert!(store
        .get_postproc_checkpoint(&job.nzo_id)
        .unwrap()
        .is_none());
    let after_merge = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(after_merge.password.as_deref(), Some("SuppMetaPw"));
    assert_eq!(after_merge.status, JobStatus::Queued);
    assert!(!after_merge.paused);

    // Priority::Paused is refused once job enters post-processing or terminal status
    let mut pp_job = after_merge;
    pp_job.status = JobStatus::Verifying;
    store.update_job_progress(&pp_job).unwrap();
    assert!(!store
        .set_job_priority(&pp_job.nzo_id, Priority::Paused)
        .unwrap());
    let still_pp = store.get_job(&pp_job.nzo_id).unwrap().unwrap();
    assert_eq!(still_pp.status, JobStatus::Verifying);
    assert!(!still_pp.paused);
}

#[test]
fn merge_retry_nzb_replaces_incompatible_incomplete_file_and_refreshes_metadata() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let orig_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![crate::nzb::NzbFile {
            poster: "old@example.com".into(),
            date: 1_600_000_000,
            subject: "\"data.bin\" old yEnc (1/3)".into(),
            filename: "data.bin".into(),
            groups: vec!["alt.binaries.old".into()],
            segments: vec![
                crate::nzb::NzbSegment {
                    number: 1,
                    bytes: 128,
                    message_id: "orig-1@ex".into(),
                },
                crate::nzb::NzbSegment {
                    number: 2,
                    bytes: 128,
                    message_id: "orig-2@ex".into(),
                },
                crate::nzb::NzbSegment {
                    number: 3,
                    bytes: 128,
                    message_id: "orig-3@ex".into(),
                },
            ],
        }],
        content_hash: "h_orig".into(),
    };

    let job = JobRecord {
        nzo_id: "nzo_p1_01_replace".into(),
        name: "ReplaceTest".into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "orig.nzb".into(),
            original_filename: Some("orig.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Missing segment 2".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: "h_orig".into(),
        failure_url: None,
        work_dir: dir.path().join("work_replace"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_600_000_100,
        completed_at: Some(1_600_000_200),
        bytes_total: 384,
        bytes_downloaded: 240,
        post_date: Some(1_600_000_000),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &orig_nzb).unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 1, 0, 120, 0x1111_1111)
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 3, 240, 120, 0x3333_3333)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(360), Some(0xdead_beef), false)
        .unwrap();
    store
        .update_job_file_crc_flags(&job.nzo_id, 0, true, true)
        .unwrap();
    store
        .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
        .unwrap();
    store
        .save_clean_restart_state(
            &job.nzo_id,
            &[CleanRestartFileRecord {
                file_index: 0,
                filename: "data.bin".into(),
                completed: false,
                file_len: 360,
                mtime_sec: Some(1),
                mtime_nsec: Some(0),
                ctime_sec: Some(1),
                ctime_nsec: Some(0),
                dev: Some(1),
                ino: Some(1),
                verified_segment_count: 2,
                total_size: Some(360),
                declared_crc32: Some(0xdead_beef),
                ranges: vec![(0, 120), (240, 360)],
            }],
            None,
        )
        .unwrap();

    // Supplemental NZB with same filename `data.bin`, 3 segments, ZERO overlapping Message-IDs.
    let sup_nzb = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![crate::nzb::NzbFile {
            poster: "new@example.com".into(),
            date: 1_750_000_000,
            subject: "\"data.bin\" new yEnc (1/3)".into(),
            filename: "data.bin".into(),
            groups: vec!["alt.binaries.new".into()],
            segments: vec![
                crate::nzb::NzbSegment {
                    number: 1,
                    bytes: 150,
                    message_id: "rep-1@ex".into(),
                },
                crate::nzb::NzbSegment {
                    number: 2,
                    bytes: 150,
                    message_id: "rep-2@ex".into(),
                },
                crate::nzb::NzbSegment {
                    number: 3,
                    bytes: 150,
                    message_id: "rep-3@ex".into(),
                },
            ],
        }],
        content_hash: "h_sup".into(),
    };

    let (added, replaced) = store
        .merge_retry_nzb_detailed(&job.nzo_id, &sup_nzb)
        .unwrap();
    assert_eq!(added, 3);
    assert_eq!(replaced, vec!["data.bin".to_string()]);

    let segs = store.get_file_segments(&job.nzo_id, 0).unwrap();
    assert_eq!(segs.len(), 3);
    let mids: Vec<&str> = segs.iter().map(|s| s.message_id.as_str()).collect();
    assert_eq!(mids, vec!["rep-1@ex", "rep-2@ex", "rep-3@ex"]);
    assert!(segs
        .iter()
        .all(|s| s.state == SegmentState::Pending && s.attempts == 0 && s.declared_bytes == 150));
    assert!(segs
        .iter()
        .all(|s| s.offset.is_none() && s.decoded_len.is_none() && s.crc32.is_none()));

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].filename, "data.bin");
    assert_eq!(files[0].post_date, 1_750_000_000);
    assert_eq!(files[0].poster, "new@example.com");
    assert_eq!(files[0].subject, "\"data.bin\" new yEnc (1/3)");
    assert_eq!(files[0].groups, vec!["alt.binaries.new".to_string()]);
    assert_eq!(files[0].declared_bytes, 450);
    assert_eq!(files[0].actual_total_size, None);
    assert_eq!(files[0].declared_crc32, None);
    assert!(!files[0].completed);
    assert!(store
        .get_job_file_crc_flags(&job.nzo_id)
        .unwrap()
        .is_empty());

    let updated_job = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(updated_job.bytes_total, 450);
    assert_eq!(updated_job.bytes_downloaded, 0);
    assert_eq!(updated_job.post_date, Some(1_750_000_000));
    assert!(store
        .take_clean_restart_state(&job.nzo_id)
        .unwrap()
        .0
        .is_empty());
}

#[test]
fn merge_retry_nzb_replaces_resegmented_file_cleanly() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_doc = |filename: &str, segs: &[(&str, u32, u64)], date: i64| crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![crate::nzb::NzbFile {
            poster: "p@ex".into(),
            date,
            subject: format!("\"{filename}\" yEnc (1/{})", segs.len()),
            filename: filename.into(),
            groups: vec!["alt.binaries.test".into()],
            segments: segs
                .iter()
                .map(|&(mid, number, bytes)| crate::nzb::NzbSegment {
                    number,
                    bytes,
                    message_id: mid.into(),
                })
                .collect(),
        }],
        content_hash: format!("h_{filename}_{}", segs.len()),
    };

    for (nzo_id, new_segs, expected_count) in [
        (
            "nzo_reseg_3_to_2",
            vec![("two-1@ex", 1, 192), ("two-2@ex", 2, 192)],
            2usize,
        ),
        (
            "nzo_reseg_3_to_4",
            vec![
                ("four-1@ex", 1, 96),
                ("four-2@ex", 2, 96),
                ("four-3@ex", 3, 96),
                ("four-4@ex", 4, 96),
            ],
            4usize,
        ),
    ] {
        let orig = make_doc(
            "data.bin",
            &[
                ("orig-1@ex", 1, 128),
                ("orig-2@ex", 2, 128),
                ("orig-3@ex", 3, 128),
            ],
            1_650_000_000,
        );
        let job = JobRecord {
            nzo_id: nzo_id.into(),
            name: nzo_id.into(),
            source: JobSource {
                kind: "upload".into(),
                origin: "orig.nzb".into(),
                original_filename: Some("orig.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Unpack,
            script: String::new(),
            password: None,
            status: JobStatus::Failed,
            paused: false,
            fail_message: "Missing segment".into(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: orig.content_hash.clone(),
            failure_url: None,
            work_dir: dir.path().join(nzo_id),
            final_dir: None,
            queue_order: 1,
            created_at: 1_650_000_000,
            completed_at: None,
            bytes_total: 384,
            bytes_downloaded: 256,
            post_date: Some(1_650_000_000),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store.insert_job(&job, &orig).unwrap();
        store
            .mark_segment_verified(nzo_id, 0, 1, 0, 128, 1)
            .unwrap();
        store
            .mark_segment_verified(nzo_id, 0, 3, 256, 128, 3)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, 0, Some(384), None, false)
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();

        let sup = make_doc("data.bin", &new_segs, 1_750_000_000);
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, expected_count);
        assert_eq!(replaced, vec!["data.bin".to_string()]);

        let segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(segs.len(), expected_count);
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));
        let j = store.get_job(nzo_id).unwrap().unwrap();
        assert_eq!(j.bytes_total, 384);
        assert_eq!(j.bytes_downloaded, 0);
    }
}

#[test]
fn merge_retry_nzb_same_source_preserves_verified_and_refreshes_metadata() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let orig = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            crate::nzb::NzbFile {
                poster: "p@ex".into(),
                date: 1_600_000_000,
                subject: "\"same.bin\" yEnc (1/3)".into(),
                filename: "same.bin".into(),
                groups: vec!["alt.binaries.a".into()],
                segments: vec![
                    crate::nzb::NzbSegment {
                        number: 1,
                        bytes: 128,
                        message_id: "s1@ex".into(),
                    },
                    crate::nzb::NzbSegment {
                        number: 2,
                        bytes: 128,
                        message_id: "s2@ex".into(),
                    },
                    crate::nzb::NzbSegment {
                        number: 3,
                        bytes: 128,
                        message_id: "s3@ex".into(),
                    },
                ],
            },
            crate::nzb::NzbFile {
                poster: "p@ex".into(),
                date: 1_700_000_000,
                subject: "\"done.bin\" yEnc (1/1)".into(),
                filename: "done.bin".into(),
                groups: vec!["alt.binaries.a".into()],
                segments: vec![crate::nzb::NzbSegment {
                    number: 1,
                    bytes: 100,
                    message_id: "d1@ex".into(),
                }],
            },
        ],
        content_hash: "h_same_orig".into(),
    };

    let job = JobRecord {
        nzo_id: "nzo_same_src".into(),
        name: "SameSource".into(),
        source: JobSource {
            kind: "upload".into(),
            origin: "same.nzb".into(),
            original_filename: Some("same.nzb".into()),
        },
        category: "*".into(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Unpack,
        script: String::new(),
        password: None,
        status: JobStatus::Failed,
        paused: false,
        fail_message: "Missing seg 2".into(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: "h_same_orig".into(),
        failure_url: None,
        work_dir: dir.path().join("work_same"),
        final_dir: None,
        queue_order: 1,
        created_at: 1_600_000_000,
        completed_at: None,
        bytes_total: 484,
        bytes_downloaded: 340,
        post_date: Some(1_600_000_000),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    store.insert_job(&job, &orig).unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 1, 0, 120, 1)
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 0, 3, 240, 120, 3)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(360), None, false)
        .unwrap();
    store
        .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 2)])
        .unwrap();
    store
        .mark_segment_verified(&job.nzo_id, 1, 1, 0, 100, 9)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 1, Some(100), None, true)
        .unwrap();

    // Supplemental NZB:
    // - `same.bin`: shares verified `<s1@ex>` & `s3@ex`, replaces missing seg 2 with `s2-fill@ex`,
    //   and provides a newer `post_date` + additional group.
    // - `done.bin`: unrelated Message-ID against already-complete verified non-PAR2 `done.bin` ->
    //   Case 3 replaces `done.bin` in place without creating a duplicate `done.1.bin`.
    let sup = crate::nzb::NzbDocument {
        meta: Default::default(),
        files: vec![
            crate::nzb::NzbFile {
                poster: "p@ex".into(),
                date: 1_760_000_000,
                subject: "\"same.bin\" yEnc (1/3)".into(),
                filename: "same.bin".into(),
                groups: vec!["alt.binaries.a".into(), "alt.binaries.b".into()],
                segments: vec![
                    crate::nzb::NzbSegment {
                        number: 1,
                        bytes: 128,
                        message_id: "<s1@ex>".into(),
                    },
                    crate::nzb::NzbSegment {
                        number: 2,
                        bytes: 128,
                        message_id: "s2-fill@ex".into(),
                    },
                    crate::nzb::NzbSegment {
                        number: 3,
                        bytes: 128,
                        message_id: "s3@ex".into(),
                    },
                ],
            },
            crate::nzb::NzbFile {
                poster: "p@ex".into(),
                date: 1_760_000_000,
                subject: "\"done.bin\" yEnc (1/1)".into(),
                filename: "done.bin".into(),
                groups: vec!["alt.binaries.a".into()],
                segments: vec![crate::nzb::NzbSegment {
                    number: 1,
                    bytes: 200,
                    message_id: "d-other@ex".into(),
                }],
            },
        ],
        content_hash: "h_same_sup".into(),
    };

    let (added, replaced) = store.merge_retry_nzb_detailed(&job.nzo_id, &sup).unwrap();
    assert_eq!(added, 2); // seg 2 of same.bin + seg 1 of done.bin
    assert_eq!(replaced, vec!["done.bin".to_string()]);

    let same_segs = store.get_file_segments(&job.nzo_id, 0).unwrap();
    assert_eq!(same_segs[0].state, SegmentState::Verified);
    assert_eq!(same_segs[0].message_id, "s1@ex");
    assert_eq!(same_segs[1].state, SegmentState::Pending);
    assert_eq!(same_segs[1].message_id, "s2-fill@ex");
    assert_eq!(same_segs[1].attempts, 0);
    assert_eq!(same_segs[2].state, SegmentState::Verified);
    assert_eq!(same_segs[2].message_id, "s3@ex");

    let files = store.get_job_files(&job.nzo_id).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].filename, "same.bin");
    assert_eq!(files[0].post_date, 1_760_000_000);
    assert_eq!(
        files[0].groups,
        vec!["alt.binaries.a".to_string(), "alt.binaries.b".to_string()]
    );
    assert_eq!(files[1].filename, "done.bin");
    assert!(!files[1].completed);
    let done_segs = store.get_file_segments(&job.nzo_id, 1).unwrap();
    assert_eq!(done_segs.len(), 1);
    assert_eq!(done_segs[0].state, SegmentState::Pending);
    assert_eq!(done_segs[0].message_id, "d-other@ex");

    let updated_job = store.get_job(&job.nzo_id).unwrap().unwrap();
    assert_eq!(updated_job.bytes_downloaded, 240); // 120 + 120 from verified segs of same.bin
    assert_eq!(updated_job.post_date, Some(1_760_000_000));
}

#[test]
fn merge_retry_nzb_reuses_completed_verified_file_on_multifile_partial_failure() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_bytes: u64, date: i64| crate::nzb::NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/3)"),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: (1..=3u32)
            .map(|n| crate::nzb::NzbSegment {
                number: n,
                bytes: seg_bytes,
                message_id: format!("{prefix}-{n}@ex"),
            })
            .collect(),
    };

    let setup_multifile_job = |nzo_id: &str, work_name: &str| {
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_650_000_000),
                make_file("ep2.mkv", "orig-ep2", 128, 1_650_000_000),
            ],
            content_hash: format!("h_{nzo_id}_orig"),
        };
        let job = JobRecord {
            nzo_id: nzo_id.into(),
            name: "MultiFileRetry".into(),
            source: JobSource {
                kind: "upload".into(),
                origin: "orig.nzb".into(),
                original_filename: Some("orig.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Unpack,
            script: String::new(),
            password: None,
            status: JobStatus::Failed,
            paused: false,
            fail_message: "Missing segment 2 in ep2.mkv".into(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("h_{nzo_id}_orig"),
            failure_url: None,
            work_dir: dir.path().join(work_name),
            final_dir: None,
            queue_order: 1,
            created_at: 1_650_000_100,
            completed_at: Some(1_650_000_200),
            bytes_total: 768,
            bytes_downloaded: 600,
            post_date: Some(1_650_000_000),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store.insert_job(&job, &orig).unwrap();

        // `ep1.mkv`: all 3 segments verified and file completed.
        for n in 1..=3u32 {
            store
                .mark_segment_verified(nzo_id, 0, n, u64::from(n - 1) * 120, 120, n)
                .unwrap();
        }
        store
            .update_job_file_meta(nzo_id, 0, Some(360), Some(0x1234_5678), true)
            .unwrap();

        // `ep2.mkv`: seg 1 & 3 verified, seg 2 missing, file incomplete.
        store
            .mark_segment_verified(nzo_id, 1, 1, 0, 120, 11)
            .unwrap();
        store
            .mark_segment_verified(nzo_id, 1, 3, 240, 120, 13)
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, 1, &[(2, SegmentState::Missing, 2)])
            .unwrap();
    };

    // Case A: Different-source full pack (0 shared Message-IDs, even with <= 10% size variance
    // 132 vs 128) must replace BOTH `ep1.mkv` and `ep2.mkv` in place with no `.1.mkv`.
    {
        let nzo_id = "nzo_p301_diff_source";
        setup_multifile_job(nzo_id, "work_p301_diff");

        let sup_diff = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("ep1.mkv", "sup-ep1", 132, 1_750_000_000),
                make_file("ep2.mkv", "sup-ep2", 132, 1_750_000_000),
            ],
            content_hash: "h_p301_sup_diff".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup_diff).unwrap();
        assert_eq!(
            added, 6,
            "both incompatible files must be replaced in place"
        );
        assert_eq!(replaced, vec!["ep1.mkv".to_string(), "ep2.mkv".to_string()]);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["ep1.mkv", "ep2.mkv"]);
        assert!(!files[0].completed, "ep1.mkv must be reset to incomplete");
        assert!(!files[1].completed, "ep2.mkv must be reset to incomplete");

        let ep1_segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(ep1_segs.len(), 3);
        assert!(ep1_segs.iter().all(|s| s.state == SegmentState::Pending));
        assert_eq!(ep1_segs[0].message_id, "sup-ep1-1@ex");
        assert_eq!(ep1_segs[1].message_id, "sup-ep1-2@ex");
        assert_eq!(ep1_segs[2].message_id, "sup-ep1-3@ex");

        let ep2_segs = store.get_file_segments(nzo_id, 1).unwrap();
        assert_eq!(ep2_segs.len(), 3);
        assert!(ep2_segs.iter().all(|s| s.state == SegmentState::Pending));
        assert_eq!(ep2_segs[0].message_id, "sup-ep2-1@ex");
        assert_eq!(ep2_segs[1].message_id, "sup-ep2-2@ex");
        assert_eq!(ep2_segs[2].message_id, "sup-ep2-3@ex");

        let updated = store.get_job(nzo_id).unwrap().unwrap();
        assert_eq!(updated.bytes_downloaded, 0);
    }

    // Case B: Same-source `ep1.mkv` (shared `orig-ep1-*` Message-IDs) + different-source `ep2.mkv`
    // reuses already-completed `ep1.mkv` and replaces only `ep2.mkv`.
    {
        let nzo_id = "nzo_p301_same_source";
        setup_multifile_job(nzo_id, "work_p301_same");

        let sup_same = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_750_000_000),
                make_file("ep2.mkv", "sup-ep2", 132, 1_750_000_000),
            ],
            content_hash: "h_p301_sup_same".into(),
        };
        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup_same).unwrap();
        assert_eq!(added, 3, "only ep2.mkv's 3 segments should be queued");
        assert_eq!(replaced, vec!["ep2.mkv".to_string()]);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["ep1.mkv", "ep2.mkv"]);
        assert!(files[0].completed, "ep1.mkv must stay completed");
        assert!(!files[1].completed, "ep2.mkv must be reset to incomplete");

        let ep1_segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(ep1_segs.len(), 3);
        assert!(ep1_segs.iter().all(|s| s.state == SegmentState::Verified));
        assert_eq!(ep1_segs[0].message_id, "orig-ep1-1@ex");

        let ep2_segs = store.get_file_segments(nzo_id, 1).unwrap();
        assert_eq!(ep2_segs.len(), 3);
        assert!(ep2_segs.iter().all(|s| s.state == SegmentState::Pending));
        assert_eq!(ep2_segs[0].message_id, "sup-ep2-1@ex");
        assert_eq!(ep2_segs[1].message_id, "sup-ep2-2@ex");
        assert_eq!(ep2_segs[2].message_id, "sup-ep2-3@ex");

        let updated = store.get_job(nzo_id).unwrap().unwrap();
        assert_eq!(updated.bytes_downloaded, 360);
    }
}

#[test]
fn merge_retry_nzb_allocates_replacement_when_all_files_already_verified() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();

    let make_file = |filename: &str, prefix: &str, seg_bytes: u64, date: i64| crate::nzb::NzbFile {
        poster: "p@ex".into(),
        date,
        subject: format!("\"{filename}\" yEnc (1/2)"),
        filename: filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: (1..=2u32)
            .map(|n| crate::nzb::NzbSegment {
                number: n,
                bytes: seg_bytes,
                message_id: format!("{prefix}-{n}@ex"),
            })
            .collect(),
    };

    let make_pp_job = |nzo_id: &str, work_name: &str, files: Vec<crate::nzb::NzbFile>| {
        let orig = crate::nzb::NzbDocument {
            meta: Default::default(),
            files,
            content_hash: format!("h_{nzo_id}_orig"),
        };
        let file_count = orig.files.len();
        let job = JobRecord {
            nzo_id: nzo_id.into(),
            name: "PostProcFailRetry".into(),
            source: JobSource {
                kind: "upload".into(),
                origin: "orig.nzb".into(),
                original_filename: Some("orig.nzb".into()),
            },
            category: "*".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Unpack,
            script: String::new(),
            password: None,
            status: JobStatus::Failed,
            paused: false,
            fail_message: "PAR2 verification failed".into(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("h_{nzo_id}_orig"),
            failure_url: None,
            work_dir: dir.path().join(work_name),
            final_dir: None,
            queue_order: 1,
            created_at: 1_650_000_100,
            completed_at: Some(1_650_000_200),
            bytes_total: (file_count as u64) * 256,
            bytes_downloaded: (file_count as u64) * 240,
            post_date: Some(1_650_000_000),
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store.insert_job(&job, &orig).unwrap();
        for fidx in 0..file_count {
            for n in 1..=2u32 {
                store
                    .mark_segment_verified(nzo_id, fidx, n, u64::from(n - 1) * 120, 120, n)
                    .unwrap();
            }
            store
                .update_job_file_meta(nzo_id, fidx, Some(240), None, true)
                .unwrap();
        }
    };

    // Case A: Incompatible non-PAR2 `ep1.mkv` on a postproc-failed job replaces `ep1.mkv` in place
    // without duplicating `ep1.1.mkv`, while untouched `ep2.mkv` remains completed.
    {
        let nzo_id = "nzo_p301_postproc_fail";
        make_pp_job(
            nzo_id,
            "work_pp_fail",
            vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_650_000_000),
                make_file("ep2.mkv", "orig-ep2", 128, 1_650_000_000),
            ],
        );

        let sup = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file("ep1.mkv", "clean-ep1", 128, 1_750_000_000)],
            content_hash: "h_pp_sup".into(),
        };

        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup).unwrap();
        assert_eq!(added, 2);
        assert_eq!(replaced, vec!["ep1.mkv".to_string()]);

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(names, vec!["ep1.mkv", "ep2.mkv"]);
        assert!(!files[0].completed, "ep1.mkv must be replaced in place");
        assert!(files[1].completed, "untouched ep2.mkv must stay completed");
        let ep1_segs = store.get_file_segments(nzo_id, 0).unwrap();
        assert_eq!(ep1_segs.len(), 2);
        assert_eq!(ep1_segs[0].message_id, "clean-ep1-1@ex");
        assert_eq!(ep1_segs[1].message_id, "clean-ep1-2@ex");
        assert!(ep1_segs.iter().all(|s| s.state == SegmentState::Pending));
        let ep2_segs = store.get_file_segments(nzo_id, 1).unwrap();
        assert!(ep2_segs.iter().all(|s| s.state == SegmentState::Verified));
    }

    // Case B: Incompatible already-verified PAR2 file (`extra.par2`, when no protected non-PAR2
    // file was replaced) preserves `extra.par2` and allocates `extra.1.par2` (Case 1).
    {
        let nzo_id = "nzo_p301_postproc_par2";
        make_pp_job(
            nzo_id,
            "work_pp_par2",
            vec![
                make_file("ep1.mkv", "orig-ep1", 128, 1_650_000_000),
                make_file("ep2.mkv", "orig-ep2", 128, 1_650_000_000),
                make_file("extra.par2", "orig-par", 128, 1_650_000_000),
            ],
        );

        let sup_par2 = crate::nzb::NzbDocument {
            meta: Default::default(),
            files: vec![make_file("extra.par2", "clean-par", 128, 1_750_000_000)],
            content_hash: "h_pp_par2_sup".into(),
        };

        let (added, replaced) = store.merge_retry_nzb_detailed(nzo_id, &sup_par2).unwrap();
        assert_eq!(added, 2);
        assert!(replaced.is_empty());

        let files = store.get_job_files(nzo_id).unwrap();
        let names: Vec<&str> = files.iter().map(|f| f.filename.as_str()).collect();
        assert_eq!(
            names,
            vec!["ep1.mkv", "ep2.mkv", "extra.par2", "extra.1.par2"]
        );
        assert!(files[0].completed);
        assert!(files[1].completed);
        assert!(
            files[2].completed,
            "existing verified extra.par2 must not be clobbered"
        );
        assert!(
            !files[3].completed,
            "extra.1.par2 must be queued as pending"
        );
        let orig_par_segs = store.get_file_segments(nzo_id, 2).unwrap();
        assert!(orig_par_segs
            .iter()
            .all(|s| s.state == SegmentState::Verified));
        assert_eq!(orig_par_segs[0].message_id, "orig-par-1@ex");
        let alt_par_segs = store.get_file_segments(nzo_id, 3).unwrap();
        assert_eq!(alt_par_segs.len(), 2);
        assert_eq!(alt_par_segs[0].message_id, "clean-par-1@ex");
        assert!(alt_par_segs
            .iter()
            .all(|s| s.state == SegmentState::Pending));
    }
}

#[test]
fn history_perf_telemetry_roundtrip_and_legacy_schema_migration() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy_history.db");

    // 1. Pre-migration `history` table lacking `perf_json`.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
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
        )
        .unwrap();
    }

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
