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
        .insert_job(&make_job("internal_only", wd_internal_only), &parsed.document)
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
