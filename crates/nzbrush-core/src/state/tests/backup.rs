use super::super::*;
use super::test_helpers::{
    nzb_doc, nzb_doc_with_pw, nzb_file, seed_legacy_sqlite, LEGACY_JOBS_WITHOUT_INDEXER_PW_SQL,
};
use tempfile::tempdir;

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
            filter_fields: Default::default(),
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

#[test]
fn auto_backup_last_run_persists_in_state_meta_across_reopen() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("state.db");
    {
        let store = StateStore::open(&db_path).unwrap();
        assert_eq!(store.get_auto_backup_last_run().unwrap(), None);
        store.set_auto_backup_last_run(1_775_000_123).unwrap();
        assert_eq!(
            store.get_auto_backup_last_run().unwrap(),
            Some(1_775_000_123)
        );
        // Updating overwrites cleanly via INSERT OR REPLACE.
        store.set_auto_backup_last_run(1_775_086_523).unwrap();
        assert_eq!(
            store.get_auto_backup_last_run().unwrap(),
            Some(1_775_086_523)
        );
    }
    let reopened = StateStore::open(&db_path).unwrap();
    assert_eq!(
        reopened.get_auto_backup_last_run().unwrap(),
        Some(1_775_086_523)
    );
}

#[test]
fn schema_version_guards_open_preview_and_restore_before_migration() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    drop(StateStore::open(&path).unwrap());
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA user_version=0; DROP INDEX idx_script_logs_job;")
        .unwrap();
    drop(db);
    let store = StateStore::open(&path).unwrap();
    assert_eq!(
        check_schema_version(&store.conn.lock()).unwrap(),
        STATE_SCHEMA_VERSION
    );
    let future = dir.path().join("future.db");
    store.backup_to(&future).unwrap();
    let db = Connection::open(&future).unwrap();
    db.execute_batch(
        "PRAGMA journal_mode=DELETE; PRAGMA user_version=999; DROP INDEX idx_script_logs_job;",
    )
    .unwrap();
    drop(db);
    let original = std::fs::read(&future).unwrap();
    for err in [
        StateStore::open(&future).err().unwrap(),
        store.inspect_restore_from(&future).unwrap_err(),
        store.restore_from(&future).unwrap_err(),
    ] {
        assert!(err.to_string().contains("schema version 999"), "{err}");
    }
    assert_eq!(original, std::fs::read(future).unwrap());
}

#[test]
fn unknown_states_never_turn_into_work() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("jobs.db");
    let store = StateStore::open(&path).unwrap();
    let doc = nzb_doc(
        "hash",
        vec![nzb_file("vol.rar", "seg", 2, 100, 1_700_000_000)],
    );
    store
        .insert_job(&JobRecord::test_new("bad", dir.path().join("bad")), &doc)
        .unwrap();
    store
        .conn
        .lock()
        .execute_batch("UPDATE job_segments SET state='future';")
        .unwrap();
    assert!(store.get_file_segments("bad", 0).is_err());
    assert!(store.get_job_file_segment_summaries("bad").is_err());
    let live = StateStore::open(dir.path().join("live.db")).unwrap();
    assert!(live.inspect_restore_from(&path).is_err());
    store
        .conn
        .lock()
        .execute_batch("UPDATE job_segments SET state='pending'; UPDATE jobs SET status='Future';")
        .unwrap();
    assert!(store.get_job("bad").is_err());
    assert!(live.restore_from(&path).is_err());
    drop(store);
    let reopened = StateStore::open(&path).unwrap();
    let job = reopened.get_job("bad").unwrap().unwrap();
    assert!(job.paused && job.status == JobStatus::Paused);
    assert!(job.fail_message.contains("Unknown persisted"));
}

#[test]
fn sessions_are_local_even_when_restoring_foreign_snapshots() {
    let dir = tempdir().unwrap();
    let live = StateStore::open(dir.path().join("live.db")).unwrap();
    let now = Timestamp::now().as_second();
    let mut s = WebSession {
        lifetime_days: Some(7),
        id: "marker-live-verifier".into(),
        revoke_id: "sid_test".into(),
        username: "admin".into(),
        created_at: now,
        last_seen: now,
        expires_at: now + 600,
        remote_ip: "127.0.0.1".into(),
        user_agent: "unique-session-user-agent".into(),
    };
    live.create_web_session(&s).unwrap();
    let path = dir.path().join("backup.db");
    live.backup_to(&path).unwrap();
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='sessions'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    drop(db);
    let clean = |bytes: &[u8]| {
        for marker in [
            "marker-live-verifier",
            "marker-foreign-verifier",
            "unique-session-user-agent",
        ] {
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
        }
    };
    clean(&std::fs::read(&path).unwrap());
    assert!(
        !live
            .inspect_restore_from(&path)
            .unwrap()
            .schema_migration_needed
    );
    s.id = "marker-foreign-verifier".into();
    StateStore::open(&path)
        .unwrap()
        .create_web_session(&s)
        .unwrap();
    clean(
        &live
            .read_scrubbed_backup_bytes(&path, &[], 64 * 1024 * 1024)
            .unwrap(),
    );
    live.restore_from(&path).unwrap();
    let sessions = live.active_web_sessions().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, "marker-live-verifier");
    live.revoke_web_sessions(None).unwrap();
    live.restore_from(&path).unwrap();
    assert!(live.active_web_sessions().unwrap().is_empty());
    s.expires_at = now - 1;
    live.create_web_session(&s).unwrap();
    assert!(live.active_web_sessions().unwrap().is_empty());
}
