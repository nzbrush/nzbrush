mod backup;
mod batch;
mod dedup;
mod retry;
mod retry_merge;
mod schema_history;
mod storage_bench;
pub(super) mod test_helpers;

use super::*;
use tempfile::tempdir;
use test_helpers::empty_nzb;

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
        name: "CleanRestartJob".into(),
        source: JobSource::test_new("file", "test.nzb", Some("test.nzb")),
        category: "Default".into(),
        script: "None".into(),
        bytes_total: 1024,
        bytes_downloaded: 512,
        ..JobRecord::test_new("nzo_clean_restart", dir.path().join("work"))
    };
    store.insert_job(&job, &empty_nzb()).unwrap();

    let rec = CleanRestartFileRecord {
        mtime_nsec: Some(456_789),
        ctime_sec: Some(1_700_000_124),
        ctime_nsec: Some(111_222),
        dev: Some(10),
        ino: Some(20),
        verified_segment_count: 2,
        total_size: Some(1024),
        declared_crc32: Some(0x1234_5678),
        ..CleanRestartFileRecord::test_new(1, "A.bin", 512)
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
    let empty_nzb = empty_nzb();
    let make = |id: &str, status: JobStatus, paused: bool, published: bool| {
        let nzb = format!("{id}.nzb");
        JobRecord {
            source: JobSource::test_new("file", &nzb, Some(&nzb)),
            script: "post.sh".into(),
            status,
            paused,
            final_dir: published.then(|| dir.path().join("complete").join(id)),
            bytes_total: 1024,
            bytes_downloaded: 1024,
            published,
            ..JobRecord::test_new(id, dir.path().join("downloads").join(id))
        }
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
        name: "RetryJob".into(),
        source: JobSource::test_new("upload", "", Some("a.nzb")),
        status: JobStatus::Failed,
        fail_message: "Download failed".into(),
        completed_at: Some(1_700_000_100),
        bytes_total: 200,
        bytes_downloaded: 100,
        published: true,
        ..JobRecord::test_new("old_attempt", dir.path().join("work"))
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
        nzb_name: "a.nzb".into(),
        fail_message: "Download failed".into(),
        bytes: 100,
        download_time: 1,
        ..HistoryRecord::test_new("old_attempt", "RetryJob", "Failed")
    };
    store.upsert_history(&hist).unwrap();
    let file_ids = store.rpc_file_ids("old_attempt").unwrap();
    let rpc_id = store.rpc_append_id("old_attempt", Some("tag")).unwrap();
    assert!(store
        .rpc_set_parameter("old_attempt", "Sort:Mode", "tv")
        .unwrap());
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
    assert_eq!(store.rpc_file_ids("new_attempt").unwrap(), file_ids);
    assert_eq!(store.rpc_append_id("new_attempt", None).unwrap(), rpc_id);
    assert_eq!(store.rpc_pp_params("new_attempt").unwrap()[0].1, "tv");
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
        name: "Trying to fetch NZB from http://idx.invalid/get".into(),
        source: JobSource::test_new("url", "http://idx.invalid/get", None),
        status: JobStatus::Fetching,
        ..JobRecord::test_new("url_attempt", dir.path().join("url_attempt"))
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
        fail_message: "URL Fetching failed".into(),
        ..HistoryRecord::test_new("url_attempt", &job.name, "Failed")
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
        source: JobSource::test_new("file", "a.nzb", Some("a.nzb")),
        pp_level: PostProcessLevel::Unpack,
        status: JobStatus::Unpacking,
        bytes_total: 128,
        bytes_downloaded: 128,
        pre_check_done: true,
        ..JobRecord::test_new(id, wd)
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
        name: "StateGuards".into(),
        source: JobSource::test_new("upload", "t.nzb", Some("t.nzb")),
        pp_level: PostProcessLevel::Unpack,
        bytes_total: 128,
        ..JobRecord::test_new("nzo_state_guards", wd.clone())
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
fn queue_repair_does_not_reimport_published_retry_under_original_id() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let downloads = dir.path().join("downloads");
    let work = downloads.join("NZBrush_nzo_old");
    std::fs::create_dir_all(&work).unwrap();
    let xml = br#"<nzb><file poster="p" date="1700000000" subject="a.bin yEnc (1/1)">
      <groups><group>alt.test</group></groups><segments>
      <segment bytes="100" number="1">a@test.invalid</segment></segments></file></nzb>"#;
    let doc = crate::nzb::parse_nzb(xml, true).unwrap().document;
    let marker = work.join("__nzbrush_job.nzb");
    std::fs::write(&marker, xml).unwrap();
    let job = JobRecord {
        status: JobStatus::Failed,
        content_hash: doc.content_hash.clone(),
        ..JobRecord::test_new("NZBrush_nzo_old", work)
    };
    store.insert_job(&job, &doc).unwrap();
    let id = "NZBrush_nzo_retry";
    assert!(store.rekey_failed_job_for_retry(&job.nzo_id, id).unwrap());
    let mut retry = store.get_job(id).unwrap().unwrap();
    retry.status = JobStatus::RunningScript;
    retry.published = true;
    store.update_job(&retry).unwrap();
    let report = store.queue_repair(&downloads).unwrap();
    assert_eq!(report.finalized_published_jobs, 1);
    assert!(report.recovered_orphans.is_empty());
    assert!(store
        .queue_repair(&downloads)
        .unwrap()
        .recovered_orphans
        .is_empty());
    assert_eq!(std::fs::read(marker).unwrap(), xml);
}

#[test]
fn orphan_scan_skips_only_matching_published_scratch_after_recovery() {
    let dir = tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state.db")).unwrap();
    let downloads = dir.path().join("downloads");
    for (id, published, work) in [
        ("published", true, "published"),
        ("different", true, "somewhere-else"),
        ("unpublished", false, "unpublished"),
    ] {
        let job = JobRecord {
            status: JobStatus::Completed,
            published,
            ..JobRecord::test_new(id, downloads.join(work))
        };
        store.insert_job(&job, &empty_nzb()).unwrap();
        std::fs::create_dir_all(downloads.join(id)).unwrap();
    }
    let sentinel = downloads.join("published/keep.me");
    std::fs::write(&sentinel, b"keep").unwrap();
    let orphans = store.find_orphan_dirs(&downloads).unwrap();
    assert_eq!(
        orphans,
        vec![downloads.join("different"), downloads.join("unpublished")]
    );
    assert_eq!(std::fs::read(sentinel).unwrap(), b"keep");
}

#[test]
fn orphan_listing_io_error_preserves_queue_repair_report() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open(dir.path().join("db")).unwrap();
    let unavailable = dir.path().join("invalid_mount");
    std::fs::write(&unavailable, b"").unwrap();
    assert!(store.find_orphan_dirs(&unavailable).is_err());
    assert!(store.queue_repair(&unavailable).unwrap().orphan_scan_failed);
    assert!(!store.queue_repair(dir.path()).unwrap().orphan_scan_failed);
}
