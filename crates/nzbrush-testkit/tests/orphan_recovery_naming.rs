use nzbrush_api::spawn_http_server;
use nzbrush_core::config::{Config, PostProcessLevel, ServerConfig};
use nzbrush_core::nzb::NzbMeta;
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{build_nzb_for_files, sha256_hex};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::io::Write;
use std::sync::Arc;
use tempfile::TempDir;

fn local_srv(name: &str, port: u16) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 5,
        ..Default::default()
    }
}

fn make_zip_with_mp4(mp4_name: &str, mp4_bytes: &[u8]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zw.start_file(mp4_name, opts).unwrap();
        zw.write_all(mp4_bytes).unwrap();
        zw.finish().unwrap();
    }
    cursor.into_inner()
}

fn make_deterministic_mp4(size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    // Minimal synthetic ftyp box header followed by deterministic payload bytes
    let hdr = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2";
    buf[..hdr.len()].copy_from_slice(hdr);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for b in &mut buf[hdr.len()..] {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }
    buf
}

fn rewrite_subjects_with_bracketed_release(
    nzb_xml: &str,
    release_name: &str,
    strip_title: bool,
) -> String {
    let mut out = String::with_capacity(nzb_xml.len() + 256);
    let mut idx = 0usize;
    let total = nzb_xml.matches("subject=\"").count().max(1);
    for line in nzb_xml.lines() {
        if strip_title && line.contains("<meta type=\"title\">") {
            continue;
        }
        if let Some(spos) = line.find("subject=\"") {
            let after = &line[spos + "subject=\"".len()..];
            if let Some(end) = after.find('"') {
                idx += 1;
                let orig_subj = &after[..end];
                // Preserve quoted filename token inside the subject
                let quoted_part = orig_subj
                    .find("&quot;")
                    .map(|q| &orig_subj[q..])
                    .unwrap_or(orig_subj);
                let new_subj = format!("[{release_name}] - [{idx:02}/{total:02}] - {quoted_part}");
                out.push_str(&line[..spos + "subject=\"".len()]);
                out.push_str(&new_subj);
                out.push_str(&after[end..]);
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// End-to-end test: a previously failed job (renamed by the user) leaves its `NZBrush_nzo_*`
/// work directory containing `__nzbrush_job.nzb` (with no `<meta type="title">`).
/// Queue repair matches the old record by ID + content_hash, restores the user-renamed display
/// name and original `.nzb` filename, pauses as expected, and upon resume/completion publishes
/// under `<complete_dir>/<restored_name>/` with the original MP4 filename and exact content,
/// reflected consistently in Web UI/API queue & history. Also checks UI manual `handle_orphan("add")`.
#[tokio::test]
async fn test_orphan_recovery_from_failed_job_restores_renamed_title_and_publishes_mp4() {
    let tmp = TempDir::new().unwrap();
    let mp4_name = "Ocean.Documentary.2026.2160p.mp4";
    let mp4_bytes = make_deterministic_mp4(48 * 1024);
    let mp4_sha = sha256_hex(&mp4_bytes);
    let zip_bytes = make_zip_with_mp4(mp4_name, &mp4_bytes);

    let files: Vec<(&str, &[u8])> = vec![
        ("ocean_doc.zip", zip_bytes.as_slice()),
        ("ocean_doc.nfo", b"Synthetic documentary release info\n"),
    ];
    let (raw_nzb, articles) = build_nzb_for_files(
        "ocean",
        &files,
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let nzb_xml = rewrite_subjects_with_bracketed_release(
        &raw_nzb,
        "Ocean.Documentary.2026.2160p.WEB-DL",
        true,
    );

    // Start mock NNTP initially empty so the first attempt fails into history while leaving
    // `download_dir/<old_nzo_id>/__nzbrush_job.nzb` on disk.
    let nntp_state = Arc::new(MockNntpState::default());
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("failed_match"));
    cfg.api_key = "test-api-key".into();
    cfg.servers = vec![local_srv("sim", nntp.addr.port())];
    let engine = NzbEngine::new(cfg).unwrap();

    let (api_addr, api_handle) = spawn_http_server(Arc::clone(&engine), "127.0.0.1:0")
        .await
        .unwrap();
    let api_base = format!("http://{api_addr}/api");
    let http = reqwest::Client::new();

    // 1. Add original job with custom category + rename it, then let it fail with 430 while
    //    leaving `download_dir/<old_nzo_id>/__nzbrush_job.nzb` on disk.
    let add = engine
        .add_nzb_bytes(
            "Ocean.Documentary.2026.2160p.WEB-DL.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                category: Some("games".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let old_nzo_id = add.nzo_ids[0].clone();
    let renamed_title = "Ocean Documentary 2026 (Custom)";
    assert!(engine
        .change_job_options(
            &old_nzo_id,
            Some(renamed_title.to_string()),
            None,
            None,
            None
        )
        .unwrap());

    engine.run_until_idle().await.unwrap();
    let failed_job = engine.get_job(&old_nzo_id).unwrap().unwrap();
    assert_eq!(failed_job.status, JobStatus::Failed);
    assert_eq!(failed_job.category, "games");
    assert!(failed_job.work_dir.join("__nzbrush_job.nzb").exists());

    // 2. While the retryable Failed job still exists in `jobs`, its working directory is NOT an
    //    orphan: `list_orphans`, `handle_orphan`, and repeated `queue_repair()` MUST NOT create
    //    a duplicate `orphan_recovery` queue item or delete the owned folder!
    assert!(
        engine.list_orphans().unwrap().is_empty(),
        "retryable Failed job directory must not be reported as an orphan"
    );
    let rej_add = engine.handle_orphan(&old_nzo_id, "add").await.unwrap();
    assert!(
        !rej_add.ok,
        "handle_orphan add must reject directory owned by Failed job"
    );
    let rej_del = engine.handle_orphan(&old_nzo_id, "delete").await.unwrap();
    assert!(
        !rej_del.ok,
        "handle_orphan delete must reject directory owned by Failed job"
    );
    assert!(failed_job.work_dir.join("__nzbrush_job.nzb").exists());

    let rep_owned_1 = engine.queue_repair().unwrap();
    let rep_owned_2 = engine.queue_repair().unwrap();
    assert!(
        rep_owned_1.recovered_orphans.is_empty() && rep_owned_2.recovered_orphans.is_empty(),
        "repeated queue_repair must not recover directory owned by retryable Failed job"
    );
    assert!(
        engine.list_active_jobs().unwrap().is_empty(),
        "queue must stay empty while original Failed job owns its work_dir"
    );

    // 3. Now simulate a TRUE orphan (remove only the `jobs` DB record while keeping the directory
    //    and prior `history` entry intact): Tier-1 metadata lookup via `history` restores the
    //    renamed title and original `.nzb` filename for both manual `handle_orphan` and `queue_repair`.
    assert!(engine.delete_job(&old_nzo_id, false).unwrap());
    assert!(failed_job.work_dir.join("__nzbrush_job.nzb").exists());

    {
        let orphans = engine.list_orphans().unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].folder, old_nzo_id);

        let manual = engine.handle_orphan(&old_nzo_id, "add").await.unwrap();
        assert!(manual.ok, "handle_orphan add failed: {:?}", manual);
        let manual_id = manual.nzo_id.unwrap();
        let manual_job = engine.get_job(&manual_id).unwrap().unwrap();
        assert_eq!(manual_job.name, renamed_title);
        assert_eq!(
            manual_job.source.original_filename.as_deref(),
            Some("Ocean.Documentary.2026.2160p.WEB-DL.nzb")
        );
        // Interleaved queue_repair while manual orphan job exists must NOT create a second owner!
        let rep_interleaved = engine.queue_repair().unwrap();
        assert!(
            rep_interleaved.recovered_orphans.is_empty(),
            "queue_repair must not duplicate an orphan already adopted via handle_orphan"
        );
        // Clean up the manual test job so we can exercise startup queue_repair on the same orphan dir.
        let _ = engine.delete_job(&manual_id, true).unwrap();
    }

    // 4. Populate mock NNTP and run queue_repair() to recover the true orphan directory.
    nntp_state.insert_articles(articles);
    let report = engine.queue_repair().unwrap();
    assert_eq!(report.recovered_orphans.len(), 1);
    let recovered_id = report.recovered_orphans[0].clone();
    assert_ne!(recovered_id, old_nzo_id);

    let rec_job = engine.get_job(&recovered_id).unwrap().unwrap();
    assert_eq!(rec_job.status, JobStatus::Paused);
    assert!(rec_job.paused);
    assert_eq!(rec_job.source.kind, "orphan_recovery");
    assert_eq!(rec_job.name, renamed_title);
    assert_eq!(
        rec_job.source.original_filename.as_deref(),
        Some("Ocean.Documentary.2026.2160p.WEB-DL.nzb")
    );

    // Verify Web UI/API queue reflects the restored display name (never `NZBrush_nzo_*`).
    let q_json: serde_json::Value = http
        .get(format!("{api_base}?mode=queue&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let slots = q_json["queue"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0]["nzo_id"].as_str(), Some(recovered_id.as_str()));
    assert_eq!(slots[0]["filename"].as_str(), Some(renamed_title));

    // 4. Resume recovered job and run all the way through unpack & publish!
    assert!(engine.resume_job(&recovered_id).unwrap());
    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&recovered_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(done.name, renamed_title);
    let final_dir = done.final_dir.clone().expect("final_dir must be set");
    assert_eq!(
        final_dir.file_name().and_then(|s| s.to_str()),
        Some(renamed_title),
        "publish directory must use restored release name, not internal nzo_id"
    );
    let published_mp4 = final_dir.join(mp4_name);
    assert!(
        published_mp4.exists(),
        "expected published MP4 at {}",
        published_mp4.display()
    );
    assert_eq!(sha256_hex(&std::fs::read(&published_mp4).unwrap()), mp4_sha);

    // 5. Verify SQLite history and Web UI/API history show the restored name, original nzb_name,
    //    and real publish directory.
    let hist_db = engine.get_history_item(&recovered_id).unwrap().unwrap();
    assert_eq!(hist_db.name, renamed_title);
    assert_eq!(hist_db.nzb_name, "Ocean.Documentary.2026.2160p.WEB-DL.nzb");
    assert!(hist_db.path.ends_with(renamed_title));

    let h_json: serde_json::Value = http
        .get(format!("{api_base}?mode=history&apikey=test-api-key"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let h_slots = h_json["history"]["slots"].as_array().unwrap();
    let rec_hist = h_slots
        .iter()
        .find(|s| s["nzo_id"].as_str() == Some(recovered_id.as_str()))
        .expect("recovered job must appear in API history");
    assert_eq!(rec_hist["name"].as_str(), Some(renamed_title));
    assert_eq!(
        rec_hist["nzb_name"].as_str(),
        Some("Ocean.Documentary.2026.2160p.WEB-DL.nzb")
    );
    assert!(rec_hist["storage"]
        .as_str()
        .unwrap_or("")
        .contains(renamed_title));

    api_handle.abort();
    nntp.shutdown();
}

/// Verifies that when no prior DB record matches the orphan directory ID, BOTH `queue_repair`
/// and UI manual `handle_orphan("add")` fall back to unanimous bracketed subject release names
/// AND never misattribute an unrelated job that happens to share the same `content_hash`.
#[tokio::test]
async fn test_orphan_recovery_without_prior_record_uses_consistent_subjects_not_unrelated_same_hash(
) {
    let tmp = TempDir::new().unwrap();
    let files: Vec<(&str, &[u8])> = vec![
        ("alpine.part01.rar", b"part1-bytes"),
        ("alpine.part02.rar", b"part2-bytes"),
        ("alpine.part03.rar", b"part3-bytes"),
        ("alpine.par2", b"par2-index-bytes"),
    ];
    let (raw_nzb, _articles) = build_nzb_for_files(
        "alpine",
        &files,
        1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let release_name = "Alpine.Voyage.2026.1080p.WEB-DL";
    let nzb_xml = rewrite_subjects_with_bracketed_release(&raw_nzb, release_name, true);

    let cfg = Config::with_base_dir(tmp.path().join("subject_fallback"));
    let engine = NzbEngine::new(cfg).unwrap();

    // Seed an UNRELATED job in the DB with the exact same NZB content_hash but a different nzo_id
    // and different name — orphan recovery for an unknown directory ID must NEVER steal its name!
    let unrelated = engine
        .add_nzb_bytes(
            "Unrelated.Same.Hash.Upload.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Unrelated Same Hash Job".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let unrelated_id = unrelated.nzo_ids[0].clone();
    // Mark unrelated job failed & remove its work_dir so only our true orphan folder exists
    let mut uj = engine.get_job(&unrelated_id).unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&uj.work_dir);
    uj.status = JobStatus::Failed;
    engine.update_job_record(&uj).unwrap();

    // Create an orphan folder with an internal ID absent from the DB
    let orphan_id = "NZBrush_nzo_0000000000000000accc16e2";
    let orphan_dir = engine.config_snapshot().download_dir.join(orphan_id);
    std::fs::create_dir_all(&orphan_dir).unwrap();
    std::fs::write(orphan_dir.join("__nzbrush_job.nzb"), nzb_xml.as_bytes()).unwrap();

    // Entrypoint 1: UI manual handle_orphan("add")
    let manual = engine.handle_orphan(orphan_id, "add").await.unwrap();
    assert!(manual.ok, "manual orphan add failed: {:?}", manual);
    let manual_id = manual.nzo_id.unwrap();
    let manual_job = engine.get_job(&manual_id).unwrap().unwrap();
    assert_eq!(manual_job.name, release_name);
    assert_ne!(manual_job.name, "Unrelated Same Hash Job");
    assert_eq!(
        manual_job.source.original_filename.as_deref(),
        Some("Alpine.Voyage.2026.1080p.WEB-DL.nzb")
    );
    let _ = engine.delete_job(&manual_id, true).unwrap();

    // Entrypoint 2: startup queue_repair()
    let rep = engine.queue_repair().unwrap();
    assert_eq!(rep.recovered_orphans.len(), 1);
    let rec_job = engine.get_job(&rep.recovered_orphans[0]).unwrap().unwrap();
    assert_eq!(rec_job.name, release_name);
    assert_ne!(rec_job.name, "Unrelated Same Hash Job");
    assert_eq!(
        rec_job.source.original_filename.as_deref(),
        Some("Alpine.Voyage.2026.1080p.WEB-DL.nzb")
    );
    assert_eq!(rec_job.status, JobStatus::Paused);
}

/// Verifies safety boundaries:
/// 1. ID present in DB but `content_hash` differs -> must NOT reuse the mismatched record's name.
/// 2. Conflicting `<meta type="title">` tags and conflicting subjects -> must NOT guess a title.
/// 3. Path traversal in `<meta type="title">` or subjects (`../../outside_escape`) -> rejected and
///    cannot escape `complete_dir` when published.
#[tokio::test]
async fn test_orphan_recovery_rejects_id_hash_mismatch_title_conflicts_and_path_escapes() {
    let tmp = TempDir::new().unwrap();
    let nntp_state = Arc::new(MockNntpState::default());
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("safety_cases"));
    cfg.servers = vec![local_srv("sim", nntp.addr.port())];
    let engine = NzbEngine::new(cfg).unwrap();

    // --- Case A: ID matches failed DB record, but content_hash differs ---
    let files_old: Vec<(&str, &[u8])> = vec![("old.bin", b"old-content")];
    let (nzb_old, _) = build_nzb_for_files(
        "oldhash",
        &files_old,
        1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let add_old = engine
        .add_nzb_bytes(
            "Old.Wrong.Job.nzb",
            nzb_old.as_bytes(),
            AddJobOptions {
                name: Some("Old Wrong Job".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mismatched_id = add_old.nzo_ids[0].clone();
    let mut old_job = engine.get_job(&mismatched_id).unwrap().unwrap();
    // Mark the prior job Completed so the leftover work_dir is a genuine orphan while the
    // prior `jobs` record still exists to verify Tier-1 `content_hash` mismatch rejection.
    old_job.status = JobStatus::Completed;
    engine.update_job_record(&old_job).unwrap();

    // Overwrite __nzbrush_job.nzb inside old_job.work_dir with a DIFFERENT NZB (different hash)
    // that has conflicting `<meta type="title">` tags AND conflicting bracketed subjects!
    let conflict_nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <head>
    <meta type="title">Conflicting.Title.One</meta>
    <meta type="title">Conflicting.Title.Two</meta>
  </head>
  <file poster="p" date="1700000000" subject="[Subject.Alpha] - [1/2] - &quot;a.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="12" number="1">diff-hash-seg1@test</segment></segments>
  </file>
  <file poster="p" date="1700000000" subject="[Subject.Beta] - [2/2] - &quot;b.bin&quot; yEnc (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="12" number="1">diff-hash-seg2@test</segment></segments>
  </file>
</nzb>"#;
    std::fs::write(
        old_job.work_dir.join("__nzbrush_job.nzb"),
        conflict_nzb.as_bytes(),
    )
    .unwrap();

    let rep_a = engine.queue_repair().unwrap();
    assert_eq!(rep_a.recovered_orphans.len(), 1);
    let rec_a = engine
        .get_job(&rep_a.recovered_orphans[0])
        .unwrap()
        .unwrap();
    assert_ne!(
        rec_a.name, "Old Wrong Job",
        "ID match with mismatched content_hash must NOT steal old job's name"
    );
    assert_ne!(rec_a.name, "Conflicting.Title.One");
    assert_ne!(rec_a.name, "Conflicting.Title.Two");
    assert_ne!(rec_a.name, "Subject.Alpha");
    assert_ne!(rec_a.name, "Subject.Beta");
    assert_eq!(rec_a.name, mismatched_id);

    // --- Case B: Path traversal in `<meta type="title">` AND bracketed subjects cannot escape complete_dir ---
    let payload = b"safe-payload-content";
    let files_esc: Vec<(&str, &[u8])> = vec![
        ("safe1.bin", payload.as_slice()),
        ("safe2.bin", payload.as_slice()),
    ];
    let (raw_esc, esc_articles) = build_nzb_for_files(
        "escape",
        &files_esc,
        1024,
        NzbMeta {
            title: Some("../../outside_escape".into()),
            ..Default::default()
        },
        "alt.binaries.test",
        1_700_000_000,
    );
    let esc_nzb = rewrite_subjects_with_bracketed_release(&raw_esc, "../../outside_escape", false);
    nntp_state.insert_articles(esc_articles);

    let esc_orphan_id = "NZBrush_nzo_0000000000000000eecc9988";
    let esc_dir = engine.config_snapshot().download_dir.join(esc_orphan_id);
    std::fs::create_dir_all(&esc_dir).unwrap();
    std::fs::write(esc_dir.join("__nzbrush_job.nzb"), esc_nzb.as_bytes()).unwrap();

    let rep_b = engine.queue_repair().unwrap();
    assert_eq!(rep_b.recovered_orphans.len(), 1);
    let esc_job_id = rep_b.recovered_orphans[0].clone();
    let esc_job = engine.get_job(&esc_job_id).unwrap().unwrap();
    assert!(!esc_job.name.contains(".."));
    assert!(!esc_job.name.contains('/'));
    assert!(!esc_job.name.contains('\\'));
    assert_eq!(esc_job.name, esc_orphan_id);

    // Resume and publish to confirm final_dir stays strictly within complete_dir
    assert!(engine.resume_job(&esc_job_id).unwrap());
    engine.run_until_idle().await.unwrap();
    let esc_done = engine.get_job(&esc_job_id).unwrap().unwrap();
    assert_eq!(esc_done.status, JobStatus::Completed);
    let complete_dir = std::fs::canonicalize(&engine.config_snapshot().complete_dir).unwrap();
    let final_dir = std::fs::canonicalize(esc_done.final_dir.unwrap()).unwrap();
    assert!(
        final_dir.starts_with(&complete_dir),
        "published dir {} escaped complete_dir {}",
        final_dir.display(),
        complete_dir.display()
    );
    assert!(!tmp.path().join("outside_escape").exists());

    nntp.shutdown();
}

/// Verifies that running `queue_repair()` repeatedly and restarting the engine over the same
/// database/directories never duplicates recovered orphan jobs and preserves their restored name
/// and paused state.
#[tokio::test]
async fn test_orphan_recovery_repeated_queue_repair_and_restart_are_idempotent() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("idempotent_restart");
    let files: Vec<(&str, &[u8])> =
        vec![("doc.part01.rar", b"part1"), ("doc.part02.rar", b"part2")];
    let (raw_nzb, _) = build_nzb_for_files(
        "idemp",
        &files,
        1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let release_name = "Idempotent.Release.2026.1080p";
    let nzb_xml = rewrite_subjects_with_bracketed_release(&raw_nzb, release_name, true);

    let recovered_id = {
        let eng1 = NzbEngine::new(Config::with_base_dir(&base_dir)).unwrap();
        let orphan_dir = eng1
            .config_snapshot()
            .download_dir
            .join("NZBrush_nzo_00000000000000001234abcd");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::write(orphan_dir.join("__nzbrush_job.nzb"), nzb_xml.as_bytes()).unwrap();

        let rep1 = eng1.queue_repair().unwrap();
        assert_eq!(rep1.recovered_orphans.len(), 1);
        let rec_id = rep1.recovered_orphans[0].clone();

        // Immediate second queue_repair must recover zero duplicates
        let rep2 = eng1.queue_repair().unwrap();
        assert!(
            rep2.recovered_orphans.is_empty(),
            "repeated queue_repair must not duplicate already-recovered orphan"
        );
        assert_eq!(eng1.list_active_jobs().unwrap().len(), 1);
        rec_id
    };

    // Full engine restart + startup queue_repair must remain idempotent
    let eng2 = NzbEngine::new(Config::with_base_dir(&base_dir)).unwrap();
    let rep3 = eng2.queue_repair().unwrap();
    assert!(
        rep3.recovered_orphans.is_empty(),
        "restart queue_repair must not duplicate already-recovered orphan"
    );
    let active = eng2.list_active_jobs().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].nzo_id, recovered_id);
    assert_eq!(active[0].name, release_name);
    assert_eq!(active[0].status, JobStatus::Paused);
    assert!(active[0].paused);
}

/// Verifies that jobs originally uploaded as `.nzb.gz`, `.nzb.bz2`, or `.zip` containers
/// can be re-added via UI manual `handle_orphan(_, "add")` without misrouting plain XML
/// `__nzbrush_job.nzb` bytes through container decompression.
#[tokio::test]
async fn test_orphan_ui_add_succeeds_after_compressed_nzb_uploads() {
    use bzip2::write::BzEncoder;
    use flate2::write::GzEncoder;

    let tmp = TempDir::new().unwrap();
    let files: Vec<(&str, &[u8])> = vec![
        ("clip.bin", b"synthetic-video-payload-1"),
        ("clip.nfo", b"synthetic-info"),
    ];
    let (raw_nzb, articles) = build_nzb_for_files(
        "compressed",
        &files,
        1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let nzb_xml = rewrite_subjects_with_bracketed_release(&raw_nzb, "Compressed.Show.2026", true);

    // Prepare gzip, bzip2, and zip wrapped copies of the same NZB
    let gz_bytes = {
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(nzb_xml.as_bytes()).unwrap();
        enc.finish().unwrap()
    };
    let bz2_bytes = {
        let mut enc = BzEncoder::new(Vec::new(), bzip2::Compression::default());
        enc.write_all(nzb_xml.as_bytes()).unwrap();
        enc.finish().unwrap()
    };
    let zip_bytes = {
        let mut cur = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            zw.start_file(
                "Compressed.Show.2026.nzb",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
            zw.write_all(nzb_xml.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    };

    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("gz", "Compressed.Show.2026.nzb.gz", gz_bytes),
        ("bz2", "Compressed.Show.2026.nzb.bz2", bz2_bytes),
        ("zip", "Compressed.Show.2026.zip", zip_bytes),
    ];

    for (label, filename, container_bytes) in cases {
        let nntp_state = Arc::new(MockNntpState::default());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(format!("comp_orphan_{label}")));
        cfg.servers = vec![local_srv("sim", nntp.addr.port())];
        let engine = NzbEngine::new(cfg).unwrap();

        let local_path = tmp.path().join(format!("upload_{label}_{filename}"));
        std::fs::write(&local_path, &container_bytes).unwrap();

        let add = engine
            .add_local_file(
                &local_path,
                AddJobOptions {
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(add.accepted);
        let old_id = add.nzo_ids[0].clone();

        // Fail initial attempt and drop only the DB job row so work_dir becomes a true orphan
        // containing plain XML `__nzbrush_job.nzb`.
        engine.run_until_idle().await.unwrap();
        let failed = engine.get_job(&old_id).unwrap().unwrap();
        assert_eq!(failed.status, JobStatus::Failed);
        assert!(engine.delete_job(&old_id, false).unwrap());

        // UI manual add MUST succeed on plain XML bytes even though original upload was compressed
        let manual = engine.handle_orphan(&old_id, "add").await.unwrap();
        assert!(
            manual.ok,
            "handle_orphan add must succeed for {label} ({filename}), got {:?}",
            manual
        );
        let new_id = manual.nzo_id.unwrap();
        let new_job = engine.get_job(&new_id).unwrap().unwrap();
        assert_eq!(new_job.name, failed.name);
        assert_ne!(new_job.name, old_id);

        // Populate articles and verify the re-added job completes cleanly
        nntp_state.insert_articles(articles.clone());
        engine.run_until_idle().await.unwrap();
        let done = engine.get_job(&new_id).unwrap().unwrap();
        assert_eq!(done.status, JobStatus::Completed);
        nntp.shutdown();
    }
}

/// Verifies that overlong (>255-byte) release titles truncate cleanly along UTF-8 boundaries
/// so publishing never fails with `ENAMETOOLONG` on either orphan recovery or normal add.
#[tokio::test]
async fn test_overlong_title_publishes_cleanly_on_orphan_recovery_and_normal_add() {
    let tmp = TempDir::new().unwrap();
    let payload = make_deterministic_mp4(16 * 1024);
    let expected_sha = sha256_hex(&payload);
    let long_title = format!("Long.{}.2026", "X".repeat(300));

    let files: Vec<(&str, &[u8])> = vec![("movie.mp4", payload.as_slice())];
    let (nzb_xml, articles) = build_nzb_for_files(
        "longtitle",
        &files,
        8 * 1024,
        NzbMeta {
            title: Some(long_title.clone()),
            ..Default::default()
        },
        "alt.binaries.test",
        1_700_000_000,
    );

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(articles);
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("overlong_title"));
    cfg.servers = vec![local_srv("sim", nntp.addr.port())];
    let engine = NzbEngine::new(cfg).unwrap();

    // 1. Orphan recovery path with 310-byte meta title
    let orphan_dir = engine
        .config_snapshot()
        .download_dir
        .join("NZBrush_nzo_00000000000000009999aaaa");
    std::fs::create_dir_all(&orphan_dir).unwrap();
    std::fs::write(orphan_dir.join("__nzbrush_job.nzb"), nzb_xml.as_bytes()).unwrap();

    let rep = engine.queue_repair().unwrap();
    assert_eq!(rep.recovered_orphans.len(), 1);
    let orphan_job_id = rep.recovered_orphans[0].clone();
    assert!(engine.resume_job(&orphan_job_id).unwrap());
    engine.run_until_idle().await.unwrap();

    let done1 = engine.get_job(&orphan_job_id).unwrap().unwrap();
    assert_eq!(done1.status, JobStatus::Completed);
    let dir1 = done1.final_dir.unwrap();
    assert!(dir1.file_name().unwrap().len() <= 255);
    assert_eq!(
        sha256_hex(&std::fs::read(dir1.join("movie.mp4")).unwrap()),
        expected_sha
    );

    // 2. Normal add_nzb_bytes path with explicit 310-byte name
    let add2 = engine
        .add_nzb_bytes(
            "long.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some(long_title),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let id2 = add2.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let done2 = engine.get_job(&id2).unwrap().unwrap();
    assert_eq!(done2.status, JobStatus::Completed);
    let dir2 = done2.final_dir.unwrap();
    assert!(dir2.file_name().unwrap().len() <= 255);
    assert_eq!(
        sha256_hex(&std::fs::read(dir2.join("movie.mp4")).unwrap()),
        expected_sha
    );

    nntp.shutdown();
}

/// Verifies that both valid 221..255-byte multi-volume filenames (`.part01.rar`, `.vol00+01.par2`)
/// and overlong >255-byte sibling filenames (`.CD1.mkv`, `.CD2.mkv`) retain distinct filenames
/// in the database and publish every file without silent collisions or overwrites.
#[tokio::test]
async fn test_long_multivolume_and_over255_filenames_preserve_uniqueness_without_overwrite() {
    let tmp = TempDir::new().unwrap();

    // Case A: 236..239-byte multi-volume filenames (under OS 255-byte component limit)
    let pad212 = "Z".repeat(212);
    let rar1_name = format!("Long.Release.{pad212}.part01.rar");
    let rar2_name = format!("Long.Release.{pad212}.part02.rar");
    let rar3_name = format!("Long.Release.{pad212}.part03.rar");
    let par1_name = format!("Long.Release.{pad212}.vol00+01.par2");
    let par2_name = format!("Long.Release.{pad212}.vol01+02.par2");
    assert!(rar1_name.len() > 220 && rar1_name.len() <= 255);
    assert!(par2_name.len() > 220 && par2_name.len() <= 255);

    let rar1_data = vec![0x11u8; 4096];
    let rar2_data = vec![0x22u8; 5120];
    let rar3_data = vec![0x33u8; 6144];
    let par1_data = vec![0x44u8; 1024];
    let par2_data = vec![0x55u8; 1536];

    let files_a: Vec<(&str, &[u8])> = vec![
        (&rar1_name, &rar1_data),
        (&rar2_name, &rar2_data),
        (&rar3_name, &rar3_data),
        (&par1_name, &par1_data),
        (&par2_name, &par2_data),
    ];
    let (nzb_a, articles_a) = build_nzb_for_files(
        "longmultivol",
        &files_a,
        8 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    // Case B: >255-byte sibling filenames with distinct sizes & content
    let pad230 = "Y".repeat(230);
    let cd1_name = format!("Very.Long.Release.Name.{pad230}.CD1.mkv");
    let cd2_name = format!("Very.Long.Release.Name.{pad230}.CD2.mkv");
    assert!(cd1_name.len() > 255 && cd2_name.len() > 255);

    let cd1_data = make_deterministic_mp4(12_299);
    let cd2_data = make_deterministic_mp4(8_197);
    let nfo_data = b"release-nfo-body".to_vec();
    let cd1_sha = sha256_hex(&cd1_data);
    let cd2_sha = sha256_hex(&cd2_data);

    let files_b: Vec<(&str, &[u8])> = vec![
        (&cd1_name, &cd1_data),
        (&cd2_name, &cd2_data),
        ("info.nfo", &nfo_data),
    ];
    let (nzb_b, articles_b) = build_nzb_for_files(
        "over255",
        &files_b,
        8 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );

    let nntp_state = Arc::new(MockNntpState::default());
    nntp_state.insert_articles(articles_a);
    nntp_state.insert_articles(articles_b);
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("long_filenames_no_overwrite"));
    cfg.servers = vec![local_srv("sim", nntp.addr.port())];
    let engine = NzbEngine::new(cfg).unwrap();

    // Run Case A (Download-only PP so raw multi-volume files publish directly)
    let add_a = engine
        .add_nzb_bytes(
            "long-multivol.nzb",
            nzb_a.as_bytes(),
            AddJobOptions {
                name: Some("Long.MultiVol.2026".into()),
                pp: Some(PostProcessLevel::Download),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let id_a = add_a.nzo_ids[0].clone();
    let db_files_a = engine.get_job_files(&id_a).unwrap();
    let unique_a: std::collections::HashSet<&str> =
        db_files_a.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(
        unique_a.len(),
        5,
        "all 5 long multi-volume filenames must be unique"
    );
    assert!(unique_a.contains(rar1_name.as_str()));
    assert!(unique_a.contains(rar2_name.as_str()));
    assert!(unique_a.contains(rar3_name.as_str()));
    assert!(unique_a.contains(par1_name.as_str()));
    assert!(unique_a.contains(par2_name.as_str()));

    // Run Case B
    let add_b = engine
        .add_nzb_bytes(
            "over255.nzb",
            nzb_b.as_bytes(),
            AddJobOptions {
                name: Some("Over255.Siblings.2026".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let id_b = add_b.nzo_ids[0].clone();
    let db_files_b = engine.get_job_files(&id_b).unwrap();
    let unique_b: std::collections::HashSet<&str> =
        db_files_b.iter().map(|f| f.filename.as_str()).collect();
    assert_eq!(
        unique_b.len(),
        3,
        "all 3 overlong sibling filenames must be unique"
    );
    for f in &db_files_b {
        assert!(f.filename.len() <= 255);
    }

    engine.run_until_idle().await.unwrap();

    let done_a = engine.get_job(&id_a).unwrap().unwrap();
    assert_eq!(done_a.status, JobStatus::Completed);
    let dir_a = done_a.final_dir.unwrap();
    assert_eq!(std::fs::read(dir_a.join(&rar1_name)).unwrap(), rar1_data);
    assert_eq!(std::fs::read(dir_a.join(&rar2_name)).unwrap(), rar2_data);
    assert_eq!(std::fs::read(dir_a.join(&rar3_name)).unwrap(), rar3_data);

    let done_b = engine.get_job(&id_b).unwrap().unwrap();
    assert_eq!(done_b.status, JobStatus::Completed);
    let dir_b = done_b.final_dir.unwrap();
    let published_mkvs: Vec<std::path::PathBuf> = std::fs::read_dir(&dir_b)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("mkv"))
        .collect();
    assert_eq!(
        published_mkvs.len(),
        2,
        "both >255-byte CD1/CD2 mkv files must exist without overwriting each other: {:?}",
        published_mkvs
    );
    let mut published_shas: Vec<String> = published_mkvs
        .iter()
        .map(|p| sha256_hex(&std::fs::read(p).unwrap()))
        .collect();
    published_shas.sort();
    let mut expected_shas = vec![cd1_sha, cd2_sha];
    expected_shas.sort();
    assert_eq!(published_shas, expected_shas);

    nntp.shutdown();
}

/// Regression suite for duplicate orphan recovery prevention, legacy duplicate cleanup,
/// shared-work_dir deletion protection, and same-name distinct-directory independence:
/// 1. Known Failed job with verified segments + saved NZB across two engine startups -> zero
///    duplicate queue items, original ID/category/history/segments preserved and retryable.
/// 2. Pre-existing DB with original Failed job + zero-progress `orphan_recovery` duplicate
///    sharing the same `work_dir`:
///    - `delete_job_detailed(&dup_id, true)` removes only the duplicate DB row and refuses to
///      delete the shared directory files;
///    - `queue_repair()` automatically prunes the zero-progress duplicate DB row while keeping
///      the original Failed job, history, verified segments, and files intact for Retry;
///    - a duplicate `orphan_recovery` row that ALREADY has independent progress (`bytes_downloaded > 0`)
///      is preserved by `queue_repair()` (not auto-pruned) while still protected from shared dir deletion.
/// 3. Two independent jobs with identical display name in distinct working directories coexist cleanly.
#[tokio::test]
async fn test_duplicate_orphan_recovery_pruning_shared_delete_guard_and_same_name_isolation() {
    use nzbrush_core::state::{JobRecord, JobSource, SegmentState, StateStore};

    let tmp = TempDir::new().unwrap();
    let part_a = b"verified-segment-payload-A-1234567890".repeat(32);
    let part_b = b"missing-segment-payload-B-0987654321".repeat(32);
    let (nzb_xml, all_articles) = build_nzb_for_files(
        "CONTROL.Resonant-RUNE",
        &[("vol01.bin", &part_a), ("vol02.bin", &part_b)],
        4096,
        NzbMeta {
            title: Some("CONTROL.Resonant-RUNE".into()),
            ..Default::default()
        },
        "alt.binaries.games",
        1_700_000_000,
    );

    // Initially serve only vol01.bin so segment 1 verifies on disk and the job fails into History
    // with real verified checkpoint state + saved `__nzbrush_job.nzb`.
    let nntp_state = Arc::new(MockNntpState::default());
    let mut partial_articles = all_articles.clone();
    let parsed_doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), true).unwrap();
    let vol02_mid = parsed_doc.document.files[1].segments[0].message_id.clone();
    partial_articles.remove(&vol02_mid);
    nntp_state.insert_articles(partial_articles);
    let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("dup_guard"));
    cfg.servers = vec![local_srv("sim", nntp.addr.port())];

    let orig_id = {
        let engine = NzbEngine::new(cfg.clone()).unwrap();
        let add = engine
            .add_nzb_bytes(
                "CONTROL.Resonant-RUNE.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    category: Some("games".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let id = add.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();
        id
    };

    // Scenario 1: Two consecutive restarts + startup `queue_repair()` over a retryable Failed job
    // must produce zero duplicate queue entries and keep the original ID, category, and segments.
    let (orig_work_dir, orig_vol01_sha, orig_verified_count) = {
        let eng1 = NzbEngine::new(cfg.clone()).unwrap();
        let rep1 = eng1.queue_repair().unwrap();
        assert!(rep1.recovered_orphans.is_empty());
        assert!(eng1.list_active_jobs().unwrap().is_empty());
        drop(eng1);

        let eng2 = NzbEngine::new(cfg.clone()).unwrap();
        let rep2 = eng2.queue_repair().unwrap();
        assert!(rep2.recovered_orphans.is_empty());
        assert!(eng2.list_active_jobs().unwrap().is_empty());

        let orig = eng2.get_job(&orig_id).unwrap().unwrap();
        assert_eq!(orig.status, JobStatus::Failed);
        assert_eq!(orig.category, "games");
        assert!(orig.bytes_downloaded > 0);
        let segs0 = eng2.get_file_segments(&orig_id, 0).unwrap();
        let verified_cnt = segs0
            .iter()
            .filter(|s| s.state == SegmentState::Verified)
            .count();
        assert_eq!(verified_cnt, 1);
        let vol01_sha = sha256_hex(&std::fs::read(orig.work_dir.join("vol01.bin")).unwrap());
        (orig.work_dir, vol01_sha, verified_cnt)
    };

    // Helper to inject a pre-existing duplicate `orphan_recovery` row sharing `orig_work_dir`
    let insert_dup_orphan_row = |dup_id: &str, bytes_downloaded: u64, retry_count: u32| {
        let store = StateStore::open(cfg.admin_dir.join("nzbrush_state.db")).unwrap();
        let dup = JobRecord {
            nzo_id: dup_id.to_string(),
            name: "CONTROL.Resonant-RUNE".into(),
            source: JobSource {
                kind: "orphan_recovery".into(),
                origin: orig_work_dir.to_string_lossy().into_owned(),
                original_filename: Some("CONTROL.Resonant-RUNE.nzb".into()),
            },
            category: "*".into(),
            priority: nzbrush_core::config::Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: String::new(),
            password: None,
            status: JobStatus::Paused,
            paused: true,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: parsed_doc.document.content_hash.clone(),
            failure_url: None,
            work_dir: orig_work_dir.clone(),
            final_dir: None,
            queue_order: 99,
            created_at: 1_700_000_100,
            completed_at: None,
            bytes_total: parsed_doc.document.total_declared_bytes(),
            bytes_downloaded,
            post_date: parsed_doc.document.oldest_post_date(),
            retry_count,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        store.insert_job(&dup, &parsed_doc.document).unwrap();
    };

    // Scenario 2a: Requesting `delete_job_detailed(&dup_id, true)` on a duplicate sharing `orig_work_dir`
    // MUST delete only the DB record and REFUSE to delete the shared directory files!
    let dup_del_id = "NZBrush_nzo_dup_delete_guard_0001";
    insert_dup_orphan_row(dup_del_id, 0, 0);
    {
        let eng = NzbEngine::new(cfg.clone()).unwrap();
        let del_rep = eng.delete_job_detailed(dup_del_id, true).unwrap();
        assert!(del_rep.record_removed, "duplicate DB row should be removed");
        assert!(
            !del_rep.files_deleted,
            "shared working directory MUST NOT be deleted when original Failed job references it"
        );
        assert!(
            del_rep.file_error.is_some(),
            "refused shared deletion should report explicit file_error"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(orig_work_dir.join("vol01.bin")).unwrap()),
            orig_vol01_sha,
            "shared directory file bytes must remain untouched"
        );
        let segs0 = eng.get_file_segments(&orig_id, 0).unwrap();
        assert_eq!(
            segs0
                .iter()
                .filter(|s| s.state == SegmentState::Verified)
                .count(),
            orig_verified_count
        );
    }

    // Scenario 2b: Duplicate with independent progress (`bytes_downloaded > 0`) MUST be preserved
    // by `queue_repair()` for operator inspection, while zero-progress duplicate IS pruned cleanly.
    let dup_zero_id = "NZBrush_nzo_dup_zero_progress_0002";
    let dup_prog_id = "NZBrush_nzo_dup_with_progress_0003";
    insert_dup_orphan_row(dup_zero_id, 0, 0);
    insert_dup_orphan_row(dup_prog_id, 4096, 0);
    {
        let eng = NzbEngine::new(cfg.clone()).unwrap();
        let rep = eng.queue_repair().unwrap();
        assert_eq!(
            rep.pruned_duplicate_orphans,
            vec![dup_zero_id.to_string()],
            "queue_repair must prune only the zero-progress duplicate orphan_recovery row"
        );
        assert!(rep.recovered_orphans.is_empty());
        assert!(eng.get_job(dup_zero_id).unwrap().is_none());
        assert!(
            eng.get_job(dup_prog_id).unwrap().is_some(),
            "orphan_recovery duplicate with independent progress must be preserved"
        );
        // Clean up the progressed test duplicate safely (record only, files remain protected)
        let del_prog = eng.delete_job_detailed(dup_prog_id, true).unwrap();
        assert!(del_prog.record_removed && !del_prog.files_deleted);
        assert!(orig_work_dir.join("vol01.bin").exists());
    }

    // Scenario 2c + Scenario 3: Add a second independent job with the SAME display name in a
    // distinct working directory, restore the missing article, and verify BOTH the retried
    // original job (reusing its verified segment!) and the same-name sibling complete cleanly!
    nntp_state.insert_articles(all_articles);
    {
        let eng = NzbEngine::new(cfg.clone()).unwrap();
        let sibling = eng
            .add_nzb_bytes(
                "CONTROL.Resonant-RUNE.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("CONTROL.Resonant-RUNE".into()),
                    category: Some("games".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let sibling_id = sibling.nzo_ids[0].clone();
        assert_ne!(sibling_id, orig_id);
        let sib_rec = eng.get_job(&sibling_id).unwrap().unwrap();
        assert_ne!(sib_rec.work_dir, orig_work_dir);

        // Retry the original failed job; it continues as a new attempt in its own directory.
        let retry_id = eng
            .retry_job(&orig_id, None, None)
            .unwrap()
            .started()
            .unwrap()
            .to_owned();
        assert_ne!(retry_id, orig_id);
        assert!(eng.get_job(&orig_id).unwrap().is_none());
        eng.run_until_idle().await.unwrap();

        let done_orig = eng.get_job(&retry_id).unwrap().unwrap();
        assert_eq!(done_orig.work_dir, orig_work_dir);
        assert_eq!(done_orig.status, JobStatus::Completed);
        assert_eq!(done_orig.category, "games");
        let done_sib = eng.get_job(&sibling_id).unwrap().unwrap();
        assert_eq!(done_sib.status, JobStatus::Completed);
    }

    nntp.shutdown();
}
