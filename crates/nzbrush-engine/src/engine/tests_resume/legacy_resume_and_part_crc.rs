use super::*;

#[tokio::test]
async fn legacy_resume_does_not_skip_missing_unprotected_nzb_file() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    };
    let payload_a = gen_bytes(0xBEEF_0001, 16_384);
    let payload_b = gen_bytes(0xBEEF_0002, 8_192);

    let real_pw = "RealExtrasPass#2026";
    let wrong_pw = "WrongExtrasPass#0000";
    let vols = create_7z_volumes(
        &[("video.mkv", &payload_a), ("audio.flac", &payload_b)],
        &src_dir,
        "release",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    assert!(vols.len() >= 4);

    // Primary PAR2 set covering the multi-volume 7z archive.
    let par2_paths = create_par2_set(&vols, &src_dir, "release", 2048, &[(0, 2)]).unwrap();
    let base_par2 = par2_paths
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("release.par2"))
        .expect("base release.par2 must exist")
        .clone();
    let base_par2_len = std::fs::metadata(&base_par2).unwrap().len() as usize;

    // Second PAR2 set protecting `release.par2` itself so total PAR2-covered files on disk
    // (`vols.len() + 1`) equals `data_job_files.len()` (`vols.len() + 1` including `extras.txt`),
    // ensuring a pure count heuristic would falsely mask the missing unprotected `extras.txt`.
    let meta_par2_paths = create_par2_set(
        std::slice::from_ref(&base_par2),
        &src_dir,
        "meta",
        1024,
        &[],
    )
    .unwrap();

    // Unprotected companion NZB file padded to the exact same byte length as `release.par2`
    // (different content/CRC32) so length-only matching would also fail without CRC32 verification.
    let mut extras_bytes = b"Release notes and metadata for legacy resume test\n".to_vec();
    extras_bytes.resize(base_par2_len.max(extras_bytes.len()), b'X');
    assert_eq!(extras_bytes.len(), base_par2_len);

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();

    for (idx, p) in par2_paths.iter().chain(meta_par2_paths.iter()).enumerate() {
        let raw = std::fs::read(p).unwrap();
        let pname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("par2_{idx}@extras7z.test");
        let yenc = encode_yenc(
            &raw,
            pname,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@extras7z.test\" date=\"1700000000\" subject=\"rel - &quot;{pname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }

    // Publish the 7z volumes under obfuscated names so PAR2 renames them on disk.
    for (idx, vp) in vols.iter().enumerate() {
        let raw = std::fs::read(vp).unwrap();
        let obf_name = format!("obf_{:04}.dat", idx + 1);
        let mid = format!("data_{idx}@extras7z.test");
        let yenc = encode_yenc(
            &raw,
            &obf_name,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@extras7z.test\" date=\"1700000000\" subject=\"rel - &quot;{obf_name}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }

    // Unprotected companion file `extras.txt` (not covered by any PAR2 set).
    let extras_mid = "extras_0@extras7z.test";
    let extras_yenc = encode_yenc(
        &extras_bytes,
        "extras.txt",
        128,
        Some((
            1,
            1,
            1,
            extras_bytes.len() as u64,
            extras_bytes.len() as u64,
            Some(crc32fast::hash(&extras_bytes)),
        )),
    );
    bodies.insert(format!("<{extras_mid}>"), extras_yenc);
    files_xml.push_str(&format!(
        "  <file poster=\"t@extras7z.test\" date=\"1700000000\" subject=\"rel - &quot;extras.txt&quot; yEnc (1/1)\">\n\
         <groups><group>alt.binaries.test</group></groups>\n\
         <segments><segment bytes=\"{}\" number=\"1\">{extras_mid}</segment></segments>\n\
         </file>\n",
        extras_bytes.len()
    ));

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );

    let body_requests = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        let body_requests = Arc::clone(&body_requests);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                let body_requests = Arc::clone(&body_requests);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            body_requests.fetch_add(1, Ordering::SeqCst);
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                            if let Some(raw) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                            } else {
                                let _ = w.write_all(b"430 no such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"500 unknown\r\n").await;
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let make_cfg = || {
        let mut cfg = Config::with_base_dir(&data_dir);
        cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        cfg.default_pp = PostProcessLevel::Delete;
        cfg.servers = vec![ServerConfig {
            name: "sim".into(),
            display_name: "sim".into(),
            host: "127.0.0.1".into(),
            port,
            connections: 2,
            priority: 0,
            enabled: true,
            timeout_secs: 10,
            ..Default::default()
        }];
        cfg
    };

    // Phase 1: Download everything -> PAR2 renames obfuscated 7z volumes -> pause on wrong password.
    let nzo_id = {
        let eng1 = NzbEngine::new(make_cfg()).unwrap();
        let add = eng1
            .add_nzb_bytes(
                "obf_with_extras.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ObfWithExtras".into()),
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        eng1.run_until_idle().await.unwrap();

        let paused = eng1.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(paused.status, JobStatus::Paused);
        assert!(paused.work_dir.join("release.7z.001").is_file());
        assert!(paused.work_dir.join("extras.txt").is_file());

        // Simulate legacy pre-checkpoint state: clear checkpoint, revert DB names to obfuscated
        // names, AND delete the unprotected `extras.txt` from `work_dir`.
        eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
        for idx in 0..vols.len() {
            let canon = format!("release.7z.{:03}", idx + 1);
            let obf = format!("obf_{:04}.dat", idx + 1);
            eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
        }
        std::fs::remove_file(paused.work_dir.join("extras.txt")).unwrap();
        nzo_id
    };

    let fetches_before = body_requests.load(Ordering::SeqCst);
    assert!(fetches_before > 0);

    // Phase 2: Fresh engine -> supply correct password and resume via `resume_job_async`.
    let eng2 = NzbEngine::new(make_cfg()).unwrap();
    let _ = eng2.queue_repair();
    eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
        .unwrap();
    assert!(eng2.resume_job_async(&nzo_id).await.unwrap());

    let after_resume = eng2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        after_resume.status,
        JobStatus::Queued,
        "missing unprotected extras.txt must NOT jump directly to Verifying"
    );

    eng2.run_until_idle().await.unwrap();

    let done = eng2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.published);

    let fetches_after = body_requests.load(Ordering::SeqCst);
    assert_eq!(
        fetches_after,
        fetches_before + 1,
        "must re-fetch ONLY the 1 missing unprotected file (extras.txt), not the intact PAR2-renamed 7z volumes"
    );

    let final_dir = done.final_dir.unwrap();
    assert_eq!(
        std::fs::read(final_dir.join("video.mkv")).unwrap(),
        payload_a
    );
    assert_eq!(
        std::fs::read(final_dir.join("audio.flac")).unwrap(),
        payload_b
    );
    assert_eq!(
        std::fs::read(final_dir.join("extras.txt")).unwrap(),
        extras_bytes
    );

    srv.abort();
}

#[test]
fn postproc_checkpoint_validates_known_stages() {
    use nzbrush_core::par2::compute_file_prefix_16k_md5;
    use nzbrush_core::state::{PostProcCheckpoint, PostProcCheckpointFile};

    let tmp = tempfile::tempdir().unwrap();
    let fpath = tmp.path().join("sample.7z.001");
    std::fs::write(&fpath, b"checkpoint payload bytes").unwrap();
    let (file_len, prefix_16k_md5) = compute_file_prefix_16k_md5(&fpath).unwrap();
    let make_cp = |stage: &str| PostProcCheckpoint {
        stage: stage.into(),
        verified_ok: true,
        files: vec![PostProcCheckpointFile {
            relative_path: "sample.7z.001".into(),
            file_len,
            prefix_16k_md5,
        }],
    };

    assert!(checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("unpack")
    ));
    assert!(checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("cleanup")
    ));
    assert!(checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("unwanted_ext")
    ));
    assert!(!checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("unknown_stage")
    ));
    assert!(!checkpoint::verify_postproc_checkpoint(
        tmp.path(),
        &make_cp("")
    ));
}

#[tokio::test]
async fn concurrent_retry_while_resume_completes_does_not_requeue_or_delete_history() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let mut seed: u64 = 0x1122_3344_5566_7788;
    let payload: Vec<u8> = (0..12_288)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    let real_pw = "ConcurrentRacePass#1";
    let wrong_pw = "ConcurrentRaceWrong#0";
    let vols = create_7z_volumes(
        &[("movie.mkv", &payload)],
        &src_dir,
        "race",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    let par2_paths = create_par2_set(&vols, &src_dir, "race", 2048, &[]).unwrap();

    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut files_xml = String::new();
    for (idx, p) in par2_paths.iter().chain(vols.iter()).enumerate() {
        let raw = std::fs::read(p).unwrap();
        let fname = p.file_name().unwrap().to_str().unwrap();
        let mid = format!("race_{idx}@concurrent.test");
        let yenc = encode_yenc(
            &raw,
            fname,
            128,
            Some((
                1,
                1,
                1,
                raw.len() as u64,
                raw.len() as u64,
                Some(crc32fast::hash(&raw)),
            )),
        );
        bodies.insert(format!("<{mid}>"), yenc);
        files_xml.push_str(&format!(
            "  <file poster=\"t@concurrent.test\" date=\"1700000000\" subject=\"race - &quot;{fname}&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             </file>\n",
            raw.len()
        ));
    }
    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(bodies);
    let srv = tokio::spawn({
        let srv_bodies = Arc::clone(&srv_bodies);
        async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let srv_bodies = Arc::clone(&srv_bodies);
                tokio::spawn(async move {
                    let (r, mut w) = socket.into_split();
                    let mut br = BufReader::new(r);
                    let _ = w.write_all(b"200 ready\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = br.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        let upper = trimmed.to_ascii_uppercase();
                        if upper == "QUIT" {
                            let _ = w.write_all(b"205 bye\r\n").await;
                            break;
                        } else if upper.starts_with("GROUP ") {
                            let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                        } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                            let mid = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                            if let Some(raw) = srv_bodies.get(&mid) {
                                let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                resp.extend_from_slice(&dot_stuff_body(raw));
                                let _ = w.write_all(&resp).await;
                            } else {
                                let _ = w.write_all(b"430 no such article\r\n").await;
                            }
                            let _ = w.flush().await;
                        } else {
                            let _ = w.write_all(b"500 unknown\r\n").await;
                        }
                    }
                });
            }
        }
    });

    let data_dir = tmp.path().join("data");
    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
    cfg.default_pp = PostProcessLevel::Delete;
    cfg.servers = vec![ServerConfig {
        name: "sim".into(),
        display_name: "sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 2,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];

    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes(
            "race.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("RaceRelease".into()),
                password: Some(wrong_pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    eng.run_until_idle().await.unwrap();
    assert_eq!(
        eng.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Paused
    );

    // Pause concurrent `retry_job_async` right after its async disk verification completes,
    // then race `resume_job_async` + full publish to `Completed` before releasing Retry!
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *eng.retry_pre_apply_hook.lock() = Some(Arc::clone(&barrier));
    let retry_task = tokio::spawn({
        let eng = Arc::clone(&eng);
        let nzo_id = nzo_id.clone();
        async move {
            eng.retry_job_async(&nzo_id, None, Some(real_pw.into()))
                .await
        }
    });

    // Wait briefly until Retry has passed disk verification and consumed the test hook.
    for _ in 0..100 {
        if eng.retry_pre_apply_hook.lock().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        eng.retry_pre_apply_hook.lock().is_none(),
        "retry task must reach pre-apply barrier"
    );

    // Concurrently supply the valid password, resume, and run to Completed + published!
    eng.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
        .unwrap();
    assert!(eng.resume_job_async(&nzo_id).await.unwrap());
    eng.run_until_idle().await.unwrap();

    let completed = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(completed.status, JobStatus::Completed);
    assert!(completed.published);
    let final_dir = completed.final_dir.clone().unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
    assert_eq!(eng.list_history(false, false, None, None).unwrap().len(), 1);

    // Release Retry so `apply_retry_in_place` runs against the now-Completed job.
    barrier.wait().await;
    let retry_outcome = retry_task.await.unwrap().unwrap();
    assert!(
        matches!(retry_outcome, RetryOutcome::Refused(_)),
        "concurrent Retry after completion must be Refused, got {retry_outcome:?}"
    );

    // Job MUST remain Completed + published and its History entry MUST remain intact!
    let after = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(after.status, JobStatus::Completed);
    assert!(after.published);
    let history = eng.list_history(false, false, None, None).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].nzo_id, nzo_id);
    assert_eq!(history[0].status, "Completed");
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    // Direct store-level retry helpers must also refuse Completed/published jobs atomically.
    assert!(eng
        .store
        .reset_missing_segments_for_retry(&nzo_id, None)
        .is_err());
    let parsed = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    assert!(eng.store.merge_retry_nzb(&nzo_id, &parsed).is_err());
    assert_eq!(
        eng.get_job(&nzo_id).unwrap().unwrap().status,
        JobStatus::Completed
    );
    assert!(eng.get_job(&nzo_id).unwrap().unwrap().published);
    assert_eq!(eng.list_history(false, false, None, None).unwrap().len(), 1);

    srv.abort();
}

#[tokio::test]
async fn legacy_resume_re_fetches_missing_par2_index_and_allows_same_set_substitute() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    enum MissingPar2Case {
        MissingIndexWithCorruptFile,
        SubstitutedBySameSetRecoveryVolume,
    }

    async fn run_case(case: MissingPar2Case) {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let gen_bytes = |seed: u64, len: usize| -> Vec<u8> {
            let mut s = seed;
            (0..len)
                .map(|_| {
                    s = s
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (s >> 33) as u8
                })
                .collect()
        };

        let archive_payload = gen_bytes(0xAAAA_0001, 10_000);
        let file_b_orig = gen_bytes(0xBBBB_0002, 24_576); // > 16 KiB so we can corrupt past 16 KiB too
        let real_pw = "TwoPar2Pass#2026";
        let wrong_pw = "TwoPar2Wrong#0000";

        let vols_a = create_7z_volumes(
            &[("video.mkv", &archive_payload)],
            &src_dir,
            "set_a",
            4096,
            Some(real_pw),
            true,
        )
        .unwrap();
        let file_b_path = src_dir.join("companion_b.bin");
        std::fs::write(&file_b_path, &file_b_orig).unwrap();

        // Two independent PAR2 sets: Set A protects the 7z volumes, Set B protects companion_b.bin.
        let par2_a = create_par2_set(&vols_a, &src_dir, "set_a", 2048, &[]).unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&file_b_path),
            &src_dir,
            "set_b",
            2048,
            &[(0, 4)],
        )
        .unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();
        let mut all_paths: Vec<PathBuf> = Vec::new();
        all_paths.extend(par2_a.iter().cloned());
        all_paths.extend(par2_b.iter().cloned());
        all_paths.extend(vols_a.iter().cloned());
        all_paths.push(file_b_path.clone());

        for (idx, p) in all_paths.iter().enumerate() {
            let raw = std::fs::read(p).unwrap();
            let fname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("twopar_{idx}@par2miss.test");
            let yenc = encode_yenc(
                &raw,
                fname,
                128,
                Some((
                    1,
                    1,
                    1,
                    raw.len() as u64,
                    raw.len() as u64,
                    Some(crc32fast::hash(&raw)),
                )),
            );
            bodies.insert(format!("<{mid}>"), yenc);
            files_xml.push_str(&format!(
                "  <file poster=\"t@par2miss.test\" date=\"1700000000\" subject=\"twopar - &quot;{fname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }
        let nzb_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );

        let body_requests = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let srv = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            let body_requests = Arc::clone(&body_requests);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    let body_requests = Arc::clone(&body_requests);
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                break;
                            } else if upper.starts_with("GROUP ") {
                                let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                body_requests.fetch_add(1, Ordering::SeqCst);
                                let mid =
                                    trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                if let Some(raw) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                } else {
                                    let _ = w.write_all(b"430 no such article\r\n").await;
                                }
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"500 unknown\r\n").await;
                            }
                        }
                    });
                }
            }
        });

        let data_dir = tmp.path().join("data");
        let make_cfg = || {
            let mut cfg = Config::with_base_dir(&data_dir);
            cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
            cfg.default_pp = PostProcessLevel::Delete;
            cfg.servers = vec![ServerConfig {
                name: "sim".into(),
                display_name: "sim".into(),
                host: "127.0.0.1".into(),
                port,
                connections: 2,
                priority: 0,
                enabled: true,
                timeout_secs: 10,
                ..Default::default()
            }];
            cfg
        };

        let nzo_id = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes(
                    "two_par2.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some("TwoPar2Release".into()),
                        password: Some(wrong_pw.into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo_id = add.nzo_ids[0].clone();
            eng1.run_until_idle().await.unwrap();
            let paused = eng1.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(paused.status, JobStatus::Paused);

            // Simulate legacy paused job without checkpoint.
            eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();

            // Delete Set B's base index `set_b.par2` and corrupt `companion_b.bin` in-place
            // preserving exact length!
            std::fs::remove_file(paused.work_dir.join("set_b.par2")).unwrap();
            let mut corrupt_b = file_b_orig.clone();
            match case {
                MissingPar2Case::MissingIndexWithCorruptFile => {
                    // Corrupt first bytes (and keep exact length) with NO Set B metadata on disk.
                    for b in &mut corrupt_b[..64] {
                        *b ^= 0xFF;
                    }
                    std::fs::write(paused.work_dir.join("companion_b.bin"), &corrupt_b).unwrap();
                }
                MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                    // Place Set B's same-set recovery volume on disk as a metadata substitute,
                    // and corrupt companion_b.bin past 16 KiB (same length + same hash_16k!).
                    let rec_src = par2_b
                        .iter()
                        .find(|p| p.file_name().unwrap().to_str().unwrap().contains(".vol"))
                        .unwrap();
                    let rec_name = rec_src.file_name().unwrap();
                    std::fs::copy(rec_src, paused.work_dir.join(rec_name)).unwrap();
                    for b in &mut corrupt_b[18_000..18_064] {
                        *b ^= 0xAA;
                    }
                    std::fs::write(paused.work_dir.join("companion_b.bin"), &corrupt_b).unwrap();
                }
            }
            nzo_id
        };

        let fetches_before = body_requests.load(Ordering::SeqCst);
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let _ = eng2.queue_repair();
        eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
            .unwrap();
        assert!(eng2.resume_job_async(&nzo_id).await.unwrap());

        let after_resume = eng2.get_job(&nzo_id).unwrap().unwrap();
        match case {
            MissingPar2Case::MissingIndexWithCorruptFile => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Queued,
                    "missing required PAR2 index with no same-set metadata substitute must fall back to Queued"
                );
            }
            MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Verifying,
                    "same-set PAR2 volume with complete metadata should substitute for missing base index"
                );
            }
        }

        eng2.run_until_idle().await.unwrap();
        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("video.mkv")).unwrap(),
            archive_payload
        );
        // Crucially, in BOTH cases Set B caught and repaired the corrupted companion_b.bin!
        assert_eq!(
            std::fs::read(final_dir.join("companion_b.bin")).unwrap(),
            file_b_orig,
            "corrupted companion_b.bin must NEVER be published unverified/unrepaired"
        );

        let fetches_after = body_requests.load(Ordering::SeqCst);
        match case {
            MissingPar2Case::MissingIndexWithCorruptFile => {
                assert!(
                    fetches_after > fetches_before,
                    "missing set_b.par2 must trigger re-download before verify/repair"
                );
            }
            MissingPar2Case::SubstitutedBySameSetRecoveryVolume => {
                assert_eq!(
                    fetches_after, fetches_before,
                    "same-set recovery volume on disk should verify and repair with zero extra NNTP fetches"
                );
            }
        }

        srv.abort();
    }

    run_case(MissingPar2Case::MissingIndexWithCorruptFile).await;
    run_case(MissingPar2Case::SubstitutedBySameSetRecoveryVolume).await;
}

#[tokio::test]
async fn test_restart_and_config_change_preserve_unverified_part_crc_enforcement() {
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    const SEG_LEN: usize = 4096;
    const NUM_SEGS: usize = 6;

    #[derive(Clone, Copy, Debug)]
    enum ResumePath {
        NoRestart,
        GracefulRestart,
        CrashReconcile,
        ConfigChangeDirectWrite,
        ConfigChangeCacheLimit,
    }

    // Encode a single yEnc multi-part segment with valid `pcrc32=` and caller-supplied `crc32=`.
    let make_custom_file_crc_yenc = |chunk: &[u8],
                                     total_len: usize,
                                     fname: &str,
                                     sidx: usize,
                                     num_segs: usize,
                                     file_crc: Option<u32>|
     -> Vec<u8> {
        let start = sidx * SEG_LEN;
        let end = start + chunk.len();
        encode_yenc(
            chunk,
            fname,
            128,
            Some((
                (sidx + 1) as u32,
                num_segs as u32,
                (start + 1) as u64,
                end as u64,
                total_len as u64,
                file_crc,
            )),
        )
    };

    // Strip the `pcrc32=...` token from the final `=yend ` trailer line while preserving the
    // encoded body bytes and any remaining `=yend` fields (such as `size=`, `part=`, `crc32=`).
    let strip_yend_pcrc32 = |yenc: &[u8]| -> Vec<u8> {
        let needle = b"=yend ";
        let pos = yenc
            .windows(needle.len())
            .rposition(|w| w == needle)
            .expect("encoded yEnc article must contain =yend trailer");
        let trailer = std::str::from_utf8(&yenc[pos..]).expect("=yend trailer must be ASCII");
        let has_crlf = trailer.ends_with("\r\n");
        let trimmed = trailer.trim_end_matches(['\r', '\n']);
        let mut removed = false;
        let kept: Vec<&str> = trimmed
            .split(' ')
            .filter(|tok| {
                if tok.starts_with("pcrc32=") {
                    removed = true;
                    false
                } else {
                    true
                }
            })
            .collect();
        assert!(
            removed,
            "expected pcrc32= token in =yend trailer: {trailer:?}"
        );
        let mut out = yenc[..pos].to_vec();
        out.extend_from_slice(kept.join(" ").as_bytes());
        out.extend_from_slice(if has_crlf { b"\r\n" } else { b"\n" });
        out
    };

    // Spawn a mock NNTP server that optionally pauses on `initial_hold_mid` using race-free
    // `watch` channels until the caller releases it.
    async fn spawn_gated_mock_nntp(
        bodies: HashMap<String, Vec<u8>>,
        initial_hold_mid: Option<String>,
    ) -> (
        u16,
        tokio::sync::watch::Receiver<bool>,
        tokio::sync::watch::Sender<bool>,
        Arc<Mutex<Option<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_bodies = Arc::new(bodies);
        let hold_mid = Arc::new(Mutex::new(initial_hold_mid));
        let (arrived_tx, arrived_rx) = tokio::sync::watch::channel(false);
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);

        let handle = tokio::spawn({
            let srv_bodies = Arc::clone(&srv_bodies);
            let hold_mid = Arc::clone(&hold_mid);
            async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let srv_bodies = Arc::clone(&srv_bodies);
                    let hold_mid = Arc::clone(&hold_mid);
                    let arrived_tx = arrived_tx.clone();
                    let release_rx = release_rx.clone();
                    tokio::spawn(async move {
                        let (r, mut w) = socket.into_split();
                        let mut br = BufReader::new(r);
                        let _ = w.write_all(b"200 ready\r\n").await;
                        let _ = w.flush().await;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            let Ok(n) = br.read_line(&mut line).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            let upper = trimmed.to_ascii_uppercase();
                            if upper == "QUIT" {
                                let _ = w.write_all(b"205 bye\r\n").await;
                                let _ = w.flush().await;
                                break;
                            } else if upper.starts_with("GROUP ") {
                                let _ = w.write_all(b"211 1 1 1 alt.binaries.test\r\n").await;
                                let _ = w.flush().await;
                            } else if upper.starts_with("BODY ") || upper.starts_with("ARTICLE ") {
                                let mid =
                                    trimmed.split_whitespace().nth(1).unwrap_or("").to_string();
                                let should_hold = hold_mid.lock().as_deref() == Some(mid.as_str());
                                if should_hold {
                                    let _ = arrived_tx.send(true);
                                    let mut rx = release_rx.clone();
                                    let _ = rx.wait_for(|&open| open).await;
                                }
                                if let Some(raw) = srv_bodies.get(&mid) {
                                    let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                                    resp.extend_from_slice(&dot_stuff_body(raw));
                                    let _ = w.write_all(&resp).await;
                                } else {
                                    let _ = w.write_all(b"430 no such article\r\n").await;
                                }
                                let _ = w.flush().await;
                            } else {
                                let _ = w.write_all(b"500 unknown\r\n").await;
                                let _ = w.flush().await;
                            }
                        }
                    });
                }
            }
        });

        (port, arrived_rx, release_tx, hold_mid, handle)
    }

    async fn run_case(
        tag: &str,
        nzb_xml: &str,
        bodies: HashMap<String, Vec<u8>>,
        gate_mid: &str,
        path: ResumePath,
        expect_complete: bool,
        expected_bytes: &[u8],
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let initial_hold = match path {
            ResumePath::NoRestart => None,
            _ => Some(gate_mid.to_string()),
        };
        let (port, mut arrived_rx, release_tx, hold_mid, srv) =
            spawn_gated_mock_nntp(bodies, initial_hold).await;

        let make_cfg = || {
            let mut cfg = make_obf_par2_test_config(&data_dir, port, true);
            cfg.direct_write = true;
            cfg.direct_unpack = false;
            cfg
        };
        let complete_dir = make_cfg().complete_dir;

        let done = match path {
            ResumePath::NoRestart => {
                let eng = NzbEngine::new(make_cfg()).unwrap();
                let nzo_id = eng
                    .add_nzb_bytes(
                        &format!("{tag}.nzb"),
                        nzb_xml.as_bytes(),
                        AddJobOptions {
                            name: Some(format!("Case_{tag}")),
                            pp: Some(PostProcessLevel::Delete),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone();
                eng.run_until_idle().await.unwrap();
                let done = eng.get_job(&nzo_id).unwrap().unwrap();
                eng.request_shutdown();
                done
            }
            ResumePath::GracefulRestart | ResumePath::CrashReconcile => {
                let is_graceful = matches!(path, ResumePath::GracefulRestart);
                let nzo_id = {
                    let eng1 = NzbEngine::new(make_cfg()).unwrap();
                    let nzo_id = eng1
                        .add_nzb_bytes(
                            &format!("{tag}.nzb"),
                            nzb_xml.as_bytes(),
                            AddJobOptions {
                                name: Some(format!("Case_{tag}")),
                                pp: Some(PostProcessLevel::Delete),
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap()
                        .nzo_ids[0]
                        .clone();
                    let dl_task = tokio::spawn({
                        let eng1 = Arc::clone(&eng1);
                        async move {
                            let _ = eng1.process_next_job().await;
                        }
                    });

                    tokio::time::timeout(Duration::from_secs(5), arrived_rx.wait_for(|&hit| hit))
                        .await
                        .unwrap_or_else(|_| panic!("{tag}: engine 1 must reach gated seg 3"))
                        .unwrap();

                    eng1.request_shutdown();
                    *hold_mid.lock() = None;
                    let _ = release_tx.send(true);
                    dl_task.await.unwrap();

                    let mid_job = eng1.get_job(&nzo_id).unwrap().unwrap();
                    assert!(
                        !matches!(mid_job.status, JobStatus::Completed | JobStatus::Failed),
                        "{tag}: job must remain incomplete after mid-download shutdown, got {:?}",
                        mid_job.status
                    );
                    let verified_before = eng1
                        .store
                        .get_verified_segments_for_file(&nzo_id, 0)
                        .unwrap();
                    assert!(
                        verified_before.len() >= 3 && verified_before.len() < NUM_SEGS,
                        "{tag}: expected 3..{NUM_SEGS} persisted segments before restart, got {}",
                        verified_before.len()
                    );
                    assert!(
                        verified_before.iter().any(|s| s.seg_number == 1),
                        "{tag}: seg 0 (part 1) must be persisted before shutdown"
                    );
                    assert!(
                        !verified_before
                            .iter()
                            .any(|s| s.seg_number == NUM_SEGS as u32),
                        "{tag}: final seg (part {NUM_SEGS}) must not finish before restart"
                    );

                    // Verify `clean_restart_files` persisted a partial checkpoint row for `x.bin`.
                    let (clean_files, par2_snap) =
                        eng1.store.take_clean_restart_state(&nzo_id).unwrap();
                    assert!(
                        clean_files.values().any(|r| {
                            r.filename == "x.bin"
                                && !r.completed
                                && r.verified_segment_count >= 3
                                && r.verified_segment_count < NUM_SEGS
                        }),
                        "{tag}: expected persisted clean_restart_files checkpoint row for x.bin, got {clean_files:?}"
                    );
                    if is_graceful {
                        // Restore the exact checkpoint records for the fresh restarted engine.
                        let recs: Vec<_> = clean_files.into_values().collect();
                        eng1.store
                            .save_clean_restart_state(&nzo_id, &recs, par2_snap.as_deref())
                            .unwrap();
                    } else {
                        // Simulate SIGKILL: leave `clean_restart_files` cleared so the fresh
                        // engine must recover via `disk_reconcile`.
                        eng1.store.clear_clean_restart_state(&nzo_id).unwrap();
                    }
                    nzo_id
                };

                let eng2 = NzbEngine::new(make_cfg()).unwrap();
                let processed = eng2.run_until_idle().await.unwrap();
                assert!(
                    processed > 0,
                    "{tag}: restarted engine must process the queued job"
                );
                let done = eng2.get_job(&nzo_id).unwrap().unwrap();
                let reads = eng2
                    .limiter
                    .metrics
                    .total_bytes_read
                    .load(Ordering::Relaxed);
                if is_graceful {
                    assert_eq!(
                        reads, 0,
                        "{tag}: graceful restart must use clean_restart_checkpoint with 0 disk reads"
                    );
                } else {
                    assert!(
                        reads >= (3 * SEG_LEN) as u64,
                        "{tag}: crash recovery must take disk_reconcile path reading persisted segments; got {reads}"
                    );
                }
                eng2.request_shutdown();
                done
            }
            ResumePath::ConfigChangeDirectWrite | ResumePath::ConfigChangeCacheLimit => {
                let eng = NzbEngine::new(make_cfg()).unwrap();
                let nzo_id = eng
                    .add_nzb_bytes(
                        &format!("{tag}.nzb"),
                        nzb_xml.as_bytes(),
                        AddJobOptions {
                            name: Some(format!("Case_{tag}")),
                            pp: Some(PostProcessLevel::Delete),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap()
                    .nzo_ids[0]
                    .clone();
                let dl_task = tokio::spawn({
                    let eng = Arc::clone(&eng);
                    async move {
                        let _ = eng.process_next_job().await;
                    }
                });

                tokio::time::timeout(Duration::from_secs(5), arrived_rx.wait_for(|&hit| hit))
                    .await
                    .unwrap_or_else(|_| panic!("{tag}: engine must reach gated seg 3"))
                    .unwrap();

                assert!(
                    eng.pause_job(&nzo_id).unwrap(),
                    "{tag}: pause_job must succeed while download is active"
                );
                *hold_mid.lock() = None;
                let _ = release_tx.send(true);
                dl_task.await.unwrap();

                let paused_job = eng.get_job(&nzo_id).unwrap().unwrap();
                assert_eq!(
                    paused_job.status,
                    JobStatus::Paused,
                    "{tag}: job must settle into Paused before config change"
                );
                let verified_before = eng
                    .store
                    .get_verified_segments_for_file(&nzo_id, 0)
                    .unwrap();
                assert!(
                    verified_before.len() >= 3 && verified_before.len() < NUM_SEGS,
                    "{tag}: expected 3..{NUM_SEGS} persisted segments before resume, got {}",
                    verified_before.len()
                );
                assert!(
                    verified_before.iter().any(|s| s.seg_number == 1),
                    "{tag}: seg 0 (part 1) must be persisted before pause"
                );
                assert!(
                    !verified_before
                        .iter()
                        .any(|s| s.seg_number == NUM_SEGS as u32),
                    "{tag}: final seg (part {NUM_SEGS}) must not finish before resume"
                );

                // Mutate `direct_write` or `article_cache_limit_bytes` so in-process resume
                // takes the `clean_memory_cache` assembler-rebuild fallback instead of reusing
                // the cached `FileAssembler` instance directly.
                match path {
                    ResumePath::ConfigChangeDirectWrite => {
                        eng.update_config(|c| {
                            c.direct_write = !c.direct_write;
                        });
                    }
                    ResumePath::ConfigChangeCacheLimit => {
                        eng.update_config(|c| {
                            c.article_cache_limit_bytes =
                                c.article_cache_limit_bytes.saturating_add(64 * 1024);
                        });
                    }
                    _ => unreachable!(),
                }

                assert!(
                    eng.resume_job(&nzo_id).unwrap(),
                    "{tag}: resume_job must succeed after config change"
                );
                let processed = eng.run_until_idle().await.unwrap();
                assert!(
                    processed > 0,
                    "{tag}: resumed engine must finish the paused job"
                );
                let done = eng.get_job(&nzo_id).unwrap().unwrap();
                let reads = eng.limiter.metrics.total_bytes_read.load(Ordering::Relaxed);
                assert_eq!(
                    reads, 0,
                    "{tag}: config-change resume must use clean_memory_cache with 0 disk reads"
                );
                eng.request_shutdown();
                done
            }
        };

        if expect_complete {
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{tag} ({path:?}): expected Completed: fail={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(
                done.fail_message.is_empty(),
                "{tag} ({path:?}): unexpected fail_message={:?}",
                done.fail_message
            );
            assert!(done.published, "{tag} ({path:?}): expected published=true");
            let final_dir = done
                .final_dir
                .expect("completed job must have final_dir set");
            assert_eq!(
                std::fs::read(final_dir.join("x.bin")).unwrap(),
                expected_bytes,
                "{tag} ({path:?}): published x.bin must be byte-exact"
            );
        } else {
            assert_eq!(
                done.status,
                JobStatus::Failed,
                "{tag} ({path:?}): corrupt seg 0 without pcrc32= must FAIL (never silently publish): published={}, fail={:?}, stage_log={:?}",
                done.published,
                done.fail_message,
                done.stage_log
            );
            assert!(
                !done.published,
                "{tag} ({path:?}): corrupt job must not be published"
            );
            assert!(
                done.final_dir.is_none(),
                "{tag} ({path:?}): failed job must not set final_dir: {:?}",
                done.final_dir
            );
            assert!(
                !done.fail_message.is_empty(),
                "{tag} ({path:?}): failed job must record a fail_message"
            );
            assert!(
                !complete_dir.exists()
                    || std::fs::read_dir(&complete_dir).unwrap().next().is_none(),
                "{tag} ({path:?}): complete_dir must stay empty on integrity failure"
            );
        }

        srv.abort();
    }

    let x_data = test_deterministic_payload(0x5232_0020, NUM_SEGS * SEG_LEN);
    let x_crc = crc32fast::hash(&x_data);

    // Helper: build the corrupt-seg0 (1 bit flipped + `pcrc32=` stripped) 6-segment fixture.
    // Segs 1..4 have valid `pcrc32=`; seg 5 has valid `pcrc32=` + true whole-file `crc32=`.
    let build_corrupt_seg0_no_pcrc = |tag: &str| {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        let mut corrupt_seg0 = x_data[..SEG_LEN].to_vec();
        corrupt_seg0[17] ^= 0x01;
        let seg0_yenc =
            make_custom_file_crc_yenc(&corrupt_seg0, x_data.len(), "x.bin", 0, NUM_SEGS, None);
        bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
        (nzb_xml, bodies, file_mids[0][3].clone())
    };

    // Subcase 1: No restart (baseline control) -> MUST FAIL, !published, complete_dir empty.
    {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc("r20p3_sub1_baseline");
        run_case(
            "r20p3_sub1_baseline",
            &nzb_xml,
            bodies,
            &gate_mid,
            ResumePath::NoRestart,
            false,
            &x_data,
        )
        .await;
    }

    // Subcase 2: Graceful shutdown + restart (`clean_restart_checkpoint`) -> MUST FAIL.
    {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc("r20p3_sub2_graceful");
        run_case(
            "r20p3_sub2_graceful",
            &nzb_xml,
            bodies,
            &gate_mid,
            ResumePath::GracefulRestart,
            false,
            &x_data,
        )
        .await;
    }

    // Subcase 3: Crash recovery (`disk_reconcile`, `clean_restart_files` cleared) -> MUST FAIL.
    {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc("r20p3_sub3_crash");
        run_case(
            "r20p3_sub3_crash",
            &nzb_xml,
            bodies,
            &gate_mid,
            ResumePath::CrashReconcile,
            false,
            &x_data,
        )
        .await;
    }

    // Subcase 4: In-process config-change resume (`clean_memory_cache` after `direct_write`
    // and `article_cache_limit_bytes` changes) -> MUST FAIL.
    for (tag, path) in [
        ("r20p3_sub4_cfg_dw", ResumePath::ConfigChangeDirectWrite),
        ("r20p3_sub4_cfg_cache", ResumePath::ConfigChangeCacheLimit),
    ] {
        let (nzb_xml, bodies, gate_mid) = build_corrupt_seg0_no_pcrc(tag);
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, false, &x_data).await;
    }

    // Subcase 5: Positive control across graceful & crash restart (and config-change resume):
    // seg 0 missing `pcrc32=` with INTACT bytes, seg 5 with true whole-file `crc32=` -> MUST Complete.
    for (tag, path) in [
        ("r20p3_sub5_intact_graceful", ResumePath::GracefulRestart),
        ("r20p3_sub5_intact_crash", ResumePath::CrashReconcile),
        (
            "r20p3_sub5_intact_cfg_dw",
            ResumePath::ConfigChangeDirectWrite,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        let seg0_yenc =
            make_custom_file_crc_yenc(&x_data[..SEG_LEN], x_data.len(), "x.bin", 0, NUM_SEGS, None);
        bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
        let gate_mid = file_mids[0][3].clone();
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
    }

    // Subcase 6: Positive controls across graceful & crash restart (and config-change resume):
    // (a) `z_pc1`: all 6 segments have valid `pcrc32=` and conflicting per-part `crc32=<part_crc>`.
    for (tag, path) in [
        ("r20p3_sub6_zpc1_graceful", ResumePath::GracefulRestart),
        ("r20p3_sub6_zpc1_crash", ResumePath::CrashReconcile),
        (
            "r20p3_sub6_zpc1_cfg_dw",
            ResumePath::ConfigChangeDirectWrite,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        for (sidx, mid) in file_mids[0].iter().enumerate() {
            let chunk = &x_data[sidx * SEG_LEN..(sidx + 1) * SEG_LEN];
            let part_crc = crc32fast::hash(chunk);
            bodies.insert(
                mid.clone(),
                make_custom_file_crc_yenc(
                    chunk,
                    x_data.len(),
                    "x.bin",
                    sidx,
                    NUM_SEGS,
                    Some(part_crc),
                ),
            );
        }
        let gate_mid = file_mids[0][3].clone();
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
    }

    // (b) `y_bcrc`: all 6 segments have valid `pcrc32=`, final seg 5 has wrong `crc32=`.
    for (tag, path) in [
        ("r20p3_sub6_ybcrc_graceful", ResumePath::GracefulRestart),
        ("r20p3_sub6_ybcrc_crash", ResumePath::CrashReconcile),
        (
            "r20p3_sub6_ybcrc_cfg_dw",
            ResumePath::ConfigChangeDirectWrite,
        ),
    ] {
        let (nzb_xml, mut bodies, file_mids) =
            build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
        assert_eq!(file_mids[0].len(), NUM_SEGS);
        let last_idx = NUM_SEGS - 1;
        let bogus_crc = x_crc ^ 0xA5A5_5A5A;
        bodies.insert(
            file_mids[0][last_idx].clone(),
            make_custom_file_crc_yenc(
                &x_data[last_idx * SEG_LEN..],
                x_data.len(),
                "x.bin",
                last_idx,
                NUM_SEGS,
                Some(bogus_crc),
            ),
        );
        let gate_mid = file_mids[0][3].clone();
        run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
    }

    // (c) `declared_file_crc_conflicted` preservation across restart/config-change:
    // seg 0 is intact with missing `pcrc32=` and `crc32=<part0_crc>`, seg 1 has valid `pcrc32=`
    // and conflicting `crc32=<part1_crc>` (conflict occurs BEFORE shutdown/pause), and segs 2..5
    // have valid `pcrc32=` with `crc32=` omitted. Preserving `declared_file_crc_conflicted`
    // prevents a false mismatch against the stale conflicting `part1_crc` at finalize.
    {
        let part0_crc = crc32fast::hash(&x_data[..SEG_LEN]);
        let part1_crc = crc32fast::hash(&x_data[SEG_LEN..2 * SEG_LEN]);
        assert_ne!(part0_crc, part1_crc);
        assert_ne!(part1_crc, x_crc);

        for (tag, path) in [
            ("r20p3_sub6_conflict_base", ResumePath::NoRestart),
            ("r20p3_sub6_conflict_graceful", ResumePath::GracefulRestart),
            ("r20p3_sub6_conflict_crash", ResumePath::CrashReconcile),
            (
                "r20p3_sub6_conflict_cfg_dw",
                ResumePath::ConfigChangeDirectWrite,
            ),
        ] {
            let (nzb_xml, mut bodies, file_mids) =
                build_multi_seg_nzb_fixture(tag, &[("x.bin", x_data.as_slice(), SEG_LEN)]);
            assert_eq!(file_mids[0].len(), NUM_SEGS);
            let seg0_yenc = make_custom_file_crc_yenc(
                &x_data[..SEG_LEN],
                x_data.len(),
                "x.bin",
                0,
                NUM_SEGS,
                Some(part0_crc),
            );
            bodies.insert(file_mids[0][0].clone(), strip_yend_pcrc32(&seg0_yenc));
            bodies.insert(
                file_mids[0][1].clone(),
                make_custom_file_crc_yenc(
                    &x_data[SEG_LEN..2 * SEG_LEN],
                    x_data.len(),
                    "x.bin",
                    1,
                    NUM_SEGS,
                    Some(part1_crc),
                ),
            );
            // Omit `crc32=` on final seg 5 so any conflict must be preserved from segs 0..1.
            let last_idx = NUM_SEGS - 1;
            bodies.insert(
                file_mids[0][last_idx].clone(),
                make_custom_file_crc_yenc(
                    &x_data[last_idx * SEG_LEN..],
                    x_data.len(),
                    "x.bin",
                    last_idx,
                    NUM_SEGS,
                    None,
                ),
            );
            let gate_mid = file_mids[0][3].clone();
            run_case(tag, &nzb_xml, bodies, &gate_mid, path, true, &x_data).await;
        }
    }
}
