use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_direct_unpack_preserves_progress_across_pause_resume_and_cleans_on_shutdown() {
    use nzbrush_core::archive::create_rar4_volumes_real;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src_vols");
    std::fs::create_dir_all(&src_dir).unwrap();

    let movie_data: Vec<u8> = (0..180 * 1024usize)
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let vol_names = vec![
        "rel.part1.rar".to_string(),
        "rel.part2.rar".to_string(),
        "rel.part3.rar".to_string(),
    ];
    let vol_paths = create_rar4_volumes_real(
        &[("movie.bin", movie_data.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();

    // Build yEnc articles (1 segment per volume) and an NZB referencing all 3 volumes.
    let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
    let mut nzb = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n");
    for (idx, (vname, vpath)) in vol_names.iter().zip(&vol_paths).enumerate() {
        let vbytes = std::fs::read(vpath).unwrap();
        let mid = format!("du-vol-{idx}@test.local");
        let encoded = encode_yenc(
            &vbytes,
            vname,
            128,
            Some((
                1,
                1,
                1,
                vbytes.len() as u64,
                vbytes.len() as u64,
                Some(crc32fast::hash(&vbytes)),
            )),
        );
        bodies.insert(format!("<{mid}>"), encoded);
        nzb.push_str(&format!(
            "  <file poster=\"t@t\" date=\"1700000000\" subject=\"&quot;{vname}&quot; yEnc (1/1)\">\n\
             \x20   <groups><group>alt.binaries.test</group></groups>\n\
             \x20   <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
             \x20 </file>\n",
            vbytes.len()
        ));
    }
    nzb.push_str("</nzb>\n");

    // Gate release of volume 2 so we deterministically pause AFTER volume 1 is unpacked by DU.
    let gate_open = Arc::new(AtomicBool::new(false));
    let vol1_served = Arc::new(AtomicUsize::new(0));
    let bodies = Arc::new(bodies);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::clone(&bodies);
    let srv_gate = Arc::clone(&gate_open);
    let srv_v1 = Arc::clone(&vol1_served);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let bmap = Arc::clone(&srv_bodies);
            let gate = Arc::clone(&srv_gate);
            let v1 = Arc::clone(&srv_v1);
            tokio::spawn(async move {
                let (r, mut w) = sock.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"200 sim ready\r\n").await;
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let cmd = line.trim();
                    if cmd.eq_ignore_ascii_case("QUIT") {
                        let _ = w.write_all(b"205 bye\r\n").await;
                        break;
                    }
                    if let Some(mid) = cmd
                        .strip_prefix("BODY ")
                        .or_else(|| cmd.strip_prefix("body "))
                    {
                        let mid = mid.trim();
                        if mid == "<du-vol-1@test.local>" {
                            while !gate.load(Ordering::Acquire) {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                        if let Some(raw) = bmap.get(mid) {
                            let mut resp = format!("222 0 {mid}\r\n").into_bytes();
                            resp.extend_from_slice(&dot_stuff_body(raw));
                            let _ = w.write_all(&resp).await;
                            let _ = w.flush().await;
                            if mid == "<du-vol-0@test.local>" {
                                v1.fetch_add(1, Ordering::Release);
                            }
                        } else {
                            let _ = w.write_all(b"430 missing\r\n").await;
                            let _ = w.flush().await;
                        }
                    }
                }
            });
        }
    });

    let data_dir = tmp.path().join("data");
    let mut cfg = Config::with_base_dir(&data_dir);
    cfg.direct_unpack = true;
    cfg.direct_write = true;
    cfg.servers = vec![ServerConfig {
        name: "du_sim".into(),
        display_name: "du_sim".into(),
        host: "127.0.0.1".into(),
        port,
        connections: 1,
        priority: 0,
        enabled: true,
        timeout_secs: 10,
        ..Default::default()
    }];
    cfg.articles_per_request = 1;

    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes("du_pause.nzb", nzb.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let job_rec = eng.store.get_job(&nzo_id).unwrap().unwrap();
    let unpack_dir = job_rec.work_dir.join(format!("_UNPACK_{nzo_id}"));
    let staged_movie = unpack_dir.join("movie.bin");

    let loops = eng.spawn_background_loops();

    // Wait until Direct Unpack has extracted volume 1 into `_UNPACK_<nzo_id>/movie.bin`.
    let wait_du = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du {
        if staged_movie.is_file()
            && std::fs::metadata(&staged_movie)
                .map(|m| m.len())
                .unwrap_or(0)
                > 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        staged_movie.is_file(),
        "DirectUnpacker must create staged movie.bin after volume 1"
    );

    // Pause the job while volume 2 is gated; then release the gate so the single in-flight
    // volume 2 completes immediately while volume 3 is not fetched, settling into Paused.
    assert!(eng.pause_job(&nzo_id).unwrap());
    gate_open.store(true, Ordering::Release);
    let wait_pause = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_pause {
        if let Ok(Some(j)) = eng.store.get_job(&nzo_id) {
            if j.status == JobStatus::Paused && !eng.active_download_ids.lock().contains(&nzo_id) {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Verify `_UNPACK_` progress is RETAINED while paused AND cached in engine!
    assert!(
        eng.paused_direct_unpack_cache.lock().contains_key(&nzo_id),
        "paused DirectUnpacker state must be retained across pause"
    );
    assert!(
        staged_movie.is_file(),
        "_UNPACK_/movie.bin must remain on disk while paused"
    );
    #[cfg(unix)]
    let paused_ino = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&staged_movie).unwrap().ino()
    };
    let paused_len = std::fs::metadata(&staged_movie).unwrap().len();
    assert!(paused_len > 0 && paused_len < movie_data.len() as u64);

    // Resume job in the SAME process -> must continue from volume 3 without
    // recreating `_UNPACK_/movie.bin`, and deliver ONLY complete `du_pause.bin`.
    assert!(eng.resume_job(&nzo_id).unwrap());

    let wait_done = Instant::now() + Duration::from_secs(15);
    let mut completed_storage: Option<PathBuf> = None;
    while Instant::now() < wait_done {
        let hist = eng.store.list_history(false, false, None, None).unwrap();
        if let Some(h) = hist.iter().find(|h| h.nzo_id == nzo_id) {
            assert_eq!(h.status, "Completed");
            completed_storage = Some(PathBuf::from(&h.storage));
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let storage = completed_storage.expect("resumed DU job must complete");
    let (delivered_dir, delivered_file) = if storage.is_file() {
        (storage.parent().unwrap().to_path_buf(), storage.clone())
    } else {
        (storage.clone(), storage.join("du_pause.bin"))
    };
    assert_eq!(
        delivered_file.file_name().and_then(|s| s.to_str()),
        Some("du_pause.bin")
    );
    assert_eq!(std::fs::read(&delivered_file).unwrap(), movie_data);
    assert!(
        !delivered_dir.join("movie(1).bin").exists() && !delivered_dir.join("movie_1.bin").exists(),
        "resumed DU must not leave duplicate/colliding outputs"
    );
    // Hardlink publishing preserves the original staged inode when the file wasn't rewritten!
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let final_ino = std::fs::metadata(&delivered_file).unwrap().ino();
        assert_eq!(
            final_ino, paused_ino,
            "resumed DirectUnpacker must continue writing the same file inode without rewriting prior volumes"
        );
    }

    // Second check: pausing and then gracefully shutting down MUST clean up `_UNPACK_`!
    gate_open.store(false, Ordering::Release);
    let add2 = eng
        .add_nzb_bytes(
            "du_pause_shut.nzb",
            nzb.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo2 = add2.nzo_ids[0].clone();
    let job2 = eng.store.get_job(&nzo2).unwrap().unwrap();
    let unpack_dir2 = job2.work_dir.join(format!("_UNPACK_{nzo2}"));
    let staged2 = unpack_dir2.join("movie.bin");

    let wait_du2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_du2 {
        if staged2.is_file() && std::fs::metadata(&staged2).map(|m| m.len()).unwrap_or(0) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(staged2.is_file());
    assert!(eng.pause_job(&nzo2).unwrap());
    gate_open.store(true, Ordering::Release);
    let wait_pause2 = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_pause2 {
        if eng.paused_direct_unpack_cache.lock().contains_key(&nzo2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(unpack_dir2.exists());

    // Graceful shutdown must clear paused DirectUnpacker and remove `_UNPACK_` cleanly!
    eng.request_shutdown();
    eng.wait_for_active_flush(Duration::from_secs(5)).await;
    assert!(
        !unpack_dir2.exists(),
        "graceful shutdown must clean up paused DirectUnpacker _UNPACK_ staging dir"
    );
    loops.abort_all();
    srv.abort();
}

#[tokio::test]
async fn sevenz_multivolume_pp2_pp3_and_error_classification() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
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
    let payload_a = gen_bytes(0xCAFE_0001, 16_384);
    let payload_b = gen_bytes(0xCAFE_0002, 8_192);

    let vols = create_7z_volumes(
        &[("movie.bin", &payload_a), ("subs.srt", &payload_b)],
        &src_dir,
        "film",
        4096,
        Some("Correct7zSecret#99"),
        true,
    )
    .unwrap();
    assert!(vols.len() >= 4, "need >= 4 volumes, got {}", vols.len());

    let build_nzb_and_bodies = |subset: &[PathBuf], tag: &str| {
        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();
        for (idx, vp) in subset.iter().enumerate() {
            let raw = std::fs::read(vp).unwrap();
            let fname = vp.file_name().unwrap().to_str().unwrap();
            let mid = format!("{tag}_v{idx}@7z.test");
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
                "  <file poster=\"t@7z.test\" date=\"1700000000\" subject=\"{tag} - &quot;{fname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{files_xml}</nzb>"
        );
        (xml, bodies)
    };

    let (nzb_pp3, mut all_bodies) = build_nzb_and_bodies(&vols, "pp3");
    let (nzb_pp2, b2) = build_nzb_and_bodies(&vols, "pp2");
    let (nzb_trunc, b3) = build_nzb_and_bodies(&vols[..vols.len() - 1], "trunc");
    all_bodies.extend(b2);
    all_bodies.extend(b3);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_bodies = Arc::new(all_bodies);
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

    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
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

    // 1. PP=3 (Delete): publishes extracted files only; NO `.7z.001..N` volumes published.
    let id_pp3 = eng
        .add_nzb_bytes(
            "film_pp3.nzb",
            nzb_pp3.as_bytes(),
            AddJobOptions {
                name: Some("Film_PP3".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng.run_until_idle().await.unwrap();
    let j_pp3 = eng.get_job(&id_pp3).unwrap().unwrap();
    assert_eq!(j_pp3.status, JobStatus::Completed);
    let dir_pp3 = j_pp3.final_dir.unwrap();
    assert_eq!(std::fs::read(dir_pp3.join("movie.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir_pp3.join("subs.srt")).unwrap(), payload_b);
    for vp in &vols {
        let name = vp.file_name().unwrap();
        assert!(
            !dir_pp3.join(name).exists(),
            "PP=3 must not publish source 7z volume {}",
            name.to_string_lossy()
        );
    }

    // 2. PP=2 (Unpack): publishes extracted files AND keeps all `.7z.001..N` volumes.
    let id_pp2 = eng
        .add_nzb_bytes(
            "film_pp2.nzb",
            nzb_pp2.as_bytes(),
            AddJobOptions {
                name: Some("Film_PP2".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Unpack),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng.run_until_idle().await.unwrap();
    let j_pp2 = eng.get_job(&id_pp2).unwrap().unwrap();
    assert_eq!(j_pp2.status, JobStatus::Completed);
    let dir_pp2 = j_pp2.final_dir.unwrap();
    assert_eq!(std::fs::read(dir_pp2.join("movie.bin")).unwrap(), payload_a);
    assert_eq!(std::fs::read(dir_pp2.join("subs.srt")).unwrap(), payload_b);
    for vp in &vols {
        let name = vp.file_name().unwrap();
        assert!(
            dir_pp2.join(name).is_file(),
            "PP=2 must preserve source 7z volume {}",
            name.to_string_lossy()
        );
    }

    // 3. Truncated tail (missing last volume) WITH password and pause_on_pwrar=Pause:
    //    must FAIL as truncated/corrupt, NEVER pause waiting for a password!
    let id_trunc = eng
        .add_nzb_bytes(
            "film_trunc.nzb",
            nzb_trunc.as_bytes(),
            AddJobOptions {
                name: Some("Film_Trunc".into()),
                password: Some("Correct7zSecret#99".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng.run_until_idle().await.unwrap();
    let j_trunc = eng.get_job(&id_trunc).unwrap().unwrap();
    assert_eq!(
        j_trunc.status,
        JobStatus::Failed,
        "truncated 7z tail must fail, not pause as WrongPassword (fail_message={:?})",
        j_trunc.fail_message
    );
    assert!(
        j_trunc.fail_message.contains("truncated") || j_trunc.fail_message.contains("incomplete"),
        "expected truncation reason, got {:?}",
        j_trunc.fail_message
    );

    srv.abort();
}

#[tokio::test]
async fn par2_rename_unpack_pause_restart_resumes_in_place_without_nntp() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::{EncryptedArchivePolicy, PostProcessLevel};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    enum ResumeMode {
        WithCheckpoint,
        RetryInPlaceWithCheckpoint,
        LegacyWithoutCheckpoint,
        MissingLocalVolumeFallback,
        LegacyMissingLocalVolumeFallback,
    }

    async fn run_case(mode: ResumeMode) {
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
        let payload_a = gen_bytes(0xDEAD_0001, 16_384);
        let payload_b = gen_bytes(0xDEAD_0002, 8_192);

        let real_pw = "RealArchivePass#2026";
        let wrong_pw = "WrongArchivePass#0000";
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

        let par2_paths = create_par2_set(&vols, &src_dir, "release", 2048, &[(0, 2)]).unwrap();

        let mut bodies: HashMap<String, Vec<u8>> = HashMap::new();
        let mut files_xml = String::new();

        // Include PAR2 index (and recovery volume) with canonical `.par2` names.
        for (idx, p) in par2_paths.iter().enumerate() {
            let raw = std::fs::read(p).unwrap();
            let pname = p.file_name().unwrap().to_str().unwrap();
            let mid = format!("par2_{idx}@resume7z.test");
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
                "  <file poster=\"t@resume7z.test\" date=\"1700000000\" subject=\"rel - &quot;{pname}&quot; yEnc (1/1)\">\n\
                 <groups><group>alt.binaries.test</group></groups>\n\
                 <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
                 </file>\n",
                raw.len()
            ));
        }

        // Publish the 4 `.7z.001..004` volumes under OBFUSCATED names in the NZB so PAR2
        // must rename them on disk during post-processing while SQLite `job_files` still holds
        // the old obfuscated filenames!
        for (idx, vp) in vols.iter().enumerate() {
            let raw = std::fs::read(vp).unwrap();
            let obf_name = format!("obf_{:04}.dat", idx + 1);
            let mid = format!("data_{idx}@resume7z.test");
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
                "  <file poster=\"t@resume7z.test\" date=\"1700000000\" subject=\"rel - &quot;{obf_name}&quot; yEnc (1/1)\">\n\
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

        // Phase 1: Download obfuscated volumes -> PAR2 renames to `release.7z.001..N` ->
        // unpack hits wrong password and pauses!
        let (nzo_id, work_dir) = {
            let eng1 = NzbEngine::new(make_cfg()).unwrap();
            let add = eng1
                .add_nzb_bytes(
                    "obf_release.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some("ObfRelease".into()),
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
            assert!(
                !paused.fail_message.contains(wrong_pw),
                "fail_message must never leak password values: {:?}",
                paused.fail_message
            );
            assert!(
                paused.fail_message.contains("manual"),
                "fail_message should record password source: {:?}",
                paused.fail_message
            );
            // Verify PAR2 renamed obfuscated files to canonical `.7z.001..N` on disk, synced
            // `job_files` to the canonical names, and persisted a post-processing checkpoint.
            assert!(paused.work_dir.join("release.7z.001").is_file());
            assert!(!paused.work_dir.join("obf_0001.dat").exists());
            assert!(
                eng1.store
                    .get_postproc_checkpoint(&nzo_id)
                    .unwrap()
                    .is_some(),
                "new jobs must persist a post-processing checkpoint before unpack"
            );
            let synced_names: Vec<String> = eng1
                .store
                .get_job_files(&nzo_id)
                .unwrap()
                .into_iter()
                .map(|f| f.filename)
                .collect();
            assert!(
                synced_names.iter().any(|n| n == "release.7z.001"),
                "PAR2 rename should sync job_files to canonical names: {synced_names:?}"
            );

            match mode {
                ResumeMode::WithCheckpoint | ResumeMode::RetryInPlaceWithCheckpoint => {}
                ResumeMode::LegacyWithoutCheckpoint => {
                    // Simulate a job paused BEFORE this upgrade (no postproc checkpoint row,
                    // and `job_files` still holding the original obfuscated filenames).
                    eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
                    for idx in 0..vols.len() {
                        let canon = format!("release.7z.{:03}", idx + 1);
                        let obf = format!("obf_{:04}.dat", idx + 1);
                        eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
                    }
                    assert!(eng1
                        .store
                        .get_postproc_checkpoint(&nzo_id)
                        .unwrap()
                        .is_none());
                }
                ResumeMode::MissingLocalVolumeFallback => {
                    // Delete one local `.7z` volume while `job_files` has canonical names:
                    // fallback should re-fetch ONLY that 1 missing volume.
                    std::fs::remove_file(paused.work_dir.join("release.7z.002")).unwrap();
                }
                ResumeMode::LegacyMissingLocalVolumeFallback => {
                    // Simulate a pre-upgrade paused job whose DB still has obfuscated names AND
                    // one local canonical volume was deleted before resume.
                    eng1.store.clear_postproc_checkpoint(&nzo_id).unwrap();
                    for idx in 0..vols.len() {
                        let canon = format!("release.7z.{:03}", idx + 1);
                        let obf = format!("obf_{:04}.dat", idx + 1);
                        eng1.store.rename_job_file(&nzo_id, &canon, &obf).unwrap();
                    }
                    std::fs::remove_file(paused.work_dir.join("release.7z.002")).unwrap();
                }
            }
            (nzo_id, paused.work_dir)
        };

        let fetches_before_restart = body_requests.load(Ordering::SeqCst);
        assert!(fetches_before_restart > 0);

        // Phase 2: Fresh engine instance (service restart) -> supply correct password & resume!
        let eng2 = NzbEngine::new(make_cfg()).unwrap();
        let _ = eng2.queue_repair();
        match mode {
            ResumeMode::RetryInPlaceWithCheckpoint => {
                match eng2
                    .retry_job_async(&nzo_id, None, Some(real_pw.into()))
                    .await
                    .unwrap()
                {
                    RetryOutcome::Started(retry_id) => {
                        assert_eq!(
                            retry_id, nzo_id,
                            "in-place retry of paused job must keep the same nzo_id"
                        );
                    }
                    other => panic!("expected RetryOutcome::Started, got {other:?}"),
                }
            }
            ResumeMode::WithCheckpoint | ResumeMode::LegacyMissingLocalVolumeFallback => {
                eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
                    .unwrap();
                assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
            }
            _ => {
                eng2.change_job_options(&nzo_id, None, None, None, Some(real_pw.into()))
                    .unwrap();
                assert!(eng2.resume_job(&nzo_id).unwrap());
            }
        }

        let after_resume = eng2.get_job(&nzo_id).unwrap().unwrap();
        match mode {
            ResumeMode::WithCheckpoint
            | ResumeMode::RetryInPlaceWithCheckpoint
            | ResumeMode::LegacyWithoutCheckpoint => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Verifying,
                    "intact postproc job must resume directly to Verifying"
                );
            }
            ResumeMode::MissingLocalVolumeFallback
            | ResumeMode::LegacyMissingLocalVolumeFallback => {
                assert_eq!(
                    after_resume.status,
                    JobStatus::Queued,
                    "missing local volume must fall back to Queued download recovery"
                );
            }
        }

        eng2.run_until_idle().await.unwrap();

        let done = eng2.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.nzo_id, nzo_id, "job ID must stay unchanged on resume");
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "unexpected job status {:?}, fail_message={:?}, stage_log={:?}",
            done.status,
            done.fail_message,
            done.stage_log
        );
        assert!(done.published);
        assert!(
            eng2.store
                .get_postproc_checkpoint(&nzo_id)
                .unwrap()
                .is_none(),
            "postproc checkpoint must be cleared once job completes"
        );

        let fetches_after_resume = body_requests.load(Ordering::SeqCst);
        match mode {
            ResumeMode::WithCheckpoint
            | ResumeMode::RetryInPlaceWithCheckpoint
            | ResumeMode::LegacyWithoutCheckpoint => {
                assert_eq!(
                    fetches_after_resume, fetches_before_restart,
                    "in-place postproc resume must issue ZERO NNTP data requests"
                );
            }
            ResumeMode::MissingLocalVolumeFallback
            | ResumeMode::LegacyMissingLocalVolumeFallback => {
                assert_eq!(
                    fetches_after_resume,
                    fetches_before_restart + 1,
                    "synced/reconciled job_files must re-fetch ONLY the 1 missing local volume"
                );
            }
        }

        // Published exactly once, with exact payloads and no leftover `.7z.001..N` volumes.
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("video.mkv")).unwrap(),
            payload_a
        );
        assert_eq!(
            std::fs::read(final_dir.join("audio.flac")).unwrap(),
            payload_b
        );
        for vp in &vols {
            let name = vp.file_name().unwrap();
            assert!(!final_dir.join(name).exists());
        }
        let complete_entries: Vec<PathBuf> = std::fs::read_dir(data_dir.join("complete"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        assert_eq!(
            complete_entries.len(),
            1,
            "release must be published exactly once, found {complete_entries:?}"
        );
        let history = eng2.list_history(false, false, None, None).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].nzo_id, nzo_id);
        assert!(!work_dir.exists() || std::fs::read_dir(&work_dir).unwrap().next().is_none());

        srv.abort();
    }

    run_case(ResumeMode::WithCheckpoint).await;
    run_case(ResumeMode::RetryInPlaceWithCheckpoint).await;
    run_case(ResumeMode::LegacyWithoutCheckpoint).await;
    run_case(ResumeMode::MissingLocalVolumeFallback).await;
    run_case(ResumeMode::LegacyMissingLocalVolumeFallback).await;
}

#[tokio::test]
async fn sevenz_recursive_nested_multivolume_unpack() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::config::PostProcessLevel;
    use nzbrush_core::yenc::encode_yenc;
    use nzbrush_nntp::protocol::dot_stuff_body;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_src");
    let mut seed: u64 = 0xCAFE_1234_5678_9ABC;
    let inner_payload: Vec<u8> = (0..18_000)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    let pw = "Nested7zPass#2026";
    let inner_vols = create_7z_volumes(
        &[("nested_movie.mkv", &inner_payload)],
        &inner_dir,
        "inner",
        4096,
        Some(pw),
        true,
    )
    .unwrap();
    assert!(inner_vols.len() >= 4);

    let inner_entries_owned: Vec<(String, Vec<u8>)> = inner_vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let inner_entries: Vec<(&str, &[u8])> = inner_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // Pack the nested `.7z.001..N` volumes inside an outer single-volume `.7z` archive.
    let outer_dir = tmp.path().join("outer_src");
    let outer_vols =
        create_7z_volumes(&inner_entries, &outer_dir, "outer", 0, None, false).unwrap();
    let outer_raw = std::fs::read(&outer_vols[0]).unwrap();
    let mid = "outer_0@nested7z.test";
    let yenc = encode_yenc(
        &outer_raw,
        "outer.7z",
        128,
        Some((
            1,
            1,
            1,
            outer_raw.len() as u64,
            outer_raw.len() as u64,
            Some(crc32fast::hash(&outer_raw)),
        )),
    );
    let mut bodies = HashMap::new();
    bodies.insert(format!("<{mid}>"), yenc);

    let nzb_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n\
           <file poster=\"t@nested7z.test\" date=\"1700000000\" subject=\"nested - &quot;outer.7z&quot; yEnc (1/1)\">\n\
             <groups><group>alt.binaries.test</group></groups>\n\
             <segments><segment bytes=\"{}\" number=\"1\">{mid}</segment></segments>\n\
           </file>\n\
         </nzb>",
        outer_raw.len()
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
    cfg.recursive_unpack = true;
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
            "nested_7z.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("Nested7z".into()),
                password: Some(pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    eng.run_until_idle().await.unwrap();

    let done = eng.get_job(&add.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}",
        done.fail_message
    );
    let final_dir = done.final_dir.unwrap();
    assert_eq!(
        std::fs::read(final_dir.join("nested_movie.mkv")).unwrap(),
        inner_payload
    );
    assert!(!final_dir.join("outer.7z").exists());
    for (name, _) in &inner_entries_owned {
        assert!(
            !final_dir.join(name).exists(),
            "nested 7z source volume {name} must be deleted after recursive unpack"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn test_password_fallback_to_nzb_meta_when_filename_password_is_wrong() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let payload = test_deterministic_payload(0x7001_0001, 10_240);
    let real_pw = "RealMetaPass#7";
    let (_, nzb_xml, port, srv) = spawn_7z_password_fixture(
        &tmp.path().join("src"),
        "metafb",
        &[("movie.mkv", &payload)],
        4096,
        Some(real_pw),
        true,
        Some(real_pw),
    )
    .await;

    let cfg = make_7z_test_config(
        &tmp.path().join("data"),
        port,
        EncryptedArchivePolicy::Pause,
    );
    let eng = NzbEngine::new(cfg).unwrap();
    let add = eng
        .add_nzb_bytes(
            "Release{{WrongFilenamePass}}.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    let initial = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        initial.password.as_deref(),
        Some("WrongFilenamePass"),
        "higher-precedence filename password should populate job.password initially"
    );

    eng.run_until_idle().await.unwrap();

    let done = eng.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        done.status,
        JobStatus::Completed,
        "fail_message={:?}, stage_log={:?}",
        done.fail_message,
        done.stage_log
    );
    assert!(done.published);
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_indexer_header_password_persists_across_restart_and_falls_back() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let payload = test_deterministic_payload(0x7002_0002, 10_240);
    let header_pw = "HeaderSurvivesRestart#9";
    let (_, nzb_xml, port, srv) = spawn_7z_password_fixture(
        &tmp.path().join("src"),
        "hdrpw",
        &[("movie.mkv", &payload)],
        4096,
        Some(header_pw),
        true,
        None,
    )
    .await;

    let data_dir = tmp.path().join("data");
    let nzo_id = {
        let eng1 = NzbEngine::new(make_7z_test_config(
            &data_dir,
            port,
            EncryptedArchivePolicy::Pause,
        ))
        .unwrap();
        let add = eng1
            .add_nzb_bytes(
                "Release{{WrongFilenamePass}}.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    indexer_header_pw: Some(header_pw.into()),
                    priority: Some(Priority::Paused),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();
        let initial = eng1.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(initial.status, JobStatus::Paused);
        assert_eq!(initial.password.as_deref(), Some("WrongFilenamePass"));
        assert_eq!(
            eng1.store
                .get_job_indexer_password(&nzo_id)
                .unwrap()
                .as_deref(),
            Some(header_pw)
        );
        nzo_id
    };

    // Brand-new engine instance backed by the same StateStore (empty in-memory HashMap).
    let eng2 = NzbEngine::new(make_7z_test_config(
        &data_dir,
        port,
        EncryptedArchivePolicy::Pause,
    ))
    .unwrap();
    let _ = eng2.queue_repair();
    assert!(
        eng2.indexer_passwords.lock().is_empty(),
        "restarted engine must start with an empty in-memory indexer_passwords map"
    );
    eng2.change_job_priority(&nzo_id, Priority::Normal).unwrap();
    assert!(eng2.resume_job_async(&nzo_id).await.unwrap());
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
    let final_dir = done.final_dir.unwrap();
    assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);

    srv.abort();
}

#[tokio::test]
async fn test_whitespace_padded_password_extracts_end_to_end() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let tmp = tempfile::tempdir().unwrap();
    let padded_pw = " pad secret ";

    // 1. Whitespace-padded password delivered via NZB `<meta type="password">`.
    let payload_meta = test_deterministic_payload(0x7003_0001, 10_240);
    let (_, nzb_meta, port_meta, srv_meta) = spawn_7z_password_fixture(
        &tmp.path().join("src_meta"),
        "padmeta",
        &[("movie.mkv", &payload_meta)],
        4096,
        Some(padded_pw),
        true,
        Some(padded_pw),
    )
    .await;
    let eng_meta = NzbEngine::new(make_7z_test_config(
        &tmp.path().join("data_meta"),
        port_meta,
        EncryptedArchivePolicy::Pause,
    ))
    .unwrap();
    let nzo_meta = eng_meta
        .add_nzb_bytes(
            "PaddedMeta.nzb",
            nzb_meta.as_bytes(),
            AddJobOptions {
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng_meta.run_until_idle().await.unwrap();
    let done_meta = eng_meta.get_job(&nzo_meta).unwrap().unwrap();
    assert_eq!(
        done_meta.status,
        JobStatus::Completed,
        "meta padded pw failed: fail_message={:?}, stage_log={:?}",
        done_meta.fail_message,
        done_meta.stage_log
    );
    assert!(done_meta.published);
    assert_eq!(
        std::fs::read(done_meta.final_dir.unwrap().join("movie.mkv")).unwrap(),
        payload_meta
    );
    srv_meta.abort();

    // 2. Whitespace-padded password delivered via manual `AddJobOptions.password`.
    let payload_manual = test_deterministic_payload(0x7003_0002, 10_240);
    let (_, nzb_manual, port_manual, srv_manual) = spawn_7z_password_fixture(
        &tmp.path().join("src_manual"),
        "padmanual",
        &[("movie.mkv", &payload_manual)],
        4096,
        Some(padded_pw),
        true,
        None,
    )
    .await;
    let eng_manual = NzbEngine::new(make_7z_test_config(
        &tmp.path().join("data_manual"),
        port_manual,
        EncryptedArchivePolicy::Pause,
    ))
    .unwrap();
    let nzo_manual = eng_manual
        .add_nzb_bytes(
            "PaddedManual.nzb",
            nzb_manual.as_bytes(),
            AddJobOptions {
                password: Some(padded_pw.into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    eng_manual.run_until_idle().await.unwrap();
    let done_manual = eng_manual.get_job(&nzo_manual).unwrap().unwrap();
    assert_eq!(
        done_manual.status,
        JobStatus::Completed,
        "manual padded pw failed: fail_message={:?}, stage_log={:?}",
        done_manual.fail_message,
        done_manual.stage_log
    );
    assert!(done_manual.published);
    assert_eq!(
        std::fs::read(done_manual.final_dir.unwrap().join("movie.mkv")).unwrap(),
        payload_manual
    );
    srv_manual.abort();
}

#[tokio::test]
async fn test_7z_wrong_password_delete_mode_does_not_publish_or_delete_archives() {
    use nzbrush_core::config::EncryptedArchivePolicy;

    let real_pw = "DeleteSafeReal#42";
    let wrong_pw = "DeleteSafeWrong#00";

    for encrypt_header in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let payload = test_deterministic_payload(
            if encrypt_header {
                0x7004_0002
            } else {
                0x7004_0001
            },
            10_240,
        );
        let stem = if encrypt_header {
            "delsafe_enc_hdr"
        } else {
            "delsafe_plain_hdr"
        };
        let (vols, nzb_xml, port, srv) = spawn_7z_password_fixture(
            &tmp.path().join("src"),
            stem,
            &[("movie.mkv", &payload)],
            4096,
            Some(real_pw),
            encrypt_header,
            None,
        )
        .await;
        let orig_vols: Vec<(std::ffi::OsString, Vec<u8>)> = vols
            .iter()
            .map(|p| {
                (
                    p.file_name().unwrap().to_os_string(),
                    std::fs::read(p).unwrap(),
                )
            })
            .collect();

        // 1. Delete mode + Ignore policy + keep_broken_archives=true with wrong password:
        //    must FAIL without publishing anything or deleting source `.7z.*` archives.
        let data_ignore = tmp.path().join("data_ignore");
        let mut cfg_ignore =
            make_7z_test_config(&data_ignore, port, EncryptedArchivePolicy::Ignore);
        cfg_ignore.keep_broken_archives = true;
        let complete_ignore = cfg_ignore.complete_dir.clone();
        let eng_ignore = NzbEngine::new(cfg_ignore).unwrap();
        let id_ignore = eng_ignore
            .add_nzb_bytes(
                &format!("{stem}_ignore.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        eng_ignore.run_until_idle().await.unwrap();
        let failed = eng_ignore.get_job(&id_ignore).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "encrypt_header={encrypt_header}: wrong password must fail under Ignore policy"
        );
        assert!(!failed.published);
        assert!(failed.final_dir.is_none());
        assert!(
            std::fs::read_dir(&complete_ignore)
                .unwrap()
                .next()
                .is_none(),
            "complete_dir must stay empty on wrong-password failure"
        );
        assert!(
            !failed
                .work_dir
                .join(format!("_UNPACK_{id_ignore}"))
                .exists(),
            "_UNPACK_ staging dir must be removed on wrong-password failure"
        );
        for (name, bytes) in &orig_vols {
            let work_vol = failed.work_dir.join(name);
            assert!(
                work_vol.is_file(),
                "Delete mode must not delete source volume {} on wrong password",
                name.to_string_lossy()
            );
            assert_eq!(std::fs::read(&work_vol).unwrap(), *bytes);
        }

        // 2. Delete mode + Pause policy with wrong password:
        //    must PAUSE with all source volumes intact, then recover cleanly once given real_pw.
        let data_pause = tmp.path().join("data_pause");
        let cfg_pause = make_7z_test_config(&data_pause, port, EncryptedArchivePolicy::Pause);
        let complete_pause = cfg_pause.complete_dir.clone();
        let eng_pause = NzbEngine::new(cfg_pause).unwrap();
        let id_pause = eng_pause
            .add_nzb_bytes(
                &format!("{stem}_pause.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    password: Some(wrong_pw.into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();
        eng_pause.run_until_idle().await.unwrap();
        let paused = eng_pause.get_job(&id_pause).unwrap().unwrap();
        assert_eq!(
            paused.status,
            JobStatus::Paused,
            "encrypt_header={encrypt_header}: wrong password must pause under Pause policy"
        );
        assert!(!paused.published);
        assert!(paused.final_dir.is_none());
        assert!(
            std::fs::read_dir(&complete_pause).unwrap().next().is_none(),
            "complete_dir must stay empty while paused on wrong password"
        );
        for (name, bytes) in &orig_vols {
            let work_vol = paused.work_dir.join(name);
            assert!(
                work_vol.is_file(),
                "Delete mode must keep source volume {} intact while paused",
                name.to_string_lossy()
            );
            assert_eq!(std::fs::read(&work_vol).unwrap(), *bytes);
        }

        eng_pause
            .change_job_options(&id_pause, None, None, None, Some(real_pw.into()))
            .unwrap();
        assert!(eng_pause.resume_job_async(&id_pause).await.unwrap());
        eng_pause.run_until_idle().await.unwrap();
        let done = eng_pause.get_job(&id_pause).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "encrypt_header={encrypt_header}: resume with real_pw failed: fail_message={:?}",
            done.fail_message
        );
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), payload);
        for (name, _) in &orig_vols {
            assert!(
                !final_dir.join(name).exists(),
                "Delete mode must omit source volume {} after successful unpack",
                name.to_string_lossy()
            );
        }

        srv.abort();
    }
}
