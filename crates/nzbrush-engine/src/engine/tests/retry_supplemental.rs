use super::queue_retry_transport::{
    build_multipart_file_xml_fragment, make_sim_server, spawn_mock_nntp_server_with_log,
};
use super::*;
use nzbrush_core::par2::create_par2_set;

fn read_published_single_file(storage: &str, expected_ext: &str) -> Vec<u8> {
    let storage_path = PathBuf::from(storage);
    let final_path = if storage_path.is_file() {
        assert_eq!(
            storage_path.extension().and_then(|e| e.to_str()),
            Some(expected_ext),
            "unexpected published file at {storage}"
        );
        storage_path
    } else {
        assert!(
            storage_path.is_dir(),
            "expected published file or directory at {storage}"
        );
        let published_entries: Vec<PathBuf> = std::fs::read_dir(&storage_path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(
            published_entries.len(),
            1,
            "expected exactly one published file in {storage}: {published_entries:?}"
        );
        assert_eq!(
            published_entries[0].extension().and_then(|e| e.to_str()),
            Some(expected_ext),
            "unexpected published file in {storage}: {:?}",
            published_entries[0]
        );
        published_entries[0].clone()
    };
    std::fs::read(&final_path).unwrap()
}

fn split_chunks(data: &[u8], parts: usize) -> Vec<&[u8]> {
    let base = data.len() / parts;
    let rem = data.len() % parts;
    let mut out = Vec::with_capacity(parts);
    let mut off = 0usize;
    for i in 0..parts {
        let len = base + usize::from(i < rem);
        out.push(&data[off..off + len]);
        off += len;
    }
    out
}

#[tokio::test]
async fn supplemental_retry_replaces_completed_rar_volume_from_incompatible_release_without_mixing()
{
    // Codex P1-02: two genuine 2-volume RAR5 archives with identical volume filenames
    // (`pack.part01.rar`, `pack.part02.rar`) and identical volume byte sizes (within 10%)
    // but different inner file contents (Release A vs Release B).
    // Original NZB (Release A) downloads `pack.part01.rar` completely and gets 430 on
    // `pack.part02.rar` seg 2 -> Failed. Retrying with supplemental NZB (Release B,
    // different Message-IDs) must replace BOTH volumes, delete stale Release A
    // `pack.part01.rar`, unpack cleanly (no CRC mismatch / truncation), and publish
    // exact Release B extracted bytes.
    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("rel_a");
    let src_b = tmp.path().join("rel_b");

    let payload_a: Vec<u8> = (0..4096).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let payload_b: Vec<u8> = (0..4096).map(|i| ((i * 29 + 71) & 0xFF) as u8).collect();
    assert_ne!(payload_a, payload_b);

    let vol_names = vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()];
    let vols_a = nzbrush_core::archive::create_rar5_volumes(
        &[("movie.mkv", payload_a.as_slice())],
        &src_a,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let vols_b = nzbrush_core::archive::create_rar5_volumes(
        &[("movie.mkv", payload_b.as_slice())],
        &src_b,
        &vol_names,
        false,
        None,
    )
    .unwrap();

    let a_p1 = std::fs::read(&vols_a[0]).unwrap();
    let a_p2 = std::fs::read(&vols_a[1]).unwrap();
    let b_p1 = std::fs::read(&vols_b[0]).unwrap();
    let b_p2 = std::fs::read(&vols_b[1]).unwrap();
    assert_eq!(
        a_p1.len(),
        b_p1.len(),
        "volume 1 sizes must match (within 10%)"
    );
    assert_eq!(
        a_p2.len(),
        b_p2.len(),
        "volume 2 sizes must match (within 10%)"
    );

    let (a_p1_s1, a_p1_s2) = a_p1.split_at(a_p1.len() / 2);
    let (a_p2_s1, a_p2_s2) = a_p2.split_at(a_p2.len() / 2);
    let (b_p1_s1, b_p1_s2) = b_p1.split_at(b_p1.len() / 2);
    let (b_p2_s1, b_p2_s2) = b_p2.split_at(b_p2.len() / 2);

    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();

    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "pack.part01.rar",
            now - 600,
            &[
                ("relA-p1-1@p102.test", a_p1_s1),
                ("relA-p1-2@p102.test", a_p1_s2),
            ],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "pack.part02.rar",
            now - 600,
            &[
                ("relA-p2-1@p102.test", a_p2_s1),
                ("relA-p2-2@p102.test", a_p2_s2),
            ],
            &[1], // seg 2 returns 430 -> Release A fails after pack.part01.rar completes
            &mut articles,
        ),
    );

    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "pack.part01.rar",
            now - 120,
            &[
                ("relB-p1-1@p102.test", b_p1_s1),
                ("relB-p1-2@p102.test", b_p1_s2),
            ],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "pack.part02.rar",
            now - 120,
            &[
                ("relB-p2-1@p102.test", b_p2_s1),
                ("relB-p2-2@p102.test", b_p2_s2),
            ],
            &[],
            &mut articles,
        ),
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "p102_rar_pack.nzb",
            orig_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial failing attempt should finish")
        .unwrap();

    let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(failed.status, "Failed");

    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "supplemental RAR retry must unpack cleanly without mixing releases; fail_message={}",
        hist.fail_message
    );

    let mut retry_fetches = fetched_mids.lock().clone();
    retry_fetches.sort();
    assert_eq!(
        retry_fetches,
        vec![
            "<relB-p1-1@p102.test>".to_string(),
            "<relB-p1-2@p102.test>".to_string(),
            "<relB-p2-1@p102.test>".to_string(),
            "<relB-p2-2@p102.test>".to_string(),
        ],
        "retry must download BOTH Release B volumes instead of reusing stale Release A part01.rar"
    );

    let storage_path = PathBuf::from(&hist.storage);
    let final_path = if storage_path.is_file() {
        assert_eq!(
            storage_path.file_name().and_then(|n| n.to_str()),
            Some("movie.mkv")
        );
        storage_path
    } else {
        assert!(
            storage_path.is_dir(),
            "expected published file or directory"
        );
        let published_names: Vec<String> = std::fs::read_dir(&storage_path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(published_names, vec!["movie.mkv".to_string()]);
        storage_path.join("movie.mkv")
    };
    assert_eq!(
        std::fs::read(&final_path).unwrap(),
        payload_b,
        "extracted payload must match Release B byte-for-byte"
    );
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_replaces_stale_par2_without_reverting_release_b_to_release_a() {
    // Codex P1-01A & P1-01B: two real 2-volume RAR5 sets of identical size (65536-byte inner
    // payload differing by 1 byte: Release A vs Release B), each with real PAR2 index + 5-block
    // recovery volume. Release A downloads part01 + PAR2 completely and fails on part02 (>5
    // missing blocks). Retrying with Release B (both WITH Release B's PAR2 and WITHOUT PAR2)
    // must discard Release A's PAR2 so PAR2 never reverts Release B back to Release A or fails.
    for with_new_par2 in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let src_a = tmp.path().join("rel_a");
        let src_b = tmp.path().join("rel_b");

        let payload_a: Vec<u8> = (0..65_536usize)
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        let mut payload_b = payload_a.clone();
        payload_b[100] ^= 0xFF;
        assert_ne!(payload_a, payload_b);

        let vol_names = vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()];
        let vols_a = nzbrush_core::archive::create_rar5_volumes(
            &[("movie.mkv", payload_a.as_slice())],
            &src_a,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let vols_b = nzbrush_core::archive::create_rar5_volumes(
            &[("movie.mkv", payload_b.as_slice())],
            &src_b,
            &vol_names,
            false,
            None,
        )
        .unwrap();

        let par2_a = create_par2_set(&vols_a, &src_a, "movie", 4096, &[(0, 5)]).unwrap();
        let par2_b = create_par2_set(&vols_b, &src_b, "movie", 4096, &[(0, 5)]).unwrap();

        let a_p1 = std::fs::read(&vols_a[0]).unwrap();
        let a_p2 = std::fs::read(&vols_a[1]).unwrap();
        let b_p1 = std::fs::read(&vols_b[0]).unwrap();
        let b_p2 = std::fs::read(&vols_b[1]).unwrap();
        assert_eq!(a_p1.len(), b_p1.len());
        assert_eq!(a_p2.len(), b_p2.len());

        let a_p1_chunks = split_chunks(&a_p1, 2);
        let a_p2_chunks = split_chunks(&a_p2, 4);
        let b_p1_chunks = split_chunks(&b_p1, 2);
        let b_p2_chunks = split_chunks(&b_p2, 2);

        let mut articles = HashMap::new();
        let now = jiff::Timestamp::now().as_second();

        let mut orig_body = String::new();
        orig_body.push_str(&build_multipart_file_xml_fragment(
            "pack.part01.rar",
            now - 600,
            &[
                ("relA-p1-1@p101.test", a_p1_chunks[0]),
                ("relA-p1-2@p101.test", a_p1_chunks[1]),
            ],
            &[],
            &mut articles,
        ));
        // Omit 3 of 4 segments (~24KB = 6-7 PAR2 slices > 5 recovery blocks) -> unrepairable fail.
        orig_body.push_str(&build_multipart_file_xml_fragment(
            "pack.part02.rar",
            now - 600,
            &[
                ("relA-p2-1@p101.test", a_p2_chunks[0]),
                ("relA-p2-2@p101.test", a_p2_chunks[1]),
                ("relA-p2-3@p101.test", a_p2_chunks[2]),
                ("relA-p2-4@p101.test", a_p2_chunks[3]),
            ],
            &[1, 2, 3],
            &mut articles,
        ));
        let mut old_par2_names = Vec::new();
        for (idx, p) in par2_a.iter().enumerate() {
            let fname = p.file_name().unwrap().to_str().unwrap().to_string();
            let raw = std::fs::read(p).unwrap();
            let mid = format!("relA-par2-{idx}@p101.test");
            orig_body.push_str(&build_multipart_file_xml_fragment(
                &fname,
                now - 600,
                &[(mid.as_str(), raw.as_slice())],
                &[],
                &mut articles,
            ));
            old_par2_names.push(fname);
        }
        let orig_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{orig_body}</nzb>"
        );

        let mut sup_body = String::new();
        sup_body.push_str(&build_multipart_file_xml_fragment(
            "pack.part01.rar",
            now - 120,
            &[
                ("relB-p1-1@p101.test", b_p1_chunks[0]),
                ("relB-p1-2@p101.test", b_p1_chunks[1]),
            ],
            &[],
            &mut articles,
        ));
        sup_body.push_str(&build_multipart_file_xml_fragment(
            "pack.part02.rar",
            now - 120,
            &[
                ("relB-p2-1@p101.test", b_p2_chunks[0]),
                ("relB-p2-2@p101.test", b_p2_chunks[1]),
            ],
            &[],
            &mut articles,
        ));
        if with_new_par2 {
            for (idx, p) in par2_b.iter().enumerate() {
                let fname = p.file_name().unwrap().to_str().unwrap().to_string();
                let raw = std::fs::read(p).unwrap();
                let mid = format!("relB-par2-{idx}@p101.test");
                sup_body.push_str(&build_multipart_file_xml_fragment(
                    &fname,
                    now - 120,
                    &[(mid.as_str(), raw.as_slice())],
                    &[],
                    &mut articles,
                ));
            }
        }
        let sup_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{sup_body}</nzb>"
        );

        let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (port, srv_handle) =
            spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids)))
                .await;
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "p101_par2_pack.nzb",
                orig_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("initial Release A attempt should finish")
            .unwrap();

        let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(failed.status, "Failed");
        let work_dir = engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir;

        fetched_mids.lock().clear();

        let new_id = engine
            .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started()
            .expect("retry must start")
            .to_string();

        // Immediately after retry_job, every stale Release A PAR2 file must be gone from work_dir.
        for par_name in &old_par2_names {
            assert!(
                !work_dir.join(par_name).exists(),
                "stale Release A PAR2 file {par_name} must be deleted before retry download (with_new_par2={with_new_par2})"
            );
        }
        let retry_files: Vec<String> = engine
            .store
            .get_job_files(&new_id)
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        if with_new_par2 {
            assert!(
                !retry_files.iter().any(|n| n.contains(".1.par2")),
                "must not allocate deduped .1.par2 alongside stale PAR2: {retry_files:?}"
            );
            assert_eq!(retry_files.len(), 2 + par2_b.len());
        } else {
            assert_eq!(
                retry_files,
                vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()],
                "Release B without PAR2 must have zero stale PAR2 files in DB"
            );
        }

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("retried Release B attempt should finish")
            .unwrap();

        let hist = engine.get_history_item(&new_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "Release B retry (with_new_par2={with_new_par2}) must succeed; fail_message={}",
            hist.fail_message
        );
        let retry_fetches = fetched_mids.lock().clone();
        assert!(
            !retry_fetches.iter().any(|mid| mid.contains("relA-")),
            "retry must fetch zero Release A articles: {retry_fetches:?}"
        );
        if work_dir.exists() {
            let leftover_par2: Vec<String> = std::fs::read_dir(&work_dir)
                .unwrap()
                .filter_map(|e| {
                    let name = e.ok()?.file_name().to_string_lossy().into_owned();
                    name.to_ascii_lowercase().ends_with(".par2").then_some(name)
                })
                .collect();
            if !with_new_par2 {
                assert!(
                    leftover_par2.is_empty(),
                    "zero stale .par2 files may remain in work_dir: {leftover_par2:?}"
                );
            }
        }
        let published = read_published_single_file(&hist.storage, "mkv");
        assert_eq!(
            published, payload_b,
            "extracted movie.mkv must equal Release B byte-for-byte (NOT reverted to Release A, with_new_par2={with_new_par2})"
        );
        srv_handle.abort();
    }
}

#[tokio::test]
async fn supplemental_retry_replaces_three_volume_rar_with_two_volume_release_without_fetching_obsolete_part3()
{
    // Codex P2-01: Release A is a 3-volume RAR5 set (part01 & part02 complete, part03 missing
    // seg -> Failed). Supplemental Release B is a 2-volume RAR5 set (different Message-IDs).
    // Retry must drop obsolete part03.rar, fetch 0 segments for it, and publish Release B.
    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("rel_a");
    let src_b = tmp.path().join("rel_b");

    let payload_a: Vec<u8> = (0..6144usize)
        .map(|i| ((i * 13 + 5) & 0xFF) as u8)
        .collect();
    let payload_b: Vec<u8> = (0..6144usize)
        .map(|i| ((i * 37 + 91) & 0xFF) as u8)
        .collect();
    assert_ne!(payload_a, payload_b);

    let vols_a = nzbrush_core::archive::create_rar5_volumes(
        &[("movie.mkv", payload_a.as_slice())],
        &src_a,
        &[
            "pack.part01.rar".to_string(),
            "pack.part02.rar".to_string(),
            "pack.part03.rar".to_string(),
        ],
        false,
        None,
    )
    .unwrap();
    let vols_b = nzbrush_core::archive::create_rar5_volumes(
        &[("movie.mkv", payload_b.as_slice())],
        &src_b,
        &[
            "pack.part01.rar".to_string(),
            "pack.part02.rar".to_string(),
        ],
        false,
        None,
    )
    .unwrap();

    let a_p1 = std::fs::read(&vols_a[0]).unwrap();
    let a_p2 = std::fs::read(&vols_a[1]).unwrap();
    let a_p3 = std::fs::read(&vols_a[2]).unwrap();
    let b_p1 = std::fs::read(&vols_b[0]).unwrap();
    let b_p2 = std::fs::read(&vols_b[1]).unwrap();

    let a_p1_c = split_chunks(&a_p1, 2);
    let a_p2_c = split_chunks(&a_p2, 2);
    let a_p3_c = split_chunks(&a_p3, 2);
    let b_p1_c = split_chunks(&b_p1, 2);
    let b_p2_c = split_chunks(&b_p2, 2);

    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();

    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "pack.part01.rar",
            now - 600,
            &[("a3-p1-1@p201.test", a_p1_c[0]), ("a3-p1-2@p201.test", a_p1_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "pack.part02.rar",
            now - 600,
            &[("a3-p2-1@p201.test", a_p2_c[0]), ("a3-p2-2@p201.test", a_p2_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "pack.part03.rar",
            now - 600,
            &[("a3-p3-1@p201.test", a_p3_c[0]), ("a3-p3-2@p201.test", a_p3_c[1])],
            &[1],
            &mut articles,
        ),
    );
    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "pack.part01.rar",
            now - 120,
            &[("b2-p1-1@p201.test", b_p1_c[0]), ("b2-p1-2@p201.test", b_p1_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "pack.part02.rar",
            now - 120,
            &[("b2-p2-1@p201.test", b_p2_c[0]), ("b2-p2-2@p201.test", b_p2_c[1])],
            &[],
            &mut articles,
        ),
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes(
            "p201_3to2.nzb",
            orig_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial 3-vol attempt should finish")
        .unwrap();
    assert_eq!(engine.get_history_item(&nzo_id).unwrap().unwrap().status, "Failed");
    let work_dir = engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir;

    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    assert!(
        !work_dir.join("pack.part03.rar").exists(),
        "obsolete pack.part03.rar must be deleted from work_dir"
    );
    let retry_files: Vec<String> = engine
        .store
        .get_job_files(&new_id)
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(
        retry_files,
        vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()]
    );

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried 2-vol attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "3-vol -> 2-vol retry must complete cleanly; fail_message={}",
        hist.fail_message
    );

    let mut retry_fetches = fetched_mids.lock().clone();
    retry_fetches.sort();
    assert_eq!(
        retry_fetches,
        vec![
            "<b2-p1-1@p201.test>".to_string(),
            "<b2-p1-2@p201.test>".to_string(),
            "<b2-p2-1@p201.test>".to_string(),
            "<b2-p2-2@p201.test>".to_string(),
        ],
        "retry must fetch zero segments for obsolete part03.rar"
    );
    assert_eq!(
        read_published_single_file(&hist.storage, "mkv"),
        payload_b
    );
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_handles_obfuscated_case_changed_and_missing_trailing_volume_rar() {
    // Codex P2-02a/b/c:
    // (a) extensionless obfuscated RAR5 volumes (`obf_vol_a`, `obf_vol_b`) where vol 1 succeeded
    //     on Release A and vol 2 failed -> Release B succeeds cleanly;
    // (b) case-changed `PACK.PART01.RAR`/`PACK.PART02.RAR` against `pack.part01.rar`/
    //     `pack.part02.rar` -> succeeds cleanly with Release B bytes;
    // (c) original NZB listing ONLY `pack.part01.rar` (all segments downloaded, failed in
    //     postproc with incomplete multi-volume RAR set) retried with Release B's complete
    //     `pack.part01.rar` + `pack.part02.rar` -> succeeds cleanly with Release B bytes.
    enum Variant {
        ObfuscatedExtensionless,
        CaseChanged,
        MissingTrailingVolumePostproc,
    }

    for variant in [
        Variant::ObfuscatedExtensionless,
        Variant::CaseChanged,
        Variant::MissingTrailingVolumePostproc,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let src_a = tmp.path().join("rel_a");
        let src_b = tmp.path().join("rel_b");

        let payload_a: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 19 + 7) & 0xFF) as u8)
            .collect();
        let payload_b: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 41 + 53) & 0xFF) as u8)
            .collect();
        assert_ne!(payload_a, payload_b);

        let raw_vol_names = vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()];
        let vols_a = nzbrush_core::archive::create_rar5_volumes(
            &[("movie.mkv", payload_a.as_slice())],
            &src_a,
            &raw_vol_names,
            false,
            None,
        )
        .unwrap();
        let vols_b = nzbrush_core::archive::create_rar5_volumes(
            &[("movie.mkv", payload_b.as_slice())],
            &src_b,
            &raw_vol_names,
            false,
            None,
        )
        .unwrap();

        let a_p1 = std::fs::read(&vols_a[0]).unwrap();
        let a_p2 = std::fs::read(&vols_a[1]).unwrap();
        let b_p1 = std::fs::read(&vols_b[0]).unwrap();
        let b_p2 = std::fs::read(&vols_b[1]).unwrap();

        let a_p1_c = split_chunks(&a_p1, 2);
        let a_p2_c = split_chunks(&a_p2, 2);
        let b_p1_c = split_chunks(&b_p1, 2);
        let b_p2_c = split_chunks(&b_p2, 2);

        let mut articles = HashMap::new();
        let now = jiff::Timestamp::now().as_second();

        let (label, orig_xml, sup_xml) = match variant {
            Variant::ObfuscatedExtensionless => {
                let orig = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
                    build_multipart_file_xml_fragment(
                        "obf_vol_a",
                        now - 600,
                        &[("a-obf1-1@p202.test", a_p1_c[0]), ("a-obf1-2@p202.test", a_p1_c[1])],
                        &[],
                        &mut articles,
                    ),
                    build_multipart_file_xml_fragment(
                        "obf_vol_b",
                        now - 600,
                        &[("a-obf2-1@p202.test", a_p2_c[0]), ("a-obf2-2@p202.test", a_p2_c[1])],
                        &[1],
                        &mut articles,
                    ),
                );
                let sup = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
                    build_multipart_file_xml_fragment(
                        "obf_vol_a",
                        now - 120,
                        &[("b-obf1-1@p202.test", b_p1_c[0]), ("b-obf1-2@p202.test", b_p1_c[1])],
                        &[],
                        &mut articles,
                    ),
                    build_multipart_file_xml_fragment(
                        "obf_vol_b",
                        now - 120,
                        &[("b-obf2-1@p202.test", b_p2_c[0]), ("b-obf2-2@p202.test", b_p2_c[1])],
                        &[],
                        &mut articles,
                    ),
                );
                ("obfuscated", orig, sup)
            }
            Variant::CaseChanged => {
                let orig = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
                    build_multipart_file_xml_fragment(
                        "pack.part01.rar",
                        now - 600,
                        &[("a-case1-1@p202.test", a_p1_c[0]), ("a-case1-2@p202.test", a_p1_c[1])],
                        &[],
                        &mut articles,
                    ),
                    build_multipart_file_xml_fragment(
                        "pack.part02.rar",
                        now - 600,
                        &[("a-case2-1@p202.test", a_p2_c[0]), ("a-case2-2@p202.test", a_p2_c[1])],
                        &[1],
                        &mut articles,
                    ),
                );
                let sup = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
                    build_multipart_file_xml_fragment(
                        "PACK.PART01.RAR",
                        now - 120,
                        &[("b-case1-1@p202.test", b_p1_c[0]), ("b-case1-2@p202.test", b_p1_c[1])],
                        &[],
                        &mut articles,
                    ),
                    build_multipart_file_xml_fragment(
                        "PACK.PART02.RAR",
                        now - 120,
                        &[("b-case2-1@p202.test", b_p2_c[0]), ("b-case2-2@p202.test", b_p2_c[1])],
                        &[],
                        &mut articles,
                    ),
                );
                ("case_changed", orig, sup)
            }
            Variant::MissingTrailingVolumePostproc => {
                // Original NZB lists ONLY `pack.part01.rar`; all segments verify, then postproc
                // fails because volume 2 is missing!
                let orig = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}</nzb>",
                    build_multipart_file_xml_fragment(
                        "pack.part01.rar",
                        now - 600,
                        &[("a-miss1-1@p202.test", a_p1_c[0]), ("a-miss1-2@p202.test", a_p1_c[1])],
                        &[],
                        &mut articles,
                    ),
                );
                let sup = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
                    build_multipart_file_xml_fragment(
                        "pack.part01.rar",
                        now - 120,
                        &[("b-miss1-1@p202.test", b_p1_c[0]), ("b-miss1-2@p202.test", b_p1_c[1])],
                        &[],
                        &mut articles,
                    ),
                    build_multipart_file_xml_fragment(
                        "pack.part02.rar",
                        now - 120,
                        &[("b-miss2-1@p202.test", b_p2_c[0]), ("b-miss2-2@p202.test", b_p2_c[1])],
                        &[],
                        &mut articles,
                    ),
                );
                ("missing_trailing_vol", orig, sup)
            }
        };

        let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (port, srv_handle) =
            spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids)))
                .await;
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.servers = vec![make_sim_server("primary", port, 0, 2)];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("p202_{label}.nzb"),
                orig_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("initial failing attempt should finish")
            .unwrap();

        let failed = engine.get_history_item(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status, "Failed",
            "initial attempt for {label} must fail"
        );

        fetched_mids.lock().clear();

        let new_id = engine
            .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started()
            .expect("retry must start")
            .to_string();

        let retry_files = engine.store.get_job_files(&new_id).unwrap();
        assert_eq!(
            retry_files.len(),
            2,
            "retry for {label} must have exactly 2 clean replacement volumes: {retry_files:?}"
        );

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("retried attempt should finish")
            .unwrap();

        let hist = engine.get_history_item(&new_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "retry for {label} must succeed cleanly; fail_message={}",
            hist.fail_message
        );
        let retry_fetches = fetched_mids.lock().clone();
        assert_eq!(
            retry_fetches.len(),
            4,
            "retry for {label} must download all 4 Release B segments: {retry_fetches:?}"
        );
        assert!(
            !retry_fetches.iter().any(|mid| mid.starts_with("<a-")),
            "retry for {label} must fetch zero Release A segments: {retry_fetches:?}"
        );
        assert_eq!(
            read_published_single_file(&hist.storage, "mkv"),
            payload_b,
            "extracted payload for {label} must match Release B byte-for-byte"
        );
        srv_handle.abort();
    }
}
