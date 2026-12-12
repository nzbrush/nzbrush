use super::queue_retry_transport::{
    build_multipart_file_xml_fragment, make_sim_server, spawn_mock_nntp_server_with_log,
};
use super::*;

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
