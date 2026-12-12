use super::queue_retry_transport::{
    build_multipart_file_xml_fragment, make_sim_server, spawn_mock_nntp_server_with_log,
};
use super::retry_supplemental::{
    read_published_files_map, read_published_single_file, split_chunks,
};
use super::*;
use nzbrush_core::par2::create_par2_set;

/// Build a minimal valid stored (uncompressed) ZIP archive containing one entry.
fn build_stored_zip(entry_name: &str, payload: &[u8]) -> Vec<u8> {
    let name_bytes = entry_name.as_bytes();
    let crc = crc32fast::hash(payload);
    let len = payload.len() as u32;
    let name_len = name_bytes.len() as u16;
    let mut out = Vec::with_capacity(128 + payload.len() + name_bytes.len() * 2);

    // Local file header
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(payload);

    // Central directory header
    let cd_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: store
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name_bytes);
    let cd_size = (out.len() as u32) - cd_offset;

    // End of central directory
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // disk num
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

#[tokio::test]
async fn supplemental_retry_direct_posted_mkv_evicts_stale_par2_and_publishes_v2() {
    // Codex Round 6 P1-01A: Direct-posted `movie.mkv` (65536 bytes, 1-byte diff V1 vs V2,
    // real PAR2 with 5 recovery blocks) tested WITH new PAR2, WITHOUT new PAR2, and with
    // independently named `check.par2`. Stale V1 PAR2 must be evicted so PAR2 never reverts
    // V2 back to V1!
    #[derive(Clone, Copy)]
    enum Variant {
        WithNewPar2,
        WithoutPar2,
        IndependentCheckPar2,
    }

    for variant in [
        Variant::WithNewPar2,
        Variant::WithoutPar2,
        Variant::IndependentCheckPar2,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let v1_dir = tmp.path().join("v1");
        let v2_dir = tmp.path().join("v2");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::create_dir_all(&v2_dir).unwrap();

        let v1_payload: Vec<u8> = (0..65_536usize)
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        let mut v2_payload = v1_payload.clone();
        v2_payload[4096 + 13] ^= 0xFF; // 1-byte diff: easily reverted if stale PAR2 survives!
        assert_ne!(v1_payload, v2_payload);

        let v1_path = v1_dir.join("movie.mkv");
        let v2_path = v2_dir.join("movie.mkv");
        std::fs::write(&v1_path, &v1_payload).unwrap();
        std::fs::write(&v2_path, &v2_payload).unwrap();

        let par2_base = match variant {
            Variant::IndependentCheckPar2 => "check",
            Variant::WithNewPar2 | Variant::WithoutPar2 => "movie",
        };
        let par2_v1 = create_par2_set(
            std::slice::from_ref(&v1_path),
            &v1_dir,
            par2_base,
            4096,
            &[(0, 5)],
        )
        .unwrap();
        let par2_v2 = create_par2_set(
            std::slice::from_ref(&v2_path),
            &v2_dir,
            "movie",
            4096,
            &[(0, 5)],
        )
        .unwrap();

        let p1_idx_name = par2_v1[0].file_name().unwrap().to_string_lossy().to_string();
        let p1_vol_name = par2_v1[1].file_name().unwrap().to_string_lossy().to_string();
        let p1_idx_bytes = std::fs::read(&par2_v1[0]).unwrap();
        let p1_vol_bytes = std::fs::read(&par2_v1[1]).unwrap();
        let p2_idx_name = par2_v2[0].file_name().unwrap().to_string_lossy().to_string();
        let p2_vol_name = par2_v2[1].file_name().unwrap().to_string_lossy().to_string();
        let p2_idx_bytes = std::fs::read(&par2_v2[0]).unwrap();
        let p2_vol_bytes = std::fs::read(&par2_v2[1]).unwrap();

        // Split movie.mkv into 2 segments so missing segment 2 (8 slices > 5 recovery blocks)
        // makes V1 genuinely unrepairable -> Failed.
        let v1_c = split_chunks(&v1_payload, 2);
        let v2_c = split_chunks(&v2_payload, 2);

        let mut articles = HashMap::new();
        let now = jiff::Timestamp::now().as_second();
        let orig_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}</nzb>",
            build_multipart_file_xml_fragment(
                "movie.mkv",
                now - 600,
                &[("v1-mkv-1@r6p101a.test", v1_c[0]), ("v1-mkv-2@r6p101a.test", v1_c[1])],
                &[1], // seg 2 missing -> unrepairable (8 missing slices > 5 recovery slices)
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p1_idx_name,
                now - 600,
                &[("v1-par-idx@r6p101a.test", &p1_idx_bytes)],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p1_vol_name,
                now - 600,
                &[("v1-par-vol@r6p101a.test", &p1_vol_bytes)],
                &[],
                &mut articles,
            ),
        );

        let mut sup_frags = build_multipart_file_xml_fragment(
            "movie.mkv",
            now - 120,
            &[("v2-mkv-1@r6p101a.test", v2_c[0]), ("v2-mkv-2@r6p101a.test", v2_c[1])],
            &[],
            &mut articles,
        );
        if matches!(variant, Variant::WithNewPar2) {
            sup_frags.push_str(&build_multipart_file_xml_fragment(
                &p2_idx_name,
                now - 120,
                &[("v2-par-idx@r6p101a.test", &p2_idx_bytes)],
                &[],
                &mut articles,
            ));
            sup_frags.push_str(&build_multipart_file_xml_fragment(
                &p2_vol_name,
                now - 120,
                &[("v2-par-vol@r6p101a.test", &p2_vol_bytes)],
                &[],
                &mut articles,
            ));
        }
        let sup_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{sup_frags}</nzb>"
        );

        let (port, srv_handle) = spawn_mock_nntp_server_with_log(Arc::new(articles), None).await;
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.fail_hopeless_jobs = false;
        cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes("r6_p101a.nzb", orig_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("initial direct-posted attempt should finish")
            .unwrap();
        assert_eq!(
            engine.get_history_item(&nzo_id).unwrap().unwrap().status,
            "Failed"
        );

        let new_id = engine
            .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started()
            .expect("retry must start")
            .to_string();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("retried direct-posted attempt should finish")
            .unwrap();

        let hist = engine.get_history_item(&new_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "direct-posted retry must complete cleanly; fail_message={}",
            hist.fail_message
        );
        assert_eq!(
            read_published_single_file(&hist.storage, "mkv"),
            v2_payload,
            "published movie.mkv must match V2 byte-for-byte (not reverted to V1 by stale PAR2)"
        );
        srv_handle.abort();
    }
}

#[tokio::test]
async fn supplemental_retry_shared_part1_msgid_with_republished_part2_evicts_stale_par2() {
    // Codex Round 6 P1-01B: 2-volume RAR4 set where `movie.part1.rar` is byte-identical and
    // shares its Message-ID between V1 and V2, while ONLY `movie.part2.rar` is republished with
    // modified inner file 2 bytes + new Message-ID. Stale V1 PAR2 (5 recovery blocks) must be
    // evicted so it cannot revert `movie.part2.rar` back to V1!
    let tmp = tempfile::tempdir().unwrap();
    let v1_dir = tmp.path().join("v1");
    let v2_dir = tmp.path().join("v2");

    let movie_v1: Vec<u8> = (0..8192usize).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
    let mut movie_v2 = movie_v1.clone();
    movie_v2[4096 + 100] ^= 0xFF; // 1-byte diff in second half -> part1.rar is 100% byte-identical!

    let vol_names = vec!["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
    let vols_v1 = nzbrush_core::archive::create_rar4_volumes_real(
        &[("movie.mkv", movie_v1.as_slice())],
        &v1_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let vols_v2 = nzbrush_core::archive::create_rar4_volumes_real(
        &[("movie.mkv", movie_v2.as_slice())],
        &v2_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();

    let v1_p1 = std::fs::read(&vols_v1[0]).unwrap();
    let v1_p2 = std::fs::read(&vols_v1[1]).unwrap();
    let v2_p1 = std::fs::read(&vols_v2[0]).unwrap();
    let v2_p2 = std::fs::read(&vols_v2[1]).unwrap();
    assert_eq!(v1_p1, v2_p1, "part1.rar must be byte-identical across V1 and V2");
    assert_ne!(v1_p2, v2_p2, "part2.rar must differ between V1 and V2");

    let par2_v1 = create_par2_set(&vols_v1, &v1_dir, "movie", 512, &[(0, 5)]).unwrap();
    let p1_idx_name = par2_v1[0].file_name().unwrap().to_string_lossy().to_string();
    let p1_vol_name = par2_v1[1].file_name().unwrap().to_string_lossy().to_string();
    let p1_idx_bytes = std::fs::read(&par2_v1[0]).unwrap();
    let p1_vol_bytes = std::fs::read(&par2_v1[1]).unwrap();

    let p1_c = split_chunks(&v1_p1, 2);
    let v1_p2_c = split_chunks(&v1_p2, 2);
    let v2_p2_c = split_chunks(&v2_p2, 2);

    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();
    let shared_p1_frag = build_multipart_file_xml_fragment(
        "movie.part1.rar",
        now - 600,
        &[("shared-p1-1@r6p101b.test", p1_c[0]), ("shared-p1-2@r6p101b.test", p1_c[1])],
        &[],
        &mut articles,
    );

    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}{}</nzb>",
        shared_p1_frag,
        build_multipart_file_xml_fragment(
            "movie.part2.rar",
            now - 600,
            &[("v1-p2-1@r6p101b.test", v1_p2_c[0]), ("v1-p2-2@r6p101b.test", v1_p2_c[1])],
            &[0, 1], // whole part2 missing (~10 slices > 5 recovery slices) -> Failed
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            &p1_idx_name,
            now - 600,
            &[("v1-par-idx@r6p101b.test", &p1_idx_bytes)],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            &p1_vol_name,
            now - 600,
            &[("v1-par-vol@r6p101b.test", &p1_vol_bytes)],
            &[],
            &mut articles,
        ),
    );
    // Retry shares part1.rar Message-ID and republishes ONLY part2.rar (no PAR2).
    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        shared_p1_frag,
        build_multipart_file_xml_fragment(
            "movie.part2.rar",
            now - 120,
            &[("v2-p2-1@r6p101b.test", v2_p2_c[0]), ("v2-p2-2@r6p101b.test", v2_p2_c[1])],
            &[],
            &mut articles,
        ),
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.fail_hopeless_jobs = false;
    cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("r6_p101b.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial shared-p1 attempt should finish")
        .unwrap();
    assert_eq!(
        engine.get_history_item(&nzo_id).unwrap().unwrap().status,
        "Failed"
    );

    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried shared-p1 attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "shared part1 retry must succeed; fail_message={}",
        hist.fail_message
    );
    let retry_fetches = fetched_mids.lock().clone();
    assert!(
        !retry_fetches.iter().any(|m| m.starts_with("<shared-p1-")),
        "retry must not re-fetch shared part1.rar: {retry_fetches:?}"
    );
    assert_eq!(
        read_published_single_file(&hist.storage, "mkv"),
        movie_v2,
        "movie.mkv must match V2 byte-exact (not reverted to V1 by stale PAR2)"
    );
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_independent_extensionless_rars_and_cbz_preserve_siblings() {
    // Codex Round 6 P1-02A: Two independent extensionless RAR4 archives (`ab8cf7440c63eb7e291f1`
    // complete, `ab8cf7440c63eb7e291f2` missing + `episode2.par2`). Retrying ONLY episode 2 +
    // `episode2.par2` must preserve episode 1 and publish BOTH episodes byte-exact!
    {
        let tmp = tempfile::tempdir().unwrap();
        let ep1_payload: Vec<u8> = (0..4096usize).map(|i| ((i * 3 + 11) & 0xFF) as u8).collect();
        let ep2_v1_payload: Vec<u8> = (0..4096usize).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
        let mut ep2_v2_payload = ep2_v1_payload.clone();
        ep2_v2_payload[200] ^= 0xFF;

        let ep1_name = "ab8cf7440c63eb7e291f1";
        let ep2_name = "ab8cf7440c63eb7e291f2";
        let ep1_vol = nzbrush_core::archive::create_rar4_volumes_real(
            &[("ep1.mkv", ep1_payload.as_slice())],
            &tmp.path().join("ep1"),
            &[ep1_name.to_string()],
            false,
            None,
        )
        .unwrap();
        let ep2_v1_dir = tmp.path().join("ep2_v1");
        let ep2_v2_dir = tmp.path().join("ep2_v2");
        let ep2_v1_vol = nzbrush_core::archive::create_rar4_volumes_real(
            &[("ep2.mkv", ep2_v1_payload.as_slice())],
            &ep2_v1_dir,
            &[ep2_name.to_string()],
            false,
            None,
        )
        .unwrap();
        let ep2_v2_vol = nzbrush_core::archive::create_rar4_volumes_real(
            &[("ep2.mkv", ep2_v2_payload.as_slice())],
            &ep2_v2_dir,
            &[ep2_name.to_string()],
            false,
            None,
        )
        .unwrap();

        let par2_v1 = create_par2_set(&ep2_v1_vol, &ep2_v1_dir, "episode2", 512, &[(0, 2)]).unwrap();
        let par2_v2 = create_par2_set(&ep2_v2_vol, &ep2_v2_dir, "episode2", 512, &[(0, 2)]).unwrap();

        let ep1_bytes = std::fs::read(&ep1_vol[0]).unwrap();
        let ep2_v1_bytes = std::fs::read(&ep2_v1_vol[0]).unwrap();
        let ep2_v2_bytes = std::fs::read(&ep2_v2_vol[0]).unwrap();
        let p1_idx = par2_v1[0].file_name().unwrap().to_string_lossy().to_string();
        let p1_vol = par2_v1[1].file_name().unwrap().to_string_lossy().to_string();
        let p2_idx = par2_v2[0].file_name().unwrap().to_string_lossy().to_string();
        let p2_vol = par2_v2[1].file_name().unwrap().to_string_lossy().to_string();
        let p1_idx_b = std::fs::read(&par2_v1[0]).unwrap();
        let p1_vol_b = std::fs::read(&par2_v1[1]).unwrap();
        let p2_idx_b = std::fs::read(&par2_v2[0]).unwrap();
        let p2_vol_b = std::fs::read(&par2_v2[1]).unwrap();

        let ep1_c = split_chunks(&ep1_bytes, 2);
        let ep2_v1_c = split_chunks(&ep2_v1_bytes, 2);
        let ep2_v2_c = split_chunks(&ep2_v2_bytes, 2);

        let mut articles = HashMap::new();
        let now = jiff::Timestamp::now().as_second();
        let orig_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}{}</nzb>",
            build_multipart_file_xml_fragment(
                ep1_name,
                now - 600,
                &[("ep1-1@r6p102a.test", ep1_c[0]), ("ep1-2@r6p102a.test", ep1_c[1])],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                ep2_name,
                now - 600,
                &[("ep2a-1@r6p102a.test", ep2_v1_c[0]), ("ep2a-2@r6p102a.test", ep2_v1_c[1])],
                &[1], // seg 2 missing (> 2 recovery blocks) -> Failed
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p1_idx,
                now - 600,
                &[("ep2a-pidx@r6p102a.test", &p1_idx_b)],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p1_vol,
                now - 600,
                &[("ep2a-pvol@r6p102a.test", &p1_vol_b)],
                &[],
                &mut articles,
            ),
        );
        let sup_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}</nzb>",
            build_multipart_file_xml_fragment(
                ep2_name,
                now - 120,
                &[("ep2b-1@r6p102a.test", ep2_v2_c[0]), ("ep2b-2@r6p102a.test", ep2_v2_c[1])],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p2_idx,
                now - 120,
                &[("ep2b-pidx@r6p102a.test", &p2_idx_b)],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p2_vol,
                now - 120,
                &[("ep2b-pvol@r6p102a.test", &p2_vol_b)],
                &[],
                &mut articles,
            ),
        );

        let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (port, srv_handle) =
            spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids)))
                .await;
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.fail_hopeless_jobs = false;
        cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes("r6_p102a.nzb", orig_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("initial extless RAR attempt should finish")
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
            work_dir.join(ep1_name).exists(),
            "independent extensionless ep1 RAR must survive on disk"
        );

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("retried extless RAR attempt should finish")
            .unwrap();

        let hist = engine.get_history_item(&new_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "extless RAR retry must complete; fail_message={}",
            hist.fail_message
        );
        let retry_fetches = fetched_mids.lock().clone();
        assert!(
            !retry_fetches.iter().any(|m| m.starts_with("<ep1-")),
            "retry must not re-fetch ep1: {retry_fetches:?}"
        );
        let published = read_published_files_map(&hist.storage);
        assert_eq!(published.get("ep1.mkv").map(Vec::as_slice), Some(ep1_payload.as_slice()));
        assert_eq!(
            published.get("ep2.mkv").map(Vec::as_slice),
            Some(ep2_v2_payload.as_slice())
        );
        srv_handle.abort();
    }

    // Codex Round 6 P1-02B: Two deliverable `.cbz` ZIP files (`book1.cbz` complete, `book2.cbz`
    // missing + `book2.par2`). Retrying ONLY `book2.cbz` + `book2.par2` must preserve `book1.cbz`
    // and publish BOTH `.cbz` files intact and byte-exact!
    {
        let tmp = tempfile::tempdir().unwrap();
        let b2_v1_dir = tmp.path().join("b2_v1");
        let b2_v2_dir = tmp.path().join("b2_v2");
        std::fs::create_dir_all(&b2_v1_dir).unwrap();
        std::fs::create_dir_all(&b2_v2_dir).unwrap();

        let page1: Vec<u8> = (0..4096usize).map(|i| ((i * 5 + 1) & 0xFF) as u8).collect();
        let page2_v1: Vec<u8> = (0..4096usize).map(|i| ((i * 9 + 2) & 0xFF) as u8).collect();
        let mut page2_v2 = page2_v1.clone();
        page2_v2[512] ^= 0xFF;

        let book1_bytes = build_stored_zip("001.jpg", &page1);
        let book2_v1_bytes = build_stored_zip("001.jpg", &page2_v1);
        let book2_v2_bytes = build_stored_zip("001.jpg", &page2_v2);

        let b2_v1_path = b2_v1_dir.join("book2.cbz");
        let b2_v2_path = b2_v2_dir.join("book2.cbz");
        std::fs::write(&b2_v1_path, &book2_v1_bytes).unwrap();
        std::fs::write(&b2_v2_path, &book2_v2_bytes).unwrap();

        let par2_v1 =
            create_par2_set(std::slice::from_ref(&b2_v1_path), &b2_v1_dir, "book2", 512, &[(0, 2)])
                .unwrap();
        let par2_v2 =
            create_par2_set(std::slice::from_ref(&b2_v2_path), &b2_v2_dir, "book2", 512, &[(0, 2)])
                .unwrap();

        let p1_idx = par2_v1[0].file_name().unwrap().to_string_lossy().to_string();
        let p1_vol = par2_v1[1].file_name().unwrap().to_string_lossy().to_string();
        let p2_idx = par2_v2[0].file_name().unwrap().to_string_lossy().to_string();
        let p2_vol = par2_v2[1].file_name().unwrap().to_string_lossy().to_string();
        let p1_idx_b = std::fs::read(&par2_v1[0]).unwrap();
        let p1_vol_b = std::fs::read(&par2_v1[1]).unwrap();
        let p2_idx_b = std::fs::read(&par2_v2[0]).unwrap();
        let p2_vol_b = std::fs::read(&par2_v2[1]).unwrap();

        let b1_c = split_chunks(&book1_bytes, 2);
        let b2_v1_c = split_chunks(&book2_v1_bytes, 2);
        let b2_v2_c = split_chunks(&book2_v2_bytes, 2);

        let mut articles = HashMap::new();
        let now = jiff::Timestamp::now().as_second();
        let orig_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}{}</nzb>",
            build_multipart_file_xml_fragment(
                "book1.cbz",
                now - 600,
                &[("bk1-1@r6p102b.test", b1_c[0]), ("bk1-2@r6p102b.test", b1_c[1])],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                "book2.cbz",
                now - 600,
                &[("bk2a-1@r6p102b.test", b2_v1_c[0]), ("bk2a-2@r6p102b.test", b2_v1_c[1])],
                &[1],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p1_idx,
                now - 600,
                &[("bk2a-pidx@r6p102b.test", &p1_idx_b)],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p1_vol,
                now - 600,
                &[("bk2a-pvol@r6p102b.test", &p1_vol_b)],
                &[],
                &mut articles,
            ),
        );
        let sup_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}</nzb>",
            build_multipart_file_xml_fragment(
                "book2.cbz",
                now - 120,
                &[("bk2b-1@r6p102b.test", b2_v2_c[0]), ("bk2b-2@r6p102b.test", b2_v2_c[1])],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p2_idx,
                now - 120,
                &[("bk2b-pidx@r6p102b.test", &p2_idx_b)],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                &p2_vol,
                now - 120,
                &[("bk2b-pvol@r6p102b.test", &p2_vol_b)],
                &[],
                &mut articles,
            ),
        );

        let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (port, srv_handle) =
            spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids)))
                .await;
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.fail_hopeless_jobs = false;
        cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes("r6_p102b.nzb", orig_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("initial cbz attempt should finish")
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
            work_dir.join("book1.cbz").exists(),
            "deliverable book1.cbz must survive on disk"
        );

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("retried cbz attempt should finish")
            .unwrap();

        let hist = engine.get_history_item(&new_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "cbz retry must complete; fail_message={}",
            hist.fail_message
        );
        let retry_fetches = fetched_mids.lock().clone();
        assert!(
            !retry_fetches.iter().any(|m| m.starts_with("<bk1-")),
            "retry must not re-fetch book1.cbz: {retry_fetches:?}"
        );
        let published = read_published_files_map(&hist.storage);
        assert_eq!(
            published.get("book1.cbz").map(Vec::as_slice),
            Some(book1_bytes.as_slice()),
            "book1.cbz must be published intact and byte-exact"
        );
        assert_eq!(
            published.get("book2.cbz").map(Vec::as_slice),
            Some(book2_v2_bytes.as_slice()),
            "book2.cbz must be published intact from V2 byte-exact"
        );
        srv_handle.abort();
    }
}

#[tokio::test]
async fn supplemental_retry_par2_overlap_preserves_completed_part1_and_completes() {
    // Codex Round 6 P2-01: `movie.part1.rar` done, `movie.part2.rar` missing, `movie.par2` +
    // `movie.vol00+01.par2` done. Supplement supplies `movie.part2.rar` + re-posted `movie.par2`
    // + `movie.vol00+01.par2` (NO `part1.rar`). Completed `part1.rar` must NOT be deleted and
    // must NOT be re-fetched!
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let payload: Vec<u8> = (0..6144usize).map(|i| ((i * 29 + 13) & 0xFF) as u8).collect();
    let vol_names = vec!["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
    let vols = nzbrush_core::archive::create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &src,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let par2 = create_par2_set(&vols, &src, "movie", 512, &[(0, 1)]).unwrap();

    let p1 = std::fs::read(&vols[0]).unwrap();
    let p2 = std::fs::read(&vols[1]).unwrap();
    let par_idx_name = par2[0].file_name().unwrap().to_string_lossy().to_string();
    let par_vol_name = par2[1].file_name().unwrap().to_string_lossy().to_string();
    let par_idx_b = std::fs::read(&par2[0]).unwrap();
    let par_vol_b = std::fs::read(&par2[1]).unwrap();

    let p1_c = split_chunks(&p1, 2);
    let p2_c = split_chunks(&p2, 2);

    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();
    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "movie.part1.rar",
            now - 600,
            &[("orig-p1-1@r6p201.test", p1_c[0]), ("orig-p1-2@r6p201.test", p1_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "movie.part2.rar",
            now - 600,
            &[("orig-p2-1@r6p201.test", p2_c[0]), ("orig-p2-2@r6p201.test", p2_c[1])],
            &[0, 1], // whole part2 missing -> unrepairable by 1 recovery block
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            &par_idx_name,
            now - 600,
            &[("orig-pidx@r6p201.test", &par_idx_b)],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            &par_vol_name,
            now - 600,
            &[("orig-pvol@r6p201.test", &par_vol_b)],
            &[],
            &mut articles,
        ),
    );
    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "movie.part2.rar",
            now - 120,
            &[("sup-p2-1@r6p201.test", p2_c[0]), ("sup-p2-2@r6p201.test", p2_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            &par_idx_name,
            now - 120,
            &[("sup-pidx@r6p201.test", &par_idx_b)],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            &par_vol_name,
            now - 120,
            &[("sup-pvol@r6p201.test", &par_vol_b)],
            &[],
            &mut articles,
        ),
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.fail_hopeless_jobs = false;
    cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("r6_p201.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial p201 attempt should finish")
        .unwrap();
    assert_eq!(engine.get_history_item(&nzo_id).unwrap().unwrap().status, "Failed");
    let work_dir = engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir;
    assert!(work_dir.join("movie.part1.rar").exists());

    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    assert!(
        work_dir.join("movie.part1.rar").exists(),
        "completed movie.part1.rar must NOT be deleted when supplementing part2 + PAR2"
    );

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("supplemented p201 attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "part2 + PAR2 supplement must complete; fail_message={}",
        hist.fail_message
    );
    let retry_fetches = fetched_mids.lock().clone();
    assert!(
        !retry_fetches.iter().any(|m| m.contains("p1-")),
        "retry must not re-fetch completed movie.part1.rar: {retry_fetches:?}"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload);
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_zero_padding_change_evicts_old_volumes_without_stale_fetches() {
    // Codex Round 6 P2-02: `movie.part1.rar` + `movie.part2.rar` (missing) retried with
    // `movie.part01.rar` + `movie.part02.rar` (Release B). Must evict old volumes cleanly,
    // send ZERO NNTP requests for stale `movie.part2.rar`, and publish Release B byte-exact!
    let tmp = tempfile::tempdir().unwrap();
    let payload_a: Vec<u8> = (0..4096usize).map(|i| ((i * 11 + 3) & 0xFF) as u8).collect();
    let payload_b: Vec<u8> = (0..4096usize).map(|i| ((i * 37 + 59) & 0xFF) as u8).collect();
    assert_ne!(payload_a, payload_b);

    let vols_a = nzbrush_core::archive::create_rar4_volumes_real(
        &[("movie.mkv", payload_a.as_slice())],
        &tmp.path().join("a"),
        &["movie.part1.rar".to_string(), "movie.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let vols_b = nzbrush_core::archive::create_rar4_volumes_real(
        &[("movie.mkv", payload_b.as_slice())],
        &tmp.path().join("b"),
        &[
            "movie.part01.rar".to_string(),
            "movie.part02.rar".to_string(),
        ],
        false,
        None,
    )
    .unwrap();

    let a1 = std::fs::read(&vols_a[0]).unwrap();
    let a2 = std::fs::read(&vols_a[1]).unwrap();
    let b1 = std::fs::read(&vols_b[0]).unwrap();
    let b2 = std::fs::read(&vols_b[1]).unwrap();
    let a1_c = split_chunks(&a1, 2);
    let a2_c = split_chunks(&a2, 2);
    let b1_c = split_chunks(&b1, 2);
    let b2_c = split_chunks(&b2, 2);

    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();
    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "movie.part1.rar",
            now - 600,
            &[("old-p1-1@r6p202.test", a1_c[0]), ("old-p1-2@r6p202.test", a1_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "movie.part2.rar",
            now - 600,
            &[("old-p2-1@r6p202.test", a2_c[0]), ("old-p2-2@r6p202.test", a2_c[1])],
            &[1],
            &mut articles,
        ),
    );
    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{}{}</nzb>",
        build_multipart_file_xml_fragment(
            "movie.part01.rar",
            now - 120,
            &[("new-p01-1@r6p202.test", b1_c[0]), ("new-p01-2@r6p202.test", b1_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "movie.part02.rar",
            now - 120,
            &[("new-p02-1@r6p202.test", b2_c[0]), ("new-p02-2@r6p202.test", b2_c[1])],
            &[],
            &mut articles,
        ),
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.fail_hopeless_jobs = false;
    cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("r6_p202.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial p202 attempt should finish")
        .unwrap();
    assert_eq!(engine.get_history_item(&nzo_id).unwrap().unwrap().status, "Failed");
    let work_dir = engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir;
    assert!(work_dir.join("movie.part1.rar").exists());

    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("retry must start")
        .to_string();

    assert!(
        !work_dir.join("movie.part1.rar").exists(),
        "stale movie.part1.rar must be deleted on zero-padded replacement"
    );
    let db_names: Vec<String> = engine
        .store
        .get_job_files(&new_id)
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(
        db_names,
        vec!["movie.part01.rar".to_string(), "movie.part02.rar".to_string()]
    );

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("retried p202 attempt should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "zero-padded replacement must complete; fail_message={}",
        hist.fail_message
    );
    let retry_fetches = fetched_mids.lock().clone();
    assert!(
        !retry_fetches.iter().any(|m| m.starts_with("<old-")),
        "retry must send ZERO NNTP requests for stale movie.part1/part2: {retry_fetches:?}"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload_b);
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_password_only_same_msgids_syncs_nzb_and_completes() {
    // P3-2 E2E: Encrypted RAR4 job fails with wrong OLDPW from original NZB; retrying with
    // an identical-segment NZB carrying NEWPW must sync work_dir/__nzbrush_job.nzb and unpack
    // to Completed with zero extra NNTP fetches.
    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..4096usize)
        .map(|i| ((i * 29 + 11) & 0xFF) as u8)
        .collect();
    let vol_names = vec!["secret.part01.rar".to_string(), "secret.part02.rar".to_string()];
    let vols = nzbrush_core::archive::create_rar4_volumes_real(
        &[("movie.mkv", payload.as_slice())],
        &tmp.path().join("enc"),
        &vol_names,
        false,
        Some("NEWPW"),
    )
    .unwrap();
    let v1 = std::fs::read(&vols[0]).unwrap();
    let v2 = std::fs::read(&vols[1]).unwrap();
    let v1_c = split_chunks(&v1, 2);
    let v2_c = split_chunks(&v2, 2);

    let mut articles = HashMap::new();
    let now = jiff::Timestamp::now().as_second();
    let file_frags = format!(
        "{}{}",
        build_multipart_file_xml_fragment(
            "secret.part01.rar",
            now - 300,
            &[("p32-1-1@pwonly.test", v1_c[0]), ("p32-1-2@pwonly.test", v1_c[1])],
            &[],
            &mut articles,
        ),
        build_multipart_file_xml_fragment(
            "secret.part02.rar",
            now - 300,
            &[("p32-2-1@pwonly.test", v2_c[0]), ("p32-2-2@pwonly.test", v2_c[1])],
            &[],
            &mut articles,
        ),
    );
    let orig_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n  <head><meta type=\"password\">OLDPW</meta></head>\n{file_frags}</nzb>"
    );
    let sup_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n  <head><meta type=\"password\">NEWPW</meta></head>\n{file_frags}</nzb>"
    );

    let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let (port, srv_handle) =
        spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids))).await;
    let mut cfg = Config::with_base_dir(tmp.path().join("data"));
    cfg.fail_hopeless_jobs = false;
    cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
    let engine = NzbEngine::new(cfg).unwrap();

    let nzo_id = engine
        .add_nzb_bytes("p32_pwonly.nzb", orig_xml.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("initial wrong-password attempt should finish")
        .unwrap();
    let hist_fail = engine.get_history_item(&nzo_id).unwrap().unwrap();
    assert_eq!(hist_fail.status, "Failed");
    let work_dir = engine.store.get_job(&nzo_id).unwrap().unwrap().work_dir;

    fetched_mids.lock().clear();

    let new_id = engine
        .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
        .unwrap()
        .started()
        .expect("password-only retry must start")
        .to_string();

    let saved_nzb = std::fs::read_to_string(work_dir.join("__nzbrush_job.nzb")).unwrap();
    assert_eq!(
        nzbrush_core::nzb::extract_nzb_meta_passwords(&saved_nzb),
        vec!["OLDPW".to_string(), "NEWPW".to_string()],
        "work_dir/__nzbrush_job.nzb must be synced with NEWPW on password-only retry"
    );

    tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
        .await
        .expect("password-only retry should finish")
        .unwrap();

    let hist = engine.get_history_item(&new_id).unwrap().unwrap();
    assert_eq!(
        hist.status, "Completed",
        "password-only supplemental retry must unpack and complete; fail_message={}",
        hist.fail_message
    );
    assert!(
        fetched_mids.lock().is_empty(),
        "password-only retry with identical Message-IDs should make zero NNTP fetches"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload);
    srv_handle.abort();
}

#[tokio::test]
async fn supplemental_retry_direct_posted_multifile_within_10pct_replaces_completed_v1_with_v2() {
    // P2 regression: Direct-posted multi-file V1 (`movie.mkv` 65,536 B completes 100% +
    // `sample.mkv` 4,096 B fails on seg 2 with 430, both without and with real V1 `release.par2`)
    // retried with incompatible V2 (`movie.mkv` 64,000 B within <=10% + `sample.mkv` 4,096 B,
    // distinct content and 0 shared Message-IDs, plus V2 `release.par2` when `with_par2 = true`).
    // Retry must replace BOTH files in place, fetch V2 `movie.mkv` and V2 `sample.mkv`, and
    // publish ONLY `movie.mkv` and `sample.mkv` matching V2 byte-for-byte.
    for with_par2 in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let v1_dir = tmp.path().join("v1");
        let v2_dir = tmp.path().join("v2");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::create_dir_all(&v2_dir).unwrap();

        let v1_movie: Vec<u8> = (0..65_536usize)
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        let v1_sample: Vec<u8> = (0..4_096usize)
            .map(|i| ((i * 19 + 5) & 0xFF) as u8)
            .collect();
        let v2_movie: Vec<u8> = (0..64_000usize)
            .map(|i| ((i * 43 + 91) & 0xFF) as u8)
            .collect();
        let v2_sample: Vec<u8> = (0..4_096usize)
            .map(|i| ((i * 53 + 23) & 0xFF) as u8)
            .collect();
        assert_ne!(v1_movie, v2_movie);
        assert_ne!(v1_sample, v2_sample);

        let v1_movie_c = split_chunks(&v1_movie, 2);
        let v1_sample_c = split_chunks(&v1_sample, 2);
        let v2_movie_c = split_chunks(&v2_movie, 2);
        let v2_sample_c = split_chunks(&v2_sample, 2);

        let mut articles = HashMap::new();
        let now = jiff::Timestamp::now().as_second();

        let mut orig_frags = format!(
            "{}{}",
            build_multipart_file_xml_fragment(
                "movie.mkv",
                now - 600,
                &[
                    ("v1-movie-1@p2multi.test", v1_movie_c[0]),
                    ("v1-movie-2@p2multi.test", v1_movie_c[1]),
                ],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                "sample.mkv",
                now - 600,
                &[
                    ("v1-sample-1@p2multi.test", v1_sample_c[0]),
                    ("v1-sample-2@p2multi.test", v1_sample_c[1]),
                ],
                &[1], // seg 2 returns 430 -> Failed
                &mut articles,
            ),
        );

        let mut sup_frags = format!(
            "{}{}",
            build_multipart_file_xml_fragment(
                "movie.mkv",
                now - 120,
                &[
                    ("v2-movie-1@p2multi.test", v2_movie_c[0]),
                    ("v2-movie-2@p2multi.test", v2_movie_c[1]),
                ],
                &[],
                &mut articles,
            ),
            build_multipart_file_xml_fragment(
                "sample.mkv",
                now - 120,
                &[
                    ("v2-sample-1@p2multi.test", v2_sample_c[0]),
                    ("v2-sample-2@p2multi.test", v2_sample_c[1]),
                ],
                &[],
                &mut articles,
            ),
        );

        if with_par2 {
            let v1_m_path = v1_dir.join("movie.mkv");
            let v1_s_path = v1_dir.join("sample.mkv");
            std::fs::write(&v1_m_path, &v1_movie).unwrap();
            std::fs::write(&v1_s_path, &v1_sample).unwrap();
            // 1024-byte blocks => missing seg 2 of sample.mkv drops 2 slices > 1 recovery block.
            let par2_v1 = create_par2_set(
                &[v1_m_path, v1_s_path],
                &v1_dir,
                "release",
                1_024,
                &[(0, 1)],
            )
            .unwrap();
            let p1_idx_name = par2_v1[0].file_name().unwrap().to_string_lossy().to_string();
            let p1_vol_name = par2_v1[1].file_name().unwrap().to_string_lossy().to_string();
            let p1_idx_bytes = std::fs::read(&par2_v1[0]).unwrap();
            let p1_vol_bytes = std::fs::read(&par2_v1[1]).unwrap();
            orig_frags.push_str(&build_multipart_file_xml_fragment(
                &p1_idx_name,
                now - 600,
                &[("v1-par-idx@p2multi.test", &p1_idx_bytes)],
                &[],
                &mut articles,
            ));
            orig_frags.push_str(&build_multipart_file_xml_fragment(
                &p1_vol_name,
                now - 600,
                &[("v1-par-vol@p2multi.test", &p1_vol_bytes)],
                &[],
                &mut articles,
            ));

            let v2_m_path = v2_dir.join("movie.mkv");
            let v2_s_path = v2_dir.join("sample.mkv");
            std::fs::write(&v2_m_path, &v2_movie).unwrap();
            std::fs::write(&v2_s_path, &v2_sample).unwrap();
            let par2_v2 = create_par2_set(
                &[v2_m_path, v2_s_path],
                &v2_dir,
                "release",
                1_024,
                &[(0, 1)],
            )
            .unwrap();
            let p2_idx_name = par2_v2[0].file_name().unwrap().to_string_lossy().to_string();
            let p2_vol_name = par2_v2[1].file_name().unwrap().to_string_lossy().to_string();
            let p2_idx_bytes = std::fs::read(&par2_v2[0]).unwrap();
            let p2_vol_bytes = std::fs::read(&par2_v2[1]).unwrap();
            sup_frags.push_str(&build_multipart_file_xml_fragment(
                &p2_idx_name,
                now - 120,
                &[("v2-par-idx@p2multi.test", &p2_idx_bytes)],
                &[],
                &mut articles,
            ));
            sup_frags.push_str(&build_multipart_file_xml_fragment(
                &p2_vol_name,
                now - 120,
                &[("v2-par-vol@p2multi.test", &p2_vol_bytes)],
                &[],
                &mut articles,
            ));
        }

        let orig_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{orig_frags}</nzb>"
        );
        let sup_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{sup_frags}</nzb>"
        );

        let fetched_mids = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let (port, srv_handle) =
            spawn_mock_nntp_server_with_log(Arc::new(articles), Some(Arc::clone(&fetched_mids)))
                .await;
        let mut cfg = Config::with_base_dir(tmp.path().join("data"));
        cfg.fail_hopeless_jobs = false;
        cfg.servers = vec![make_sim_server("primary", port, 0, 1)];
        let engine = NzbEngine::new(cfg).unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                "p2_direct_multi.nzb",
                orig_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("initial V1 attempt should finish")
            .unwrap();
        assert_eq!(
            engine.get_history_item(&nzo_id).unwrap().unwrap().status,
            "Failed",
            "V1 must fail when sample.mkv seg 2 returns 430 (with_par2={with_par2})"
        );
        let v1_files = engine.store.get_job_files(&nzo_id).unwrap();
        let v1_movie_rec = v1_files
            .iter()
            .find(|f| f.filename == "movie.mkv")
            .expect("movie.mkv row");
        assert!(
            v1_movie_rec.completed,
            "V1 movie.mkv must have completed 100% before retry (with_par2={with_par2})"
        );

        fetched_mids.lock().clear();

        let new_id = engine
            .retry_job(&nzo_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started()
            .expect("supplemental V2 retry must start")
            .to_string();

        tokio::time::timeout(Duration::from_secs(10), engine.run_until_idle())
            .await
            .expect("retried V2 attempt should finish")
            .unwrap();

        let hist = engine.get_history_item(&new_id).unwrap().unwrap();
        assert_eq!(
            hist.status, "Completed",
            "V2 retry must complete (with_par2={with_par2}); fail_message={}",
            hist.fail_message
        );

        let retry_fetches = fetched_mids.lock().clone();
        for expected_mid in [
            "<v2-movie-1@p2multi.test>",
            "<v2-movie-2@p2multi.test>",
            "<v2-sample-1@p2multi.test>",
            "<v2-sample-2@p2multi.test>",
        ] {
            assert!(
                retry_fetches.iter().any(|m| m == expected_mid),
                "retry must fetch {expected_mid} (with_par2={with_par2}); got {retry_fetches:?}"
            );
        }
        if with_par2 {
            assert!(
                retry_fetches.iter().any(|m| m == "<v2-par-idx@p2multi.test>"),
                "retry must fetch V2 release.par2 index; got {retry_fetches:?}"
            );
        }
        assert!(
            !retry_fetches.iter().any(|m| m.starts_with("<v1-")),
            "retry must not fetch any stale V1 article (with_par2={with_par2}): {retry_fetches:?}"
        );

        let published = read_published_files_map(&hist.storage);
        let mut published_names: Vec<&str> = published.keys().map(String::as_str).collect();
        published_names.sort_unstable();
        assert_eq!(
            published_names,
            vec!["movie.mkv", "sample.mkv"],
            "published dir must contain ONLY movie.mkv and sample.mkv (no .1.mkv, with_par2={with_par2})"
        );
        assert_eq!(
            published.get("movie.mkv").map(Vec::as_slice),
            Some(v2_movie.as_slice()),
            "published movie.mkv must match V2 byte-for-byte (with_par2={with_par2})"
        );
        assert_eq!(
            published.get("sample.mkv").map(Vec::as_slice),
            Some(v2_sample.as_slice()),
            "published sample.mkv must match V2 byte-for-byte (with_par2={with_par2})"
        );
        srv_handle.abort();
    }
}
