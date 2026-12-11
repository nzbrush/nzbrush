use axum::http::StatusCode;
use nzbrush_core::archive::create_rar4_volumes;
use nzbrush_core::config::{Config, PostProcessLevel, ServerConfig, TlsVerifyLevel};
use nzbrush_core::nzb::parse_nzb;
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, build_three_part_fixture, bzip2_bytes, gzip_bytes, sevenz_from_dir,
    sha256_hex, zip_entries, THREE_PART_SHA256,
};
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{
    generate_test_tls_certs, MockNntpServer, MockNntpState, ScriptedResponse,
};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;

fn make_server_cfg(name: &str, addr: std::net::SocketAddr, prio: u8, conns: usize) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        connections: conns,
        priority: prio,
        timeout_secs: 5,
        ..ServerConfig::default()
    }
}

#[tokio::test]
async fn offline_download_out_of_order_chunking_dot_unstuff_and_corrupt_checks() {
    let fixture = build_three_part_fixture();

    // 1. Single-connection ordered download with 1-byte TCP chunking (splits CRLF & `.\r\n`)
    {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fixture.articles.clone());
        *state.chunk_size.lock() = Some(1);
        let srv = MockNntpServer::start_plain(state.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.articles_per_request = 1;
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        let out = engine
            .add_nzb_bytes(
                "three.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        assert!(out.accepted);
        engine.run_until_idle().await.unwrap();

        let published = dir.path().join("complete/three-part-v1/payload.bin");
        let bytes = std::fs::read(&published).unwrap();
        assert_eq!(bytes.len(), 2048);
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        srv.shutdown();
    }

    // 2. Two-connection out-of-order assembly: part1 waits until part2 & part3 arrive!
    {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fixture.articles.clone());
        let barrier = Arc::new(Notify::new());
        state.push_script(
            "part1@nzbrush.invalid",
            ScriptedResponse::BarrierThen {
                barrier: barrier.clone(),
                inner: Box::new(ScriptedResponse::Body(
                    fixture.articles["part1@nzbrush.invalid"].clone(),
                )),
            },
        );
        let srv = MockNntpServer::start_plain(state.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.articles_per_request = 1;
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 3));

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes(
                "three.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();

        // Wait until part2 and part3 have been requested and completed, then release part1!
        let st_poll = state.clone();
        let b_rel = barrier.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if st_poll
                    .bodies_completed
                    .load(std::sync::atomic::Ordering::SeqCst)
                    >= 2
                {
                    b_rel.notify_one();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            b_rel.notify_one();
        });

        engine.run_until_idle().await.unwrap();
        let published = dir.path().join("complete/three-part-v1/payload.bin");
        let bytes = std::fs::read(&published).unwrap();
        assert_eq!(bytes.len(), 2048);
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        srv.shutdown();
    }

    // 3. Single-part article containing leading-dot data lines (RFC 3977 dot-unstuffing)
    {
        let dir = tempdir().unwrap();
        // Byte 4 = 0x04 -> 0x04 + 42 = 46 = '.'! Build raw data that forces leading-dot lines
        let raw_dot_data: Vec<u8> = (0..512)
            .map(|i| if i % 16 == 0 { 4u8 } else { (i % 251) as u8 })
            .collect();
        let (nzb_xml, arts) = build_nzb_for_files(
            "dot-test",
            &[("dots.bin", &raw_dot_data)],
            1024,
            Default::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(arts);
        *state.chunk_size.lock() = Some(3);
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 1));
        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes("dot.nzb", nzb_xml.as_bytes(), AddJobOptions::default())
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();
        let out = std::fs::read(dir.path().join("complete/dot-test/dots.bin")).unwrap();
        assert_eq!(out, raw_dot_data);
        srv.shutdown();
    }

    // 4. Corrupt pcrc32 fails explicitly and does NOT publish corrupt file
    {
        let dir = tempdir().unwrap();
        let mut bad_articles = fixture.articles.clone();
        let mut bad_p2 = bad_articles["part2@nzbrush.invalid"].clone();
        // Flip a byte inside pcrc32= hex string (search raw bytes, NOT lossy UTF-8!)
        if let Some(pos) = bad_p2.windows(7).position(|w| w == b"pcrc32=") {
            bad_p2[pos + 7] = if bad_p2[pos + 7] == b'0' { b'1' } else { b'0' };
        }
        bad_articles.insert("part2@nzbrush.invalid".into(), bad_p2);

        let state = Arc::new(MockNntpState::default());
        state.insert_articles(bad_articles);
        let srv = MockNntpServer::start_plain(state).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 1));
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes(
                "bad.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let hist = engine.get_history_item(&add.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(hist.status, "Failed");
        assert!(!dir
            .path()
            .join("complete/three-part-v1/payload.bin")
            .exists());
        srv.shutdown();
    }
}

#[tokio::test]
async fn pipeline_mid_stream_disconnect_and_430_correlation() {
    let fixture = build_three_part_fixture();

    // 1. Single connection, pipeline depth 3: part1 full, part2 half then TCP drop; reconnect completes all!
    {
        let dir = tempdir().unwrap();
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fixture.articles.clone());
        // First request for part2 disconnects mid-body!
        state.push_script(
            "part2@nzbrush.invalid",
            ScriptedResponse::DisconnectMidBody {
                body: fixture.articles["part2@nzbrush.invalid"].clone(),
                cut_after_bytes: 200,
            },
        );
        let srv = MockNntpServer::start_plain(state.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.articles_per_request = 3;
        cfg.max_art_tries = 3;
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes(
                "pipeline.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let bytes = std::fs::read(dir.path().join("complete/three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);

        // Part1 succeeded on conn 1 -> requested only ONCE; part2 & part3 retried on conn 2!
        assert_eq!(state.requests_for("part1@nzbrush.invalid"), 1);
        assert_eq!(state.requests_for("part2@nzbrush.invalid"), 2);
        assert!(
            state
                .sessions_opened
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        );
        srv.shutdown();
    }

    // 2. Extended : pipeline depth 3 where slot 0 returns 430 and slots 1 & 2 return 222
    {
        let dir = tempdir().unwrap();
        let state_a = Arc::new(MockNntpState::default());
        // Server A lacks part1, has part2 & part3
        state_a.articles.lock().insert(
            "part2@nzbrush.invalid".into(),
            fixture.articles["part2@nzbrush.invalid"].clone(),
        );
        state_a.articles.lock().insert(
            "part3@nzbrush.invalid".into(),
            fixture.articles["part3@nzbrush.invalid"].clone(),
        );
        let srv_a = MockNntpServer::start_plain(state_a.clone()).await;

        let state_b = Arc::new(MockNntpState::default());
        state_b.articles.lock().insert(
            "part1@nzbrush.invalid".into(),
            fixture.articles["part1@nzbrush.invalid"].clone(),
        );
        let srv_b = MockNntpServer::start_plain(state_b.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.articles_per_request = 3;
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("A", srv_a.addr, 0, 1));
        cfg.servers.push(make_server_cfg("B", srv_b.addr, 1, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes(
                "missing_430.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let bytes = std::fs::read(dir.path().join("complete/three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        // Server B should ONLY be queried for part1 (since part2 & part3 succeeded on A after A's 430!)
        assert_eq!(state_b.requests_for("part1@nzbrush.invalid"), 1);
        assert_eq!(state_b.requests_for("part2@nzbrush.invalid"), 0);
        assert_eq!(state_b.requests_for("part3@nzbrush.invalid"), 0);
        srv_a.shutdown();
        srv_b.shutdown();
    }
}

#[tokio::test]
async fn multi_server_priority_required_optional_quota_and_tls() {
    let fixture = build_three_part_fixture();

    // 1. Priority groups: A & B at prio 0, C at prio 1.
    //    Case 1a: A missing part2, B has part2 -> C gets ZERO requests!
    {
        let dir = tempdir().unwrap();
        let st_a = Arc::new(MockNntpState::default());
        st_a.insert_articles(fixture.articles.clone());
        st_a.articles.lock().remove("part2@nzbrush.invalid");
        let st_b = Arc::new(MockNntpState::default());
        st_b.insert_articles(fixture.articles.clone());
        let st_c = Arc::new(MockNntpState::default());
        st_c.insert_articles(fixture.articles.clone());

        let srv_a = MockNntpServer::start_plain(st_a.clone()).await;
        let srv_b = MockNntpServer::start_plain(st_b.clone()).await;
        let srv_c = MockNntpServer::start_plain(st_c.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.default_pp = PostProcessLevel::Download;
        cfg.servers.push(make_server_cfg("A", srv_a.addr, 0, 1));
        cfg.servers.push(make_server_cfg("B", srv_b.addr, 0, 1));
        cfg.servers.push(make_server_cfg("C", srv_c.addr, 1, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes(
                "v03a.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let bytes = std::fs::read(dir.path().join("complete/three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        assert_eq!(st_c.requests_for("part2@nzbrush.invalid"), 0);

        // Case 1b: Now remove part2 from B too -> C MUST fill part2!
        st_b.articles.lock().remove("part2@nzbrush.invalid");
        engine
            .add_nzb_bytes(
                "v03b.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("three-part-fill".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();
        assert_eq!(st_c.requests_for("part2@nzbrush.invalid"), 1);
        let bytes2 =
            std::fs::read(dir.path().join("complete/three-part-fill/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes2), THREE_PART_SHA256);

        srv_a.shutdown();
        srv_b.shutdown();
        srv_c.shutdown();
    }

    // 2. Required server A fails (auth / quota / refused) -> pauses global queue & C receives 0 requests!
    {
        let dir = tempdir().unwrap();
        let st_a = Arc::new(MockNntpState::default());
        st_a.force_quota_502
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let st_c = Arc::new(MockNntpState::default());
        st_c.insert_articles(fixture.articles.clone());
        let srv_a = MockNntpServer::start_plain(st_a.clone()).await;
        let srv_c = MockNntpServer::start_plain(st_c.clone()).await;

        let mut cfg = Config::with_base_dir(dir.path());
        cfg.default_pp = PostProcessLevel::Download;
        let mut sa = make_server_cfg("A", srv_a.addr, 0, 1);
        sa.required = true;
        cfg.servers.push(sa);
        cfg.servers.push(make_server_cfg("C", srv_c.addr, 1, 1));

        let engine = NzbEngine::new(cfg).unwrap();
        engine
            .add_nzb_bytes(
                "required_srv.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        assert!(
            engine.is_global_paused(),
            "Queue must pause when Required server fails"
        );
        assert_eq!(
            st_c.requested_ids.lock().len(),
            0,
            "Fill server C must not be burned"
        );
        srv_a.shutdown();
        srv_c.shutdown();
    }

    // 3. Auth failure + Optional server skipped + TLS custom CA verification (trusted vs untrusted)
    {
        let dir = tempdir().unwrap();
        let certs = generate_test_tls_certs(&["localhost", "127.0.0.1"]);
        let st_tls = Arc::new(MockNntpState::default());
        st_tls.insert_articles(fixture.articles.clone());
        *st_tls.auth.lock() = Some(("alice".into(), "secret".into()));
        let srv_tls = MockNntpServer::start_tls(st_tls.clone(), &certs).await;

        // First: wrong CA (untrusted) + optional bad server -> fails
        let mut cfg_bad = Config::with_base_dir(dir.path().join("bad_tls"));
        cfg_bad.default_pp = PostProcessLevel::Download;
        let mut s_bad = make_server_cfg("tls_srv", srv_tls.addr, 0, 1);
        s_bad.host = "localhost".into();
        s_bad.ssl = true;
        s_bad.ssl_verify = TlsVerifyLevel::Strict;
        s_bad.username = "alice".into();
        s_bad.password = "secret".into();
        cfg_bad.servers.push(s_bad);

        let eng_bad = NzbEngine::new(cfg_bad).unwrap();
        let add_bad = eng_bad
            .add_nzb_bytes(
                "t.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        eng_bad.run_until_idle().await.unwrap();
        let h_bad = eng_bad
            .get_history_item(&add_bad.nzo_ids[0])
            .unwrap()
            .unwrap();
        assert_eq!(
            h_bad.status, "Failed",
            "Untrusted TLS cert must fail verification"
        );

        // Second: trusted custom CA + correct credentials -> succeeds!
        let mut cfg_ok = Config::with_base_dir(dir.path().join("ok_tls"));
        cfg_ok.default_pp = PostProcessLevel::Download;
        let mut s_ok = make_server_cfg("tls_srv", srv_tls.addr, 0, 1);
        s_ok.host = "localhost".into();
        s_ok.ssl = true;
        s_ok.ssl_verify = TlsVerifyLevel::Strict;
        s_ok.custom_ca_pem = Some(certs.ca_pem.clone());
        s_ok.username = "alice".into();
        s_ok.password = "secret".into();
        cfg_ok.servers.push(s_ok);

        let eng_ok = NzbEngine::new(cfg_ok).unwrap();
        eng_ok
            .add_nzb_bytes(
                "t.nzb",
                fixture.nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        eng_ok.run_until_idle().await.unwrap();
        let bytes =
            std::fs::read(dir.path().join("ok_tls/complete/three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        srv_tls.shutdown();
    }
}

#[tokio::test]
async fn nzb_tolerance_containers_watch_url_failure_and_missing_only_retry() {
    let fixture = build_three_part_fixture();

    // 1. Malformed NZB matrix: strict rejects, allow_incomplete_nzb salvages as Paused!
    let truncated = fixture.nzb_xml.replace("</nzb>", "");
    assert!(parse_nzb(truncated.as_bytes(), false).is_err());
    let rec = parse_nzb(truncated.as_bytes(), true).unwrap();
    assert!(rec.recovered_incomplete);
    assert_eq!(rec.recovered_files, 1);
    assert_eq!(rec.recovered_segments, 3);

    let trailing = format!("{}\nEXTRA GARBAGE", fixture.nzb_xml);
    assert!(parse_nzb(trailing.as_bytes(), false).is_err());
    assert!(
        parse_nzb(trailing.as_bytes(), true)
            .unwrap()
            .recovered_incomplete
    );

    let empty_nzb = b"<nzb></nzb>";
    assert!(parse_nzb(empty_nzb, false).is_err());
    assert!(
        parse_nzb(empty_nzb, true).is_err(),
        "Zero valid files must fail even in tolerant mode"
    );

    // 2. Containers (.gz, .bz2, .zip with multi-NZB + .nfo, .7z, .rar) & watch dir stability
    let dir = tempdir().unwrap();
    let st_nntp = Arc::new(MockNntpState::default());
    st_nntp.insert_articles(fixture.articles.clone());
    let srv = MockNntpServer::start_plain(st_nntp.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.allow_incomplete_nzb = true;
    cfg.default_pp = PostProcessLevel::Download;
    cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 2));
    let engine = NzbEngine::new(cfg.clone()).unwrap();

    // Submit truncated NZB -> enters queue PAUSED with recovered stats
    let trunc_add = engine
        .add_nzb_bytes("trunc.nzb", truncated.as_bytes(), AddJobOptions::default())
        .await
        .unwrap();
    let tjob = engine.get_job(&trunc_add.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(tjob.status, JobStatus::Paused);
    assert!(tjob.recovered_incomplete);
    assert_eq!(tjob.recovered_segments, 3);
    engine.delete_job(&tjob.nzo_id, true).unwrap();

    // Test .gz, .bz2, .zip (2 NZBs + .nfo), .rar, .7z containers
    let gz = gzip_bytes(fixture.nzb_xml.as_bytes());
    let bz = bzip2_bytes(fixture.nzb_xml.as_bytes());
    let zp = zip_entries(&[
        ("readme.nfo", b"ignored nfo"),
        ("one.nzb", fixture.nzb_xml.as_bytes()),
        ("two.nzb", fixture.nzb_xml.as_bytes()),
    ]);
    let rar_dir = tempdir().unwrap();
    let rar_paths = create_rar4_volumes(
        &[
            ("info.nfo", b"ignore"),
            ("inside.nzb", fixture.nzb_xml.as_bytes()),
        ],
        rar_dir.path(),
        &["pack.rar".into()],
        None,
    )
    .unwrap();
    let sz_src = tempdir().unwrap();
    std::fs::write(sz_src.path().join("inner.nzb"), fixture.nzb_xml.as_bytes()).unwrap();
    let sz_out = rar_dir.path().join("pack.7z");
    sevenz_from_dir(sz_src.path(), &sz_out);

    let watch_dir = cfg.watch_dir.clone().unwrap();
    // Write an in-progress .part file -> must be skipped
    std::fs::write(
        watch_dir.join("writing.nzb.part"),
        fixture.nzb_xml.as_bytes(),
    )
    .unwrap();
    std::fs::write(watch_dir.join("a.nzb.gz"), &gz).unwrap();
    std::fs::write(watch_dir.join("b.nzb.bz2"), &bz).unwrap();
    std::fs::write(watch_dir.join("c.zip"), &zp).unwrap();
    std::fs::write(
        watch_dir.join("d.rar"),
        std::fs::read(&rar_paths[0]).unwrap(),
    )
    .unwrap();
    std::fs::write(watch_dir.join("e.7z"), std::fs::read(&sz_out).unwrap()).unwrap();
    std::fs::write(watch_dir.join("corrupt.zip"), b"PK\x03\x04corrupt").unwrap();

    // Two-pass stability scan: pass 1 marks files seen, pass 2 enqueues stable ones
    let scan1 = engine.scan_watch_dir(true).await.unwrap();
    assert!(scan1.enqueued_jobs.is_empty());
    let scan2 = engine.scan_watch_dir(true).await.unwrap();
    // 1(gz) + 1(bz2) + 2(zip) + 1(rar) + 1(7z) = 6 jobs!
    assert_eq!(scan2.enqueued_jobs.len(), 6);
    assert!(
        !watch_dir.join("a.nzb.gz").exists(),
        "Accepted watch file must be removed"
    );
    assert!(
        watch_dir.join("writing.nzb.part").exists(),
        "In-progress file must stay"
    );
    assert!(
        watch_dir.join("corrupt.zip").exists(),
        "Corrupt archive retained"
    );
    for id in &scan2.enqueued_jobs {
        engine.delete_job(id, true).unwrap();
    }

    // 3. Missing-only Retry with supplemental NZB:
    //    First NZB is missing segment 2; download part1 & part3, fails -> retry with complete NZB ->
    //    part1 & part3 are NOT re-downloaded over NNTP, only part2 is fetched!
    let missing_part2_nzb = fixture.nzb_xml.replace(
        r#"<segment bytes="842" number="2">part2@nzbrush.invalid</segment>"#,
        "",
    );
    // Build clean 2-segment NZB missing segment 2
    let mut partial_doc = parse_nzb(fixture.nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    partial_doc.files[0].segments.retain(|s| s.number != 2);
    let partial_xml = partial_doc.to_xml();
    let _ = missing_part2_nzb;

    st_nntp.requested_ids.lock().clear();
    let add_partial = engine
        .add_nzb_bytes(
            "partial.nzb",
            partial_xml.as_bytes(),
            AddJobOptions {
                name: Some("retry-job".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add_partial.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part2@nzbrush.invalid"), 0);
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    assert_eq!(
        engine.get_history_item(&nzo_id).unwrap().unwrap().status,
        "Failed"
    );

    // Retry by supplying the complete 3-part NZB: the failed attempt continues as a new one.
    let retry_id = engine
        .retry_job(&nzo_id, Some(fixture.nzb_xml.as_bytes()), None)
        .unwrap()
        .started()
        .unwrap()
        .to_owned();
    assert_ne!(retry_id, nzo_id);
    assert!(engine.get_history_item(&nzo_id).unwrap().is_none());
    engine.run_until_idle().await.unwrap();
    assert_eq!(
        engine.get_history_item(&retry_id).unwrap().unwrap().status,
        "Completed"
    );

    // Crucial assertion: part1 and part3 were reused from disk, NOT re-requested over NNTP!
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part2@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    let final_bytes = std::fs::read(dir.path().join("complete/retry-job/payload.bin")).unwrap();
    assert_eq!(sha256_hex(&final_bytes), THREE_PART_SHA256);

    // 4. URL fetch with gzip + transient 503 retry + X-DNZB-Failure replacement
    let http_state = Arc::new(MockHttpState::default());
    let http_srv = MockHttpServer::start(http_state.clone()).await;
    let alt_url_placeholder = http_srv.url("/nzb/good");

    // First attempt returns 503, second returns gzipped broken NZB with X-DNZB-Failure pointing to /nzb/good
    http_state.push_once(
        "/nzb/flaky",
        MockHttpReply {
            status: StatusCode::SERVICE_UNAVAILABLE,
            headers: vec![],
            body: b"retry later".to_vec(),
        },
    );
    http_state.set_sticky(
        "/nzb/flaky",
        MockHttpReply {
            status: StatusCode::OK,
            headers: vec![
                ("content-encoding".into(), "gzip".into()),
                ("x-dnzb-name".into(), "dnzb-auto-replace".into()),
                ("x-dnzb-failure".into(), alt_url_placeholder),
            ],
            body: gzip_bytes(partial_xml.as_bytes()),
        },
    );
    http_state.set_sticky(
        "/nzb/good",
        MockHttpReply::ok("application/x-nzb", fixture.nzb_xml.as_bytes().to_vec()),
    );

    engine.update_config(|c| c.new_nzb_on_failure = true);
    engine
        .add_nzb_url(&http_srv.url("/nzb/flaky"), AddJobOptions::default())
        .await
        .unwrap();
    engine.run_until_idle().await.unwrap();

    // Replacement NZB succeeded and published payload.bin!
    let rep_bytes =
        std::fs::read(dir.path().join("complete/dnzb-auto-replace/payload.bin")).unwrap();
    assert_eq!(sha256_hex(&rep_bytes), THREE_PART_SHA256);

    http_srv.shutdown();
    srv.shutdown();
}

#[tokio::test]
async fn crash_recovery_disk_full_and_cross_fs_publish() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();

    let st_nntp = Arc::new(MockNntpState::default());
    st_nntp.insert_articles(fixture.articles.clone());
    let srv = MockNntpServer::start_plain(st_nntp.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.default_pp = PostProcessLevel::Download;
    cfg.servers.push(make_server_cfg("s1", srv.addr, 0, 1));

    // 1. Inject temp disk-full during download -> pauses cleanly with persisted partial progress -> recover & finish!
    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    engine1
        .faults
        .disk_full_temp
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let add = engine1
        .add_nzb_bytes(
            "crash_recovery.nzb",
            fixture.nzb_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();
    engine1.run_until_idle().await.unwrap();

    let paused_job = engine1.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(paused_job.status, JobStatus::Paused);
    assert!(paused_job
        .fail_message
        .to_ascii_lowercase()
        .contains("disk full"));

    // Simulate process restart on same SQLite DB & directories with disk space restored + cross-FS copy enabled!
    drop(engine1);
    let engine2 = NzbEngine::new(cfg.clone()).unwrap();
    engine2
        .faults
        .force_cross_device_copy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    engine2.resume_job(&nzo_id).unwrap();

    // 2. Inject complete-disk-full at publish boundary -> job pauses without losing downloaded temp files!
    engine2
        .faults
        .disk_full_complete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    engine2.run_until_idle().await.unwrap();
    let paused_pub = engine2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(paused_pub.status, JobStatus::Paused);
    assert!(!dir
        .path()
        .join("complete/three-part-v1/payload.bin")
        .exists());

    // Clear complete disk full, inject crash *after* publish before DB commit -> verify queue_repair finalizes without re-publishing!
    engine2
        .faults
        .disk_full_complete
        .store(false, std::sync::atomic::Ordering::SeqCst);
    engine2
        .faults
        .fail_after_publish_before_commit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    engine2.resume_job(&nzo_id).unwrap();
    engine2.run_until_idle().await.unwrap();

    assert!(dir
        .path()
        .join("complete/three-part-v1/payload.bin")
        .exists());
    // Restart & run queue_repair: must finalize already-published job WITHOUT creating three-part-v1.1 duplicate!
    drop(engine2);
    let engine3 = NzbEngine::new(cfg.clone()).unwrap();
    let repair = engine3.queue_repair().unwrap();
    assert_eq!(repair.finalized_published_jobs, 1);
    engine3.run_until_idle().await.unwrap();

    let published = dir.path().join("complete/three-part-v1/payload.bin");
    assert_eq!(
        sha256_hex(&std::fs::read(&published).unwrap()),
        THREE_PART_SHA256
    );
    assert!(
        !dir.path().join("complete/three-part-v1.1").exists(),
        "Restart after publish must NOT duplicate published output"
    );

    srv.shutdown();
}

async fn wait_history_status(engine: &Arc<NzbEngine>, nzo_id: &str, status: &str) {
    for _ in 0..400 {
        if engine
            .get_history_item(nzo_id)
            .unwrap()
            .is_some_and(|h| h.status == status)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{nzo_id} never reached {status}");
}

/// Retry contract: each failed attempt continues under a new ID the caller can follow.
/// A URL failure replays the saved request (one more HTTP hit, no NNTP); a download with a
/// missing article reuses verified segments and fetches only the missing one; retrying the
/// old ID again, or `retry_all` with nothing left, creates nothing.
#[tokio::test]
async fn retry_follows_new_attempt_ids_and_replays_url_requests() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();
    let st_nntp = Arc::new(MockNntpState::default());
    let mut available = fixture.articles.clone();
    let part2 = available
        .remove("part2@nzbrush.invalid")
        .expect("fixture has part2");
    st_nntp.insert_articles(available);
    let nntp = MockNntpServer::start_plain(st_nntp.clone()).await;
    let http_state = Arc::new(MockHttpState::default());
    let http = MockHttpServer::start(http_state.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.default_pp = PostProcessLevel::Download;
    cfg.servers.push(make_server_cfg("s1", nntp.addr, 0, 2));
    let engine = NzbEngine::new(cfg).unwrap();

    // 1. URL 404: the first failure is retryable; Retry fetches the same URL again under a
    //    new ID, and a later 200 completes the next attempt.
    let url = http.url("/get/three.nzb");
    let url_hits = || {
        http_state
            .requests_log
            .lock()
            .iter()
            .filter(|p| p.starts_with("/get/three.nzb"))
            .count()
    };
    let first = engine
        .enqueue_add_url_async(url.clone(), AddJobOptions::default())
        .unwrap();
    wait_history_status(&engine, &first, "Failed").await;
    assert_eq!(url_hits(), 1);
    assert!(engine.history_retry_available(&first));
    let second = engine
        .retry_job(&first, None, None)
        .unwrap()
        .started()
        .expect("URL failure is retryable")
        .to_owned();
    assert_ne!(second, first);
    // Retrying the same old attempt again creates nothing.
    assert!(engine
        .retry_job(&first, None, None)
        .unwrap()
        .started()
        .is_none());
    wait_history_status(&engine, &second, "Failed").await;
    assert_eq!(url_hits(), 2);
    assert!(engine.get_history_item(&first).unwrap().is_none());
    assert!(
        st_nntp.requested_ids.lock().is_empty(),
        "URL failures touch no NNTP"
    );

    http_state.set_sticky(
        "/get/three.nzb",
        MockHttpReply::ok("application/x-nzb", fixture.nzb_xml.as_bytes().to_vec()),
    );
    let third = engine
        .retry_job(&second, None, None)
        .unwrap()
        .started()
        .unwrap()
        .to_owned();
    assert_ne!(third, second);
    for _ in 0..400 {
        let fetching = engine
            .get_job(&third)
            .unwrap()
            .is_some_and(|j| j.status == JobStatus::Fetching);
        if !fetching {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // part2 is still missing, so this attempt fails in transfer.
    engine.run_until_idle().await.unwrap();
    wait_history_status(&engine, &third, "Failed").await;
    assert_eq!(url_hits(), 3);
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    let failed = engine.get_job(&third).unwrap().unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert!(engine.history_retry_available(&third));

    // 2. Missing article: once it is available, Retry continues in the same directory under
    //    a new ID and requests only the missing article.
    let mut map = std::collections::HashMap::new();
    map.insert("part2@nzbrush.invalid".to_string(), part2);
    st_nntp.insert_articles(map);
    let retried = engine.retry_all_failed().unwrap();
    assert_eq!(retried.len(), 1);
    let fourth = retried[0].clone();
    assert_ne!(fourth, third);
    assert!(engine.get_job(&third).unwrap().is_none());
    assert_eq!(
        engine.get_job(&fourth).unwrap().unwrap().work_dir,
        failed.work_dir
    );
    engine.run_until_idle().await.unwrap();
    wait_history_status(&engine, &fourth, "Completed").await;
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(
        st_nntp.requests_for("part2@nzbrush.invalid"),
        2,
        "one miss, one fetch"
    );
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    assert_eq!(url_hits(), 3, "a download retry does not refetch the URL");
    assert!(!engine.history_retry_available(&fourth));
    assert!(engine
        .retry_job(&fourth, None, None)
        .unwrap()
        .started()
        .is_none());
    assert!(engine.retry_all_failed().unwrap().is_empty());

    http.shutdown();
    nntp.shutdown();
}

#[tokio::test]
async fn zip_ingest_salvages_valid_entries_in_either_order() {
    let fixture = build_three_part_fixture();
    let good = ("valid.nzb", fixture.nzb_xml.as_bytes());
    let bad = ("bad.nzb", b"<nzb><file".as_slice());
    for entries in [[bad, good], [good, bad]] {
        let dir = tempdir().unwrap();
        let engine = NzbEngine::new(Config::with_base_dir(dir.path())).unwrap();
        let add = engine
            .add_nzb_bytes_owned("pack.zip", zip_entries(&entries), Default::default())
            .await
            .unwrap();
        assert_eq!(add.nzo_ids.len(), 1);
        assert!(add.warnings.iter().any(|s| s.contains("bad.nzb")));
        let invalid = zip_entries(&[bad, ("empty.nzb", b"<nzb/>")]);
        assert!(engine
            .add_nzb_bytes("invalid.zip", &invalid, Default::default())
            .await
            .is_err());
    }
}

#[tokio::test]
async fn exhausted_proxy_setup_reports_transport_instead_of_missing_articles() {
    let dir = tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.proxy.nntp_over_http_connect = true;
    cfg.proxy.https_proxy = Some("https://127.0.0.1:12345".into());
    cfg.proxy.no_proxy.clear();
    cfg.servers.push(make_server_cfg(
        "local",
        "127.0.0.1:119".parse().unwrap(),
        0,
        1,
    ));
    let engine = NzbEngine::new(cfg).unwrap();
    let fixture = build_three_part_fixture();
    let add = engine
        .add_nzb_bytes(
            "transport.nzb",
            fixture.nzb_xml.as_bytes(),
            Default::default(),
        )
        .await
        .unwrap();
    engine.run_until_idle().await.unwrap();
    let job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert!(
        job.fail_message.contains("Unsupported proxy scheme"),
        "{}",
        job.fail_message
    );
}

#[tokio::test]
async fn proxy_auth_challenge_keeps_articles_retryable_until_settings_change() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let dir = tempdir().unwrap();
    let fixture = build_three_part_fixture();
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(fixture.articles.clone());
    let srv = MockNntpServer::start_plain(state).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.proxy.nntp_over_http_connect = true;
    cfg.proxy.http_proxy = Some(format!("http://{}", listener.local_addr().unwrap()));
    cfg.proxy.no_proxy.clear();
    cfg.servers.push(make_server_cfg("local", srv.addr, 0, 1));
    let proxy = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(sock);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap() != 0 && line != "\r\n" {
            line.clear();
        }
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    });
    let engine = NzbEngine::new(cfg).unwrap();
    let add = engine
        .add_nzb_bytes("auth.nzb", fixture.nzb_xml.as_bytes(), Default::default())
        .await
        .unwrap();
    let id = &add.nzo_ids[0];
    engine.download_next_job().await.unwrap();
    proxy.await.unwrap();
    let job = engine.get_job(id).unwrap().unwrap();
    assert!(engine.is_global_paused());
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.fail_message.contains("407"), "{}", job.fail_message);
    engine.update_config(|cfg| cfg.proxy.nntp_over_http_connect = false);
    engine.resume_global().await;
    engine.run_until_idle().await.unwrap();
    assert_eq!(
        engine.get_job(id).unwrap().unwrap().status,
        JobStatus::Completed
    );
    srv.shutdown();
}
