mod common;

use axum::http::StatusCode;
use common::EngineTestHarness;
use nzbrush_core::archive::create_rar4_volumes;
use nzbrush_core::config::{Config, PostProcessLevel, TlsVerifyLevel};
use nzbrush_core::nzb::parse_nzb;
use nzbrush_core::state::JobStatus;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{
    build_nzb_simple, build_three_part_fixture, bzip2_bytes, gzip_bytes, named_server_cfg,
    sevenz_from_dir, sha256_hex, zip_entries, THREE_PART_SHA256,
};
use nzbrush_testkit::mock_http::{MockHttpReply, MockHttpServer, MockHttpState};
use nzbrush_testkit::mock_nntp::{
    generate_test_tls_certs, MockNntpServer, MockNntpState, ScriptedResponse,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;

#[tokio::test]
async fn offline_download_out_of_order_chunking_dot_unstuff_and_corrupt_checks() {
    let fixture = build_three_part_fixture();

    // 1. Single-connection ordered download with 1-byte TCP chunking (splits CRLF & `.\r\n`)
    {
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fixture.articles.clone());
        *state.chunk_size.lock() = Some(1);
        let h = EngineTestHarness::builder()
            .with_state(state)
            .server_name("s1")
            .connections(1)
            .articles_per_request(1)
            .pp(PostProcessLevel::Download)
            .build()
            .await;
        let out = h.add_nzb("three.nzb", &fixture.nzb_xml).await;
        assert!(out.accepted);
        h.run_until_idle().await;

        let bytes = std::fs::read(h.complete_dir().join("three-part-v1/payload.bin")).unwrap();
        assert_eq!(bytes.len(), 2048);
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
    }

    // 2. Two-connection out-of-order assembly: part1 waits until part2 & part3 arrive!
    {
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
        let h = EngineTestHarness::builder()
            .with_state(Arc::clone(&state))
            .server_name("s1")
            .connections(3)
            .articles_per_request(1)
            .pp(PostProcessLevel::Download)
            .build()
            .await;
        h.add_nzb("three.nzb", &fixture.nzb_xml).await;

        let st_poll = Arc::clone(&state);
        let b_rel = barrier.clone();
        tokio::spawn(async move {
            for _ in 0..100 {
                if st_poll.bodies_completed.load(Ordering::SeqCst) >= 2 {
                    b_rel.notify_one();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            b_rel.notify_one();
        });

        h.run_until_idle().await;
        let bytes = std::fs::read(h.complete_dir().join("three-part-v1/payload.bin")).unwrap();
        assert_eq!(bytes.len(), 2048);
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
    }

    // 3. Single-part article containing leading-dot data lines (RFC 3977 dot-unstuffing)
    {
        let raw_dot_data: Vec<u8> = (0..512)
            .map(|i| if i % 16 == 0 { 4u8 } else { (i % 251) as u8 })
            .collect();
        let (nzb_xml, arts) = build_nzb_simple("dot-test", &[("dots.bin", &raw_dot_data)], 1024);
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(arts);
        *state.chunk_size.lock() = Some(3);

        let h = EngineTestHarness::builder()
            .with_state(state)
            .server_name("s1")
            .connections(1)
            .pp(PostProcessLevel::Download)
            .build()
            .await;
        h.run_nzb("dot.nzb", &nzb_xml).await;
        let out = std::fs::read(h.complete_dir().join("dot-test/dots.bin")).unwrap();
        assert_eq!(out, raw_dot_data);
    }

    // 4. Corrupt pcrc32 fails explicitly and does NOT publish corrupt file
    {
        let mut bad_articles = fixture.articles.clone();
        let mut bad_p2 = bad_articles["part2@nzbrush.invalid"].clone();
        if let Some(pos) = bad_p2.windows(7).position(|w| w == b"pcrc32=") {
            bad_p2[pos + 7] = if bad_p2[pos + 7] == b'0' { b'1' } else { b'0' };
        }
        bad_articles.insert("part2@nzbrush.invalid".into(), bad_p2);

        let h = EngineTestHarness::builder()
            .articles(bad_articles)
            .server_name("s1")
            .connections(1)
            .pp(PostProcessLevel::Download)
            .build()
            .await;
        let (nzo_id, _) = h.run_nzb("bad.nzb", &fixture.nzb_xml).await;

        assert_eq!(h.history(&nzo_id).status, "Failed");
        assert!(!h.complete_dir().join("three-part-v1/payload.bin").exists());
    }
}

#[tokio::test]
async fn pipeline_mid_stream_disconnect_and_430_correlation() {
    let fixture = build_three_part_fixture();

    // 1. Single connection, pipeline depth 3: part1 full, part2 half then TCP drop; reconnect completes all!
    {
        let state = Arc::new(MockNntpState::default());
        state.insert_articles(fixture.articles.clone());
        state.push_script(
            "part2@nzbrush.invalid",
            ScriptedResponse::DisconnectMidBody {
                body: fixture.articles["part2@nzbrush.invalid"].clone(),
                cut_after_bytes: 200,
            },
        );

        let h = EngineTestHarness::builder()
            .with_state(Arc::clone(&state))
            .server_name("s1")
            .connections(1)
            .articles_per_request(3)
            .pp(PostProcessLevel::Download)
            .configure(|cfg| cfg.max_art_tries = 3)
            .build()
            .await;
        h.run_nzb("pipeline.nzb", &fixture.nzb_xml).await;

        let bytes = std::fs::read(h.complete_dir().join("three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        assert_eq!(state.requests_for("part1@nzbrush.invalid"), 1);
        assert_eq!(state.requests_for("part2@nzbrush.invalid"), 2);
        assert!(state.sessions_opened.load(Ordering::SeqCst) >= 2);
    }

    // 2. Pipeline depth 3 where slot 0 returns 430 and slots 1 & 2 return 222
    {
        let state_a = Arc::new(MockNntpState::default());
        state_a.articles.lock().insert(
            "part2@nzbrush.invalid".into(),
            fixture.articles["part2@nzbrush.invalid"].clone(),
        );
        state_a.articles.lock().insert(
            "part3@nzbrush.invalid".into(),
            fixture.articles["part3@nzbrush.invalid"].clone(),
        );

        let state_b = Arc::new(MockNntpState::default());
        state_b.articles.lock().insert(
            "part1@nzbrush.invalid".into(),
            fixture.articles["part1@nzbrush.invalid"].clone(),
        );

        let h = EngineTestHarness::builder()
            .with_state(Arc::clone(&state_a))
            .server_name("A")
            .connections(1)
            .articles_per_request(3)
            .pp(PostProcessLevel::Download)
            .add_plain_server(Arc::clone(&state_b), |s| {
                s.name = "B".into();
                s.display_name = "B".into();
                s.connections = 1;
            })
            .build()
            .await;
        h.run_nzb("missing_430.nzb", &fixture.nzb_xml).await;

        let bytes = std::fs::read(h.complete_dir().join("three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        assert_eq!(state_b.requests_for("part1@nzbrush.invalid"), 1);
        assert_eq!(state_b.requests_for("part2@nzbrush.invalid"), 0);
        assert_eq!(state_b.requests_for("part3@nzbrush.invalid"), 0);
    }
}

#[tokio::test]
async fn multi_server_priority_required_optional_quota_and_tls() {
    let fixture = build_three_part_fixture();

    // 1. Priority groups: A & B at prio 0, C at prio 1.
    {
        let st_a = Arc::new(MockNntpState::default());
        st_a.insert_articles(fixture.articles.clone());
        st_a.articles.lock().remove("part2@nzbrush.invalid");
        let st_b = Arc::new(MockNntpState::default());
        st_b.insert_articles(fixture.articles.clone());
        let st_c = Arc::new(MockNntpState::default());
        st_c.insert_articles(fixture.articles.clone());

        let h = EngineTestHarness::builder()
            .with_state(Arc::clone(&st_a))
            .server_name("A")
            .connections(1)
            .pp(PostProcessLevel::Download)
            .add_plain_server(Arc::clone(&st_b), |s| {
                s.name = "B".into();
                s.display_name = "B".into();
                s.connections = 1;
                s.priority = 0;
            })
            .add_plain_server(Arc::clone(&st_c), |s| {
                s.name = "C".into();
                s.display_name = "C".into();
                s.connections = 1;
                s.priority = 1;
            })
            .build()
            .await;
        h.run_nzb("v03a.nzb", &fixture.nzb_xml).await;

        let bytes = std::fs::read(h.complete_dir().join("three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
        assert_eq!(st_c.requests_for("part2@nzbrush.invalid"), 0);

        // Now remove part2 from B too -> C MUST fill part2!
        st_b.articles.lock().remove("part2@nzbrush.invalid");
        h.run_nzb_with_opts(
            "v03b.nzb",
            &fixture.nzb_xml,
            AddJobOptions {
                name: Some("three-part-fill".into()),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(st_c.requests_for("part2@nzbrush.invalid"), 1);
        let bytes2 = std::fs::read(h.complete_dir().join("three-part-fill/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes2), THREE_PART_SHA256);
    }

    // 2. Required server A fails -> pauses global queue & C receives 0 requests!
    {
        let st_a = Arc::new(MockNntpState::default());
        st_a.force_quota_502.store(true, Ordering::SeqCst);
        let st_c = Arc::new(MockNntpState::default());
        st_c.insert_articles(fixture.articles.clone());

        let h = EngineTestHarness::builder()
            .with_state(Arc::clone(&st_a))
            .server_name("A")
            .connections(1)
            .primary_server_cfg(|s| s.required = true)
            .pp(PostProcessLevel::Download)
            .add_plain_server(Arc::clone(&st_c), |s| {
                s.name = "C".into();
                s.display_name = "C".into();
                s.connections = 1;
            })
            .build()
            .await;
        h.run_nzb("required_srv.nzb", &fixture.nzb_xml).await;

        assert!(
            h.engine.is_global_paused(),
            "Queue must pause when Required server fails"
        );
        assert_eq!(
            st_c.requested_ids.lock().len(),
            0,
            "Fill server C must not be burned"
        );
    }

    // 3. Auth failure + TLS custom CA verification (trusted vs untrusted)
    {
        let certs = generate_test_tls_certs(&["localhost", "127.0.0.1"]);
        let st_tls = Arc::new(MockNntpState::default());
        st_tls.insert_articles(fixture.articles.clone());
        *st_tls.auth.lock() = Some(("alice".into(), "secret".into()));
        let srv_tls = MockNntpServer::start_tls(st_tls, &certs).await;
        let tls_port = srv_tls.addr.port();

        let h_bad = EngineTestHarness::builder()
            .no_primary_server()
            .pp(PostProcessLevel::Download)
            .configure(move |cfg| {
                let mut s = named_server_cfg("tls_srv", tls_port, 1, 0);
                s.host = "localhost".into();
                s.ssl = true;
                s.ssl_verify = TlsVerifyLevel::Strict;
                s.username = "alice".into();
                s.password = "secret".into();
                cfg.servers.push(s);
            })
            .build()
            .await;
        let (bad_id, _) = h_bad.run_nzb("t.nzb", &fixture.nzb_xml).await;
        assert_eq!(
            h_bad.history(&bad_id).status,
            "Failed",
            "Untrusted TLS cert must fail verification"
        );

        let ca_pem = certs.ca_pem.clone();
        let h_ok = EngineTestHarness::builder()
            .no_primary_server()
            .pp(PostProcessLevel::Download)
            .configure(move |cfg| {
                let mut s = named_server_cfg("tls_srv", tls_port, 1, 0);
                s.host = "localhost".into();
                s.ssl = true;
                s.ssl_verify = TlsVerifyLevel::Strict;
                s.custom_ca_pem = Some(ca_pem);
                s.username = "alice".into();
                s.password = "secret".into();
                cfg.servers.push(s);
            })
            .build()
            .await;
        h_ok.run_nzb("t.nzb", &fixture.nzb_xml).await;
        let bytes = std::fs::read(h_ok.complete_dir().join("three-part-v1/payload.bin")).unwrap();
        assert_eq!(sha256_hex(&bytes), THREE_PART_SHA256);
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
    assert!(parse_nzb(trailing.as_bytes(), true).unwrap().recovered_incomplete);

    let empty_nzb = b"<nzb></nzb>";
    assert!(parse_nzb(empty_nzb, false).is_err());
    assert!(
        parse_nzb(empty_nzb, true).is_err(),
        "Zero valid files must fail even in tolerant mode"
    );

    // 2. Containers (.gz, .bz2, .zip with multi-NZB + .nfo, .7z, .rar) & watch dir stability
    let st_nntp = Arc::new(MockNntpState::default());
    st_nntp.insert_articles(fixture.articles.clone());
    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&st_nntp))
        .server_name("s1")
        .pp(PostProcessLevel::Download)
        .configure(|cfg| cfg.allow_incomplete_nzb = true)
        .build()
        .await;

    let trunc_add = h.add_nzb("trunc.nzb", &truncated).await;
    let tjob = h.job(&trunc_add.nzo_ids[0]);
    assert_eq!(tjob.status, JobStatus::Paused);
    assert!(tjob.recovered_incomplete);
    assert_eq!(tjob.recovered_segments, 3);
    h.engine.delete_job(&tjob.nzo_id, true).unwrap();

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

    let watch_dir = h.engine.config_snapshot().watch_dir.unwrap();
    std::fs::write(watch_dir.join("writing.nzb.part"), fixture.nzb_xml.as_bytes()).unwrap();
    std::fs::write(watch_dir.join("a.nzb.gz"), &gz).unwrap();
    std::fs::write(watch_dir.join("b.nzb.bz2"), &bz).unwrap();
    std::fs::write(watch_dir.join("c.zip"), &zp).unwrap();
    std::fs::write(watch_dir.join("d.rar"), std::fs::read(&rar_paths[0]).unwrap()).unwrap();
    std::fs::write(watch_dir.join("e.7z"), std::fs::read(&sz_out).unwrap()).unwrap();
    std::fs::write(watch_dir.join("corrupt.zip"), b"PK\x03\x04corrupt").unwrap();

    let scan1 = h.engine.scan_watch_dir(true).await.unwrap();
    assert!(scan1.enqueued_jobs.is_empty());
    let scan2 = h.engine.scan_watch_dir(true).await.unwrap();
    assert_eq!(scan2.enqueued_jobs.len(), 6);
    assert!(!watch_dir.join("a.nzb.gz").exists(), "Accepted watch file must be removed");
    assert!(watch_dir.join("writing.nzb.part").exists(), "In-progress file must stay");
    assert!(watch_dir.join("corrupt.zip").exists(), "Corrupt archive retained");
    for id in &scan2.enqueued_jobs {
        h.engine.delete_job(id, true).unwrap();
    }

    // 3. Missing-only Retry with supplemental NZB
    let mut partial_doc = parse_nzb(fixture.nzb_xml.as_bytes(), false)
        .unwrap()
        .document;
    partial_doc.files[0].segments.retain(|s| s.number != 2);
    let partial_xml = partial_doc.to_xml();

    st_nntp.requested_ids.lock().clear();
    let (nzo_id, _) = h
        .run_nzb_with_opts(
            "partial.nzb",
            &partial_xml,
            AddJobOptions {
                name: Some("retry-job".into()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part2@nzbrush.invalid"), 0);
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    assert_eq!(h.history(&nzo_id).status, "Failed");

    let retry_id = h
        .engine
        .retry_job(&nzo_id, Some(fixture.nzb_xml.as_bytes()), None)
        .unwrap()
        .started()
        .unwrap()
        .to_owned();
    assert_ne!(retry_id, nzo_id);
    assert!(h.engine.get_history_item(&nzo_id).unwrap().is_none());
    h.run_until_idle().await;
    assert_eq!(h.history(&retry_id).status, "Completed");

    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part2@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    let final_bytes = std::fs::read(h.complete_dir().join("retry-job/payload.bin")).unwrap();
    assert_eq!(sha256_hex(&final_bytes), THREE_PART_SHA256);

    // 4. URL fetch with gzip + transient 503 retry + X-DNZB-Failure replacement
    let http_state = Arc::new(MockHttpState::default());
    let http_srv = MockHttpServer::start(http_state.clone()).await;
    let alt_url_placeholder = http_srv.url("/nzb/good");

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

    h.engine.update_config(|c| c.new_nzb_on_failure = true);
    h.engine
        .add_nzb_url(&http_srv.url("/nzb/flaky"), AddJobOptions::default())
        .await
        .unwrap();
    h.run_until_idle().await;

    let rep_bytes = std::fs::read(h.complete_dir().join("dnzb-auto-replace/payload.bin")).unwrap();
    assert_eq!(sha256_hex(&rep_bytes), THREE_PART_SHA256);
}

#[tokio::test]
async fn crash_recovery_disk_full_and_cross_fs_publish() {
    let fixture = build_three_part_fixture();
    let dir = tempdir().unwrap();

    let st_nntp = Arc::new(MockNntpState::default());
    st_nntp.insert_articles(fixture.articles.clone());
    let srv = MockNntpServer::start_plain(st_nntp).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.default_pp = PostProcessLevel::Download;
    cfg.servers.push(named_server_cfg("s1", srv.addr.port(), 1, 0));

    // 1. Inject temp disk-full during download -> pauses cleanly with persisted partial progress
    let engine1 = NzbEngine::new(cfg.clone()).unwrap();
    engine1.faults.disk_full_temp.store(true, Ordering::SeqCst);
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
    assert!(paused_job.fail_message.to_ascii_lowercase().contains("disk full"));

    // Simulate process restart with disk space restored + cross-FS copy enabled
    drop(engine1);
    let engine2 = NzbEngine::new(cfg.clone()).unwrap();
    engine2.faults.force_cross_device_copy.store(true, Ordering::SeqCst);
    engine2.resume_job(&nzo_id).unwrap();

    // 2. Inject complete-disk-full at publish boundary -> job pauses without losing downloaded temp files
    engine2.faults.disk_full_complete.store(true, Ordering::SeqCst);
    engine2.run_until_idle().await.unwrap();
    let paused_pub = engine2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(paused_pub.status, JobStatus::Paused);
    assert!(!dir.path().join("complete/three-part-v1/payload.bin").exists());

    // Clear complete disk full, inject crash *after* publish before DB commit -> verify queue_repair finalizes
    engine2.faults.disk_full_complete.store(false, Ordering::SeqCst);
    engine2
        .faults
        .fail_after_publish_before_commit
        .store(true, Ordering::SeqCst);
    engine2.resume_job(&nzo_id).unwrap();
    engine2.run_until_idle().await.unwrap();

    assert!(dir.path().join("complete/three-part-v1/payload.bin").exists());
    drop(engine2);
    let engine3 = NzbEngine::new(cfg).unwrap();
    let repair = engine3.queue_repair().unwrap();
    assert_eq!(repair.finalized_published_jobs, 1);
    engine3.run_until_idle().await.unwrap();

    let published = dir.path().join("complete/three-part-v1/payload.bin");
    assert_eq!(sha256_hex(&std::fs::read(&published).unwrap()), THREE_PART_SHA256);
    assert!(
        !dir.path().join("complete/three-part-v1.1").exists(),
        "Restart after publish must NOT duplicate published output"
    );
}

/// Retry contract: each failed attempt continues under a new ID the caller can follow.
/// A URL failure replays the saved request (one more HTTP hit, no NNTP); a download with a
/// missing article reuses verified segments and fetches only the missing one; retrying the
/// old ID again, or `retry_all` with nothing left, creates nothing.
#[tokio::test]
async fn retry_follows_new_attempt_ids_and_replays_url_requests() {
    let fixture = build_three_part_fixture();
    let st_nntp = Arc::new(MockNntpState::default());
    let mut available = fixture.articles.clone();
    let part2 = available
        .remove("part2@nzbrush.invalid")
        .expect("fixture has part2");
    st_nntp.insert_articles(available);
    let http_state = Arc::new(MockHttpState::default());
    let http = MockHttpServer::start(http_state.clone()).await;

    let h = EngineTestHarness::builder()
        .with_state(Arc::clone(&st_nntp))
        .server_name("s1")
        .pp(PostProcessLevel::Download)
        .build()
        .await;

    let url = http.url("/get/three.nzb");
    let url_hits = || {
        http_state
            .requests_log
            .lock()
            .iter()
            .filter(|p| p.starts_with("/get/three.nzb"))
            .count()
    };
    let first = h
        .engine
        .enqueue_add_url_async(url.clone(), AddJobOptions::default())
        .unwrap();
    assert_eq!(
        h.await_history(&first, Duration::from_secs(10)).await.status,
        "Failed"
    );
    assert_eq!(url_hits(), 1);
    assert!(h.engine.history_retry_available(&first));
    let second = h
        .engine
        .retry_job(&first, None, None)
        .unwrap()
        .started()
        .expect("URL failure is retryable")
        .to_owned();
    assert_ne!(second, first);
    assert!(h.engine.retry_job(&first, None, None).unwrap().started().is_none());
    assert_eq!(
        h.await_history(&second, Duration::from_secs(10)).await.status,
        "Failed"
    );
    assert_eq!(url_hits(), 2);
    assert!(h.engine.get_history_item(&first).unwrap().is_none());
    assert!(st_nntp.requested_ids.lock().is_empty(), "URL failures touch no NNTP");

    http_state.set_sticky(
        "/get/three.nzb",
        MockHttpReply::ok("application/x-nzb", fixture.nzb_xml.as_bytes().to_vec()),
    );
    let third = h
        .engine
        .retry_job(&second, None, None)
        .unwrap()
        .started()
        .unwrap()
        .to_owned();
    assert_ne!(third, second);
    for _ in 0..400 {
        let fetching = h
            .engine
            .get_job(&third)
            .unwrap()
            .is_some_and(|j| j.status == JobStatus::Fetching);
        if !fetching {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    h.run_until_idle().await;
    assert_eq!(
        h.await_history(&third, Duration::from_secs(10)).await.status,
        "Failed"
    );
    assert_eq!(url_hits(), 3);
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    let failed = h.job(&third);
    assert_eq!(failed.status, JobStatus::Failed);
    assert!(h.engine.history_retry_available(&third));

    st_nntp.insert_articles(HashMap::from([("part2@nzbrush.invalid".to_string(), part2)]));
    let retried = h.engine.retry_all_failed().unwrap();
    assert_eq!(retried.len(), 1);
    let fourth = retried[0].clone();
    assert_ne!(fourth, third);
    assert!(h.engine.get_job(&third).unwrap().is_none());
    assert_eq!(h.job(&fourth).work_dir, failed.work_dir);
    h.run_until_idle().await;
    assert_eq!(
        h.await_history(&fourth, Duration::from_secs(10)).await.status,
        "Completed"
    );
    assert_eq!(st_nntp.requests_for("part1@nzbrush.invalid"), 1);
    assert_eq!(st_nntp.requests_for("part2@nzbrush.invalid"), 2, "one miss, one fetch");
    assert_eq!(st_nntp.requests_for("part3@nzbrush.invalid"), 1);
    assert_eq!(url_hits(), 3, "a download retry does not refetch the URL");
    assert!(!h.engine.history_retry_available(&fourth));
    assert!(h.engine.retry_job(&fourth, None, None).unwrap().started().is_none());
    assert!(h.engine.retry_all_failed().unwrap().is_empty());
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
    let fixture = build_three_part_fixture();
    let h = EngineTestHarness::builder()
        .no_primary_server()
        .configure(|cfg| {
            cfg.proxy.nntp_over_http_connect = true;
            cfg.proxy.https_proxy = Some("https://127.0.0.1:12345".into());
            cfg.proxy.no_proxy.clear();
            cfg.servers.push(named_server_cfg("local", 119, 1, 0));
        })
        .build()
        .await;
    let (_, job) = h.run_nzb("transport.nzb", &fixture.nzb_xml).await;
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
    let fixture = build_three_part_fixture();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", listener.local_addr().unwrap());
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

    let h = EngineTestHarness::builder()
        .articles(fixture.articles.clone())
        .connections(1)
        .configure(move |cfg| {
            cfg.proxy.nntp_over_http_connect = true;
            cfg.proxy.http_proxy = Some(proxy_url);
            cfg.proxy.no_proxy.clear();
        })
        .build()
        .await;
    let add = h.add_nzb("auth.nzb", &fixture.nzb_xml).await;
    let id = &add.nzo_ids[0];
    h.engine.download_next_job().await.unwrap();
    proxy.await.unwrap();
    let job = h.job(id);
    assert!(h.engine.is_global_paused());
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.fail_message.contains("407"), "{}", job.fail_message);
    h.engine.update_config(|cfg| cfg.proxy.nntp_over_http_connect = false);
    h.engine.resume_global().await;
    h.run_until_idle().await;
    assert_eq!(h.job(id).status, JobStatus::Completed);
}
