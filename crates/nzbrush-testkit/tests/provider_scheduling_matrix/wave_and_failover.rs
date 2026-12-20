use super::*;
use nzbrush_testkit::fixtures::named_server_cfg;

#[tokio::test]
async fn test_default_backoff_oneshot_481_completes_job_b_subsecond_and_recovers_job_a_within_5s() {
    let now_ts = Timestamp::now().as_second();
    let fx = build_dual_job_fixtures("default_wave1_481", now_ts - 3600, now_ts - 3600);
    let (primary_state, backup_state, _) = fx.states_with_primary_missing_m1(None);
    backup_state
        .auth_error_queue
        .lock()
        .push_back(ERR_481_TEMP_AUTH.to_string());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_oneshot".into();
            srv.display_name = "backup_oneshot".into();
            srv.connections = 1;
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 2)
        .build()
        .await;
    let engine = &h.engine;

    let (id_a, id_b) = fx.enqueue_both(&h, "DefaultWave1").await;

    let t0 = nzbrush_test_support::Stopwatch::start();

    h.run_until_idle().await;
    let elapsed_b = t0.elapsed();

    assert!(!engine.is_global_paused());
    assert_published_bin_sha(&h.job(&id_b), "beta.bin", &fx.job_b_sha);
    assert!(
        elapsed_b < Duration::from_secs(1),
        "Job B must complete in < 1s behind degraded Job A, took {:?}",
        elapsed_b
    );

    assert_eq!(h.job(&id_a).status, JobStatus::Queued);
    assert!(engine.is_job_provider_deferred(&id_a));

    let mut expired = false;
    let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
    while t0.elapsed() < Duration::from_secs(5) {
        if engine.check_timed_pause_expiry() {
            expired = true;
            break;
        }
        assert!(!polling.expired(), "condition did not settle");
        polling.retry().await;
    }
    assert!(
        expired,
        "wave 1 deferral must expire within 5s under default 2s backoff"
    );

    h.run_until_idle().await;
    let elapsed_a = t0.elapsed();

    assert!(!engine.is_global_paused());
    assert_published_bin_sha(&h.job(&id_a), "alpha.bin", &fx.job_a_sha);
    assert!(
        elapsed_a < Duration::from_secs(5),
        "Job A must recover and complete in < 5s under default 2s wave-1 backoff, took {:?}",
        elapsed_a
    );

    h.shutdown();
}

#[tokio::test]
async fn test_natural_wave_recovery_wakes_all_deferred_jobs_without_manual_resume() {
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let job_count = 5usize;
    let mut job_specs = Vec::with_capacity(job_count);
    for i in 0..job_count {
        let fx = build_dual_job_fixtures(&format!("m17-{i}"), now_ts - 3600, now_ts - 3600);
        fx.insert_job_a_split(&primary_state, &backup_state);
        job_specs.push(fx);
    }

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_m17".into();
            srv.display_name = "backup_m17".into();
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 2)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut ids = Vec::with_capacity(job_count);
    for (i, fx) in job_specs.iter().enumerate() {
        ids.push(
            h.add_named_nzb(
                &format!("m17_{i}.nzb"),
                &fx.job_a_nzb,
                format!("M17Job_{i}"),
                PostProcessLevel::Delete,
            )
            .await,
        );
    }

    for wave in 1..=3usize {
        h.run_until_idle().await;
        assert!(
            !engine.is_global_paused(),
            "wave {wave}: must not pause globally"
        );
        for id in &ids {
            assert_eq!(h.job(id).status, JobStatus::Queued);
            assert!(engine.is_job_provider_deferred(id));
        }
        if wave < 3 {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }
    }

    let sessions_during_outage = backup_state.sessions_opened.load(Ordering::SeqCst);
    assert!(
        sessions_during_outage <= 8,
        "backup probes across 3 waves for {job_count} jobs must stay bounded, got {sessions_during_outage}"
    );

    *backup_state.auth_error_always.lock() = None;
    assert!(engine.expire_provider_waits_for_auto_retry());
    h.run_until_idle().await;

    assert!(!engine.is_global_paused());
    assert_eq!(engine.deferred_job_count(), 0);
    for (idx, id) in ids.iter().enumerate() {
        let j = h.job(id);
        assert!(j.fail_message.is_empty());
        assert_published_bin_sha(&j, "alpha.bin", &job_specs[idx].job_a_sha);
    }

    let total_sessions = backup_state.sessions_opened.load(Ordering::SeqCst);
    assert!(
        total_sessions <= 12,
        "total backup sessions across outage + recovery must stay bounded, got {total_sessions}"
    );
    h.shutdown();
}

#[tokio::test]
async fn test_late_arriving_job_gets_independent_8_wave_budget_with_single_probe_per_wave() {
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let mut early_specs = Vec::new();
    for i in 0..3usize {
        let fx = build_dual_job_fixtures(&format!("m18-early-{i}"), now_ts - 3600, now_ts - 3600);
        backup_state.insert_articles(fx.job_a_articles.clone());
        early_specs.push(fx);
    }
    let late_fx = build_dual_job_fixtures("m18-late", now_ts - 3600, now_ts - 3600);
    backup_state.insert_articles(late_fx.job_a_articles.clone());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_m18".into();
            srv.display_name = "backup_m18".into();
            srv.connections = 1;
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut early_ids = Vec::new();
    for (i, fx) in early_specs.iter().enumerate() {
        early_ids.push(
            h.add_named_nzb(
                &format!("early_{i}.nzb"),
                &fx.job_a_nzb,
                format!("M18Early_{i}"),
                PostProcessLevel::Delete,
            )
            .await,
        );
    }

    let mut late_id: Option<String> = None;
    for wave in 1..=13usize {
        if wave == 5 {
            late_id = Some(
                h.add_named_nzb(
                    "late.nzb",
                    &late_fx.job_a_nzb,
                    "M18Late",
                    PostProcessLevel::Delete,
                )
                .await,
            );
        }

        let sessions_before = backup_state.sessions_opened.load(Ordering::SeqCst);
        h.run_until_idle().await;
        let sessions_after = backup_state.sessions_opened.load(Ordering::SeqCst);

        assert!(!engine.is_global_paused());
        assert_eq!(
            sessions_after - sessions_before,
            1,
            "wave {wave}: expected exactly 1 backup probe per wave"
        );

        if wave < 9 {
            for id in &early_ids {
                assert_eq!(h.job(id).status, JobStatus::Queued);
                assert!(engine.is_job_provider_deferred(id));
            }
        } else if wave == 9 {
            for id in &early_ids {
                let j = h.job(id);
                assert_eq!(j.status, JobStatus::Failed);
                assert!(j
                    .fail_message
                    .contains("temporarily unavailable after repeated retries"));
            }
        }

        if let Some(ref lid) = late_id {
            let jl = h.job(lid);
            if wave < 13 {
                assert_eq!(jl.status, JobStatus::Queued);
                assert!(engine.is_job_provider_deferred(lid));
            } else {
                assert_eq!(jl.status, JobStatus::Failed);
                assert!(jl
                    .fail_message
                    .contains("temporarily unavailable after repeated retries"));
            }
        }

        if wave < 13 {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }
    }

    h.shutdown();
}

#[tokio::test]
async fn test_flapping_backup_without_job_progress_still_exhausts_8_wave_budget() {
    let now_ts = Timestamp::now().as_second();

    let target_fx = build_dual_job_fixtures("m19-target", now_ts - 3600, now_ts - 3600);
    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    target_fx.insert_job_a_split(&primary_state, &backup_state);
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_flap".into();
            srv.display_name = "backup_flap".into();
            srv.connections = 1;
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let target_id = h
        .add_named_nzb(
            "target.nzb",
            &target_fx.job_a_nzb,
            "M19Target",
            PostProcessLevel::Delete,
        )
        .await;

    h.run_until_idle().await;
    assert!(!engine.is_global_paused());
    assert_eq!(h.job(&target_id).status, JobStatus::Queued);
    assert!(engine.is_job_provider_deferred(&target_id));

    for wave in 2..=9usize {
        if wave % 2 == 0 {
            let peer_bytes = deterministic_bytes(4 * 1024, 0xF00D_0000 + wave as u64);
            let (peer_nzb, peer_articles) = build_nzb_for_files(
                &format!("m19-peer-{wave}"),
                &[("peer.bin", peer_bytes.as_slice())],
                16 * 1024,
                NzbMeta::default(),
                "alt.binaries.test",
                now_ts - 3600,
            );
            backup_state.insert_articles(peer_articles);

            let epoch_before = engine.provider_success_epoch("backup_flap");
            let bodies_before = backup_state.bodies_completed.load(Ordering::SeqCst);
            *backup_state.auth_error_always.lock() = None;
            engine.clear_provider_backoff_for_server("backup_flap");

            h.add_named_nzb(
                &format!("peer_{wave}.nzb"),
                &peer_nzb,
                format!("M19Peer_{wave}"),
                PostProcessLevel::Delete,
            )
            .await;
            engine.download_next_job().await.unwrap();

            assert!(backup_state.bodies_completed.load(Ordering::SeqCst) > bodies_before);
            assert!(engine.provider_success_epoch("backup_flap") > epoch_before);

            engine.disconnect_idle_connections().await;
            *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
            assert!(!engine.is_job_provider_deferred(&target_id));
        } else {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }

        h.run_until_idle().await;
        assert!(!engine.is_global_paused());

        let jt = h.job(&target_id);
        if wave < 9 {
            assert_eq!(jt.status, JobStatus::Queued);
            assert!(engine.is_job_provider_deferred(&target_id));
            assert_eq!(
                engine.get_file_segments(&target_id, 0).unwrap()[1].state,
                SegmentState::Pending
            );
        } else {
            assert_eq!(jt.status, JobStatus::Failed);
            assert!(jt
                .fail_message
                .contains("temporarily unavailable after repeated retries"));
            assert!(!jt.fail_message.contains("Not on your server(s)"));
        }
    }

    h.shutdown();
}

#[tokio::test]
async fn test_large_job_finishes_all_healthy_primary_segments_in_wave_1_before_job_only_deferral() {
    let now_ts = Timestamp::now().as_second();

    let payload = deterministic_bytes(200 * 4 * 1024, 0x2020_0200);
    let (nzb_xml, articles) = build_nzb_for_files(
        "m20-large",
        &[("large.bin", payload.as_slice())],
        4 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        now_ts - 3600,
    );
    let mids = file_segment_message_ids(&nzb_xml, "large.bin");
    assert_eq!(mids.len(), 200);
    let missing_mid = mids[1].clone();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    for (mid, body) in &articles {
        if mid != &missing_mid {
            primary_state
                .articles
                .lock()
                .insert(mid.clone(), body.clone());
        }
        backup_state
            .articles
            .lock()
            .insert(mid.clone(), body.clone());
    }
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let h = EngineTestHarness::builder()
        .with_state(primary_state.clone())
        .server_name("primary")
        .connections(4)
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_m20".into();
            srv.display_name = "backup_m20".into();
            srv.connections = 1;
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let job_id = h
        .add_named_nzb(
            "m20_large.nzb",
            &nzb_xml,
            "M20LargeJob",
            PostProcessLevel::Delete,
        )
        .await;

    for wave in 1..=9usize {
        if wave > 1 {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }
        h.run_until_idle().await;
        assert!(!engine.is_global_paused());

        let segs = engine.get_file_segments(&job_id, 0).unwrap();
        let verified = segs
            .iter()
            .filter(|s| s.state == SegmentState::Verified)
            .count();
        let pending = segs
            .iter()
            .filter(|s| s.state == SegmentState::Pending)
            .count();
        assert_eq!(verified, 199);
        assert_eq!(pending, 1);
        assert_eq!(primary_state.bodies_completed.load(Ordering::SeqCst), 199);

        let j = h.job(&job_id);
        if wave < 9 {
            assert_eq!(j.status, JobStatus::Queued);
            assert!(engine.is_job_provider_deferred(&job_id));
        } else {
            assert_eq!(j.status, JobStatus::Failed);
            assert!(j
                .fail_message
                .contains("temporarily unavailable after repeated retries"));
            assert!(!j.fail_message.contains("Not on your server(s)"));
        }
    }

    h.shutdown();
}

#[tokio::test]
async fn test_three_tier_chain_skips_dead_middle_provider_and_completes_in_wave_1() {
    #[derive(Clone, Copy)]
    enum MidFault {
        PortClosed,
        PermanentAuth481,
        Optional502,
        NonOptional502,
        NonOptional481Temp,
    }

    for seg_count in [64usize, 200usize] {
        for (label, fault) in [
            ("port_closed", MidFault::PortClosed),
            ("perm_auth_481", MidFault::PermanentAuth481),
            ("opt_502", MidFault::Optional502),
            ("nonopt_502", MidFault::NonOptional502),
            ("nonopt_481_temp", MidFault::NonOptional481Temp),
        ] {
            let now_ts = Timestamp::now().as_second();
            let payload = deterministic_bytes(seg_count * 4 * 1024, 0x2100_0000 + seg_count as u64);
            let expected_sha = sha256_hex(&payload);
            let (nzb_xml, articles) = build_nzb_for_files(
                &format!("m21-{label}-{seg_count}"),
                &[("tier3.bin", payload.as_slice())],
                4 * 1024,
                NzbMeta::default(),
                "alt.binaries.test",
                now_ts - 3600,
            );
            let mids = file_segment_message_ids(&nzb_xml, "tier3.bin");
            assert_eq!(mids.len(), seg_count);

            let primary_state = Arc::new(MockNntpState::default());
            let b2_state = Arc::new(MockNntpState::default());
            let mut missing_count = 0usize;
            for (idx, mid) in mids.iter().enumerate() {
                let body = articles[mid].clone();
                if idx % 2 == 0 {
                    primary_state
                        .articles
                        .lock()
                        .insert(mid.clone(), body.clone());
                } else {
                    missing_count += 1;
                }
                b2_state.articles.lock().insert(mid.clone(), body);
            }

            let base_builder = EngineTestHarness::builder()
                .with_state(primary_state)
                .server_name("primary")
                .connections(4);

            let builder = match fault {
                MidFault::PortClosed => {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let closed_port = listener.local_addr().unwrap().port();
                    drop(listener);
                    base_builder
                        .add_plain_server(b2_state.clone(), |srv| {
                            srv.name = "b2_fill".into();
                            srv.display_name = "b2_fill".into();
                            srv.priority = 2;
                        })
                        .configure(move |cfg| {
                            cfg.servers
                                .insert(1, named_server_cfg("b1_mid", closed_port, 2, 1));
                        })
                }
                _ => {
                    let b1_state = Arc::new(MockNntpState::default());
                    let err_msg = match fault {
                        MidFault::PermanentAuth481 => "481 Authentication rejected",
                        MidFault::Optional502 | MidFault::NonOptional502 => ERR_502_IP_LIMIT,
                        MidFault::NonOptional481Temp => ERR_481_TEMP_AUTH,
                        MidFault::PortClosed => unreachable!(),
                    };
                    *b1_state.auth_error_always.lock() = Some(err_msg.to_string());
                    let is_opt = matches!(fault, MidFault::Optional502);
                    base_builder
                        .add_plain_server(b1_state, move |srv| {
                            srv.name = "b1_mid".into();
                            srv.display_name = "b1_mid".into();
                            srv.priority = 1;
                            srv.username = "u_b1".into();
                            srv.password = "p_b1".into();
                            srv.optional = is_opt;
                        })
                        .add_plain_server(b2_state.clone(), |srv| {
                            srv.name = "b2_fill".into();
                            srv.display_name = "b2_fill".into();
                            srv.priority = 2;
                        })
                }
            };

            let h = builder.configure(|cfg| cfg.max_art_tries = 1).build().await;
            h.engine
                .set_connection_limit_backoff_base(Duration::from_millis(20));

            let (job_id, j) = h
                .run_named_nzb(
                    "tier3.nzb",
                    &nzb_xml,
                    format!("M21_{label}_{seg_count}"),
                    PostProcessLevel::Delete,
                )
                .await;

            assert!(!h.engine.is_global_paused());
            assert_published_bin_sha(&j, "tier3.bin", &expected_sha);
            assert!(h.engine.get_file_segments(&job_id, 0).unwrap().is_empty());
            assert_eq!(
                b2_state.bodies_completed.load(Ordering::SeqCst),
                missing_count
            );

            h.shutdown();
        }
    }
}

#[tokio::test]
async fn test_par2_fetcher_drains_healthy_primary_segments_before_job_only_481_deferral_and_repairs(
) {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let src_dir = tmp.path().join("src_m22");
    std::fs::create_dir_all(&src_dir).unwrap();

    let alpha = deterministic_bytes(64 * 1024, 0x2200_2200);
    let alpha_sha = sha256_hex(&alpha);
    let alpha_path = src_dir.join("alpha.bin");
    std::fs::write(&alpha_path, &alpha).unwrap();

    let par2_paths =
        create_par2_set(&[alpha_path], &src_dir, "alpha", 16 * 1024, &[(0, 2)]).unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    let files: Vec<(&str, &[u8])> = vec![
        ("alpha.bin", &alpha),
        ("alpha.par2", &idx_bytes),
        ("alpha.vol00-02.par2", &vol_bytes),
    ];
    let (nzb_xml, articles) = build_nzb_for_files(
        "m22-par2-drain",
        &files,
        4 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        now_ts - 3600,
    );
    let parsed = parse_nzb(nzb_xml.as_bytes(), false).unwrap();
    let data_missing_mid = file_segment_message_ids(&nzb_xml, "alpha.bin").remove(1);
    let vol_file_idx = parsed
        .document
        .files
        .iter()
        .position(|f| f.filename == "alpha.vol00-02.par2")
        .unwrap();
    let vol_mids = file_segment_message_ids(&nzb_xml, "alpha.vol00-02.par2");
    assert!(vol_mids.len() >= 4);
    let vol_backup_only_mid = vol_mids[1].clone();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(articles.clone());
    primary_state.articles.lock().remove(&data_missing_mid);
    primary_state.articles.lock().remove(&vol_backup_only_mid);

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.articles.lock().insert(
        vol_backup_only_mid.clone(),
        articles[&vol_backup_only_mid].clone(),
    );

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("m22_par2_drain"))
        .with_state(primary_state.clone())
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_par2_m22".into();
            srv.display_name = "backup_par2_m22".into();
            srv.connections = 1;
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let job_id = h
        .add_named_nzb(
            "m22_par2.nzb",
            &nzb_xml,
            "M22Par2Drain",
            PostProcessLevel::Delete,
        )
        .await;

    engine.download_next_job().await.unwrap();
    assert_eq!(h.job(&job_id).status, JobStatus::Verifying);

    engine.disconnect_idle_connections().await;
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
    let primary_bodies_before_par2 = primary_state.bodies_completed.load(Ordering::SeqCst);

    h.run_until_idle().await;
    assert!(!engine.is_global_paused());
    assert!(engine.is_job_provider_deferred(&job_id));
    assert_eq!(h.job(&job_id).status, JobStatus::Verifying);

    let expected_primary_vol_segs = vol_mids.len() - 1;
    let primary_bodies_after_w1 = primary_state.bodies_completed.load(Ordering::SeqCst);
    assert_eq!(
        primary_bodies_after_w1 - primary_bodies_before_par2,
        expected_primary_vol_segs
    );
    let vol_verified = engine
        .get_file_segments(&job_id, vol_file_idx)
        .unwrap()
        .iter()
        .filter(|s| s.state == SegmentState::Verified)
        .count();
    assert_eq!(vol_verified, expected_primary_vol_segs);

    *backup_state.auth_error_always.lock() = None;
    assert!(engine.expire_provider_waits_for_auto_retry());
    h.run_until_idle().await;

    assert_published_bin_sha(&h.job(&job_id), "alpha.bin", &alpha_sha);
    assert_eq!(
        primary_state.bodies_completed.load(Ordering::SeqCst),
        primary_bodies_after_w1
    );

    h.shutdown();
}
