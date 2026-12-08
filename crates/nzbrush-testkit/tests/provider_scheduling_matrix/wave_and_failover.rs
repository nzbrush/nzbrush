use super::*;

/// Under production-default backoff (`2s` base), a single one-shot `481` on a non-optional backup
/// yields immediately so healthy primary Job B completes in `< 1s`, while wave 1 uses the `2s`
/// backoff base so Job A recovers automatically and completes in `< 5s` with `global_paused == false`.
#[tokio::test]
async fn test_default_backoff_oneshot_481_completes_job_b_subsecond_and_recovers_job_a_within_5s() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let fx = build_dual_job_fixtures("default_wave1_481", now_ts - 3600, now_ts - 3600);
    let missing_mid = fx.job_a_mids[1].clone();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fx.job_a_articles.clone());
    primary_state.insert_articles(fx.job_b_articles.clone());
    primary_state.articles.lock().remove(&missing_mid);
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fx.job_a_articles.clone());
    backup_state
        .auth_error_queue
        .lock()
        .push_back(ERR_481_TEMP_AUTH.to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("default_wave1_481"));
    cfg.max_art_tries = 2;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_oneshot", backup.addr.port(), 1, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    // Intentionally keep production default backoff (2s base, no fast test override).
    let engine = NzbEngine::new(cfg).unwrap();

    let id_a = engine
        .add_nzb_bytes(
            "job_a.nzb",
            fx.job_a_nzb.as_bytes(),
            AddJobOptions {
                name: Some("JobA_DefaultWave1".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);
    let id_b = engine
        .add_nzb_bytes(
            "job_b.nzb",
            fx.job_b_nzb.as_bytes(),
            AddJobOptions {
                name: Some("JobB_DefaultWave1".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    let t0 = std::time::Instant::now();
    engine.run_until_idle().await.unwrap();
    let elapsed_b = t0.elapsed();

    assert!(!engine.is_global_paused());
    let jb = engine.get_job(&id_b).unwrap().unwrap();
    assert_eq!(jb.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
        fx.job_b_sha
    );
    assert!(
        elapsed_b < Duration::from_secs(1),
        "Job B must complete in < 1s behind degraded Job A, took {:?}",
        elapsed_b
    );

    let ja_mid = engine.get_job(&id_a).unwrap().unwrap();
    assert_eq!(ja_mid.status, JobStatus::Queued);
    assert!(engine.is_job_provider_deferred(&id_a));

    // Wait naturally for wave 1 (2s default backoff) to expire without forcing expiry.
    let mut expired = false;
    while t0.elapsed() < Duration::from_secs(5) {
        if engine.check_timed_pause_expiry() {
            expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        expired,
        "wave 1 deferral must expire within 5s under default 2s backoff"
    );

    engine.run_until_idle().await.unwrap();
    let elapsed_a = t0.elapsed();

    assert!(!engine.is_global_paused());
    let ja_done = engine.get_job(&id_a).unwrap().unwrap();
    assert_eq!(ja_done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&read_single_bin(&ja_done.final_dir.unwrap(), "alpha.bin")),
        fx.job_a_sha
    );
    assert!(
        elapsed_a < Duration::from_secs(5),
        "Job A must recover and complete in < 5s under default 2s wave-1 backoff, took {:?}",
        elapsed_a
    );

    primary.shutdown();
    backup.shutdown();
}

/// M17: Natural wave-boundary recovery wakeup without calling `resume_job`:
/// multiple queued jobs sharing a degraded backup run through several waves of `481`, then once
/// the backup fault clears and provider waits expire once, a single `run_until_idle()` wakes and
/// completes all jobs with exact SHA-256, `global_paused == false`, and bounded backup sessions.
#[tokio::test]
async fn test_natural_wave_recovery_wakes_all_deferred_jobs_without_manual_resume() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let job_count = 5usize;
    let mut job_specs = Vec::with_capacity(job_count);
    for i in 0..job_count {
        let fx = build_dual_job_fixtures(&format!("m17-{i}"), now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();
        for (mid, body) in &fx.job_a_articles {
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
        job_specs.push(fx);
    }

    let primary = MockNntpServer::start_plain(primary_state.clone()).await;
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("m17_natural_recovery"));
    cfg.max_art_tries = 2;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_m17", backup.addr.port(), 2, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut ids = Vec::with_capacity(job_count);
    for (i, fx) in job_specs.iter().enumerate() {
        let id = engine
            .add_nzb_bytes(
                &format!("m17_{i}.nzb"),
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("M17Job_{i}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);
        ids.push(id);
    }

    // Run 3 waves of 481 via the normal auto-retry expiry path.
    for wave in 1..=3usize {
        engine.run_until_idle().await.unwrap();
        assert!(
            !engine.is_global_paused(),
            "wave {wave}: must not pause globally"
        );
        for id in &ids {
            let j = engine.get_job(id).unwrap().unwrap();
            assert_eq!(
                j.status,
                JobStatus::Queued,
                "wave {wave}: job {id} must stay Queued"
            );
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

    // Clear the backup fault WITHOUT calling resume_job, expire provider waits once, and run
    // `run_until_idle()` once: all deferred jobs must wake and complete in that single pass.
    *backup_state.auth_error_always.lock() = None;
    assert!(engine.expire_provider_waits_for_auto_retry());
    engine.run_until_idle().await.unwrap();

    assert!(!engine.is_global_paused());
    assert_eq!(engine.deferred_job_count(), 0);
    for (idx, id) in ids.iter().enumerate() {
        let j = engine.get_job(id).unwrap().unwrap();
        assert_eq!(
            j.status,
            JobStatus::Completed,
            "job {idx} ({id}) must complete in a single run_until_idle after natural wave recovery"
        );
        assert!(j.fail_message.is_empty());
        assert_eq!(
            sha256_hex(&read_single_bin(&j.final_dir.unwrap(), "alpha.bin")),
            job_specs[idx].job_a_sha
        );
    }

    let total_sessions = backup_state.sessions_opened.load(Ordering::SeqCst);
    assert!(
        total_sessions <= 12,
        "total backup sessions across outage + recovery must stay bounded, got {total_sessions}"
    );

    primary.shutdown();
    backup.shutdown();
}

/// M18: Late-arriving job receives its own independent 8-wave retry budget while sharing
/// exactly 1 synchronized backup probe per wave with earlier jobs.
#[tokio::test]
async fn test_late_arriving_job_gets_independent_8_wave_budget_with_single_probe_per_wave() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let mut early_specs = Vec::new();
    for i in 0..3usize {
        let fx = build_dual_job_fixtures(&format!("m18-early-{i}"), now_ts - 3600, now_ts - 3600);
        for (mid, body) in &fx.job_a_articles {
            backup_state
                .articles
                .lock()
                .insert(mid.clone(), body.clone());
        }
        early_specs.push(fx);
    }
    let late_fx = build_dual_job_fixtures("m18-late", now_ts - 3600, now_ts - 3600);
    for (mid, body) in &late_fx.job_a_articles {
        backup_state
            .articles
            .lock()
            .insert(mid.clone(), body.clone());
    }

    let primary = MockNntpServer::start_plain(primary_state.clone()).await;
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("m18_independent_budget"));
    cfg.max_art_tries = 1;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_m18", backup.addr.port(), 1, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut early_ids = Vec::new();
    for (i, fx) in early_specs.iter().enumerate() {
        let id = engine
            .add_nzb_bytes(
                &format!("early_{i}.nzb"),
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("M18Early_{i}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);
        early_ids.push(id);
    }

    let mut late_id: Option<String> = None;
    for wave in 1..=13usize {
        if wave == 5 {
            let id = engine
                .add_nzb_bytes(
                    "late.nzb",
                    late_fx.job_a_nzb.as_bytes(),
                    AddJobOptions {
                        name: Some("M18Late".into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids
                .remove(0);
            late_id = Some(id);
        }

        let sessions_before = backup_state.sessions_opened.load(Ordering::SeqCst);
        engine.run_until_idle().await.unwrap();
        let sessions_after = backup_state.sessions_opened.load(Ordering::SeqCst);

        assert!(
            !engine.is_global_paused(),
            "wave {wave}: JobOnly backup outage must never pause global queue"
        );
        assert_eq!(
            sessions_after - sessions_before,
            1,
            "wave {wave}: expected exactly 1 backup probe per wave"
        );

        if wave < 9 {
            for id in &early_ids {
                let j = engine.get_job(id).unwrap().unwrap();
                assert_eq!(
                    j.status,
                    JobStatus::Queued,
                    "wave {wave}: early job {id} must stay Queued"
                );
                assert!(engine.is_job_provider_deferred(id));
            }
        } else if wave == 9 {
            for id in &early_ids {
                let j = engine.get_job(id).unwrap().unwrap();
                assert_eq!(
                    j.status,
                    JobStatus::Failed,
                    "wave 9: early job {id} must exhaust 8-wave budget"
                );
                assert!(
                    j.fail_message
                        .contains("temporarily unavailable after repeated retries"),
                    "wave 9: unexpected failure message for {id}: {:?}",
                    j.fail_message
                );
            }
        }

        if let Some(ref lid) = late_id {
            let jl = engine.get_job(lid).unwrap().unwrap();
            if wave < 13 {
                assert_eq!(
                    jl.status,
                    JobStatus::Queued,
                    "wave {wave}: late job must remain Queued until its own 8-wave budget exhausts on wave 13"
                );
                assert!(
                    engine.is_job_provider_deferred(lid),
                    "wave {wave}: late job must remain deferred"
                );
            } else {
                assert_eq!(
                    jl.status,
                    JobStatus::Failed,
                    "wave 13: late job must fail on wave 13"
                );
                assert!(
                    jl.fail_message
                        .contains("temporarily unavailable after repeated retries"),
                    "wave 13: unexpected failure message for late job: {:?}",
                    jl.fail_message
                );
            }
        }

        if wave < 13 {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }
    }

    primary.shutdown();
    backup.shutdown();
}

/// M19: Flapping backup where unrelated peer jobs succeed (advancing the provider's success epoch)
/// while the target job still receives `481` and makes zero segment progress must NOT refill the
/// target job's 8-wave retry budget; the target job still fails on wave 9.
#[tokio::test]
async fn test_flapping_backup_without_job_progress_still_exhausts_8_wave_budget() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    let target_fx = build_dual_job_fixtures("m19-target", now_ts - 3600, now_ts - 3600);
    let target_missing = target_fx.job_a_mids[1].clone();

    let primary_state = Arc::new(MockNntpState::default());
    for (mid, body) in &target_fx.job_a_articles {
        if mid != &target_missing {
            primary_state
                .articles
                .lock()
                .insert(mid.clone(), body.clone());
        }
    }
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(target_fx.job_a_articles.clone());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("m19_flapping_budget"));
    cfg.max_art_tries = 1;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_flap", backup.addr.port(), 1, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let target_id = engine
        .add_nzb_bytes(
            "target.nzb",
            target_fx.job_a_nzb.as_bytes(),
            AddJobOptions {
                name: Some("M19Target".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    // Wave 1: target job hits 481 on backup and defers.
    engine.run_until_idle().await.unwrap();
    assert!(!engine.is_global_paused());
    assert_eq!(
        engine.get_job(&target_id).unwrap().unwrap().status,
        JobStatus::Queued
    );
    assert!(engine.is_job_provider_deferred(&target_id));

    for wave in 2..=9usize {
        if wave % 2 == 0 {
            // Simulate a brief flap where an unrelated peer job succeeds on backup_flap,
            // advancing provider_success_epoch and waking the deferred target job, before
            // backup_flap returns to 481 for the target job's next attempt.
            let peer_bytes = make_deterministic_bytes(4 * 1024, 0xF00D_0000 + wave as u64);
            let peer_files: Vec<(&str, &[u8])> = vec![("peer.bin", peer_bytes.as_slice())];
            let (peer_nzb, peer_articles) = build_nzb_for_files(
                &format!("m19-peer-{wave}"),
                &peer_files,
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

            engine
                .add_nzb_bytes(
                    &format!("peer_{wave}.nzb"),
                    peer_nzb.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("M19Peer_{wave}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            engine.download_next_job().await.unwrap();

            assert!(
                backup_state.bodies_completed.load(Ordering::SeqCst) > bodies_before,
                "wave {wave}: peer job must fetch from backup_flap to simulate flap recovery"
            );
            assert!(
                engine.provider_success_epoch("backup_flap") > epoch_before,
                "wave {wave}: peer success must advance provider_success_epoch"
            );

            engine.disconnect_idle_connections().await;
            *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
            assert!(
                !engine.is_job_provider_deferred(&target_id),
                "wave {wave}: peer success on backup_flap must wake deferred target job"
            );
        } else {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }

        engine.run_until_idle().await.unwrap();
        assert!(
            !engine.is_global_paused(),
            "wave {wave}: must never pause globally"
        );

        let jt = engine.get_job(&target_id).unwrap().unwrap();
        if wave < 9 {
            assert_eq!(
                jt.status,
                JobStatus::Queued,
                "wave {wave}: target job must stay Queued within its 8-wave budget"
            );
            assert!(engine.is_job_provider_deferred(&target_id));
            let segs = engine.get_file_segments(&target_id, 0).unwrap();
            assert_eq!(
                segs[1].state,
                SegmentState::Pending,
                "wave {wave}: target job must have zero progress on missing segment"
            );
        } else {
            assert_eq!(
                jt.status,
                JobStatus::Failed,
                "wave 9: flapping backup with zero job progress must not refill retry budget"
            );
            assert!(
                jt.fail_message
                    .contains("temporarily unavailable after repeated retries"),
                "wave 9: unexpected failure message: {:?}",
                jt.fail_message
            );
            assert!(!jt.fail_message.contains("Not on your server(s)"));
        }
    }

    primary.shutdown();
    backup.shutdown();
}

/// M20: A large (200-segment) job missing an early segment on Primary while Backup persistently
/// returns `481` MUST finish downloading all 199 healthy-primary segments in wave 1 without
/// aborting the primary stream or redownloading in-flight bodies, defer only the 1 backup segment,
/// and exhaust its 8-wave budget cleanly on wave 9 without ever pausing the global queue.
#[tokio::test]
async fn test_large_job_finishes_all_healthy_primary_segments_in_wave_1_before_job_only_deferral() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    let payload = make_deterministic_bytes(200 * 4 * 1024, 0x2020_0200);
    let files: Vec<(&str, &[u8])> = vec![("large.bin", payload.as_slice())];
    let (nzb_xml, articles) = build_nzb_for_files(
        "m20-large",
        &files,
        4 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        now_ts - 3600,
    );
    let parsed = parse_nzb(nzb_xml.as_bytes(), false).unwrap();
    let mids: Vec<String> = parsed.document.files[0]
        .segments
        .iter()
        .map(|s| s.message_id.clone())
        .collect();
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

    let primary = MockNntpServer::start_plain(primary_state.clone()).await;
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("m20_large_wave1_drain"));
    cfg.max_art_tries = 1;
    let srv_p = local_srv("primary", primary.addr.port(), 4, 0);
    let mut srv_b = local_srv("backup_m20", backup.addr.port(), 1, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let job_id = engine
        .add_nzb_bytes(
            "m20_large.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("M20LargeJob".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    for wave in 1..=9usize {
        if wave > 1 {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }
        engine.run_until_idle().await.unwrap();

        assert!(
            !engine.is_global_paused(),
            "wave {wave}: JobOnly backup outage must never pause global queue"
        );

        let segs = engine.get_file_segments(&job_id, 0).unwrap();
        let verified = segs
            .iter()
            .filter(|s| s.state == SegmentState::Verified)
            .count();
        let pending = segs
            .iter()
            .filter(|s| s.state == SegmentState::Pending)
            .count();
        assert_eq!(
            verified, 199,
            "wave {wave}: all 199 primary segments must finish in wave 1 and stay Verified"
        );
        assert_eq!(
            pending, 1,
            "wave {wave}: only the 1 backup-only segment may remain Pending"
        );
        assert_eq!(
            primary_state.bodies_completed.load(Ordering::SeqCst),
            199,
            "wave {wave}: primary must serve exactly 199 bodies with zero redownloads"
        );

        let j = engine.get_job(&job_id).unwrap().unwrap();
        if wave < 9 {
            assert_eq!(j.status, JobStatus::Queued, "wave {wave}: must stay Queued");
            assert!(engine.is_job_provider_deferred(&job_id));
        } else {
            assert_eq!(
                j.status,
                JobStatus::Failed,
                "wave 9: must exhaust 8-wave budget on wave 9 without budget reset"
            );
            assert!(
                j.fail_message
                    .contains("temporarily unavailable after repeated retries"),
                "wave 9: unexpected fail_message: {:?}",
                j.fail_message
            );
            assert!(!j.fail_message.contains("Not on your server(s)"));
        }
    }

    primary.shutdown();
    backup.shutdown();
}

/// M21: In a 3-tier provider chain (`primary` -> `b1` -> `b2`) where `primary` is missing half
/// of a 64- or 200-segment job and `b2` holds all segments, when middle tier `b1` fails mid-stream
/// (port closed, permanent `481` auth failure, optional `502` skip, non-optional `502` limit, or
/// non-optional `481` temp auth), later `430` failovers from `primary` MUST skip dead `b1` and
/// route directly to `b2` without closing `b2`'s input early, completing in wave 1 with exact
/// SHA-256, `b2.bodies_completed == missing_count`, zero `Missing` segments, and `global_paused == false`.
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

    let cases = [
        ("port_closed", MidFault::PortClosed),
        ("perm_auth_481", MidFault::PermanentAuth481),
        ("opt_502", MidFault::Optional502),
        ("nonopt_502", MidFault::NonOptional502),
        ("nonopt_481_temp", MidFault::NonOptional481Temp),
    ];

    for seg_count in [64usize, 200usize] {
        for (label, fault) in cases {
            let tmp = TempDir::new().unwrap();
            let now_ts = Timestamp::now().as_second();

            let payload =
                make_deterministic_bytes(seg_count * 4 * 1024, 0x2100_0000 + seg_count as u64);
            let expected_sha = sha256_hex(&payload);
            let files: Vec<(&str, &[u8])> = vec![("tier3.bin", payload.as_slice())];
            let (nzb_xml, articles) = build_nzb_for_files(
                &format!("m21-{label}-{seg_count}"),
                &files,
                4 * 1024,
                NzbMeta::default(),
                "alt.binaries.test",
                now_ts - 3600,
            );
            let parsed = parse_nzb(nzb_xml.as_bytes(), false).unwrap();
            let mids: Vec<String> = parsed.document.files[0]
                .segments
                .iter()
                .map(|s| s.message_id.clone())
                .collect();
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
            let primary = MockNntpServer::start_plain(primary_state.clone()).await;
            let b2 = MockNntpServer::start_plain(b2_state.clone()).await;

            let (b1_port, b1_server_opt) = match fault {
                MidFault::PortClosed => {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let closed_port = listener.local_addr().unwrap().port();
                    drop(listener);
                    (closed_port, None)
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
                    let srv = MockNntpServer::start_plain(b1_state).await;
                    let p = srv.addr.port();
                    (p, Some(srv))
                }
            };

            let mut cfg =
                Config::with_base_dir(tmp.path().join(format!("m21_{label}_{seg_count}")));
            cfg.max_art_tries = 1;
            let srv_p = local_srv("primary", primary.addr.port(), 4, 0);
            let mut srv_b1 = local_srv("b1_mid", b1_port, 2, 1);
            if !matches!(fault, MidFault::PortClosed) {
                srv_b1.username = "u_b1".into();
                srv_b1.password = "p_b1".into();
            }
            if matches!(fault, MidFault::Optional502) {
                srv_b1.optional = true;
            }
            let srv_b2 = local_srv("b2_fill", b2.addr.port(), 2, 2);
            cfg.servers = vec![srv_p, srv_b1, srv_b2];

            let engine = NzbEngine::new(cfg).unwrap();
            engine.set_connection_limit_backoff_base(Duration::from_millis(20));

            let job_id = engine
                .add_nzb_bytes(
                    "tier3.nzb",
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("M21_{label}_{seg_count}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids
                .remove(0);

            // Must complete in wave 1 with zero deferrals and zero Missing segments!
            engine.run_until_idle().await.unwrap();

            assert!(
                !engine.is_global_paused(),
                "M21 ({label}, {seg_count}): must never pause global queue"
            );
            let j = engine.get_job(&job_id).unwrap().unwrap();
            assert_eq!(
                j.status,
                JobStatus::Completed,
                "M21 ({label}, {seg_count}): must complete in wave 1 via b2, fail_message={:?}",
                j.fail_message
            );
            let segs = engine.get_file_segments(&job_id, 0).unwrap();
            assert!(
                segs.iter().all(|s| s.state == SegmentState::Verified),
                "M21 ({label}, {seg_count}): all segments must be Verified with zero Missing"
            );
            assert_eq!(
                b2_state.bodies_completed.load(Ordering::SeqCst),
                missing_count,
                "M21 ({label}, {seg_count}): b2 must serve exact missing segment count"
            );
            let final_bytes = read_single_bin(j.final_dir.as_ref().unwrap(), "tier3.bin");
            assert_eq!(
                sha256_hex(&final_bytes),
                expected_sha,
                "M21 ({label}, {seg_count}): published SHA-256 mismatch"
            );

            primary.shutdown();
            if let Some(b1) = b1_server_opt {
                b1.shutdown();
            }
            b2.shutdown();
        }
    }
}

/// M22: On-demand PAR2 recovery volume fetcher with a multi-segment `.vol` file split across
/// healthy Primary and a `481`-degraded `JobOnly` Backup MUST finish all healthy-primary PAR2
/// segments in wave 1 without aborting early or redownloading them, defer in `Verifying` with
/// `global_paused == false`, and complete in-place PAR2 repair with exact SHA-256 once Backup
/// recovers.
#[tokio::test]
async fn test_par2_fetcher_drains_healthy_primary_segments_before_job_only_481_deferral_and_repairs(
) {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let src_dir = tmp.path().join("src_m22");
    std::fs::create_dir_all(&src_dir).unwrap();

    let alpha = make_deterministic_bytes(64 * 1024, 0x2200_2200);
    let alpha_sha = sha256_hex(&alpha);
    let alpha_path = src_dir.join("alpha.bin");
    std::fs::write(&alpha_path, &alpha).unwrap();

    // 16 KiB slices with 2 recovery blocks -> ~33 KiB .vol file -> ~9 segments at 4 KiB each.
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
    let data_missing_mid = parsed
        .document
        .files
        .iter()
        .find(|f| f.filename == "alpha.bin")
        .unwrap()
        .segments[1]
        .message_id
        .clone();
    let vol_file_idx = parsed
        .document
        .files
        .iter()
        .position(|f| f.filename == "alpha.vol00-02.par2")
        .unwrap();
    let vol_mids: Vec<String> = parsed.document.files[vol_file_idx]
        .segments
        .iter()
        .map(|s| s.message_id.clone())
        .collect();
    assert!(
        vol_mids.len() >= 4,
        "expected multi-segment PAR2 recovery volume, got {} segments",
        vol_mids.len()
    );
    let vol_backup_only_mid = vol_mids[1].clone();

    // Primary misses 1 data segment (requiring PAR2 repair) and 1 early PAR2 volume segment.
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(articles.clone());
    primary_state.articles.lock().remove(&data_missing_mid);
    primary_state.articles.lock().remove(&vol_backup_only_mid);
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Backup also lacks data_missing_mid (so repair is required) and holds the missing PAR2
    // volume segment, initially failing with 481 temporary auth.
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.articles.lock().insert(
        vol_backup_only_mid.clone(),
        articles[&vol_backup_only_mid].clone(),
    );
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("m22_par2_drain"));
    cfg.max_art_tries = 1;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_par2_m22", backup.addr.port(), 1, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let job_id = engine
        .add_nzb_bytes(
            "m22_par2.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("M22Par2Drain".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    // Phase 1: Download data + .par2 index (both primary and backup 430 on data_missing_mid).
    engine.download_next_job().await.unwrap();
    let j1 = engine.get_job(&job_id).unwrap().unwrap();
    assert_eq!(j1.status, JobStatus::Verifying);

    // Inject persistent 481 on backup before PAR2 on-demand recovery volume fetch.
    engine.disconnect_idle_connections().await;
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
    let primary_bodies_before_par2 = primary_state.bodies_completed.load(Ordering::SeqCst);

    // Phase 2 (wave 1): Must fetch all (vol_mids.len() - 1) healthy primary PAR2 segments without
    // aborting early, then defer in Verifying with global_paused == false.
    engine.run_until_idle().await.unwrap();
    assert!(!engine.is_global_paused());
    assert!(engine.is_job_provider_deferred(&job_id));
    let j2 = engine.get_job(&job_id).unwrap().unwrap();
    assert_eq!(j2.status, JobStatus::Verifying);

    let expected_primary_vol_segs = vol_mids.len() - 1;
    let primary_bodies_after_w1 = primary_state.bodies_completed.load(Ordering::SeqCst);
    assert_eq!(
        primary_bodies_after_w1 - primary_bodies_before_par2,
        expected_primary_vol_segs,
        "PAR2 fetcher must finish all healthy-primary recovery volume segments in wave 1"
    );
    let vol_segs = engine.get_file_segments(&job_id, vol_file_idx).unwrap();
    let vol_verified = vol_segs
        .iter()
        .filter(|s| s.state == SegmentState::Verified)
        .count();
    assert_eq!(
        vol_verified, expected_primary_vol_segs,
        "healthy-primary PAR2 volume segments must be persisted Verified before deferral"
    );

    // Phase 3: Clear backup 481, expire wait, and verify repair completes with zero redundant
    // primary PAR2 fetches and exact SHA-256!
    *backup_state.auth_error_always.lock() = None;
    assert!(engine.expire_provider_waits_for_auto_retry());
    engine.run_until_idle().await.unwrap();

    let j3 = engine.get_job(&job_id).unwrap().unwrap();
    assert_eq!(
        j3.status,
        JobStatus::Completed,
        "PAR2 repair must complete after backup recovery, fail_message={:?}",
        j3.fail_message
    );
    assert_eq!(
        primary_state.bodies_completed.load(Ordering::SeqCst),
        primary_bodies_after_w1,
        "already-verified primary PAR2 volume segments must not be redownloaded after recovery"
    );
    let repaired_bytes = read_single_bin(j3.final_dir.as_ref().unwrap(), "alpha.bin");
    assert_eq!(sha256_hex(&repaired_bytes), alpha_sha);

    primary.shutdown();
    backup.shutdown();
}
