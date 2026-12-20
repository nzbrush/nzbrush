use super::*;
use nzbrush_testkit::fixtures::ThreePartFixture;

const ERR_481_TEMP_AUTH: &str = "481 Authentication temporarily unavailable, try again later";

async fn build_retention_promoted_harness(
    fix: &ThreePartFixture,
    queued_err: Option<&str>,
    always_err: Option<&str>,
    backoff_ms: u64,
) -> EngineTestHarness {
    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    if let Some(err) = queued_err {
        backup_state
            .auth_error_queue
            .lock()
            .push_back(err.to_string());
    }
    if let Some(err) = always_err {
        *backup_state.auth_error_always.lock() = Some(err.to_string());
    }

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary_short_ret")
        .connections(2)
        .primary_server_cfg(|srv| srv.retention_days = 30)
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_long_ret".into();
            srv.display_name = "backup_long_ret".into();
            srv.connections = 1;
            srv.username = "bob".into();
            srv.password = "secret".into();
        })
        .build()
        .await;
    h.engine
        .set_connection_limit_backoff_base(Duration::from_millis(backoff_ms));
    h
}

#[tokio::test]
async fn test_transient_backup_auth_failure_recovers_on_next_job_and_repeated_failures_cooldown() {
    let fix1 = build_three_part_fixture();
    let fix2 = build_three_part_fixture();

    // Part A: Single transient auth error on backup recovers on Job 2 (both optional=false/true)
    for backup_optional in [false, true] {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix1.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fix1.articles.clone());
        backup_state
            .auth_error_queue
            .lock()
            .push_back("502 Authentication failed".to_string());

        let h = EngineTestHarness::builder()
            .with_state(primary_state)
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state.clone(), move |srv| {
                srv.connections = 1;
                srv.optional = backup_optional;
                srv.username = "bob".into();
                srv.password = "secret".into();
            })
            .build()
            .await;

        let (_, j1) = h
            .run_named_nzb(
                "job1.nzb",
                &fix1.nzb_xml,
                format!("job1_opt_{backup_optional}"),
                PostProcessLevel::Delete,
            )
            .await;
        assert!(!h.engine.is_global_paused());
        assert_eq!(j1.status, JobStatus::Failed);
        let sessions_after_job1 = backup_state.sessions_opened.load(Ordering::SeqCst);
        assert_eq!(sessions_after_job1, 1);

        let (_, job2) = h
            .run_named_nzb(
                "job2.nzb",
                &fix2.nzb_xml,
                format!("job2_opt_{backup_optional}"),
                PostProcessLevel::Delete,
            )
            .await;
        assert_eq!(
            job2.status,
            JobStatus::Completed,
            "Job 2 must recover via backup after transient Job 1 auth error (optional={backup_optional})"
        );
        assert!(
            backup_state.sessions_opened.load(Ordering::SeqCst) > sessions_after_job1,
            "backup must be probed on Job 2"
        );
        assert_job_completed_file_sha(&job2, "payload.bin", THREE_PART_SHA256);

        h.shutdown();
    }

    // Part B: Persistent wrong credentials on backup enter cooldown after 2nd failure with per-job warning
    {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix1.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());

        let h = EngineTestHarness::builder()
            .with_state(primary_state)
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state.clone(), |srv| {
                srv.name = "backup_bad".into();
                srv.display_name = "backup_bad".into();
                srv.connections = 1;
                srv.username = "bob".into();
                srv.password = "wrong".into();
            })
            .build()
            .await;

        for idx in 1..=3 {
            let (_, j) = h
                .run_named_nzb(
                    &format!("persist_{idx}.nzb"),
                    &fix1.nzb_xml,
                    format!("persist_job_{idx}"),
                    PostProcessLevel::Delete,
                )
                .await;
            assert!(!h.engine.is_global_paused());
            assert_eq!(j.status, JobStatus::Failed);
            assert!(
                j.warnings.iter().any(|w| w.contains("backup_bad")),
                "job {idx} must record a per-job warning when backup auth fails or is in cooldown, got {:?}",
                j.warnings
            );
        }

        assert_eq!(
            backup_state.sessions_opened.load(Ordering::SeqCst),
            2,
            "persistent bad backup credentials must cool down after 2nd failure instead of hammering every job"
        );
        h.shutdown();
    }
}

#[tokio::test]
async fn test_auth_errors_with_try_again_pause_without_retry_storm_and_temp_outage_recovers() {
    let fix = build_three_part_fixture();

    for (idx, line) in [
        "481 Authentication failed, please try again",
        "481 Invalid username or password, please try again",
        "502 Login incorrect, try again",
        "502 Account temporarily locked, try again in 30 minutes",
    ]
    .into_iter()
    .enumerate()
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some(line.to_string());

        let h = EngineTestHarness::builder()
            .with_state(nntp_state.clone())
            .server_name("primary")
            .connections(2)
            .primary_server_cfg(|srv| {
                srv.username = "u".into();
                srv.password = "wrong".into();
            })
            .build()
            .await;

        let (nzo_id, job) = h
            .run_named_nzb(
                "badpw.nzb",
                &fix.nzb_xml,
                format!("badpw_job_{idx}"),
                PostProcessLevel::Delete,
            )
            .await;

        let sessions = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            sessions <= 4,
            "reply '{line}' must NOT cause an auth retry storm (got {sessions} sessions)"
        );
        assert_eq!(
            job.status,
            JobStatus::Queued,
            "reply '{line}' must keep job Queued rather than Failed"
        );
        let diag = h.engine.diagnostics();
        assert!(diag.global_paused);
        assert_eq!(
            diag.pause_remaining_secs, 0,
            "reply '{line}' must enter credential pause requiring user fix"
        );
        let segs = h.engine.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

        h.shutdown();
    }

    // Explicit temporary auth backend unavailability enters timed recoverable pause and completes once restored
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

        let h = EngineTestHarness::builder()
            .with_state(nntp_state.clone())
            .server_name("primary")
            .connections(2)
            .primary_server_cfg(|srv| {
                srv.username = "u".into();
                srv.password = "p".into();
            })
            .configure(|cfg| cfg.max_art_tries = 2)
            .build()
            .await;
        let engine = &h.engine;
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let nzo_id = h
            .add_named_nzb(
                "temp-auth.nzb",
                &fix.nzb_xml,
                "temp_auth_outage_job",
                PostProcessLevel::Delete,
            )
            .await;

        engine.download_next_job().await.unwrap();

        let sessions = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            sessions <= 6,
            "temporary auth outage must stay bounded via provider backoff (got {sessions})"
        );
        assert_eq!(h.job(&nzo_id).status, JobStatus::Queued);
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert!(
            diag.pause_remaining_secs >= 1,
            "temporary auth backend outage must enter timed recoverable pause"
        );
        let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

        *nntp_state.auth_error_always.lock() = None;
        h.expire_timed_pause_and_run().await;

        h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
        h.shutdown();
    }
}

#[tokio::test]
async fn test_multi_connection_backup_concurrent_auth_glitch_recovers_on_next_job() {
    let payload = deterministic_bytes(8 * 1024, 11);
    let expected_sha = sha256_hex(&payload);
    let (nzb_xml, all_articles) =
        build_nzb_simple("multiconn", &[("payload.bin", payload.as_slice())], 1024);
    let mids = file_segment_message_ids(&nzb_xml, "payload.bin");
    assert_eq!(mids.len(), 8);

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(all_articles.clone());
    for idx in [0, 2, 4, 6] {
        primary_state.articles.lock().remove(&mids[idx]);
    }

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(all_articles);
    {
        let mut q = backup_state.auth_error_queue.lock();
        for _ in 0..4 {
            q.push_back("502 Authentication failed".to_string());
        }
    }

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(4)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_4conn".into();
            srv.display_name = "backup_4conn".into();
            srv.connections = 4;
            srv.username = "bob".into();
            srv.password = "secret".into();
        })
        .build()
        .await;

    let (_, j1) = h
        .run_named_nzb(
            "job1.nzb",
            &nzb_xml,
            "job1_multiconn",
            PostProcessLevel::Delete,
        )
        .await;
    assert!(!h.engine.is_global_paused());
    assert_eq!(j1.status, JobStatus::Failed);
    assert!(
        !j1.warnings
            .iter()
            .any(|w| w.contains("skipped during authentication cooldown")),
        "job that actually attempted backup should not also report it as skipped-in-cooldown: {:?}",
        j1.warnings
    );

    let sessions_after_job1 = backup_state.sessions_opened.load(Ordering::SeqCst);
    backup_state.auth_error_queue.lock().clear();

    let (_, j2) = h
        .run_named_nzb(
            "job2.nzb",
            &nzb_xml,
            "job2_multiconn",
            PostProcessLevel::Delete,
        )
        .await;
    assert_eq!(
        j2.status,
        JobStatus::Completed,
        "Job 2 must recover via 4-connection backup after single concurrent Job 1 auth glitch"
    );
    assert!(backup_state.sessions_opened.load(Ordering::SeqCst) > sessions_after_job1);
    assert_eq!(
        sha256_hex(&read_published_payload(&j2.final_dir.unwrap())),
        expected_sha
    );

    h.shutdown();
}

#[tokio::test]
async fn test_retention_promoted_backup_transient_auth_recovers_automatically() {
    let fix = build_three_part_fixture();
    let h =
        build_retention_promoted_harness(&fix, Some("502 Authentication failed"), None, 15).await;

    let nzo_id = h
        .add_named_nzb(
            "old-post.nzb",
            &fix.nzb_xml,
            "old_post_job",
            PostProcessLevel::Delete,
        )
        .await;

    h.engine.download_next_job().await.unwrap();

    let diag = h.engine.diagnostics();
    assert!(diag.global_paused);
    assert!(
        diag.pause_remaining_secs >= 1,
        "retention-promoted backup's first transient auth glitch must enter timed recoverable pause, not indefinite manual pause"
    );
    let reason = diag.last_pause_reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("auto-retry once") && reason.contains("backup_long_ret"),
        "expected single-retry auth pause reason, got: {reason:?}"
    );
    assert_eq!(h.job(&nzo_id).status, JobStatus::Queued);

    h.expire_timed_pause_and_run().await;
    h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
    h.shutdown();
}

#[tokio::test]
async fn test_retention_promoted_backup_persistent_auth_transitions_to_manual_pause() {
    let fix = build_three_part_fixture();
    let h =
        build_retention_promoted_harness(&fix, None, Some("502 Authentication failed"), 15).await;
    let engine = &h.engine;

    let nzo_id = h
        .add_named_nzb(
            "old-post.nzb",
            &fix.nzb_xml,
            "old_post_perm_auth",
            PostProcessLevel::Delete,
        )
        .await;

    engine.download_next_job().await.unwrap();
    let diag1 = engine.diagnostics();
    assert!(diag1.global_paused);
    assert!(
        diag1.pause_remaining_secs >= 1,
        "round 1 must enter a single timed retry pause"
    );
    let reason1 = diag1.last_pause_reason.as_deref().unwrap_or("");
    assert!(
        reason1.contains("auto-retry once") && reason1.contains("Authentication failed"),
        "round 1 reason must clarify single auto-retry: {reason1:?}"
    );

    assert!(
        nzbrush_test_support::until(std::time::Duration::from_secs(4), || engine
            .check_timed_pause_expiry())
        .await
    );
    engine.download_next_job().await.unwrap();

    let diag2 = engine.diagnostics();
    assert!(
        diag2.global_paused,
        "persistent auth failure on retention-promoted sole backup must stay globally paused"
    );
    assert_eq!(
        diag2.pause_remaining_secs, 0,
        "round 2 persistent auth failure must require manual resume (pause_remaining_secs == 0)"
    );
    let reason2 = diag2.last_pause_reason.as_deref().unwrap_or("");
    assert!(
        reason2.starts_with("Provider 'backup_long_ret' authentication failed"),
        "round 2 unexpected pause reason: {reason2:?}"
    );
    assert_eq!(h.job(&nzo_id).status, JobStatus::Queued);
    let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
    assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

    h.shutdown();
}

#[tokio::test]
async fn test_retention_promoted_backup_temp_481_defers_and_recovers_automatically() {
    let fix = build_three_part_fixture();
    let h = build_retention_promoted_harness(&fix, Some(ERR_481_TEMP_AUTH), None, 250).await;

    let nzo_id = h
        .add_named_nzb(
            "old-post.nzb",
            &fix.nzb_xml,
            "old_post_481_job",
            PostProcessLevel::Delete,
        )
        .await;

    h.engine.download_next_job().await.unwrap();

    assert!(
        !h.engine.diagnostics().global_paused,
        "temporary 481 on retention-promoted backup must use JobOnly timed auto-retry while primary is healthy"
    );
    assert!(
        h.engine.is_job_provider_deferred(&nzo_id),
        "old post must be deferred for timed auto-retry on backup_long_ret"
    );
    assert_eq!(h.job(&nzo_id).status, JobStatus::Queued);

    h.expire_timed_pause_and_run().await;
    h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
    h.shutdown();
}

#[tokio::test]
async fn test_backup_temp_auth_outage_and_optional_limit_do_not_pause_queue_or_block_primary_jobs()
{
    let fix = build_three_part_fixture();

    for (label, backup_optional, backup_error_line) in [
        ("non_optional_backup_temp_auth", false, ERR_481_TEMP_AUTH),
        ("optional_backup_temp_auth", true, ERR_481_TEMP_AUTH),
        ("optional_backup_conn_limit", true, ERR_502_IP_LIMIT),
    ] {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");

        let job2_payload = b"healthy-primary-job2-payload-bytes".to_vec();
        let job2_sha = sha256_hex(&job2_payload);
        let (job2_nzb, job2_articles) = build_nzb_simple(
            &format!("job2_{label}"),
            &[("job2.bin", job2_payload.as_slice())],
            1024,
        );
        primary_state.insert_articles(job2_articles);

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some(backup_error_line.to_string());

        let h = EngineTestHarness::builder()
            .with_state(primary_state)
            .server_name("primary_healthy")
            .connections(2)
            .add_plain_server(backup_state.clone(), move |srv| {
                srv.name = "backup_degraded".into();
                srv.display_name = "backup_degraded".into();
                srv.optional = backup_optional;
                srv.username = "bob".into();
                srv.password = "secret".into();
            })
            .build()
            .await;
        let engine = &h.engine;
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let nzo1 = h
            .add_named_nzb(
                "job1.nzb",
                &fix.nzb_xml,
                format!("job1_{label}"),
                PostProcessLevel::Delete,
            )
            .await;
        let nzo2 = h
            .add_named_nzb(
                "job2.nzb",
                &job2_nzb,
                format!("job2_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        h.run_until_idle().await;

        assert!(
            !engine.is_global_paused(),
            "scenario '{label}' must NOT pause the global queue"
        );
        h.assert_completed_file_sha(&nzo2, "job2.bin", &job2_sha);

        let j1 = h.job(&nzo1);
        if !backup_optional {
            assert_eq!(
                j1.status,
                JobStatus::Queued,
                "scenario '{label}': non-optional backup temporary outage must defer job1 per-job rather than failing as missing"
            );
            assert!(engine.is_job_provider_deferred(&nzo1));
            let segs = engine.get_file_segments(&nzo1, 0).unwrap();
            assert_eq!(segs[1].state, SegmentState::Pending);

            backup_state.insert_articles(fix.articles.clone());
            *backup_state.auth_error_always.lock() = None;
            h.expire_timed_pause_and_run().await;
            h.assert_completed_file_sha(&nzo1, "payload.bin", THREE_PART_SHA256);
        } else {
            assert_eq!(
                j1.status,
                JobStatus::Failed,
                "scenario '{label}': optional backup failure should let job1 fail normally rather than stalling queue"
            );
        }

        let warnings = engine.list_warnings().unwrap();
        assert!(
            warnings.iter().any(|w| w.text.contains("backup_degraded")),
            "scenario '{label}' should record a warning for backup_degraded, got {:?}",
            warnings
        );

        h.shutdown();
    }
}

#[tokio::test]
async fn test_required_backup_temp_auth_outage_pauses_and_recovers() {
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fix.articles.clone());
    primary_state
        .articles
        .lock()
        .remove("part2@nzbrush.invalid");

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(1)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "required_backup".into();
            srv.display_name = "required_backup".into();
            srv.connections = 1;
            srv.required = true;
            srv.username = "bob".into();
            srv.password = "secret".into();
        })
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let nzo_id = h
        .add_named_nzb(
            "required-backup-temp-auth.nzb",
            &fix.nzb_xml,
            "required_backup_temp_auth_job",
            PostProcessLevel::Delete,
        )
        .await;

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(
        diag.global_paused && diag.pause_remaining_secs >= 1,
        "required backup temp auth outage must enter timed recoverable pause, got {:?}",
        diag
    );
    assert_eq!(
        h.job(&nzo_id).status,
        JobStatus::Queued,
        "job must stay Queued rather than permanently failing as Missing"
    );
    assert_eq!(
        engine.get_file_segments(&nzo_id, 0).unwrap()[1].state,
        SegmentState::Pending
    );

    *backup_state.auth_error_always.lock() = None;
    h.expire_timed_pause_and_run().await;

    h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
    h.shutdown();
}

#[tokio::test]
async fn test_sole_optional_server_transient_limit_and_temp_auth_recover_without_failing() {
    let fix = build_three_part_fixture();

    for (label, transient_err) in [
        ("sole_optional_502_limit", ERR_502_IP_LIMIT),
        ("sole_optional_481_temp_auth", ERR_481_TEMP_AUTH),
    ] {
        let srv_state = Arc::new(MockNntpState::default());
        srv_state.insert_articles(fix.articles.clone());
        srv_state
            .auth_error_queue
            .lock()
            .push_back(transient_err.to_string());

        let h = EngineTestHarness::builder()
            .with_state(srv_state)
            .server_name("sole_optional")
            .connections(1)
            .primary_server_cfg(|s| {
                s.optional = true;
                s.username = "alice".into();
                s.password = "secret".into();
            })
            .build()
            .await;
        h.engine
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let nzo_id = h
            .add_named_nzb(
                "sole-optional.nzb",
                &fix.nzb_xml,
                format!("job_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        h.run_until_idle().await;
        if h.engine.is_global_paused() {
            let _ = nzbrush_test_support::until(std::time::Duration::from_secs(4), || {
                h.engine.check_timed_pause_expiry()
            })
            .await;
            h.run_until_idle().await;
        }

        h.assert_completed_file_sha(&nzo_id, "payload.bin", THREE_PART_SHA256);
        h.shutdown();
    }
}
