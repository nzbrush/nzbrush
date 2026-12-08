use super::*;

/// Verifies that a single transient `AuthFailed` on a lower-priority or optional backup server
/// does NOT permanently disable it for subsequent jobs (Job 2 probes and completes cleanly),
/// while repeated auth failures on the backup enter bounded cooldown and surface per-job warnings
/// without silently failing or hammering credentials.
#[tokio::test]
async fn test_transient_backup_auth_failure_recovers_on_next_job_and_repeated_failures_cooldown() {
    let tmp = TempDir::new().unwrap();
    let fix1 = build_three_part_fixture();
    let fix2 = build_three_part_fixture();

    // --- Part A: Single transient auth error on backup recovers on Job 2 (both optional=false/true) ---
    for backup_optional in [false, true] {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix1.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fix1.articles.clone());
        // Only a single transient authentication error during Job 1
        backup_state
            .auth_error_queue
            .lock()
            .push_back("502 Authentication failed".to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(
            tmp.path()
                .join(format!("backup_transient_auth_{backup_optional}")),
        );
        let srv_primary = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup", backup.addr.port(), 1, 1);
        srv_backup.optional = backup_optional;
        srv_backup.username = "bob".into();
        srv_backup.password = "secret".into();
        cfg.servers = vec![srv_primary, srv_backup];
        let engine = NzbEngine::new(cfg).unwrap();

        // Job 1 hits primary 430 + backup's single transient auth error -> Job 1 fails, queue stays unpaused
        let add1 = engine
            .add_nzb_bytes(
                "job1.nzb",
                fix1.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job1_opt_{backup_optional}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo1 = add1.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();
        assert!(!engine.is_global_paused());
        assert_eq!(
            engine.get_job(&nzo1).unwrap().unwrap().status,
            JobStatus::Failed
        );
        let sessions_after_job1 = backup_state.sessions_opened.load(Ordering::SeqCst);
        assert_eq!(sessions_after_job1, 1);

        // Job 2 starts immediately: backup MUST be probed again, authenticate cleanly, and supply part2!
        let add2 = engine
            .add_nzb_bytes(
                "job2.nzb",
                fix2.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job2_opt_{backup_optional}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo2 = add2.nzo_ids[0].clone();
        engine.run_until_idle().await.unwrap();

        let job2 = engine.get_job(&nzo2).unwrap().unwrap();
        assert_eq!(
            job2.status,
            JobStatus::Completed,
            "Job 2 must recover via backup after transient Job 1 auth error (optional={backup_optional})"
        );
        assert!(
            backup_state.sessions_opened.load(Ordering::SeqCst) > sessions_after_job1,
            "backup must be probed on Job 2"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(job2.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );

        primary.shutdown();
        backup.shutdown();
    }

    // --- Part B: Persistent wrong credentials on backup enter cooldown after 2nd failure with per-job warning ---
    {
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix1.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("backup_persistent_auth_cooldown"));
        let srv_primary = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup_bad", backup.addr.port(), 1, 1);
        srv_backup.username = "bob".into();
        srv_backup.password = "wrong".into();
        cfg.servers = vec![srv_primary, srv_backup];
        let engine = NzbEngine::new(cfg).unwrap();

        for idx in 1..=3 {
            let add = engine
                .add_nzb_bytes(
                    &format!("persist_{idx}.nzb"),
                    fix1.nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("persist_job_{idx}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let nzo = add.nzo_ids[0].clone();
            engine.run_until_idle().await.unwrap();
            assert!(!engine.is_global_paused());
            let j = engine.get_job(&nzo).unwrap().unwrap();
            assert_eq!(j.status, JobStatus::Failed);
            assert!(
                j.warnings.iter().any(|w| w.contains("backup_bad")),
                "job {idx} must record a per-job warning when backup auth fails or is in cooldown, got {:?}",
                j.warnings
            );
        }

        // Only Job 1 and Job 2 probed backup_bad; Job 3 skipped it during cooldown (no lockout storm!)
        assert_eq!(
            backup_state.sessions_opened.load(Ordering::SeqCst),
            2,
            "persistent bad backup credentials must cool down after 2nd failure instead of hammering every job"
        );

        primary.shutdown();
        backup.shutdown();
    }
}

/// Verifies that bad-password replies containing "try again" still classify as `AuthFailed`
/// (pausing cleanly with bounded sessions, never storming logins or failing the job as missing),
/// while explicit temporary auth-backend unavailability pauses recoverably on a timer and resumes
/// cleanly without marking segments failed.
#[tokio::test]
async fn test_auth_errors_with_try_again_pause_without_retry_storm_and_temp_outage_recovers() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    // Bad-password / account-lockout phrases containing "try again" MUST pause for credential fix
    // with strictly bounded sessions and NEVER mark segments failed or move job to Failed.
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
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(format!("bad_pw_try_again_{idx}")));
        let mut srv = local_srv("primary", nntp.addr.port(), 2, 0);
        srv.username = "u".into();
        srv.password = "wrong".into();
        cfg.servers = vec![srv];
        let engine = NzbEngine::new(cfg).unwrap();

        let add = engine
            .add_nzb_bytes(
                "badpw.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("badpw_job_{idx}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        let sessions = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            sessions <= 4,
            "reply '{line}' must NOT cause an auth retry storm (got {sessions} sessions)"
        );
        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            job.status,
            JobStatus::Queued,
            "reply '{line}' must keep job Queued rather than Failed"
        );
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert_eq!(
            diag.pause_remaining_secs, 0,
            "reply '{line}' must enter credential pause requiring user fix"
        );
        let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

        nntp.shutdown();
    }

    // Explicit temporary auth backend unavailability enters timed recoverable pause (NOT Failed!)
    // and completes cleanly once the auth service returns.
    {
        let nntp_state = Arc::new(MockNntpState::default());
        nntp_state.insert_articles(fix.articles.clone());
        *nntp_state.auth_error_always.lock() =
            Some("481 Authentication temporarily unavailable, try again later".to_string());
        let nntp = MockNntpServer::start_plain(nntp_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("temp_auth_outage"));
        let mut srv = local_srv("primary", nntp.addr.port(), 2, 0);
        srv.username = "u".into();
        srv.password = "p".into();
        cfg.servers = vec![srv];
        cfg.max_art_tries = 2;
        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let add = engine
            .add_nzb_bytes(
                "temp-auth.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("temp_auth_outage_job".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.download_next_job().await.unwrap();

        let sessions = nntp_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            sessions <= 6,
            "temporary auth outage must stay bounded via provider backoff (got {sessions})"
        );
        let job = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Queued);
        let diag = engine.diagnostics();
        assert!(diag.global_paused);
        assert!(
            diag.pause_remaining_secs >= 1,
            "temporary auth backend outage must enter timed recoverable pause"
        );
        let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
        assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

        // Backend recovers -> timed expiry auto-resumes and completes cleanly
        *nntp_state.auth_error_always.lock() = None;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(engine.check_timed_pause_expiry());
        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(done.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );
        nntp.shutdown();
    }
}

/// Verifies that concurrent auth failures across multiple connections of a backup server count
/// as a single cooldown round (never inflating rounds to skip the next job's probe), emit only
/// the auth-failure warning during the job that actually probed it, and recover cleanly on Job 2.
#[tokio::test]
async fn test_multi_connection_backup_concurrent_auth_glitch_recovers_on_next_job() {
    let tmp = TempDir::new().unwrap();
    let payload = make_deterministic_payload(8 * 1024);
    let expected_sha = sha256_hex(&payload);
    let files: Vec<(&str, &[u8])> = vec![("payload.bin", payload.as_slice())];
    let (nzb_xml, all_articles) = build_nzb_for_files(
        "multiconn",
        &files,
        1024,
        NzbMeta::default(),
        "alt.binaries.test",
        1_700_000_000,
    );
    let mids = collect_file_message_ids(&nzb_xml, "payload.bin");
    assert_eq!(mids.len(), 8);

    // Primary is missing 4 of the 8 segments so all 4 backup connections engage concurrently.
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(all_articles.clone());
    for idx in [0, 2, 4, 6] {
        primary_state.articles.lock().remove(&mids[idx]);
    }
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Backup has all 8 segments, but its first 4 concurrent sessions fail auth during Job 1.
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(all_articles);
    {
        let mut q = backup_state.auth_error_queue.lock();
        for _ in 0..4 {
            q.push_back("502 Authentication failed".to_string());
        }
    }
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("backup_4conn_glitch"));
    let srv_primary = local_srv("primary", primary.addr.port(), 4, 0);
    let mut srv_backup = local_srv("backup_4conn", backup.addr.port(), 4, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];
    let engine = NzbEngine::new(cfg).unwrap();

    // Job 1 fails because all 4 concurrent backup sessions hit the transient auth wave.
    let add1 = engine
        .add_nzb_bytes(
            "job1.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("job1_multiconn".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo1 = add1.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();
    assert!(!engine.is_global_paused());
    let j1 = engine.get_job(&nzo1).unwrap().unwrap();
    assert_eq!(j1.status, JobStatus::Failed);
    assert!(
        !j1.warnings
            .iter()
            .any(|w| w.contains("skipped during authentication cooldown")),
        "job that actually attempted backup should not also report it as skipped-in-cooldown: {:?}",
        j1.warnings
    );

    let sessions_after_job1 = backup_state.sessions_opened.load(Ordering::SeqCst);
    // Drain any unused error entries if fewer than 4 workers connected concurrently
    backup_state.auth_error_queue.lock().clear();

    // Job 2 starts immediately: backup must still be eligible for a single-connection probe
    // (because Job 1's concurrent wave counted as only 1 round!) and complete Job 2 cleanly.
    let add2 = engine
        .add_nzb_bytes(
            "job2.nzb",
            nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("job2_multiconn".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo2 = add2.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let j2 = engine.get_job(&nzo2).unwrap().unwrap();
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

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a higher-priority primary server is excluded by retention and a lower-priority
/// backup server becomes the sole available provider for an older post, a single transient auth
/// glitch (`502 Authentication failed`) on that backup enters a single bounded timed auto-retry
/// pause rather than freezing the queue indefinitely, and completes automatically once the timer
/// expires.
#[tokio::test]
async fn test_retention_promoted_backup_transient_auth_recovers_automatically() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    backup_state
        .auth_error_queue
        .lock()
        .push_back("502 Authentication failed".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("retention_promoted_backup"));
    let mut srv_primary = local_srv("primary_short_ret", primary.addr.port(), 2, 0);
    srv_primary.retention_days = 30; // Excludes 2023 fixture post
    let mut srv_backup = local_srv("backup_long_ret", backup.addr.port(), 1, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "old-post.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("old_post_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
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
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);

    // Wait for timed expiry -> automatic probe on backup succeeds and job completes!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a retention-promoted sole backup returns a persistent `502 Authentication
/// failed`, round 1 enters a single bounded timed auto-retry pause (`auto-retry once`) and round 2
/// escalates to a manual global authentication pause (`pause_remaining_secs == 0`, reason starting
/// with `"Provider '<name>' authentication failed"`).
#[tokio::test]
async fn test_retention_promoted_backup_persistent_auth_transitions_to_manual_pause() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    *backup_state.auth_error_always.lock() = Some("502 Authentication failed".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("retention_promoted_backup_perm_auth"));
    let mut srv_primary = local_srv("primary_short_ret", primary.addr.port(), 2, 0);
    srv_primary.retention_days = 30; // Excludes 2023 fixture post
    let mut srv_backup = local_srv("backup_long_ret", backup.addr.port(), 1, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "old-post.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("old_post_perm_auth".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    // Round 1: bounded single timed auto-retry.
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

    // Wait for timer expiry -> Round 2 sees persistent 502 and transitions to manual auth pause.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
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
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);
    let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
    assert!(segs.iter().all(|s| s.state == SegmentState::Pending));

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a higher-priority primary server is excluded by retention and a lower-priority
/// backup server becomes the sole eligible provider for an older post, a temporary authentication
/// error (`481 Authentication temporarily unavailable, try again later`) enters `JobOnly` timed
/// auto-retry and recovers automatically to `Completed` with matching SHA-256 once the timer expires.
#[tokio::test]
async fn test_retention_promoted_backup_temp_481_defers_and_recovers_automatically() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let primary_state = Arc::new(MockNntpState::default());
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    backup_state
        .auth_error_queue
        .lock()
        .push_back("481 Authentication temporarily unavailable, try again later".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("retention_promoted_backup_481"));
    let mut srv_primary = local_srv("primary_short_ret", primary.addr.port(), 2, 0);
    srv_primary.retention_days = 30; // Excludes 2023 fixture post
    let mut srv_backup = local_srv("backup_long_ret", backup.addr.port(), 1, 1);
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(250));

    let add = engine
        .add_nzb_bytes(
            "old-post.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("old_post_481_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(
        !diag.global_paused,
        "temporary 481 on retention-promoted backup must use JobOnly timed auto-retry while primary is healthy"
    );
    assert!(
        engine.is_job_provider_deferred(&nzo_id),
        "old post must be deferred for timed auto-retry on backup_long_ret"
    );
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Queued);

    // Wait for timed expiry -> automatic probe on backup succeeds and job completes!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );
    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when a healthy primary serves unrelated jobs, a backup server returning a
/// temporary authentication backend outage (`481 Authentication temporarily unavailable, try again later`)
/// or an optional server hitting a connection limit (`502 max number of simultaneous IP addresses reached: 2`)
/// MUST NOT pause the global queue or block subsequent jobs served by the healthy primary.
#[tokio::test]
async fn test_backup_temp_auth_outage_and_optional_limit_do_not_pause_queue_or_block_primary_jobs()
{
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    let scenarios = [
        (
            "non_optional_backup_temp_auth",
            false,
            "481 Authentication temporarily unavailable, try again later",
        ),
        (
            "optional_backup_temp_auth",
            true,
            "481 Authentication temporarily unavailable, try again later",
        ),
        (
            "optional_backup_conn_limit",
            true,
            "502 max number of simultaneous IP addresses reached: 2",
        ),
    ];

    for (label, backup_optional, backup_error_line) in scenarios {
        // Primary has all segments for Job 2, but misses part2 of Job 1 (430 -> triggers failover to backup)
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fix.articles.clone());
        primary_state
            .articles
            .lock()
            .remove("part2@nzbrush.invalid");

        // Build a distinct Job 2 whose segments are all present on healthy primary
        let job2_payload = b"healthy-primary-job2-payload-bytes".to_vec();
        let job2_sha = sha256_hex(&job2_payload);
        let job2_files: Vec<(&str, &[u8])> = vec![("job2.bin", job2_payload.as_slice())];
        let (job2_nzb, job2_articles) = build_nzb_for_files(
            &format!("job2_{label}"),
            &job2_files,
            1024,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        primary_state.insert_articles(job2_articles);
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        *backup_state.auth_error_always.lock() = Some(backup_error_line.to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        let srv_primary = local_srv("primary_healthy", primary.addr.port(), 2, 0);
        let mut srv_backup = local_srv("backup_degraded", backup.addr.port(), 2, 1);
        srv_backup.optional = backup_optional;
        srv_backup.username = "bob".into();
        srv_backup.password = "secret".into();
        cfg.servers = vec![srv_primary, srv_backup];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let add1 = engine
            .add_nzb_bytes(
                "job1.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job1_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo1 = add1.nzo_ids[0].clone();

        let add2 = engine
            .add_nzb_bytes(
                "job2.nzb",
                job2_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job2_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo2 = add2.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();

        assert!(
            !engine.is_global_paused(),
            "scenario '{label}' must NOT pause the global queue"
        );
        let j2 = engine.get_job(&nzo2).unwrap().unwrap();
        assert_eq!(
            j2.status,
            JobStatus::Completed,
            "scenario '{label}': job2 must complete uninterrupted on healthy primary"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(j2.final_dir.unwrap().join("job2.bin")).unwrap()),
            job2_sha
        );

        let j1 = engine.get_job(&nzo1).unwrap().unwrap();
        if !backup_optional {
            assert_eq!(
                j1.status,
                JobStatus::Queued,
                "scenario '{label}': non-optional backup temporary outage must defer job1 per-job rather than failing as missing"
            );
            assert!(engine.is_job_provider_deferred(&nzo1));
            let segs = engine.get_file_segments(&nzo1, 0).unwrap();
            assert_eq!(segs[1].state, SegmentState::Pending);

            // Once the backup auth backend recovers and the deferral expires, job1 completes cleanly.
            backup_state.insert_articles(fix.articles.clone());
            *backup_state.auth_error_always.lock() = None;
            tokio::time::sleep(Duration::from_millis(1100)).await;
            assert!(engine.check_timed_pause_expiry());
            engine.run_until_idle().await.unwrap();

            let j1_done = engine.get_job(&nzo1).unwrap().unwrap();
            assert_eq!(j1_done.status, JobStatus::Completed);
            assert_eq!(
                sha256_hex(&std::fs::read(j1_done.final_dir.unwrap().join("payload.bin")).unwrap()),
                THREE_PART_SHA256
            );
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

        primary.shutdown();
        backup.shutdown();
    }
}

/// Verifies that a backup server marked `required=true` honors its required contract when
/// encountering a temporary authentication backend outage (`481 Authentication temporarily
/// unavailable, try again later`): it pauses the queue recoverably with segments kept `Pending`
/// and completes once the backup recovers.
#[tokio::test]
async fn test_required_backup_temp_auth_outage_pauses_and_recovers() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    // Primary misses part2 (healthy 430 -> fails over to required backup)
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fix.articles.clone());
    primary_state
        .articles
        .lock()
        .remove("part2@nzbrush.invalid");
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Required backup initially returns temporary auth unavailable, then recovers
    let backup_state = Arc::new(MockNntpState::default());
    backup_state.insert_articles(fix.articles.clone());
    *backup_state.auth_error_always.lock() =
        Some("481 Authentication temporarily unavailable, try again later".to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("required_backup_temp_auth"));
    let srv_primary = local_srv("primary", primary.addr.port(), 1, 0);
    let mut srv_backup = local_srv("required_backup", backup.addr.port(), 1, 1);
    srv_backup.required = true;
    srv_backup.username = "bob".into();
    srv_backup.password = "secret".into();
    cfg.servers = vec![srv_primary, srv_backup];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let add = engine
        .add_nzb_bytes(
            "required-backup-temp-auth.nzb",
            fix.nzb_xml.as_bytes(),
            AddJobOptions {
                name: Some("required_backup_temp_auth_job".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let nzo_id = add.nzo_ids[0].clone();

    engine.download_next_job().await.unwrap();

    let diag = engine.diagnostics();
    assert!(
        diag.global_paused && diag.pause_remaining_secs >= 1,
        "required backup temp auth outage must enter timed recoverable pause, got {:?}",
        diag
    );
    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Queued,
        "job must stay Queued rather than permanently failing as Missing"
    );
    let segs = engine.get_file_segments(&nzo_id, 0).unwrap();
    assert_eq!(segs[1].state, SegmentState::Pending);

    // Clear the transient auth outage, expire timed pause, and verify clean completion
    *backup_state.auth_error_always.lock() = None;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let done = engine.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
        THREE_PART_SHA256
    );

    primary.shutdown();
    backup.shutdown();
}

/// Verifies that when the sole enabled server is marked `optional=true`, a transient `502`
/// connection limit or `481` temporary auth outage recovers via backoff/retry instead of
/// immediately failing all segments as missing.
#[tokio::test]
async fn test_sole_optional_server_transient_limit_and_temp_auth_recover_without_failing() {
    let tmp = TempDir::new().unwrap();
    let fix = build_three_part_fixture();

    for (label, transient_err) in [
        (
            "sole_optional_502_limit",
            "502 max number of simultaneous IP addresses reached: 2",
        ),
        (
            "sole_optional_481_temp_auth",
            "481 Authentication temporarily unavailable, try again later",
        ),
    ] {
        let srv_state = Arc::new(MockNntpState::default());
        srv_state.insert_articles(fix.articles.clone());
        srv_state
            .auth_error_queue
            .lock()
            .push_back(transient_err.to_string());
        let srv = MockNntpServer::start_plain(srv_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        let mut s = local_srv("sole_optional", srv.addr.port(), 1, 0);
        s.optional = true;
        s.username = "alice".into();
        s.password = "secret".into();
        cfg.servers = vec![s];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let add = engine
            .add_nzb_bytes(
                "sole-optional.nzb",
                fix.nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("job_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let nzo_id = add.nzo_ids[0].clone();

        engine.run_until_idle().await.unwrap();
        if engine.is_global_paused() {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let _ = engine.check_timed_pause_expiry();
            engine.run_until_idle().await.unwrap();
        }

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "scenario '{label}' must recover and complete instead of failing as missing"
        );
        assert_eq!(
            sha256_hex(&std::fs::read(done.final_dir.unwrap().join("payload.bin")).unwrap()),
            THREE_PART_SHA256
        );
        srv.shutdown();
    }
}
