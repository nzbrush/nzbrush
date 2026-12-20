use super::*;
use nzbrush_core::config::AutoBackupConfig;
use tempfile::TempDir;

fn test_engine_with_secrets(tmp: &TempDir) -> (Arc<NzbEngine>, PathBuf) {
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.api_key = "SuperSecretApiKey_918273".into();
    cfg.nzb_key = "SuperSecretNzbKey_645342".into();
    cfg.web_username = "admin".into();
    cfg.web_password = "SuperSecretWebPass_112233".into();
    cfg.servers.push(ServerConfig {
        name: "primary".into(),
        host: "news.example.test".into(),
        username: "user1".into(),
        password: "SuperSecretNntpPass_445566".into(),
        ..ServerConfig::default()
    });
    cfg.indexers.push(IndexerConfig {
        id: "idx-1".into(),
        name: "ExampleIdx".into(),
        url: "https://indexer.example.test/api".into(),
        api_key: "SuperSecretIndexerKey_778899".into(),
        ..IndexerConfig::default()
    });
    cfg.auto_backup = AutoBackupConfig {
        enabled: true,
        interval: AutoBackupInterval::Daily,
        retention_count: 3,
        include_config: true,
        include_state_db: true,
    };
    let cfg_path = tmp.path().join("nzbrush.toml");
    cfg.save_toml(&cfg_path).unwrap();
    let engine = NzbEngine::with_config_path(cfg, cfg_path.clone()).unwrap();
    (engine, cfg_path)
}

#[test]
fn filename_parser_strictly_matches_auto_backups_only() {
    assert_eq!(
        parse_auto_backup_filename("auto_config_20260401_123045.toml"),
        Some((
            AutoBackupKind::Config,
            ParsedBackupKey {
                date: 20260401,
                time: 123045,
                suffix: 0
            }
        ))
    );
    assert_eq!(
        parse_auto_backup_filename("auto_config_20260401_123045_02.toml"),
        Some((
            AutoBackupKind::Config,
            ParsedBackupKey {
                date: 20260401,
                time: 123045,
                suffix: 2
            }
        ))
    );
    assert_eq!(
        parse_auto_backup_filename("auto_state_20260401_235959_15.db"),
        Some((
            AutoBackupKind::StateDb,
            ParsedBackupKey {
                date: 20260401,
                time: 235959,
                suffix: 15
            }
        ))
    );

    for rejected in [
        "nzbrush_config_backup.toml",
        "manual_backup.db",
        "backup_1700000000.db",
        "auto_config_20260401_123045.db",
        "auto_state_20260401_123045.toml",
        "auto_config_20260401_123045_00.toml",
        "auto_config_20260401_123045_1.toml",
        "auto_config_20261301_123045.toml",
        "auto_config_20260401_240000.toml",
        "auto_config_20260401_123045.toml.bak",
        ".auto_config_20260401_123045.toml.tmp.123",
        "auto_config_latest.toml",
    ] {
        assert_eq!(
            parse_auto_backup_filename(rejected),
            None,
            "must reject non-auto-backup filename {rejected}"
        );
    }
}

#[tokio::test]
async fn daily_and_weekly_due_timing_and_restart_persistence() {
    let tmp = TempDir::new().unwrap();
    let (engine, cfg_path) = test_engine_with_secrets(&tmp);
    let cfg_mtime_before = std::fs::metadata(&cfg_path).unwrap().modified().unwrap();
    let cfg_bytes_before = std::fs::read(&cfg_path).unwrap();

    let t0 = Timestamp::from_second(1_775_000_000).unwrap();
    // First run when never run before -> due immediately.
    let r1 = engine.run_auto_backup_if_due(t0).await.unwrap();
    assert!(r1.is_some());
    assert_eq!(
        engine.auto_backup_status().last_run_at,
        Some(t0.as_second())
    );

    // Automatic backup must NEVER rewrite nzbrush.toml just to record last_run_at!
    assert_eq!(std::fs::read(&cfg_path).unwrap(), cfg_bytes_before);
    assert_eq!(
        std::fs::metadata(&cfg_path).unwrap().modified().unwrap(),
        cfg_mtime_before
    );

    // 23h59m59s later -> NOT due yet for Daily.
    let t_almost_day = Timestamp::from_second(t0.as_second() + 86_399).unwrap();
    assert!(engine
        .run_auto_backup_if_due(t_almost_day)
        .await
        .unwrap()
        .is_none());

    // Simulate daemon restart with a fresh NzbEngine instance on the same admin_dir.
    drop(engine);
    let reloaded_cfg = Config::load_toml(&cfg_path).unwrap();
    let engine2 = NzbEngine::with_config_path(reloaded_cfg, cfg_path.clone()).unwrap();
    assert_eq!(
        engine2.auto_backup_status().last_run_at,
        Some(t0.as_second())
    );
    // Still not due after restart before 86,400s elapsed.
    assert!(engine2
        .run_auto_backup_if_due(t_almost_day)
        .await
        .unwrap()
        .is_none());

    // Exactly 86,400s later -> due!
    let t_day = Timestamp::from_second(t0.as_second() + 86_400).unwrap();
    let r2 = engine2.run_auto_backup_if_due(t_day).await.unwrap();
    assert!(r2.is_some());
    assert_eq!(
        engine2.auto_backup_status().last_run_at,
        Some(t_day.as_second())
    );

    // Switch to Weekly -> not due after 6 days, due at 7 days (604,800s).
    engine2.update_config(|c| c.auto_backup.interval = AutoBackupInterval::Weekly);
    let t_six_days = Timestamp::from_second(t_day.as_second() + 604_799).unwrap();
    assert!(engine2
        .run_auto_backup_if_due(t_six_days)
        .await
        .unwrap()
        .is_none());
    let t_week = Timestamp::from_second(t_day.as_second() + 604_800).unwrap();
    let r3 = engine2.run_auto_backup_if_due(t_week).await.unwrap();
    assert!(r3.is_some());
    assert_eq!(
        engine2.auto_backup_status().last_run_at,
        Some(t_week.as_second())
    );
}

#[test]
fn backups_are_redacted_scrubbed_and_0600_on_unix() {
    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    // Record a warning containing a secret so we verify state DB scrubbing too.
    engine
        .store
        .record_warning(
            "WARNING",
            "Fetch failed with apikey=SuperSecretIndexerKey_778899",
        )
        .unwrap();

    let t0 = Timestamp::from_second(1_775_100_000).unwrap();
    let report = engine.run_auto_backup_now_at(t0).unwrap();
    let bdir = PathBuf::from(&report.backup_dir);
    let cfg_file = bdir.join(&report.config_backup.as_ref().unwrap().filename);
    let db_file = bdir.join(&report.state_db_backup.as_ref().unwrap().filename);

    let cfg_text = std::fs::read_to_string(&cfg_file).unwrap();
    for secret in [
        "SuperSecretApiKey_918273",
        "SuperSecretNzbKey_645342",
        "SuperSecretWebPass_112233",
        "SuperSecretNntpPass_445566",
        "SuperSecretIndexerKey_778899",
        "sec:",
    ] {
        assert!(
            !cfg_text.contains(secret),
            "redacted config backup leaked {secret}"
        );
    }

    let db_bytes = std::fs::read(&db_file).unwrap();
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert!(
        !db_lossy.contains("SuperSecretIndexerKey_778899"),
        "scrubbed state DB backup leaked secret"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::symlink_metadata(&bdir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let cfg_mode = std::fs::symlink_metadata(&cfg_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let db_mode = std::fs::symlink_metadata(&db_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "backups dir must be 0700");
        assert_eq!(cfg_mode, 0o600, "config backup must be 0600");
        assert_eq!(db_mode, 0o600, "state DB backup must be 0600");
    }
}

#[test]
fn rotation_keeps_newest_n_handles_collisions_and_never_touches_manual_or_symlinks() {
    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    engine.update_config(|c| c.auto_backup.retention_count = 2);

    let bdir = auto_backup_dir(&engine.config_snapshot());
    ensure_backup_dir(&bdir, true).unwrap();

    // Plant manual backups, custom files, a subdirectory, and a symlink with a matching name.
    let manual_cfg = bdir.join("nzbrush_config_backup.toml");
    let manual_db = bdir.join("manual_backup.db");
    let legacy_sched_db = bdir.join("backup_1700000000.db");
    let custom_file = bdir.join("keep_me.txt");
    let sub_dir = bdir.join("auto_config_20200101_000000.toml");
    std::fs::write(&manual_cfg, "manual cfg").unwrap();
    std::fs::write(&manual_db, "manual db").unwrap();
    std::fs::write(&legacy_sched_db, "legacy").unwrap();
    std::fs::write(&custom_file, "custom").unwrap();
    std::fs::create_dir(&sub_dir).unwrap();

    #[cfg(unix)]
    let outside_target = {
        let outside = tmp.path().join("outside_secret.toml");
        std::fs::write(&outside, "do not delete").unwrap();
        let link = bdir.join("auto_config_20210101_000000.toml");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        (outside, link)
    };

    // Run 3 backups at the exact same second (tests _01 and _02 collision suffixes + rotation to 2).
    let t_same = Timestamp::from_second(1_775_200_000).unwrap();
    let r1 = engine.run_auto_backup_now_at(t_same).unwrap();
    let r2 = engine.run_auto_backup_now_at(t_same).unwrap();
    let r3 = engine.run_auto_backup_now_at(t_same).unwrap();

    let f1_cfg = r1.config_backup.unwrap().filename;
    let f2_cfg = r2.config_backup.unwrap().filename;
    let f3_cfg = r3.config_backup.unwrap().filename;
    assert!(f1_cfg.ends_with(".toml") && !f1_cfg.contains("_01"));
    assert!(f2_cfg.ends_with("_01.toml"));
    assert!(f3_cfg.ends_with("_02.toml"));
    assert_eq!(r3.pruned_config_files, vec![f1_cfg.clone()]);

    let status = engine.auto_backup_status();
    let cfg_files: Vec<&str> = status
        .files
        .iter()
        .filter(|f| f.kind == AutoBackupKind::Config)
        .map(|f| f.filename.as_str())
        .collect();
    let db_files: Vec<&str> = status
        .files
        .iter()
        .filter(|f| f.kind == AutoBackupKind::StateDb)
        .map(|f| f.filename.as_str())
        .collect();
    assert_eq!(cfg_files, vec![f3_cfg.as_str(), f2_cfg.as_str()]);
    assert_eq!(db_files.len(), 2);

    // All manual files, subdirectory, and symlink/target must be completely untouched.
    assert!(manual_cfg.exists());
    assert!(manual_db.exists());
    assert!(legacy_sched_db.exists());
    assert!(custom_file.exists());
    assert!(sub_dir.is_dir());
    #[cfg(unix)]
    {
        assert!(outside_target.0.exists());
        assert!(std::fs::symlink_metadata(&outside_target.1).is_ok());
    }
}

#[tokio::test]
async fn failure_preserves_existing_backups_does_not_advance_last_run_and_records_warning() {
    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    engine.update_config(|c| c.auto_backup.retention_count = 1);

    let t0 = Timestamp::from_second(1_775_300_000).unwrap();
    let r0 = engine.run_auto_backup_if_due(t0).await.unwrap().unwrap();
    let bdir = PathBuf::from(&r0.backup_dir);
    let initial_cfg = bdir.join(&r0.config_backup.unwrap().filename);
    let initial_db = bdir.join(&r0.state_db_backup.unwrap().filename);
    assert!(initial_cfg.exists());
    assert!(initial_db.exists());

    // Plant a second older matching backup so retention=1 WOULD prune it if rotation ran on failure.
    let older_cfg = bdir.join("auto_config_20250101_000000.toml");
    let older_db = bdir.join("auto_state_20250101_000000.db");
    std::fs::write(&older_cfg, "older cfg").unwrap();
    std::fs::write(&older_db, "older db").unwrap();

    // Simulate failure: make backups/ read-only (Unix) OR point admin_dir at a file if root.
    #[cfg(unix)]
    let restore_perms = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o500)).unwrap();
        true
    };

    let t_next = Timestamp::from_second(t0.as_second() + 86_400).unwrap();
    let err_res = engine.run_auto_backup_if_due(t_next).await;

    #[cfg(unix)]
    if restore_perms {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o700));
    }

    // Note: if running as non-root on Unix, read-only dir causes write failure.
    if err_res.is_err() {
        // Existing backups (including older ones) must NOT have been deleted!
        assert!(initial_cfg.exists());
        assert!(initial_db.exists());
        assert!(older_cfg.exists());
        assert!(older_db.exists());
        // last_run_at must NOT have advanced to t_next!
        assert_eq!(
            engine.auto_backup_status().last_run_at,
            Some(t0.as_second())
        );
        // A warning must have been recorded for Status view.
        let warnings = engine.list_warnings().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.text.contains("Scheduled automatic backup failed")),
            "expected scheduled backup failure warning, got: {warnings:?}"
        );
    }

    // Also test symlinked backups directory (fails even as root).
    let tmp2 = TempDir::new().unwrap();
    let (engine2, _) = test_engine_with_secrets(&tmp2);
    let bdir2 = auto_backup_dir(&engine2.config_snapshot());
    let real_target = tmp2.path().join("real_target");
    std::fs::create_dir_all(&real_target).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_target, &bdir2).unwrap();
    #[cfg(unix)]
    {
        let err = engine2.run_auto_backup_if_due(t_next).await.unwrap_err();
        assert!(matches!(err, NzbError::SecurityBoundary(_)));
        assert_eq!(engine2.auto_backup_status().last_run_at, None);
        assert!(engine2
            .list_warnings()
            .unwrap()
            .iter()
            .any(|w| w.text.contains("Scheduled automatic backup failed")));
    }
}

#[cfg(unix)]
#[test]
fn existing_permissive_backup_directory_is_tightened_to_0700() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    let bdir = auto_backup_dir(&engine.config_snapshot());
    std::fs::create_dir_all(&bdir).unwrap();
    std::fs::set_permissions(&bdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&bdir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    let report = engine
        .run_auto_backup_now_at(Timestamp::from_second(1_775_350_000).unwrap())
        .unwrap();
    assert!(report.config_backup.is_some());
    assert!(report.state_db_backup.is_some());
    assert_eq!(
        std::fs::symlink_metadata(&bdir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "pre-existing 0755 backups dir must be tightened to 0700"
    );
}

#[test]
fn partial_failure_rolls_back_new_files_preserves_old_pair_and_backs_off() {
    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    engine.update_config(|c| {
        c.auto_backup.enabled = true;
        c.auto_backup.retention_count = 1;
        c.auto_backup.include_config = true;
        c.auto_backup.include_state_db = true;
    });

    let t0 = Timestamp::from_second(1_775_400_000).unwrap();
    let initial = engine.run_auto_backup_if_due_sync(t0).unwrap().unwrap();
    let bdir = PathBuf::from(&initial.backup_dir);
    let old_cfg_name = initial.config_backup.unwrap().filename;
    let old_db_name = initial.state_db_backup.unwrap().filename;
    let old_cfg = bdir.join(&old_cfg_name);
    let old_db = bdir.join(&old_db_name);
    assert!(old_cfg.exists());
    assert!(old_db.exists());

    // Case A: Config backup succeeds, State DB backup fails -> new config rolled back,
    // yesterday's config & DB pair both preserved, last_run_at unchanged, backoff armed.
    let t1 = Timestamp::from_second(t0.as_second() + 86_400).unwrap();
    {
        let cfg = engine.config_snapshot();
        let mut run_state = engine.auto_backup_lock.lock();
        let err = engine
            .execute_auto_backup_with_fault(
                &cfg,
                t1,
                true,
                &mut run_state,
                Some(AutoBackupFaultStep::StateDb),
            )
            .unwrap_err();
        assert!(err.to_string().contains("State DB backup failed"));
        assert_eq!(run_state.consecutive_failures, 1);
        assert_eq!(run_state.next_retry_at, Some(t1.as_second() + 300));
    }
    assert!(
        old_cfg.exists(),
        "old config must not be pruned on DB failure"
    );
    assert!(old_db.exists(), "old DB must not be pruned on DB failure");
    let files_after_a: Vec<String> = engine
        .auto_backup_status()
        .files
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(
        files_after_a.len(),
        2,
        "partial new config must be rolled back: {files_after_a:?}"
    );
    assert!(files_after_a.contains(&old_cfg_name));
    assert!(files_after_a.contains(&old_db_name));
    assert_eq!(
        engine.auto_backup_status().last_run_at,
        Some(t0.as_second())
    );

    // Backoff skips scheduled retries before +300s.
    let t1_plus_60 = Timestamp::from_second(t1.as_second() + 60).unwrap();
    assert!(
        engine
            .run_auto_backup_if_due_sync(t1_plus_60)
            .unwrap()
            .is_none(),
        "scheduled tick must respect failure backoff"
    );

    // Case B: Config backup fails -> DB skipped, existing pair untouched.
    let t2 = Timestamp::from_second(t1.as_second() + 300).unwrap();
    {
        let cfg = engine.config_snapshot();
        let mut run_state = engine.auto_backup_lock.lock();
        let err = engine
            .execute_auto_backup_with_fault(
                &cfg,
                t2,
                true,
                &mut run_state,
                Some(AutoBackupFaultStep::Config),
            )
            .unwrap_err();
        assert!(err.to_string().contains("Config backup failed"));
        assert_eq!(run_state.consecutive_failures, 2);
        assert_eq!(run_state.next_retry_at, Some(t2.as_second() + 900));
    }
    assert!(old_cfg.exists());
    assert!(old_db.exists());
    assert_eq!(engine.auto_backup_status().files.len(), 2);

    // Case C: Both Config & State DB succeed, state_meta write fails -> BOTH new files
    // rolled back and previous pair preserved without rotation!
    let t3 = Timestamp::from_second(t2.as_second() + 900).unwrap();
    {
        let cfg = engine.config_snapshot();
        let mut run_state = engine.auto_backup_lock.lock();
        let err = engine
            .execute_auto_backup_with_fault(
                &cfg,
                t3,
                true,
                &mut run_state,
                Some(AutoBackupFaultStep::StateMeta),
            )
            .unwrap_err();
        assert!(err.to_string().contains("StateMeta"));
    }
    assert!(old_cfg.exists());
    assert!(old_db.exists());
    assert_eq!(engine.auto_backup_status().files.len(), 2);
    assert_eq!(
        engine.auto_backup_status().last_run_at,
        Some(t0.as_second())
    );

    // Once backoff elapses and backup succeeds, old pair rotates to new pair and backoff resets.
    let t4 = Timestamp::from_second(t3.as_second() + 1800).unwrap();
    let recovered = engine.run_auto_backup_if_due_sync(t4).unwrap().unwrap();
    assert_eq!(recovered.pruned_config_files, vec![old_cfg_name]);
    assert_eq!(recovered.pruned_state_db_files, vec![old_db_name]);
    assert!(!old_cfg.exists());
    assert!(!old_db.exists());
    assert_eq!(
        engine.auto_backup_status().last_run_at,
        Some(t4.as_second())
    );
    assert_eq!(engine.auto_backup_lock.lock().consecutive_failures, 0);
    assert_eq!(engine.auto_backup_lock.lock().next_retry_at, None);
}

#[test]
fn read_and_restore_auto_backup_enforces_security_boundaries_and_active_worker_guard() {
    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    engine
        .store
        .record_warning("WARNING", "Snapshot marker before mutation")
        .unwrap();

    let report = engine
        .run_auto_backup_now_at(Timestamp::from_second(1_775_500_000).unwrap())
        .unwrap();
    let cfg_name = report.config_backup.unwrap().filename;
    let db_name = report.state_db_backup.unwrap().filename;
    let bdir = PathBuf::from(&report.backup_dir);

    // 1. Reading valid .toml and .db backups returns exact file bytes and content types.
    let (dl_cfg_name, dl_cfg_ct, dl_cfg_bytes) = engine.read_auto_backup_file(&cfg_name).unwrap();
    assert_eq!(dl_cfg_name, cfg_name);
    assert_eq!(dl_cfg_ct, "application/toml; charset=utf-8");
    assert_eq!(dl_cfg_bytes, std::fs::read(bdir.join(&cfg_name)).unwrap());

    let (dl_db_name, dl_db_ct, dl_db_bytes) = engine.read_auto_backup_file(&db_name).unwrap();
    assert_eq!(dl_db_name, db_name);
    assert_eq!(dl_db_ct, "application/vnd.sqlite3");
    assert_eq!(dl_db_bytes, std::fs::read(bdir.join(&db_name)).unwrap());

    // 2. Traversal, unrecognized names, and missing files are rejected cleanly.
    for bad in [
        "../nzbrush.toml",
        "sub/auto_state_20260401_120000.db",
        "a\0b",
    ] {
        assert!(matches!(
            engine.read_auto_backup_file(bad),
            Err(NzbError::SecurityBoundary(_))
        ));
        assert!(matches!(
            engine.restore_auto_backup_db(bad),
            Err(NzbError::SecurityBoundary(_))
        ));
    }
    assert!(matches!(
        engine.read_auto_backup_file("manual_backup.db"),
        Err(NzbError::Config(_))
    ));
    assert!(matches!(
        engine.read_auto_backup_file("auto_state_20200101_000000.db"),
        Err(NzbError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound
    ));

    // 3. Symlinked backup files are rejected for both read and restore.
    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside.db");
        std::fs::write(&outside, b"not-a-backup").unwrap();
        let link_name = "auto_state_20220101_000000.db";
        std::os::unix::fs::symlink(&outside, bdir.join(link_name)).unwrap();
        assert!(matches!(
            engine.read_auto_backup_file(link_name),
            Err(NzbError::SecurityBoundary(_))
        ));
        assert!(matches!(
            engine.restore_auto_backup_db(link_name),
            Err(NzbError::SecurityBoundary(_))
        ));
    }

    // 4. Restoring a redacted config TOML is rejected with a clear Config error.
    let toml_err = engine.restore_auto_backup_db(&cfg_name).unwrap_err();
    assert!(
        matches!(toml_err, NzbError::Config(ref m) if m.contains("download-only")),
        "unexpected error for .toml restore: {toml_err:?}"
    );

    // 5. Active download or postproc worker blocks restore cleanly.
    engine
        .active_download_ids
        .lock()
        .insert("nzo_busy_dl".into());
    let dl_err = engine.restore_auto_backup_db(&db_name).unwrap_err();
    assert!(matches!(dl_err, NzbError::Config(ref m) if m == RESTORE_ACTIVE_JOBS_MSG));
    engine.active_download_ids.lock().remove("nzo_busy_dl");

    engine
        .active_postproc_ids
        .lock()
        .insert("nzo_busy_pp".into());
    let pp_err = engine.restore_auto_backup_db(&db_name).unwrap_err();
    assert!(matches!(pp_err, NzbError::Config(ref m) if m == RESTORE_ACTIVE_JOBS_MSG));
    engine.active_postproc_ids.lock().remove("nzo_busy_pp");

    // 6. Mutate DB after snapshot, restore .db snapshot, and verify pre-mutation state returns.
    engine
        .store
        .record_warning("WARNING", "Post-snapshot warning to discard")
        .unwrap();
    assert!(engine
        .list_warnings()
        .unwrap()
        .iter()
        .any(|w| w.text.contains("Post-snapshot warning to discard")));

    let restored = engine.restore_auto_backup_db(&db_name).unwrap();
    assert_eq!(restored.filename, db_name);
    assert!(!restored.restart_required);
    let warnings_after = engine.list_warnings().unwrap();
    assert!(warnings_after
        .iter()
        .any(|w| w.text.contains("Snapshot marker before mutation")));
    assert!(!warnings_after
        .iter()
        .any(|w| w.text.contains("Post-snapshot warning to discard")));
}

#[test]
fn restore_gate_serializes_worker_admission_resets_retry_and_hides_paths() {
    use std::sync::mpsc;

    let tmp = TempDir::new().unwrap();
    let (engine, _cfg_path) = test_engine_with_secrets(&tmp);
    let report = engine
        .run_auto_backup_now_at(Timestamp::from_second(1_775_600_000).unwrap())
        .unwrap();
    let db_name = report.state_db_backup.unwrap().filename;
    let bdir = PathBuf::from(&report.backup_dir);

    // 1. Holding restore_gate.write() blocks both download and postproc worker admission.
    let write_guard = engine.restore_gate.write();
    let (dl_tx, dl_rx) = mpsc::channel();
    let (pp_tx, pp_rx) = mpsc::channel();
    let eng_dl = Arc::clone(&engine);
    let dl_handle = std::thread::spawn(move || {
        let res = eng_dl.claim_next_downloadable_job().is_ok();
        let _ = dl_tx.send(res);
    });
    let eng_pp = Arc::clone(&engine);
    let pp_handle = std::thread::spawn(move || {
        let res = eng_pp.claim_next_postproc_job(false).is_ok();
        let _ = pp_tx.send(res);
    });
    assert!(dl_rx.recv_timeout(Duration::from_millis(60)).is_err());
    assert!(pp_rx.recv_timeout(Duration::from_millis(60)).is_err());
    drop(write_guard);
    assert!(dl_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    assert!(pp_rx.recv_timeout(Duration::from_secs(2)).unwrap());
    dl_handle.join().unwrap();
    pp_handle.join().unwrap();

    // 2. Holding restore_gate.read() (worker mid-selection) blocks restore until claim finishes,
    //    and if the worker registers an active download before dropping read(), restore returns conflict.
    let read_guard = engine.restore_gate.read();
    let (res_tx, res_rx) = mpsc::channel();
    let eng_restore = Arc::clone(&engine);
    let db_name_bg = db_name.clone();
    let restore_handle = std::thread::spawn(move || {
        let _ = res_tx.send(eng_restore.restore_auto_backup_db(&db_name_bg));
    });
    assert!(res_rx.recv_timeout(Duration::from_millis(60)).is_err());
    engine
        .active_download_ids
        .lock()
        .insert("nzo_claimed_mid_window".into());
    drop(read_guard);
    let conflict = res_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .unwrap_err();
    assert!(matches!(conflict, NzbError::Config(ref m) if m == RESTORE_ACTIVE_JOBS_MSG));
    restore_handle.join().unwrap();
    engine
        .active_download_ids
        .lock()
        .remove("nzo_claimed_mid_window");

    // 3. Successful restore resets next_retry_at / consecutive_failures (P3-01 engine side).
    {
        let mut run_state = engine.auto_backup_lock.lock();
        run_state.consecutive_failures = 3;
        run_state.next_retry_at = Some(1_999_999_999);
    }
    engine.restore_auto_backup_db(&db_name).unwrap();
    assert_eq!(engine.auto_backup_lock.lock().consecutive_failures, 0);
    assert_eq!(engine.auto_backup_lock.lock().next_retry_at, None);

    // 4. Error messages from backup directory security checks never leak absolute server paths.
    #[cfg(unix)]
    {
        let tmp2 = TempDir::new().unwrap();
        let (engine2, _) = test_engine_with_secrets(&tmp2);
        let bdir2 = auto_backup_dir(&engine2.config_snapshot());
        let target = tmp2.path().join("sym_target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &bdir2).unwrap();
        let err = engine2
            .read_auto_backup_file("auto_state_20260401_120000.db")
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains(&bdir2.display().to_string()),
            "leaked path: {msg}"
        );
        assert!(
            !msg.contains(&tmp2.path().display().to_string()),
            "leaked temp root: {msg}"
        );
    }
    let _ = bdir;
}

#[tokio::test]
async fn active_url_fetch_blocks_auto_and_manual_restore_and_manual_restore_reconciles() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let hits = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let started_tx = Arc::new(Mutex::new(Some(started_tx)));
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits_srv = Arc::clone(&hits);
    let started_srv = Arc::clone(&started_tx);
    let release_srv = Arc::clone(&release_rx);
    let srv = tokio::spawn(async move {
        let nzb = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="SlowFetch.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">slow-fetch-seg@example.invalid</segment></segments>
  </file>
</nzb>"#;
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits_c = Arc::clone(&hits_srv);
            let started_c = Arc::clone(&started_srv);
            let release_c = Arc::clone(&release_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let n = hits_c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    if let Some(tx) = started_c.lock().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    nzb.len(),
                    nzb
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let nzo_id = engine
        .enqueue_add_url_async(
            format!("http://127.0.0.1:{port}/slow.nzb"),
            crate::engine::AddJobOptions::default(),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), started_rx)
        .await
        .expect("slow URL fetch should start")
        .unwrap();

    // Take both an auto backup and a manual backup while the URL fetch is still in-flight.
    let report = engine
        .run_auto_backup_now_at(Timestamp::from_second(1_775_700_000).unwrap())
        .unwrap();
    let db_name = report.state_db_backup.unwrap().filename;
    let manual_path = tmp.path().join("manual_backup.db");
    engine.backup_state_db(&manual_path).unwrap();

    // Both auto restore and manual restore must refuse with conflict while URL fetch is active.
    let auto_err = engine.restore_auto_backup_db(&db_name).unwrap_err();
    assert!(
        auto_err
            .to_string()
            .contains("Pause or wait for active downloads"),
        "expected active conflict for auto restore, got: {auto_err}"
    );
    let manual_err = engine.restore_state_db(&manual_path).unwrap_err();
    assert!(
        manual_err
            .to_string()
            .contains("Pause or wait for active downloads"),
        "expected active conflict for manual restore, got: {manual_err}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "must not double-dispatch URL fetch"
    );

    // Release slow HTTP response and wait until the active URL fetch settles.
    let _ = release_tx.send(());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !engine.active_url_fetch_ids.lock().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "URL fetch did not settle"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // After fetch finishes, manual restore runs unified pipeline cleanly (queue_repair + Fetching re-dispatch).
    engine.restore_state_db(&manual_path).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(job) = engine.get_job(&nzo_id).unwrap() {
            if job.status == JobStatus::Queued {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "manual restore should re-dispatch recoverable Fetching job to Queued"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    srv.abort();
}

#[tokio::test]
async fn slow_rss_sync_download_blocks_auto_and_manual_restore_with_conflict() {
    use nzbrush_core::config::{RssFeedConfig, RssFilterAction, RssFilterRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let (nzb_started_tx, nzb_started_rx) = tokio::sync::oneshot::channel::<()>();
    let nzb_started_tx = Arc::new(Mutex::new(Some(nzb_started_tx)));
    let (nzb_release_tx, nzb_release_rx) = tokio::sync::oneshot::channel::<()>();
    let nzb_release_rx = Arc::new(tokio::sync::Mutex::new(Some(nzb_release_rx)));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let started_srv = Arc::clone(&nzb_started_tx);
    let release_srv = Arc::clone(&nzb_release_rx);
    let srv = tokio::spawn(async move {
        let rss_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Test</title>
  <item>
    <title>SlowRssRelease</title>
    <guid>rss-slow-guid-1</guid>
    <link>http://127.0.0.1:{port}/rss_item.nzb</link>
  </item>
</channel></rss>"#
        );
        let nzb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="SlowRss.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">slow-rss-seg@example.invalid</segment></segments>
  </file>
</nzb>"#;
        while let Ok((mut sock, _)) = listener.accept().await {
            let rss_c = rss_xml.clone();
            let started_c = Arc::clone(&started_srv);
            let release_c = Arc::clone(&release_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /feed.xml") {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        rss_c.len(),
                        rss_c
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    if let Some(tx) = started_c.lock().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-nzb\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        nzb_xml.len(),
                        nzb_xml
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    engine.update_config(|cfg| {
        cfg.rss_feeds.push(RssFeedConfig {
            name: "SlowFeed".into(),
            uri: format!("http://127.0.0.1:{port}/feed.xml"),
            uris: Vec::new(),
            enabled: true,
            category: None,
            pp: None,
            script: None,
            priority: None,
            filters: vec![RssFilterRule {
                dupe_mode: None,
                dupe_score: None,
                action: RssFilterAction::Accept,
                pattern: "SlowRssRelease".into(),
                category: None,
                pp: None,
                script: None,
                priority: None,
                enabled: true,
            }],
            dupe_by_media: false,
            dupe_score: 0,
            poll_minutes: 0,
            download_initial: false,
            category_source: Default::default(),
            is_cart: false,
            cert_verification: true,
            feed_script: None,
            allow_duplicates: false,
        });
    });

    let report = engine
        .run_auto_backup_now_at(Timestamp::from_second(1_775_800_000).unwrap())
        .unwrap();
    let db_name = report.state_db_backup.unwrap().filename;
    let manual_path = tmp.path().join("manual_rss_backup.db");
    engine.backup_state_db(&manual_path).unwrap();

    // Start an RSS poll whose matching item hits the slow NZB download (`add_nzb_url`).
    let eng_rss = Arc::clone(&engine);
    let rss_task = tokio::spawn(async move {
        eng_rss
            .poll_single_rss_feed("SlowFeed", true)
            .await
            .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(5), nzb_started_rx)
        .await
        .expect("RSS NZB download should start")
        .unwrap();

    // While RSS sync NZB fetch is in-flight, both auto and manual restore must fail with conflict.
    let auto_err = engine.restore_auto_backup_db(&db_name).unwrap_err();
    assert!(
        auto_err
            .to_string()
            .contains("Pause or wait for active downloads"),
        "expected conflict during slow RSS download (auto restore), got: {auto_err}"
    );
    let manual_err = engine.restore_state_db(&manual_path).unwrap_err();
    assert!(
        manual_err
            .to_string()
            .contains("Pause or wait for active downloads"),
        "expected conflict during slow RSS download (manual restore), got: {manual_err}"
    );

    // Release slow NZB response and wait for RSS poll + DB write to finish.
    let _ = nzb_release_tx.send(());
    let poll_report = tokio::time::timeout(Duration::from_secs(5), rss_task)
        .await
        .expect("RSS poll should finish")
        .unwrap();
    assert_eq!(poll_report.items_enqueued.len(), 1);
    assert!(engine.active_url_fetch_ids.lock().is_empty());

    // Now both manual and auto restore succeed cleanly and roll back the post-snapshot RSS item.
    engine.restore_state_db(&manual_path).unwrap();
    assert!(engine.store.list_rss_items("SlowFeed").unwrap().is_empty());
    engine.restore_auto_backup_db(&db_name).unwrap();
    srv.abort();
}

#[tokio::test]
async fn run_sqlite_maintenance_allows_checkpoint_while_busy_and_guards_vacuum() {
    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);

    // Seed and delete multiple jobs so both WAL and freelist pages exist.
    let mut ids = Vec::new();
    for i in 0..12 {
        let sample_nzb = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="Maint_{i}.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments>
      <segment bytes="1024" number="1">maint-{i}-seg-1-padding-0123456789abcdef@example.invalid</segment>
      <segment bytes="1024" number="2">maint-{i}-seg-2-padding-0123456789abcdef@example.invalid</segment>
      <segment bytes="1024" number="3">maint-{i}-seg-3-padding-0123456789abcdef@example.invalid</segment>
      <segment bytes="1024" number="4">maint-{i}-seg-4-padding-0123456789abcdef@example.invalid</segment>
    </segments>
  </file>
</nzb>"#
        );
        let outcome = engine
            .add_nzb_bytes(
                &format!("maint_{i}.nzb"),
                sample_nzb.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        ids.push(outcome.nzo_ids[0].clone());
    }
    engine.store.delete_jobs_batch(&ids).unwrap();

    // Every one of the 4 active worker sets must block `vacuum` with a conflict error, while
    // `checkpoint` continues to succeed without blocking active work.
    type ActiveHook = fn(&NzbEngine);
    let active_cases: [(&str, ActiveHook, ActiveHook); 4] = [
        (
            "active_download_ids",
            |e| {
                e.active_download_ids.lock().insert("dl_active".into());
            },
            |e| {
                e.active_download_ids.lock().remove("dl_active");
            },
        ),
        (
            "active_postproc_ids",
            |e| {
                e.active_postproc_ids.lock().insert("pp_active".into());
            },
            |e| {
                e.active_postproc_ids.lock().remove("pp_active");
            },
        ),
        (
            "local_unpack_ids",
            |e| {
                e.local_unpack_ids.lock().insert("unpack_active".into());
            },
            |e| {
                e.local_unpack_ids.lock().remove("unpack_active");
            },
        ),
        (
            "active_url_fetch_ids",
            |e| {
                e.active_url_fetch_ids.lock().insert("fetch_active".into());
            },
            |e| {
                e.active_url_fetch_ids.lock().remove("fetch_active");
            },
        ),
    ];

    for (label, set_active, clear_active) in active_cases {
        set_active(&engine);
        let cp = engine.run_sqlite_maintenance(false).unwrap();
        assert_eq!(cp.action, "checkpoint");

        let vac_err = engine.run_sqlite_maintenance(true).unwrap_err();
        assert!(
            matches!(vac_err, NzbError::Config(_))
                && vac_err.to_string().contains(VACUUM_ACTIVE_JOBS_MSG),
            "expected Config conflict while {label} is active, got: {vac_err:?}"
        );
        clear_active(&engine);
    }

    // Once idle, VACUUM succeeds and reclaims freelist pages + truncates WAL.
    let vac = engine.run_sqlite_maintenance(true).unwrap();
    assert_eq!(vac.action, "vacuum");
    assert_eq!(vac.after.freelist_count, 0);
    assert_eq!(vac.after.wal_bytes, 0);
    assert_eq!(vac.wal_busy_frames, 0);
}

#[tokio::test]
async fn restore_uploaded_backup_db_validates_guards_restores_and_cleans_temp_files() {
    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let admin_dir = engine.config_snapshot().admin_dir;

    let count_upload_temps = || -> usize {
        std::fs::read_dir(&admin_dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| {
                        e.file_name()
                            .to_string_lossy()
                            .starts_with(".nzbrush-upload-restore-")
                    })
                    .count()
            })
            .unwrap_or(0)
    };

    // Filename sanitization unit checks.
    assert_eq!(
        sanitize_uploaded_backup_name("").unwrap(),
        "uploaded_backup.db"
    );
    assert_eq!(
        sanitize_uploaded_backup_name("../../etc/snap.db").unwrap(),
        "snap.db"
    );
    assert_eq!(
        sanitize_uploaded_backup_name(r"C:\Backups\My Snapshot (1).SQLITE3").unwrap(),
        "My_Snapshot_1.sqlite3"
    );
    assert_eq!(
        sanitize_uploaded_backup_name("日本語.db").unwrap(),
        "uploaded_backup.db"
    );
    assert!(sanitize_uploaded_backup_name("config.toml").is_err());
    assert!(sanitize_uploaded_backup_name("notes.txt").is_err());
    assert!(sanitize_uploaded_backup_name("noext").is_err());

    let nzb_v1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="UploadV1.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">upload-v1@example.invalid</segment></segments>
  </file>
</nzb>"#;
    let nzb_v2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="UploadV2.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">upload-v2@example.invalid</segment></segments>
  </file>
</nzb>"#;

    // 1. Seed v1 state and capture a valid snapshot byte buffer.
    let job_v1_id = engine
        .add_nzb_bytes("v1.nzb", nzb_v1.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    engine
        .store
        .set_auto_backup_last_run(1_775_000_000)
        .unwrap();
    let snap_path = tmp.path().join("exported_v1.db");
    engine.backup_state_db(&snap_path).unwrap();
    let valid_bytes = std::fs::read(&snap_path).unwrap();

    // 2. Advance live state with job_v2, live indexer quota usage, and a newer auto_backup_last_run.
    let job_v2_id = engine
        .add_nzb_bytes("v2.nzb", nzb_v2.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    engine
        .store
        .set_auto_backup_last_run(1_775_500_000)
        .unwrap();
    engine
        .store
        .try_reserve_indexer_api_call("idx-live", Some(10), 24, "search", 1_775_500_000)
        .unwrap();

    // 3. Reject empty, bad-extension, non-SQLite, corrupt, and oversize uploads while leaving
    //    live DB completely untouched and removing all temporary files.
    let empty_err = engine
        .restore_uploaded_backup_db("empty.db", &[])
        .unwrap_err();
    assert!(
        matches!(empty_err, NzbError::Database(_))
            && empty_err
                .to_string()
                .contains("Uploaded backup file is empty"),
        "unexpected empty error: {empty_err:?}"
    );

    let bad_ext_err = engine
        .restore_uploaded_backup_db("auto_config.toml", &valid_bytes)
        .unwrap_err();
    assert!(
        matches!(bad_ext_err, NzbError::Config(_))
            && bad_ext_err
                .to_string()
                .contains("Uploaded snapshot must be a .db or .sqlite SQLite file"),
        "unexpected bad-ext error: {bad_ext_err:?}"
    );

    let non_sqlite_err = engine
        .restore_uploaded_backup_db("junk.db", b"definitely not a sqlite database")
        .unwrap_err();
    assert!(matches!(non_sqlite_err, NzbError::Database(_)));
    assert!(
        !non_sqlite_err
            .to_string()
            .contains(&admin_dir.to_string_lossy().to_string()),
        "error must not leak admin_dir path: {non_sqlite_err}"
    );

    let mut corrupt_bytes = valid_bytes.clone();
    // Corrupt page 1 B-tree header & sqlite_master cell pointers (after the 100-byte DB header).
    let end = 512.min(corrupt_bytes.len());
    for b in &mut corrupt_bytes[100..end] {
        *b ^= 0xFF;
    }
    let corrupt_err = engine
        .restore_uploaded_backup_db("corrupt.sqlite", &corrupt_bytes)
        .unwrap_err();
    assert!(matches!(corrupt_err, NzbError::Database(_)));
    assert!(
        !corrupt_err
            .to_string()
            .contains(&admin_dir.to_string_lossy().to_string()),
        "corrupt error must not leak admin_dir path: {corrupt_err}"
    );

    let oversize = vec![0u8; MAX_UPLOADED_BACKUP_RESTORE_BYTES + 1];
    let oversize_err = engine
        .restore_uploaded_backup_db("huge.db", &oversize)
        .unwrap_err();
    assert!(
        matches!(oversize_err, NzbError::Storage(_))
            && oversize_err
                .to_string()
                .contains("exceeds maximum restore size"),
        "unexpected oversize error: {oversize_err:?}"
    );
    drop(oversize);

    // Live DB must still contain job_v2 and have zero leftover temp files.
    assert!(engine.store.get_job(&job_v2_id).unwrap().is_some());
    assert_eq!(count_upload_temps(), 0);

    // 4. Active download and active URL fetch must reject uploaded restore with conflict.
    engine.active_download_ids.lock().insert("dl_busy".into());
    let dl_err = engine
        .restore_uploaded_backup_db("exported_v1.db", &valid_bytes)
        .unwrap_err();
    assert!(
        matches!(dl_err, NzbError::Config(_))
            && dl_err.to_string().contains(RESTORE_ACTIVE_JOBS_MSG),
        "expected active download conflict, got: {dl_err:?}"
    );
    engine.active_download_ids.lock().remove("dl_busy");

    engine
        .active_url_fetch_ids
        .lock()
        .insert("fetch_busy".into());
    let fetch_err = engine
        .restore_uploaded_backup_db("exported_v1.db", &valid_bytes)
        .unwrap_err();
    assert!(
        matches!(fetch_err, NzbError::Config(_))
            && fetch_err.to_string().contains(RESTORE_ACTIVE_JOBS_MSG),
        "expected active fetch conflict, got: {fetch_err:?}"
    );
    engine.active_url_fetch_ids.lock().remove("fetch_busy");
    assert_eq!(count_upload_temps(), 0);

    // 5. Valid uploaded restore succeeds, sanitizes display name, rolls back jobs to v1,
    //    preserves live `indexer_api_calls` and newer `auto_backup_last_run`, and cleans temp file.
    let report = engine
        .restore_uploaded_backup_db("../../exports/my_snapshot.sqlite3", &valid_bytes)
        .unwrap();
    assert_eq!(report.filename, "my_snapshot.sqlite3");
    assert_eq!(report.size_bytes, valid_bytes.len() as u64);
    assert_eq!(report.modified_at, report.restored_at);
    assert!(!report.restart_required);

    assert!(engine.store.get_job(&job_v1_id).unwrap().is_some());
    assert!(engine.store.get_job(&job_v2_id).unwrap().is_none());
    assert_eq!(
        engine.store.get_auto_backup_last_run().unwrap(),
        Some(1_775_500_000)
    );
    assert_eq!(
        engine
            .store
            .indexer_api_quota_status("idx-live", Some(10), 24, 1_775_500_100)
            .unwrap()
            .used,
        1
    );
    assert_eq!(
        count_upload_temps(),
        0,
        "uploaded restore temp file and sidecars must be cleaned up"
    );
}

#[tokio::test]
async fn restore_uploaded_backup_file_validates_and_restores_staged_path_directly() {
    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let admin_dir = engine.config_snapshot().admin_dir;

    let nzb_v1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="StagedV1.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">staged-v1@example.invalid</segment></segments>
  </file>
</nzb>"#;
    let nzb_v2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="StagedV2.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">staged-v2@example.invalid</segment></segments>
  </file>
</nzb>"#;

    let job_v1_id = engine
        .add_nzb_bytes("v1.nzb", nzb_v1.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let staged_valid = tmp.path().join("staged_valid.db");
    engine.backup_state_db(&staged_valid).unwrap();
    let expected_size = std::fs::metadata(&staged_valid).unwrap().len();

    let job_v2_id = engine
        .add_nzb_bytes("v2.nzb", nzb_v2.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();

    // Empty staged file -> Database error.
    let empty_path = tmp.path().join("empty.db");
    std::fs::write(&empty_path, []).unwrap();
    let empty_err = engine
        .restore_uploaded_backup_file("empty.db", &empty_path)
        .unwrap_err();
    assert!(
        matches!(empty_err, NzbError::Database(_))
            && empty_err
                .to_string()
                .contains("Uploaded backup file is empty"),
        "unexpected empty error: {empty_err:?}"
    );

    // Directory path (not a regular file) -> Database error.
    let dir_err = engine
        .restore_uploaded_backup_file("dir.db", tmp.path())
        .unwrap_err();
    assert!(matches!(dir_err, NzbError::Database(_)));

    // Bad extension -> Config error.
    let bad_ext_err = engine
        .restore_uploaded_backup_file("config.toml", &staged_valid)
        .unwrap_err();
    assert!(matches!(bad_ext_err, NzbError::Config(_)));

    // Valid direct restore succeeds without staging any extra copy in admin_dir.
    let report = engine
        .restore_uploaded_backup_file("direct_restore.sqlite", &staged_valid)
        .unwrap();
    assert_eq!(report.filename, "direct_restore.sqlite");
    assert_eq!(report.size_bytes, expected_size);
    assert!(engine.store.get_job(&job_v1_id).unwrap().is_some());
    assert!(engine.store.get_job(&job_v2_id).unwrap().is_none());

    let leftover_temps = std::fs::read_dir(&admin_dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".nzbrush-upload-restore-")
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(leftover_temps, 0);
}

#[tokio::test]
async fn preview_auto_backup_and_uploaded_backup_classify_fetching_conflict_and_preserve_live_db() {
    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let admin_dir = engine.config_snapshot().admin_dir;

    let nzb_v1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="PreviewV1.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">prev-v1@example.invalid</segment></segments>
  </file>
</nzb>"#;
    let nzb_v2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="p@example.test" date="1700000000" subject="PreviewV2.rar (1/1)">
    <groups><group>alt.binaries.test</group></groups>
    <segments><segment bytes="64" number="1">prev-v2@example.invalid</segment></segments>
  </file>
</nzb>"#;

    let queued_id = engine
        .add_nzb_bytes("v1.nzb", nzb_v1.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    let template_job = engine.store.get_job(&queued_id).unwrap().unwrap();

    let mut fetch_ok = template_job.clone();
    fetch_ok.nzo_id = "nzo_prev_fetch_ok".into();
    fetch_ok.name = "FetchOk".into();
    fetch_ok.work_dir = tmp.path().join("fetch_ok");
    fetch_ok.status = JobStatus::Fetching;
    engine
        .store
        .insert_placeholder_job_with_fetch(&fetch_ok, "https://public.example.test/ok.nzb", "{}")
        .unwrap();

    let mut fetch_redacted = template_job;
    fetch_redacted.nzo_id = "nzo_prev_fetch_secret".into();
    fetch_redacted.name = "FetchSecret".into();
    fetch_redacted.work_dir = tmp.path().join("fetch_sec");
    fetch_redacted.status = JobStatus::Fetching;
    engine
        .store
        .insert_placeholder_job_with_fetch(
            &fetch_redacted,
            "https://indexer.example.test/getnzb?id=42&apikey=SUPER_SECRET_TOKEN",
            "{}",
        )
        .unwrap();

    let report = engine
        .run_auto_backup_now_at(Timestamp::from_second(1_776_000_000).unwrap())
        .unwrap();
    let db_info = report.state_db_backup.unwrap();
    let cfg_info = report.config_backup.unwrap();

    // Mutate live state after snapshot: add another queued job + record live indexer quota call.
    let live_only_id = engine
        .add_nzb_bytes("v2.nzb", nzb_v2.as_bytes(), AddJobOptions::default())
        .await
        .unwrap()
        .nzo_ids[0]
        .clone();
    engine
        .store
        .try_reserve_indexer_api_call("idx-preview", Some(20), 24, "search", 1_776_000_100)
        .unwrap();

    // 1. Retained DB preview reports exact counts, Fetching classification, and zero conflict.
    let preview = engine.preview_auto_backup_db(&db_info.filename).unwrap();
    assert_eq!(preview.filename, db_info.filename);
    assert_eq!(preview.size_bytes, db_info.size_bytes);
    assert_eq!(preview.modified_at, Some(db_info.modified_at));
    assert!(!preview.schema_migration_needed);
    assert_eq!(preview.snapshot.active_jobs, 3);
    assert_eq!(preview.snapshot.queued_jobs, 1);
    assert_eq!(preview.snapshot.fetching_jobs, 2);
    assert_eq!(preview.live.active_jobs, 4);
    assert_eq!(preview.live.queued_jobs, 2);
    assert_eq!(preview.recoverable_fetching_jobs, 1);
    assert_eq!(preview.redacted_fetching_jobs, 1);
    assert_eq!(preview.preserved_live_quota_calls, 1);
    assert!(!preview.active_work_conflict);

    // 2. Each of the 4 active work sets triggers active_work_conflict=true without failing preview.
    engine.active_download_ids.lock().insert("dl_1".into());
    assert!(
        engine
            .preview_auto_backup_db(&db_info.filename)
            .unwrap()
            .active_work_conflict
    );
    engine.active_download_ids.lock().remove("dl_1");

    engine.active_postproc_ids.lock().insert("pp_1".into());
    assert!(
        engine
            .preview_auto_backup_db(&db_info.filename)
            .unwrap()
            .active_work_conflict
    );
    engine.active_postproc_ids.lock().remove("pp_1");

    engine.local_unpack_ids.lock().insert("unpack_1".into());
    assert!(
        engine
            .preview_auto_backup_db(&db_info.filename)
            .unwrap()
            .active_work_conflict
    );
    engine.local_unpack_ids.lock().remove("unpack_1");

    engine.active_url_fetch_ids.lock().insert("fetch_1".into());
    assert!(
        engine
            .preview_auto_backup_db(&db_info.filename)
            .unwrap()
            .active_work_conflict
    );
    engine.active_url_fetch_ids.lock().remove("fetch_1");

    // 3. Config TOML retained backup is rejected with download-only error.
    let toml_err = engine
        .preview_auto_backup_db(&cfg_info.filename)
        .unwrap_err();
    assert!(
        matches!(toml_err, NzbError::Config(ref m) if m.contains("download-only")),
        "unexpected .toml preview error: {toml_err:?}"
    );

    // 4. Uploaded staged file preview sanitizes filename, sets modified_at=None, and rejects corrupt bytes cleanly.
    let staged_copy = tmp.path().join("staged_preview_copy.db");
    std::fs::copy(
        PathBuf::from(&report.backup_dir).join(&db_info.filename),
        &staged_copy,
    )
    .unwrap();
    let up_preview = engine
        .preview_uploaded_backup_file("../../exports/my_backup.sqlite3", &staged_copy)
        .unwrap();
    assert_eq!(up_preview.filename, "my_backup.sqlite3");
    assert_eq!(up_preview.size_bytes, db_info.size_bytes);
    assert_eq!(up_preview.modified_at, None);
    assert_eq!(up_preview.snapshot, preview.snapshot);
    assert_eq!(up_preview.live, preview.live);
    assert_eq!(up_preview.recoverable_fetching_jobs, 1);
    assert_eq!(up_preview.redacted_fetching_jobs, 1);

    let corrupt_staged = tmp.path().join("corrupt_staged.db");
    std::fs::write(&corrupt_staged, b"corrupt-sqlite-bytes-0123456789").unwrap();
    let corrupt_err = engine
        .preview_uploaded_backup_file("corrupt.db", &corrupt_staged)
        .unwrap_err();
    assert!(matches!(corrupt_err, NzbError::Database(_)));
    assert!(
        !corrupt_err
            .to_string()
            .contains(&admin_dir.to_string_lossy().to_string()),
        "corrupt preview error must not leak admin_dir: {corrupt_err}"
    );
    assert!(
        !corrupt_err
            .to_string()
            .contains(&tmp.path().to_string_lossy().to_string()),
        "corrupt preview error must not leak staged path: {corrupt_err}"
    );

    // 5. Live DB remains completely untouched by all preview calls.
    assert!(engine.store.get_job(&live_only_id).unwrap().is_some());
}

#[test]
fn custom_directory_drives_snapshot_listing_restore_and_rotation() {
    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let default_dir = auto_backup_dir(&engine.config_snapshot());
    let custom = tmp.path().join("snapshots");
    engine.update_config(|cfg| {
        cfg.backup_dir = Some(custom.clone());
        cfg.auto_backup.retention_count = 1;
    });
    assert!(engine.auto_backup_status().files.is_empty());
    assert!(!custom.exists());
    let report = engine.run_auto_backup_now().unwrap();
    let original = custom.join(report.state_db_backup.unwrap().filename);
    assert!(original.is_file());
    assert!(!default_dir.exists());
    let latest = engine
        .run_auto_backup_now()
        .unwrap()
        .state_db_backup
        .unwrap()
        .filename;
    assert!(!original.exists());
    assert_eq!(engine.auto_backup_status().files.len(), 2);
    assert!(engine.read_auto_backup_file(&latest).is_ok());
    assert!(engine.preview_auto_backup_db(&latest).is_ok());
    assert!(engine.restore_auto_backup_db(&latest).is_ok());
    engine.update_config(|cfg| cfg.backup_dir = None);
    assert!(engine.auto_backup_status().files.is_empty());
    assert!(custom.join(latest).is_file());
}

#[cfg(unix)]
#[test]
fn custom_directory_never_tightens_shared_permissions_or_follows_links() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let tmp = TempDir::new().unwrap();
    let (engine, _) = test_engine_with_secrets(&tmp);
    let shared = tmp.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
    engine.update_config(|cfg| cfg.backup_dir = Some(shared.clone()));
    assert!(engine.run_auto_backup_now().is_err());
    assert_eq!(
        std::fs::metadata(&shared).unwrap().permissions().mode() & 0o777,
        0o775
    );
    let link = tmp.path().join("link");
    symlink(&shared, &link).unwrap();
    engine.update_config(|cfg| cfg.backup_dir = Some(link.join("")));
    assert!(engine.run_auto_backup_now().is_err());
    assert_eq!(std::fs::read_dir(shared).unwrap().count(), 0);
}
