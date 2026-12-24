use super::*;

const SAMPLE_NZB: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">
  <file poster="tester@example.com" date="1700000000" subject="&quot;payload.bin&quot; yEnc (1/1)">
<groups><group>alt.binaries.test</group></groups>
<segments><segment bytes="512" number="1">seg-1@example.com</segment></segments>
  </file>
</nzb>"#;

#[test]
fn wait_for_dfolder_does_not_create_a_missing_mount() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.wait_for_dfolder = true;
    let dir = cfg.download_dir.clone();
    assert!(cfg.ensure_dirs().is_err());
    assert!(NzbEngine::new(cfg.clone()).is_err());
    assert!(!dir.exists());
    std::fs::create_dir_all(dir).unwrap();
    NzbEngine::new(cfg).unwrap();
}

fn build_test_engine() -> (tempfile::TempDir, Arc<NzbEngine>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.categories.push(CategoryConfig {
        name: "movies".into(),
        ..CategoryConfig::default()
    });
    cfg.categories.push(CategoryConfig {
        name: "tv".into(),
        ..CategoryConfig::default()
    });
    let engine = NzbEngine::new(cfg).expect("engine");
    (dir, engine)
}

#[tokio::test]
async fn scheduled_resume_is_superseded_by_manual_timers_and_queue_controls() {
    let (_dir, e) = build_test_engine();
    e.pause_pp();
    e.set_scan_paused(true);
    e.schedule_resume(30);
    e.pause_global_for(600, None).await;
    assert!(e.scheduled_resume_time().is_none());
    assert!(e.pause_until.lock().is_some());
    e.schedule_resume(30);
    e.cancel_timed_pause();
    assert!(e.scheduled_resume_time().is_none());
    assert!(e.pause_until.lock().is_none());
    assert!(e.is_global_paused());
    e.schedule_resume(30);
    e.clear_queue_pause().await;
    assert!(e.scheduled_resume_time().is_none());
    assert!(!e.is_global_paused());
    assert!(e.is_pp_paused() && e.is_scan_paused());
    for action in [
        ScheduleAction::PauseDownload,
        ScheduleAction::ResumeDownload,
        ScheduleAction::PausePostProc,
        ScheduleAction::ResumePostProc,
    ] {
        e.schedule_resume(30);
        e.apply_sync_schedule_action(&action);
        assert!(e.scheduled_resume_time().is_none());
    }
}

#[tokio::test]
async fn scheduled_resume_expires_once_and_preserves_provider_holds() {
    let (_dir, e) = build_test_engine();
    e.pause_global(None).await;
    e.pause_pp();
    e.set_scan_paused(true);
    e.schedule_resume(60);
    e.pause_global_for_inner(120, None, false, true, false)
        .await;
    assert!(e.scheduled_resume_time().is_some());
    e.provider_auth_paused.store(true, Ordering::SeqCst);
    *e.scheduled_resume.lock() = Some(Timestamp::now());
    assert!(e.check_timed_pause_expiry());
    assert!(e.is_global_paused());
    assert!(!e.is_pp_paused() && !e.is_scan_paused());
    assert!(e.scheduled_resume_time().is_none());
    e.provider_auth_paused.store(false, Ordering::SeqCst);
    *e.scheduled_resume.lock() = Some(Timestamp::now());
    assert!(e.check_timed_pause_expiry());
    assert!(!e.is_global_paused());
    assert!(!e.check_timed_pause_expiry());
}

#[test]
fn scheduled_resume_racing_a_new_pause_never_overwrites_it() {
    let (_dir, e) = build_test_engine();
    for _ in 0..32 {
        *e.scheduled_resume.lock() = Some(Timestamp::now());
        std::thread::scope(|scope| {
            scope.spawn(|| e.check_timed_pause_expiry());
            e.pause_pp();
            e.set_scan_paused(true);
            e.apply_sync_schedule_action(&ScheduleAction::PauseDownload);
            e.schedule_resume(600);
        });
        assert!(e.is_global_paused() && e.is_pp_paused() && e.is_scan_paused());
        assert!(e.scheduled_resume_time().is_some());
    }
}

fn insert_test_job(
    engine: &NzbEngine,
    base_dir: &Path,
    nzo_id: &str,
    category: &str,
    priority: Priority,
) -> JobRecord {
    let nzb = parse_nzb(SAMPLE_NZB.as_bytes(), false)
        .expect("parse nzb")
        .document;
    let job = JobRecord {
        nzo_id: nzo_id.to_string(),
        name: format!("job-{nzo_id}"),
        source: JobSource {
            kind: "upload".into(),
            origin: format!("{nzo_id}.nzb"),
            original_filename: None,
        },
        category: category.to_string(),
        priority,
        pp_level: PostProcessLevel::default(),
        script: String::new(),
        password: None,
        status: JobStatus::Queued,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: format!("hash-{nzo_id}"),
        failure_url: None,
        work_dir: base_dir.join("incomplete").join(nzo_id),
        final_dir: None,
        queue_order: 0,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 512,
        bytes_downloaded: 0,
        post_date: Some(1_700_000_000),
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    engine.store.insert_job(&job, &nzb).expect("insert job");
    job
}

#[tokio::test]
async fn download_floor_holds_once_without_pausing_each_job() {
    let (dir, engine) = build_test_engine();
    engine.update_config(|cfg| cfg.min_free_space_bytes = u64::MAX);
    for id in ["a", "b", "c"] {
        insert_test_job(&engine, dir.path(), id, "movies", Priority::Force);
    }
    assert!(!engine.download_next_job().await.unwrap());
    assert!(engine.is_global_paused());
    assert!(engine.select_next_downloadable_job().unwrap().is_none());
    for id in ["a", "b", "c"] {
        let job = engine.get_job(id).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Queued);
        assert!(!job.paused);
    }
    engine.resume_global().await;
    assert!(!engine.is_global_paused());
    assert!(!engine.download_next_job().await.unwrap());
    engine.update_config(|cfg| {
        cfg.min_free_space_bytes = 1;
        cfg.fulldisk_autoresume = true;
    });
    engine.pause_global(None).await;
    engine.resume_after_disk_pressure().unwrap();
    assert!(engine.is_global_paused());
    assert!(!engine.download_floor_paused.load(Ordering::Acquire));
    engine.resume_global().await;
    assert!(engine.select_next_downloadable_job().unwrap().is_some());
}

#[test]
fn fulldisk_autoresume_only_resumes_recovered_disk_pauses() {
    let (tmp, engine) = build_test_engine();
    let mut job = insert_test_job(&engine, tmp.path(), "disk", "movies", Priority::Normal);
    std::fs::create_dir_all(&job.work_dir).unwrap();
    job.status = JobStatus::Paused;
    job.paused = true;
    job.fail_message = "Download disk full: out of space".into();
    let status = || engine.get_job("disk").unwrap().unwrap().status;
    engine.store.update_job_progress(&job).unwrap();
    engine.resume_after_disk_pressure().unwrap();
    assert_eq!(status(), JobStatus::Paused);
    engine.update_config(|cfg| {
        cfg.fulldisk_autoresume = true;
        cfg.min_free_space_bytes = u64::MAX;
    });
    engine.resume_after_disk_pressure().unwrap();
    assert_eq!(status(), JobStatus::Paused);
    engine.update_config(|cfg| cfg.min_free_space_bytes = 1);
    engine.resume_after_disk_pressure().unwrap();
    assert_eq!(status(), JobStatus::Queued);
    job.fail_message = "Destination disk full: out of space".into();
    engine.store.update_job_progress(&job).unwrap();
    engine.update_config(|cfg| cfg.complete_free = u64::MAX);
    engine.resume_after_disk_pressure().unwrap();
    assert_eq!(status(), JobStatus::Paused);
    engine.pause_job("disk").unwrap();
    engine.update_config(|cfg| cfg.complete_free = 1);
    engine.resume_after_disk_pressure().unwrap();
    assert_eq!(status(), JobStatus::Paused);
    assert!(!engine
        .store
        .resume_if_unchanged("disk", false, Some((&job.fail_message, "movies")))
        .unwrap());
}

#[tokio::test]
async fn download_stream_counter_is_scoped_to_one_job_and_transfer() {
    let (dir, engine) = build_test_engine();
    let job = insert_test_job(&engine, dir.path(), "movie", "Movies", Priority::Normal);
    let control = StreamControl::new();
    let first = engine.register_download_stream(&job, &control);
    let initial = engine.download_stream_counter(&job.nzo_id).unwrap();
    assert_eq!(initial.1, 0);
    assert_eq!(engine.download_stream_counter("tv"), None);
    assert_eq!(engine.download_stream_counter(&job.nzo_id), Some(initial));

    control.request_stop_sending();
    assert_eq!(engine.download_stream_counter(&job.nzo_id), None);
    let resumed = engine.register_download_stream(&job, &StreamControl::new());
    let current = engine.download_stream_counter(&job.nzo_id).unwrap();
    assert_ne!(current.0, initial.0);
    drop(first);
    assert_eq!(engine.download_stream_counter(&job.nzo_id), Some(current));
    drop(resumed);
    assert_eq!(engine.download_stream_counter(&job.nzo_id), None);
}

#[tokio::test]
async fn global_quota_stops_force_streams_and_notifies_once_per_hold() {
    let (dir, engine) = build_test_engine();
    engine.update_config(|cfg| {
        cfg.quota_period = nzbrush_core::config::QuotaPeriod::Day;
        cfg.quota_size_bytes = 100;
        cfg.quota_resume = true;
    });
    let job = insert_test_job(&engine, dir.path(), "forced", "Movies", Priority::Force);
    let control = StreamControl::new();
    let _guard = engine.register_download_stream(&job, &control);
    assert!(engine.update_quota(Timestamp::now, 100, false, false));
    assert!(control.is_stop_sending());
    assert!(engine.should_pause_download(&job));
    assert!(engine.select_next_downloadable_job().unwrap().is_none());
    assert!(engine.claim_quota_notification());
    assert!(engine.update_quota(Timestamp::now, 10, false, false));
    assert!(!engine.claim_quota_notification());
    engine.reset_quota();
    assert!(!engine.should_pause_download(&job));
    assert!(engine.update_quota(Timestamp::now, 100, false, false));
    assert!(engine.claim_quota_notification());
}

#[tokio::test]
async fn should_pause_download_covers_fast_path_global_job_category_and_force_modes() {
    let (dir, engine) = build_test_engine();
    let movies_job = insert_test_job(
        &engine,
        dir.path(),
        "nzo_movies",
        "Movies",
        Priority::Normal,
    );
    let tv_job = insert_test_job(&engine, dir.path(), "nzo_tv", "tv", Priority::Normal);
    let force_job = insert_test_job(&engine, dir.path(), "nzo_force", "Movies", Priority::Force);

    // 1. Unpaused atomic fast-path: empty sets and global_paused == false.
    assert!(engine.paused_jobs.is_empty());
    assert!(engine.paused_categories.is_empty());
    assert!(engine.cancelled_jobs.is_empty());
    assert!(!engine.should_pause_download(&movies_job));
    assert!(!engine.should_pause_download(&tv_job));
    assert!(!engine.should_pause_download(&force_job));
    assert!(!engine.is_job_paused(&movies_job.nzo_id));
    assert!(!engine.is_job_cancelled(&movies_job.nzo_id));

    // 2. Global pause pauses normal jobs (both stored and live-stream), while Force bypasses.
    engine.pause_global(Some("maintenance".into())).await;
    assert!(engine.should_pause_download(&movies_job));
    assert!(engine.should_pause_download(&tv_job));
    assert!(!engine.should_pause_download(&force_job));

    // Register a live stream for `movies_job` and verify live Force promotion & demotion.
    let ctrl = StreamControl::new();
    let movies_guard = engine.register_download_stream(&movies_job, &ctrl);
    assert!(engine.should_pause_download(&movies_job));
    assert!(engine
        .change_job_priority(&movies_job.nzo_id, Priority::Force)
        .expect("promote to Force"));
    assert!(
        !engine.should_pause_download(&movies_job),
        "live stream promoted to Priority::Force must bypass global pause without DB reload"
    );
    assert!(engine
        .change_job_priority(&movies_job.nzo_id, Priority::Normal)
        .expect("demote to Normal"));
    assert!(
        engine.should_pause_download(&movies_job),
        "live stream demoted from Priority::Force must immediately observe global pause"
    );
    assert!(ctrl.is_stop_sending());
    drop(movies_guard);

    engine.resume_global().await;
    assert!(!engine.should_pause_download(&movies_job));

    // 3. Category pause (case-insensitive) pauses matching normal jobs, spares other categories & Force.
    engine.pause_category("MOVIES");
    assert!(!engine.paused_categories.is_empty());
    assert!(engine.should_pause_download(&movies_job));
    assert!(!engine.should_pause_download(&tv_job));
    assert!(!engine.should_pause_download(&force_job));

    // Live category switch on an active stream updates pause decision immediately without cloning sets.
    let tv_ctrl = StreamControl::new();
    let tv_guard = engine.register_download_stream(&tv_job, &tv_ctrl);
    assert!(!engine.should_pause_download(&tv_job));
    engine.refresh_active_streams_for_job(&tv_job.nzo_id, Some("Movies"), Priority::Normal);
    assert!(engine.should_pause_download(&tv_job));
    assert!(tv_ctrl.is_stop_sending());
    drop(tv_guard);

    engine.resume_category("movies");
    assert!(engine.paused_categories.is_empty());
    assert!(!engine.should_pause_download(&movies_job));

    // 4. Per-job pause pauses only the targeted job (even if Priority::Force) and restores fast-path on resume.
    assert!(engine
        .pause_job(&movies_job.nzo_id)
        .expect("pause movies job"));
    assert!(!engine.paused_jobs.is_empty());
    assert!(engine.is_job_paused(&movies_job.nzo_id));
    assert!(engine.should_pause_download(&movies_job));
    assert!(!engine.should_pause_download(&tv_job));

    assert!(engine
        .pause_job(&force_job.nzo_id)
        .expect("pause force job"));
    assert!(
        engine.should_pause_download(&force_job),
        "explicit per-job pause must override Priority::Force"
    );

    assert!(engine
        .resume_job(&movies_job.nzo_id)
        .expect("resume movies job"));
    assert!(engine
        .resume_job(&force_job.nzo_id)
        .expect("resume force job"));
    assert!(engine.paused_jobs.is_empty());
    assert!(!engine.should_pause_download(&movies_job));
    assert!(!engine.should_pause_download(&force_job));

    // 5. Cancel tracking maintains accurate atomic emptiness mirror across insert/remove.
    engine
        .cancelled_jobs
        .lock()
        .insert(movies_job.nzo_id.clone());
    assert!(!engine.cancelled_jobs.is_empty());
    assert!(engine.is_job_cancelled(&movies_job.nzo_id));
    assert!(!engine.is_job_cancelled(&tv_job.nzo_id));
    engine.cancelled_jobs.lock().remove(&movies_job.nzo_id);
    assert!(engine.cancelled_jobs.is_empty());
    assert!(!engine.is_job_cancelled(&movies_job.nzo_id));
}

#[tokio::test]
async fn graceful_shutdown_flush_completes_cleanly() {
    let (_dir, engine) = build_test_engine();
    engine.request_shutdown();
    engine
        .wait_for_active_flush(Duration::from_millis(500))
        .await;
    assert!(engine.is_shutdown_requested());
    assert_eq!(crate::postproc::pending_async_gc_count(), 0);
}

#[tokio::test]
async fn startup_replays_only_queue_events_after_manual_pause() {
    let (_dir, engine) = build_test_engine();
    let now = Timestamp::now();
    let when = nzbrush_core::schedule::local_timezone().to_datetime(now);
    engine.update_config(|cfg| {
        cfg.preserve_paused_state = true;
        cfg.schedules = vec![nzbrush_core::config::ScheduleItem {
            id: "resume".into(),
            enabled: true,
            days: vec![],
            hour: when.hour() as u8,
            minute: when.minute() as u8,
            priority: 0,
            action: ScheduleAction::ResumeDownload,
        }];
    });
    engine.pause_global(None).await;
    let cfg = engine.config_snapshot();
    drop(engine);
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    assert!(engine.is_global_paused());
    engine.run_schedules_at(now).await.unwrap();
    assert!(engine.is_global_paused());
    engine
        .store
        .save_queue_pause(-1, now.as_second() - 120)
        .unwrap();
    drop(engine);
    let engine = NzbEngine::new(cfg).unwrap();
    assert!(!engine.is_global_paused());
    assert_eq!(
        engine
            .store
            .get_state_meta_i64("queue_pause_until")
            .unwrap(),
        Some(0)
    );
}

#[tokio::test]
async fn remember_manual_and_timed_pause_across_restarts_only_when_enabled() {
    let (dir, engine) = build_test_engine();
    engine.pause_global(None).await;
    engine.update_config(|cfg| cfg.preserve_paused_state = true);
    let cfg = engine.config_snapshot();
    drop(engine);
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    assert!(engine.is_global_paused());
    engine.resume_global().await;
    drop(engine);
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    assert!(!engine.is_global_paused());
    engine.pause_global_for(300, None).await;
    drop(engine);
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    assert!(engine.is_global_paused());
    assert!(engine.pause_until.lock().is_some());
    engine.update_config(|cfg| cfg.preserve_paused_state = false);
    drop(engine);
    assert!(!NzbEngine::new(cfg).unwrap().is_global_paused());
    drop(dir);
}

#[tokio::test]
async fn scoped_stage_holds_nest_without_changing_global_pause() {
    let (dir, engine) = build_test_engine();
    let job = insert_test_job(&engine, dir.path(), "item", "movies", Priority::Normal);
    engine
        .scope_stage_pause(async {
            assert!(crate::postproc::hold_downloads(false).is_none());
            let a = crate::postproc::hold_downloads(true).unwrap();
            let b = crate::postproc::hold_downloads(true).unwrap();
            assert!(engine.should_pause_download(&job));
            assert!(engine.select_next_downloadable_job().unwrap().is_none());
            drop(a);
            assert!(engine.should_pause_download(&job));
            drop(b);
        })
        .await;
    assert!(!engine.should_pause_download(&job));
    assert!(!engine.is_global_paused());
}

#[tokio::test]
async fn postproc_holds_ordinary_downloads_until_both_lanes_exit() {
    let (dir, engine) = build_test_engine();
    let job = insert_test_job(&engine, dir.path(), "item", "movies", Priority::Normal);
    let enter =
        || ActiveWorkerGuard::enter(&engine.active_postproc_workers, &engine.flush_done_notify);
    let first = enter();
    let second = enter();
    assert!(!engine.should_pause_download(&job));
    engine.update_config(|c| c.pause_on_post_processing = true);
    assert!(engine.should_pause_download(&job));
    assert!(engine.select_next_downloadable_job().unwrap().is_none());
    drop(first);
    assert!(engine.should_pause_download(&job));
    drop(second);
    assert!(!engine.should_pause_download(&job));
    assert!(engine.select_next_downloadable_job().unwrap().is_some());
    let third = enter();
    engine.pause_global(None).await;
    drop(third);
    assert!(engine.should_pause_download(&job));
}

#[tokio::test]
async fn one_shot_completion_script_is_disarmed_once_without_erasing_edits() {
    let (_dir, engine) = build_test_engine();
    engine.update_config(|c| c.end_queue_script = Some("done.sh".into()));
    assert!(engine.claim_completion_script(&engine.config_snapshot(), "done.sh"));
    engine.update_config(|c| c.queue_complete_pers = false);
    let cfg = engine.config_snapshot();
    assert_eq!(cfg.end_queue_script.as_deref(), Some("done.sh"));
    assert!(engine.claim_completion_script(&cfg, "done.sh"));
    assert!(engine.config_snapshot().end_queue_script.is_none());
    assert!(!engine.claim_completion_script(&cfg, "done.sh"));
    engine.update_config(|c| c.end_queue_script = Some("new.sh".into()));
    assert!(!engine.claim_completion_script(&cfg, "done.sh"));
    assert_eq!(
        engine.config_snapshot().end_queue_script.as_deref(),
        Some("new.sh")
    );
}

#[test]
fn nonpersistent_queue_script_is_not_rearmed_on_daemon_restart() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(temp.path());
    cfg.end_queue_script = Some("done.sh".into());
    cfg.queue_complete_pers = false;
    let loaded = NzbEngine::with_config_path(cfg, temp.path().join("nzbrush.toml")).unwrap();
    assert!(loaded.config_snapshot().end_queue_script.is_none());
}

#[test]
fn helpful_warnings_are_opt_in_and_do_not_disclose_password_paths() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(dir.path());
    cfg.password_file = Some(dir.path().join("private-passwords"));
    cfg.nzb_backup_dir = cfg.watch_dir.clone();
    let engine = NzbEngine::new(cfg.clone()).unwrap();
    assert!(engine.list_warnings().unwrap().is_empty());
    drop(engine);
    cfg.helpful_warnings = true;
    let engine = NzbEngine::new(cfg).unwrap();
    let warnings = engine.list_warnings().unwrap();
    assert_eq!(warnings.len(), 2);
    assert!(warnings
        .iter()
        .all(|w| !w.text.contains("private-passwords")));
}

#[cfg(unix)]
#[tokio::test]
async fn scheduled_program_does_not_block_or_reenter() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, engine) = build_test_engine();
    let path = dir.path().join("slow");
    std::fs::write(&path, "#!/bin/sh\nexec sleep 10\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let now = Timestamp::now();
    let when = nzbrush_core::schedule::local_timezone().to_datetime(now);
    engine.update_config(|cfg| {
        cfg.script_dir = Some(dir.path().to_owned());
        cfg.schedules = vec![nzbrush_core::config::ScheduleItem {
            id: "slow".into(),
            enabled: true,
            days: vec![],
            hour: when.hour() as u8,
            minute: when.minute() as u8,
            priority: 0,
            action: ScheduleAction::Process {
                program: "slow".into(),
            },
        }];
    });
    let mut first = None;
    for _ in 0..2 {
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            engine.run_schedules_at(now),
        )
        .await
        .unwrap()
        .unwrap();
        let id = engine.scheduled_programs.lock()["slow"].id();
        assert_eq!(*first.get_or_insert(id), id);
    }
    engine.request_shutdown();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !engine.scheduled_programs.lock()["slow"].is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
