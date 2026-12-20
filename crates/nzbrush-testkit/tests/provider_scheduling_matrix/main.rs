//! Executable CI regression suite for NZBrush's unified provider scheduling contract
//! (see `docs/PROVIDER_SCHEDULING.md`).

#[path = "../common/mod.rs"]
mod common;
mod wave_and_failover;

use common::EngineTestHarness;
use jiff::Timestamp;
use nzbrush_core::config::PostProcessLevel;
use nzbrush_core::nzb::{parse_nzb, NzbMeta};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::{JobRecord, JobStatus, SegmentState};
use nzbrush_testkit::fixtures::{
    build_nzb_for_files, deterministic_bytes, file_segment_message_ids,
    read_published_file_or_single_bin, sha256_hex,
};
use nzbrush_testkit::mock_nntp::MockNntpState;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const ERR_481_TEMP_AUTH: &str = "481 Authentication temporarily unavailable, try again later";
const ERR_502_IP_LIMIT: &str = "502 max number of simultaneous IP addresses reached: 2";

pub(crate) struct DualJobFixtures {
    job_a_nzb: String,
    job_a_articles: HashMap<String, Vec<u8>>,
    job_a_mids: Vec<String>,
    job_a_sha: String,
    job_b_nzb: String,
    job_b_articles: HashMap<String, Vec<u8>>,
    job_b_sha: String,
}

impl DualJobFixtures {
    pub(crate) fn states_with_primary_missing_m1(
        &self,
        backup_always_err: Option<&str>,
    ) -> (Arc<MockNntpState>, Arc<MockNntpState>, String) {
        let missing_mid = self.job_a_mids[1].clone();
        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(self.job_a_articles.clone());
        primary_state.insert_articles(self.job_b_articles.clone());
        primary_state.articles.lock().remove(&missing_mid);

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(self.job_a_articles.clone());
        if let Some(err) = backup_always_err {
            *backup_state.auth_error_always.lock() = Some(err.to_string());
        }
        (primary_state, backup_state, missing_mid)
    }

    pub(crate) fn insert_job_a_split(
        &self,
        primary_state: &MockNntpState,
        backup_state: &MockNntpState,
    ) {
        let missing_mid = &self.job_a_mids[1];
        for (mid, body) in &self.job_a_articles {
            if mid != missing_mid {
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
    }

    pub(crate) async fn enqueue_both(
        &self,
        h: &EngineTestHarness,
        label: &str,
    ) -> (String, String) {
        let id_a = h
            .add_named_nzb(
                "job_a.nzb",
                &self.job_a_nzb,
                format!("JobA_{label}"),
                PostProcessLevel::Delete,
            )
            .await;
        let id_b = h
            .add_named_nzb(
                "job_b.nzb",
                &self.job_b_nzb,
                format!("JobB_{label}"),
                PostProcessLevel::Delete,
            )
            .await;
        (id_a, id_b)
    }
}

pub(crate) fn assert_published_bin_sha(job: &JobRecord, filename: &str, expected_sha: &str) {
    assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
    assert_eq!(
        sha256_hex(&read_published_file_or_single_bin(
            job.final_dir.as_ref().unwrap(),
            filename,
        )),
        expected_sha
    );
}

pub(crate) fn build_dual_job_fixtures(
    tag: &str,
    job_a_date: i64,
    job_b_date: i64,
) -> DualJobFixtures {
    let alpha = deterministic_bytes(64 * 1024, 0xA11A_0001);
    let beta = deterministic_bytes(32 * 1024, 0xB22B_0002);
    let job_a_sha = sha256_hex(&alpha);
    let job_b_sha = sha256_hex(&beta);

    let (job_a_nzb, job_a_articles) = build_nzb_for_files(
        &format!("{tag}-a"),
        &[("alpha.bin", alpha.as_slice())],
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        job_a_date,
    );
    let job_a_mids = file_segment_message_ids(&job_a_nzb, "alpha.bin");
    assert_eq!(job_a_mids.len(), 4);

    let (job_b_nzb, job_b_articles) = build_nzb_for_files(
        &format!("{tag}-b"),
        &[("beta.bin", beta.as_slice())],
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        job_b_date,
    );

    DualJobFixtures {
        job_a_nzb,
        job_a_articles,
        job_a_mids,
        job_a_sha,
        job_b_nzb,
        job_b_articles,
        job_b_sha,
    }
}

#[tokio::test]
async fn test_default_backup_481_and_502_defer_job_a_complete_job_b_and_recover_job_a() {
    let now_ts = Timestamp::now().as_second();

    for (label, backup_err) in [
        ("default_backup_481", ERR_481_TEMP_AUTH),
        ("default_backup_502", ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, now_ts - 3600, now_ts - 3600);
        let (primary_state, backup_state, missing_mid) =
            fx.states_with_primary_missing_m1(Some(backup_err));

        let h = EngineTestHarness::builder()
            .with_state(primary_state.clone())
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state.clone(), |srv| {
                srv.username = "u2".into();
                srv.password = "p2".into();
            })
            .configure(|cfg| cfg.max_art_tries = 2)
            .build()
            .await;
        let engine = &h.engine;
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let (id_a, id_b) = fx.enqueue_both(&h, label).await;
        h.run_until_idle().await;

        assert!(
            !engine.is_global_paused(),
            "{label}: backup temporary outage must not pause global queue"
        );
        assert_published_bin_sha(&h.job(&id_b), "beta.bin", &fx.job_b_sha);

        let ja = h.job(&id_a);
        assert_eq!(
            ja.status,
            JobStatus::Queued,
            "{label}: Job A must stay Queued"
        );
        assert!(engine.is_job_provider_deferred(&id_a));
        assert!(
            ja.fail_message.contains("Waiting for provider 'backup'"),
            "{label}: unexpected Job A status message: {}",
            ja.fail_message
        );
        let segs_mid = engine.get_file_segments(&id_a, 0).unwrap();
        assert_eq!(segs_mid[0].state, SegmentState::Verified);
        assert_eq!(segs_mid[1].state, SegmentState::Pending);
        assert_eq!(segs_mid[2].state, SegmentState::Verified);
        assert_eq!(segs_mid[3].state, SegmentState::Verified);

        let primary_reqs_before = primary_state.requested_ids.lock().len();
        let backup_sessions_before = backup_state.sessions_opened.load(Ordering::SeqCst);
        assert!(
            (1..=6).contains(&backup_sessions_before),
            "{label}: backup retries must stay bounded, got {backup_sessions_before}"
        );

        *backup_state.auth_error_always.lock() = None;
        h.expire_timed_pause_and_run().await;

        let ja_done = h.job(&id_a);
        assert!(ja_done.fail_message.is_empty());
        assert_published_bin_sha(&ja_done, "alpha.bin", &fx.job_a_sha);

        let primary_reqs_after = primary_state.requested_ids.lock().clone();
        assert_eq!(primary_reqs_after.len() - primary_reqs_before, 1);
        assert_eq!(primary_reqs_after.last().unwrap(), &missing_mid);
        assert_eq!(*backup_state.requested_ids.lock(), vec![missing_mid]);

        h.shutdown();
    }
}

#[tokio::test]
async fn test_optional_backup_481_and_502_skip_without_pausing_while_job_b_completes() {
    let now_ts = Timestamp::now().as_second();

    for (label, backup_err) in [
        ("optional_backup_481", ERR_481_TEMP_AUTH),
        ("optional_backup_502", ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, now_ts - 3600, now_ts - 3600);
        let (primary_state, backup_state, _) = fx.states_with_primary_missing_m1(Some(backup_err));

        let h = EngineTestHarness::builder()
            .with_state(primary_state)
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state, |srv| {
                srv.name = "backup_opt".into();
                srv.display_name = "backup_opt".into();
                srv.optional = true;
                srv.username = "u2".into();
                srv.password = "p2".into();
            })
            .build()
            .await;
        h.engine
            .set_connection_limit_backoff_base(Duration::from_millis(15));

        let (id_a, id_b) = fx.enqueue_both(&h, label).await;
        h.run_until_idle().await;

        assert!(!h.engine.is_global_paused());
        assert_eq!(h.engine.deferred_job_count(), 0);
        let ja = h.job(&id_a);
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        assert_published_bin_sha(&h.job(&id_b), "beta.bin", &fx.job_b_sha);
        assert!(h
            .engine
            .list_warnings()
            .unwrap()
            .iter()
            .any(|w| w.text.contains("backup_opt")));

        h.shutdown();
    }
}

#[tokio::test]
async fn test_required_backup_481_and_502_pause_globally_and_recover_job_a() {
    let now_ts = Timestamp::now().as_second();

    for (label, backup_err) in [
        ("required_backup_481", ERR_481_TEMP_AUTH),
        ("required_backup_502", ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, now_ts - 3600, now_ts - 3600);
        let (primary_state, backup_state, _) = fx.states_with_primary_missing_m1(Some(backup_err));

        let h = EngineTestHarness::builder()
            .with_state(primary_state)
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state.clone(), |srv| {
                srv.name = "backup_req".into();
                srv.display_name = "backup_req".into();
                srv.connections = 1;
                srv.required = true;
                srv.username = "u2".into();
                srv.password = "p2".into();
            })
            .configure(|cfg| cfg.max_art_tries = 2)
            .build()
            .await;
        let engine = &h.engine;
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let (id_a, id_b) = fx.enqueue_both(&h, label).await;

        engine.download_next_job().await.unwrap();
        assert!(
            engine.is_global_paused(),
            "{label}: required backup must pause globally"
        );
        assert_eq!(h.job(&id_a).status, JobStatus::Queued);
        assert_eq!(
            engine.get_file_segments(&id_a, 0).unwrap()[1].state,
            SegmentState::Pending
        );

        *backup_state.auth_error_always.lock() = None;
        h.expire_timed_pause_and_run().await;

        assert_published_bin_sha(&h.job(&id_a), "alpha.bin", &fx.job_a_sha);
        assert_published_bin_sha(&h.job(&id_b), "beta.bin", &fx.job_b_sha);
        h.shutdown();
    }
}

#[tokio::test]
async fn test_retention_excluded_primary_makes_backup_sole_eligible_without_blocking_fresh_job_b() {
    let now_ts = Timestamp::now().as_second();
    let old_ts = now_ts - 120 * 86_400;

    for (label, backup_optional, backup_err) in [
        ("ret_sole_backup_default_481", false, ERR_481_TEMP_AUTH),
        ("ret_sole_backup_optional_502", true, ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, old_ts, now_ts - 3600);

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_b_articles.clone());

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        *backup_state.auth_error_always.lock() = Some(backup_err.to_string());

        let h = EngineTestHarness::builder()
            .with_state(primary_state.clone())
            .server_name("primary_ret30")
            .connections(2)
            .primary_server_cfg(|srv| srv.retention_days = 30)
            .add_plain_server(backup_state.clone(), move |srv| {
                srv.name = "backup_full_ret".into();
                srv.display_name = "backup_full_ret".into();
                srv.optional = backup_optional;
                srv.username = "u2".into();
                srv.password = "p2".into();
            })
            .configure(|cfg| cfg.max_art_tries = 2)
            .build()
            .await;
        let engine = &h.engine;
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let id_a = h
            .add_named_nzb(
                "old_job_a.nzb",
                &fx.job_a_nzb,
                format!("OldJobA_{label}"),
                PostProcessLevel::Delete,
            )
            .await;
        let id_b = h
            .add_named_nzb(
                "fresh_job_b.nzb",
                &fx.job_b_nzb,
                format!("FreshJobB_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        h.run_until_idle().await;

        assert!(!engine.is_global_paused());
        assert_published_bin_sha(&h.job(&id_b), "beta.bin", &fx.job_b_sha);

        assert_eq!(h.job(&id_a).status, JobStatus::Queued);
        assert!(engine.is_job_provider_deferred(&id_a));
        assert!(engine
            .get_file_segments(&id_a, 0)
            .unwrap()
            .iter()
            .all(|s| s.state == SegmentState::Pending));

        let p_reqs = primary_state.requested_ids.lock().clone();
        assert!(fx.job_a_mids.iter().all(|m| !p_reqs.contains(m)));

        *backup_state.auth_error_always.lock() = None;
        h.expire_timed_pause_and_run().await;

        assert_published_bin_sha(&h.job(&id_a), "alpha.bin", &fx.job_a_sha);
        h.shutdown();
    }
}

#[tokio::test]
async fn test_all_430_and_optional_primary_502_backup_430_confirm_missing_immediately() {
    let now_ts = Timestamp::now().as_second();

    // Case 1: Both Primary and Backup return definite 430 on m2
    {
        let fx = build_dual_job_fixtures("all_430", now_ts - 3600, now_ts - 3600);
        let (primary_state, backup_state, missing_mid) = fx.states_with_primary_missing_m1(None);
        backup_state.articles.lock().remove(&missing_mid);

        let h = EngineTestHarness::builder()
            .with_state(primary_state.clone())
            .server_name("primary")
            .connections(2)
            .add_plain_server(backup_state.clone(), |_| {})
            .build()
            .await;

        let (id_a, id_b) = fx.enqueue_both(&h, "All430").await;
        h.run_until_idle().await;

        assert!(!h.engine.is_global_paused());
        assert_eq!(h.engine.deferred_job_count(), 0);
        let ja = h.job(&id_a);
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        assert_published_bin_sha(&h.job(&id_b), "beta.bin", &fx.job_b_sha);

        assert_eq!(primary_state.requests_for(&missing_mid), 1);
        assert_eq!(backup_state.requests_for(&missing_mid), 1);
        h.shutdown();
    }

    // Case 2: Optional primary hits 502, fails over to backup which returns 430 -> confirmed missing
    {
        let fx = build_dual_job_fixtures("opt_prim_502", now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_a_articles.clone());
        *primary_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        backup_state.articles.lock().remove(&missing_mid);

        let h = EngineTestHarness::builder()
            .with_state(primary_state)
            .server_name("primary_opt")
            .connections(2)
            .primary_server_cfg(|srv| {
                srv.optional = true;
                srv.username = "u1".into();
                srv.password = "p1".into();
            })
            .add_plain_server(backup_state, |_| {})
            .build()
            .await;

        let (_, ja) = h
            .run_named_nzb(
                "a.nzb",
                &fx.job_a_nzb,
                "JobA_OptPrim502",
                PostProcessLevel::Delete,
            )
            .await;

        assert!(!h.engine.is_global_paused());
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        h.shutdown();
    }
}

#[tokio::test]
async fn test_job_only_provider_wait_exhaustion_fails_honestly_without_global_pause() {
    let now_ts = Timestamp::now().as_second();
    let fx = build_dual_job_fixtures("exhaust_job_wait", now_ts - 3600, now_ts - 3600);
    let missing_mid = fx.job_a_mids[1].clone();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fx.job_a_articles.clone());
    primary_state.articles.lock().remove(&missing_mid);

    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(1)
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_down".into();
            srv.display_name = "backup_down".into();
            srv.connections = 1;
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 1)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(10));

    let id_a = h
        .add_named_nzb(
            "a.nzb",
            &fx.job_a_nzb,
            "JobA_PersistDown",
            PostProcessLevel::Delete,
        )
        .await;

    let mut final_status = JobStatus::Queued;
    for _round in 0..12 {
        h.run_until_idle().await;
        assert!(!engine.is_global_paused());
        let j = h.job(&id_a);
        final_status = j.status;
        if final_status == JobStatus::Failed {
            assert!(
                j.fail_message.contains("backup_down")
                    && j.fail_message
                        .contains("temporarily unavailable after repeated retries"),
                "expected honest provider-unavailable failure reason, got {:?}",
                j.fail_message
            );
            assert!(!j.fail_message.contains("Not on your server(s)"));
            break;
        }
        assert!(engine.is_job_provider_deferred(&id_a));
        assert!(engine.expire_provider_waits_for_auto_retry());
    }
    assert_eq!(final_status, JobStatus::Failed);
    h.shutdown();
}

#[tokio::test]
async fn test_par2_on_demand_recovery_volume_uses_job_only_wait_without_blocking_job_b() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let alpha = deterministic_bytes(64 * 1024, 0xC33C_0003);
    let alpha_sha = sha256_hex(&alpha);
    let alpha_path = src_dir.join("alpha.bin");
    std::fs::write(&alpha_path, &alpha).unwrap();

    let par2_paths =
        create_par2_set(&[alpha_path], &src_dir, "alpha", 16 * 1024, &[(0, 2)]).unwrap();
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    let files_a: Vec<(&str, &[u8])> = vec![
        ("alpha.bin", &alpha),
        ("alpha.par2", &idx_bytes),
        ("alpha.vol00-02.par2", &vol_bytes),
    ];
    let (nzb_a, articles_a) = build_nzb_for_files(
        "par2-job-wait-a",
        &files_a,
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        now_ts - 3600,
    );
    let data_missing_mid = file_segment_message_ids(&nzb_a, "alpha.bin").remove(1);
    let vol_mids = file_segment_message_ids(&nzb_a, "alpha.vol00-02.par2");

    let beta = deterministic_bytes(32 * 1024, 0xD44D_0004);
    let beta_sha = sha256_hex(&beta);
    let (nzb_b, articles_b) = build_nzb_for_files(
        "par2-job-wait-b",
        &[("beta.bin", &beta)],
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        now_ts - 3600,
    );

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(articles_a.clone());
    primary_state.insert_articles(articles_b);
    primary_state.articles.lock().remove(&data_missing_mid);
    for m in &vol_mids {
        primary_state.articles.lock().remove(m);
    }

    let backup_state = Arc::new(MockNntpState::default());
    for m in &vol_mids {
        backup_state
            .articles
            .lock()
            .insert(m.clone(), articles_a[m].clone());
    }

    let h = EngineTestHarness::builder()
        .base_dir(tmp.path().join("par2_job_only_wait"))
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_par2".into();
            srv.display_name = "backup_par2".into();
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 2)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    let id_a = h
        .add_named_nzb(
            "job_a_par2.nzb",
            &nzb_a,
            "JobA_Par2Wait",
            PostProcessLevel::Delete,
        )
        .await;
    engine.download_next_job().await.unwrap();
    assert_eq!(h.job(&id_a).status, JobStatus::Verifying);

    engine.disconnect_idle_connections().await;
    *backup_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());
    let id_b = h
        .add_named_nzb(
            "job_b.nzb",
            &nzb_b,
            "JobB_Healthy",
            PostProcessLevel::Delete,
        )
        .await;

    h.run_until_idle().await;

    assert!(!engine.is_global_paused());
    assert_published_bin_sha(&h.job(&id_b), "beta.bin", &beta_sha);
    assert_eq!(h.job(&id_a).status, JobStatus::Verifying);
    assert!(engine.is_job_provider_deferred(&id_a));

    *backup_state.auth_error_always.lock() = None;
    h.expire_timed_pause_and_run().await;

    assert_published_bin_sha(&h.job(&id_a), "alpha.bin", &alpha_sha);
    h.shutdown();
}

#[tokio::test]
async fn test_multiple_jobs_sharing_degraded_backup_preserve_budget_and_wake_together() {
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let mut job_specs = Vec::new();
    for i in 0..6usize {
        let fx = build_dual_job_fixtures(&format!("multi-{i}"), now_ts - 3600, now_ts - 3600);
        fx.insert_job_a_split(&primary_state, &backup_state);
        job_specs.push(fx);
    }
    let late_fx = build_dual_job_fixtures("multi-late", now_ts - 3600, now_ts - 3600);
    late_fx.insert_job_a_split(&primary_state, &backup_state);
    primary_state.insert_articles(late_fx.job_b_articles.clone());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state.clone(), |srv| {
            srv.name = "backup_shared".into();
            srv.display_name = "backup_shared".into();
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 2)
        .build()
        .await;
    let engine = &h.engine;
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut ids = Vec::new();
    for (i, fx) in job_specs.iter().enumerate() {
        ids.push(
            h.add_named_nzb(
                &format!("job_{i}.nzb"),
                &fx.job_a_nzb,
                format!("SharedJob_{i}"),
                PostProcessLevel::Delete,
            )
            .await,
        );
    }
    let id_b = h
        .add_named_nzb(
            "healthy_b.nzb",
            &late_fx.job_b_nzb,
            "HealthyJobB",
            PostProcessLevel::Delete,
        )
        .await;

    for wave in 1..=6usize {
        h.run_until_idle().await;
        assert!(
            !engine.is_global_paused(),
            "wave {wave}: must not pause globally"
        );
        if wave == 1 {
            assert_published_bin_sha(&h.job(&id_b), "beta.bin", &late_fx.job_b_sha);
        }
        for id in &ids {
            assert_eq!(h.job(id).status, JobStatus::Queued);
            assert!(engine.is_job_provider_deferred(id));
        }
        if wave == 5 {
            ids.push(
                h.add_named_nzb(
                    "late.nzb",
                    &late_fx.job_a_nzb,
                    "SharedJob_Late",
                    PostProcessLevel::Delete,
                )
                .await,
            );
        }
        if wave < 6 {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }
    }

    let sessions_across_6_waves = backup_state.sessions_opened.load(Ordering::SeqCst);
    assert!(
        sessions_across_6_waves <= 16,
        "shared wave backoff must keep backup probes bounded across 6 waves for 7 jobs, got {sessions_across_6_waves}"
    );

    *backup_state.auth_error_always.lock() = None;
    engine.resume_job(&ids[0]).unwrap();
    h.run_until_idle().await;

    for (idx, id) in ids.iter().enumerate() {
        let expected_sha = job_specs
            .get(idx)
            .map_or(&late_fx.job_a_sha, |fx| &fx.job_a_sha);
        assert_published_bin_sha(&h.job(id), "alpha.bin", expected_sha);
    }

    h.shutdown();
}

#[tokio::test]
async fn test_healthy_job_b_completes_promptly_behind_degraded_backup_jobs_with_default_backoff() {
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

    let mut degraded_fx = Vec::new();
    for i in 0..3usize {
        let fx = build_dual_job_fixtures(&format!("hol-{i}"), now_ts - 3600, now_ts - 3600);
        fx.insert_job_a_split(&primary_state, &backup_state);
        degraded_fx.push(fx);
    }
    primary_state.insert_articles(degraded_fx[0].job_b_articles.clone());

    let h = EngineTestHarness::builder()
        .with_state(primary_state)
        .server_name("primary")
        .connections(2)
        .add_plain_server(backup_state, |srv| {
            srv.name = "backup_hol".into();
            srv.display_name = "backup_hol".into();
            srv.username = "u2".into();
            srv.password = "p2".into();
        })
        .configure(|cfg| cfg.max_art_tries = 3)
        .build()
        .await;

    for (i, fx) in degraded_fx.iter().enumerate() {
        h.add_named_nzb(
            &format!("hol_{i}.nzb"),
            &fx.job_a_nzb,
            format!("Degraded_{i}"),
            PostProcessLevel::Delete,
        )
        .await;
    }
    let id_b = h
        .add_named_nzb(
            "healthy_b.nzb",
            &degraded_fx[0].job_b_nzb,
            "HealthyB_HoL",
            PostProcessLevel::Delete,
        )
        .await;

    let t0 = nzbrush_test_support::Stopwatch::start();

    h.run_until_idle().await;
    let elapsed = t0.elapsed();

    assert!(!h.engine.is_global_paused());
    assert_published_bin_sha(&h.job(&id_b), "beta.bin", &degraded_fx[0].job_b_sha);
    assert!(
        elapsed < Duration::from_secs(1),
        "Job B behind 3 degraded backup jobs must not stall on in-stream retries, took {:?}",
        elapsed
    );
    h.shutdown();
}

#[tokio::test]
async fn mixed_age_files_use_independent_retention_for_stat_and_body() {
    let now = Timestamp::now().as_second();
    let (xml, articles) = build_nzb_for_files(
        "season",
        &[("ep1.mkv", &[12; 128]), ("ep2.mkv", &[42; 128])],
        64,
        NzbMeta::default(),
        "alt.test",
        now - 86400,
    );
    let mut doc = parse_nzb(xml.as_bytes(), false).unwrap().document;
    doc.files[0].date = now - 100 * 86400;
    let nzb_xml = doc.to_xml();
    for pre_check in [false, true] {
        let short_state = Arc::new(MockNntpState::default());
        let long_state = Arc::new(MockNntpState::default());
        for (file, st) in doc.files.iter().zip([&long_state, &short_state]) {
            for seg in &file.segments {
                let id = &seg.message_id;
                st.articles.lock().insert(id.clone(), articles[id].clone());
            }
        }
        let h = EngineTestHarness::builder()
            .with_state(short_state.clone())
            .server_name("short")
            .connections(1)
            .primary_server_cfg(|srv| srv.retention_days = 30)
            .add_plain_server(long_state.clone(), |srv| {
                srv.name = "long".into();
                srv.display_name = "long".into();
                srv.connections = 1;
            })
            .configure(move |cfg| cfg.pre_check = pre_check)
            .build()
            .await;
        let (_, job) = h.run_nzb("season.nzb", &nzb_xml).await;
        assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
        assert_eq!(job.post_date, Some(doc.files[0].date));
        for (st, excluded) in [(&short_state, &doc.files[0]), (&long_state, &doc.files[1])] {
            let log = st.commands_log.lock();
            for seg in &excluded.segments {
                assert!(
                    !log.iter().any(|cmd| cmd.contains(&seg.message_id)),
                    "{log:?}"
                );
            }
        }
        h.shutdown();
    }
}
