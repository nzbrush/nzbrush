//! Executable CI regression suite for NZBrush's unified provider scheduling contract
//! (see `docs/PROVIDER_SCHEDULING.md`).
//!
//! Covers dual-job interactions between:
//! - Job A depending on a backup/fill or sole-eligible provider encountering temporary
//!   unavailability (`481` temporary auth backend unavailable or `502` simultaneous IP/connection
//!   limit) followed by controllable recovery, and
//! - Job B whose articles are all served by a healthy primary provider.

mod wave_and_failover;

use jiff::Timestamp;
use nzbrush_core::config::{Config, PostProcessLevel, ServerConfig};
use nzbrush_core::nzb::{parse_nzb, NzbMeta};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::{JobStatus, SegmentState};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::{build_nzb_for_files, sha256_hex};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const ERR_481_TEMP_AUTH: &str = "481 Authentication temporarily unavailable, try again later";
const ERR_502_IP_LIMIT: &str = "502 max number of simultaneous IP addresses reached: 2";

pub(crate) fn local_srv(name: &str, port: u16, conns: usize, priority: u8) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: "127.0.0.1".into(),
        port,
        connections: conns,
        priority,
        enabled: true,
        timeout_secs: 5,
        ..Default::default()
    }
}

pub(crate) fn make_deterministic_bytes(size: usize, seed: u64) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    let mut state = seed;
    for b in &mut buf {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }
    buf
}

pub(crate) struct DualJobFixtures {
    job_a_nzb: String,
    job_a_articles: HashMap<String, Vec<u8>>,
    job_a_mids: Vec<String>,
    job_a_sha: String,
    job_b_nzb: String,
    job_b_articles: HashMap<String, Vec<u8>>,
    job_b_sha: String,
}

pub(crate) fn build_dual_job_fixtures(
    tag: &str,
    job_a_date: i64,
    job_b_date: i64,
) -> DualJobFixtures {
    let alpha = make_deterministic_bytes(64 * 1024, 0xA11A_0001);
    let beta = make_deterministic_bytes(32 * 1024, 0xB22B_0002);
    let job_a_sha = sha256_hex(&alpha);
    let job_b_sha = sha256_hex(&beta);

    let files_a: Vec<(&str, &[u8])> = vec![("alpha.bin", alpha.as_slice())];
    let (job_a_nzb, job_a_articles) = build_nzb_for_files(
        &format!("{tag}-a"),
        &files_a,
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        job_a_date,
    );
    let parsed_a = parse_nzb(job_a_nzb.as_bytes(), false).unwrap();
    let job_a_mids: Vec<String> = parsed_a.document.files[0]
        .segments
        .iter()
        .map(|s| s.message_id.clone())
        .collect();
    assert_eq!(job_a_mids.len(), 4);

    let files_b: Vec<(&str, &[u8])> = vec![("beta.bin", beta.as_slice())];
    let (job_b_nzb, job_b_articles) = build_nzb_for_files(
        &format!("{tag}-b"),
        &files_b,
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

pub(crate) fn read_single_bin(dir: &Path, preferred: &str) -> Vec<u8> {
    let direct = dir.join(preferred);
    if direct.exists() {
        return std::fs::read(direct).unwrap();
    }
    let bins: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bins.len(),
        1,
        "expected 1 .bin in {}, got {:?}",
        dir.display(),
        bins
    );
    std::fs::read(&bins[0]).unwrap()
}

/// Non-optional, non-required backup encountering temporary `481` or `502`:
/// - Does NOT pause the global queue (`is_global_paused() == false`).
/// - Job B completes immediately on healthy Primary with exact SHA-256.
/// - Job A is deferred per-job with already-verified segments preserved and missing-on-primary
///   segment kept `Pending`.
/// - Once Backup recovers and the deferral expires, Job A re-fetches ONLY the missing segment
///   from Backup and completes with exact SHA-256.
#[tokio::test]
async fn test_default_backup_481_and_502_defer_job_a_complete_job_b_and_recover_job_a() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    for (label, backup_err) in [
        ("default_backup_481", ERR_481_TEMP_AUTH),
        ("default_backup_502", ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_a_articles.clone());
        primary_state.insert_articles(fx.job_b_articles.clone());
        primary_state.articles.lock().remove(&missing_mid);
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        *backup_state.auth_error_always.lock() = Some(backup_err.to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        cfg.max_art_tries = 2;
        let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_b = local_srv("backup", backup.addr.port(), 2, 1);
        srv_b.username = "u2".into();
        srv_b.password = "p2".into();
        cfg.servers = vec![srv_p, srv_b];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let id_a = engine
            .add_nzb_bytes(
                "job_a.nzb",
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("JobA_{label}")),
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
                    name: Some(format!("JobB_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);

        engine.run_until_idle().await.unwrap();

        // Global queue MUST NOT be paused; Job B MUST finish immediately on healthy Primary.
        assert!(
            !engine.is_global_paused(),
            "{label}: backup temporary outage must not pause global queue"
        );
        let jb = engine.get_job(&id_b).unwrap().unwrap();
        assert_eq!(
            jb.status,
            JobStatus::Completed,
            "{label}: Job B must complete immediately"
        );
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );

        // Job A MUST be deferred per-job with 3 verified segments and m2 still Pending.
        let ja = engine.get_job(&id_a).unwrap().unwrap();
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

        // Recover Backup and expire deferral -> Job A re-fetches m2 from Backup and completes!
        *backup_state.auth_error_always.lock() = None;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(engine.check_timed_pause_expiry());
        engine.run_until_idle().await.unwrap();

        let ja_done = engine.get_job(&id_a).unwrap().unwrap();
        assert_eq!(
            ja_done.status,
            JobStatus::Completed,
            "{label}: Job A must recover & complete"
        );
        assert!(ja_done.fail_message.is_empty());
        assert_eq!(
            sha256_hex(&read_single_bin(&ja_done.final_dir.unwrap(), "alpha.bin")),
            fx.job_a_sha
        );

        // Verified segments m0/m2/m3 were NOT re-requested; only missing_mid was fetched!
        let primary_reqs_after = primary_state.requested_ids.lock().clone();
        assert_eq!(
            primary_reqs_after.len() - primary_reqs_before,
            1,
            "{label}: only the single Pending segment should be re-tried on recovery"
        );
        assert_eq!(primary_reqs_after.last().unwrap(), &missing_mid);
        let backup_reqs = backup_state.requested_ids.lock().clone();
        assert_eq!(backup_reqs, vec![missing_mid]);

        primary.shutdown();
        backup.shutdown();
    }
}

/// Optional backup encountering `481` or `502` after primary `430`:
/// skipped with warning, global queue never paused, Job B completes, Job A fails normally.
#[tokio::test]
async fn test_optional_backup_481_and_502_skip_without_pausing_while_job_b_completes() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    for (label, backup_err) in [
        ("optional_backup_481", ERR_481_TEMP_AUTH),
        ("optional_backup_502", ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_a_articles.clone());
        primary_state.insert_articles(fx.job_b_articles.clone());
        primary_state.articles.lock().remove(&missing_mid);
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        *backup_state.auth_error_always.lock() = Some(backup_err.to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_b = local_srv("backup_opt", backup.addr.port(), 2, 1);
        srv_b.optional = true;
        srv_b.username = "u2".into();
        srv_b.password = "p2".into();
        cfg.servers = vec![srv_p, srv_b];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let id_a = engine
            .add_nzb_bytes(
                "job_a.nzb",
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("JobA_{label}")),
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
                    name: Some(format!("JobB_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);

        engine.run_until_idle().await.unwrap();

        assert!(!engine.is_global_paused());
        assert_eq!(engine.deferred_job_count(), 0);
        let ja = engine.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        let jb = engine.get_job(&id_b).unwrap().unwrap();
        assert_eq!(jb.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );
        let warnings = engine.list_warnings().unwrap();
        assert!(warnings.iter().any(|w| w.text.contains("backup_opt")));

        primary.shutdown();
        backup.shutdown();
    }
}

/// Required backup encountering `481` or `502`: pauses global queue recoverably and completes
/// both Job A and Job B once Backup recovers.
#[tokio::test]
async fn test_required_backup_481_and_502_pause_globally_and_recover_job_a() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    for (label, backup_err) in [
        ("required_backup_481", ERR_481_TEMP_AUTH),
        ("required_backup_502", ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_a_articles.clone());
        primary_state.insert_articles(fx.job_b_articles.clone());
        primary_state.articles.lock().remove(&missing_mid);
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        *backup_state.auth_error_always.lock() = Some(backup_err.to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        cfg.max_art_tries = 2;
        let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
        let mut srv_b = local_srv("backup_req", backup.addr.port(), 1, 1);
        srv_b.required = true;
        srv_b.username = "u2".into();
        srv_b.password = "p2".into();
        cfg.servers = vec![srv_p, srv_b];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let id_a = engine
            .add_nzb_bytes(
                "job_a.nzb",
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("JobA_{label}")),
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
                    name: Some(format!("JobB_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);

        engine.download_next_job().await.unwrap();
        assert!(
            engine.is_global_paused(),
            "{label}: required backup must pause globally"
        );
        assert_eq!(
            engine.get_job(&id_a).unwrap().unwrap().status,
            JobStatus::Queued
        );
        let segs = engine.get_file_segments(&id_a, 0).unwrap();
        assert_eq!(segs[1].state, SegmentState::Pending);

        *backup_state.auth_error_always.lock() = None;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(engine.check_timed_pause_expiry());
        engine.run_until_idle().await.unwrap();

        let ja = engine.get_job(&id_a).unwrap().unwrap();
        let jb = engine.get_job(&id_b).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Completed);
        assert_eq!(jb.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&ja.final_dir.unwrap(), "alpha.bin")),
            fx.job_a_sha
        );
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );

        primary.shutdown();
        backup.shutdown();
    }
}

/// Primary enabled in config with `retention_days = 30` is ineligible for 120-day-old Job A,
/// making Backup (tested with both `optional = false` + `481` and `optional = true` + `502`)
/// the sole eligible provider for Job A while Primary stays healthy for fresh Job B:
/// - `global_paused` stays `false` and fresh Job B completes immediately on Primary.
/// - Old Job A defers per-job (never marked Missing) and completes with exact SHA-256 on recovery.
#[tokio::test]
async fn test_retention_excluded_primary_makes_backup_sole_eligible_without_blocking_fresh_job_b() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let old_ts = now_ts - 120 * 86_400;

    for (label, backup_optional, backup_err) in [
        ("ret_sole_backup_default_481", false, ERR_481_TEMP_AUTH),
        ("ret_sole_backup_optional_502", true, ERR_502_IP_LIMIT),
    ] {
        let fx = build_dual_job_fixtures(label, old_ts, now_ts - 3600);

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_b_articles.clone());
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        *backup_state.auth_error_always.lock() = Some(backup_err.to_string());
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join(label));
        cfg.max_art_tries = 2;
        let mut srv_p = local_srv("primary_ret30", primary.addr.port(), 2, 0);
        srv_p.retention_days = 30;
        let mut srv_b = local_srv("backup_full_ret", backup.addr.port(), 2, 1);
        srv_b.optional = backup_optional;
        srv_b.username = "u2".into();
        srv_b.password = "p2".into();
        cfg.servers = vec![srv_p, srv_b];

        let engine = NzbEngine::new(cfg).unwrap();
        engine.set_connection_limit_backoff_base(Duration::from_millis(15));

        let id_a = engine
            .add_nzb_bytes(
                "old_job_a.nzb",
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("OldJobA_{label}")),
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
                "fresh_job_b.nzb",
                fx.job_b_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("FreshJobB_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);

        engine.run_until_idle().await.unwrap();

        assert!(
            !engine.is_global_paused(),
            "{label}: fresh Job B must not be globally paused by old Job A's backup outage"
        );
        let jb = engine.get_job(&id_b).unwrap().unwrap();
        assert_eq!(jb.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );

        let ja = engine.get_job(&id_a).unwrap().unwrap();
        assert_eq!(
            ja.status,
            JobStatus::Queued,
            "{label}: sole-eligible backup outage must defer old Job A rather than failing it"
        );
        assert!(engine.is_job_provider_deferred(&id_a));
        let segs_a = engine.get_file_segments(&id_a, 0).unwrap();
        assert!(segs_a.iter().all(|s| s.state == SegmentState::Pending));

        // Primary must NEVER have been queried for old Job A's articles.
        let p_reqs = primary_state.requested_ids.lock().clone();
        assert!(
            fx.job_a_mids.iter().all(|m| !p_reqs.contains(m)),
            "{label}: retention-excluded primary should not be queried for 120d-old articles"
        );

        // Recover Backup and expire deferral -> old Job A completes with exact SHA-256!
        *backup_state.auth_error_always.lock() = None;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(engine.check_timed_pause_expiry());
        engine.run_until_idle().await.unwrap();

        let ja_done = engine.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja_done.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&ja_done.final_dir.unwrap(), "alpha.bin")),
            fx.job_a_sha
        );

        primary.shutdown();
        backup.shutdown();
    }
}

/// Genuine `430` across all eligible providers (and optional primary `502` + backup `430`):
/// confirms missing immediately with bounded 1 request per eligible provider and no pause.
#[tokio::test]
async fn test_all_430_and_optional_primary_502_backup_430_confirm_missing_immediately() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    // Case 1: Both Primary and Backup return definite 430 on m2
    {
        let fx = build_dual_job_fixtures("all_430", now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_a_articles.clone());
        primary_state.insert_articles(fx.job_b_articles.clone());
        primary_state.articles.lock().remove(&missing_mid);
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        backup_state.articles.lock().remove(&missing_mid);
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("all_430"));
        cfg.servers = vec![
            local_srv("primary", primary.addr.port(), 2, 0),
            local_srv("backup", backup.addr.port(), 2, 1),
        ];
        let engine = NzbEngine::new(cfg).unwrap();

        let id_a = engine
            .add_nzb_bytes(
                "a.nzb",
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some("JobA_All430".into()),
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
                "b.nzb",
                fx.job_b_nzb.as_bytes(),
                AddJobOptions {
                    name: Some("JobB_All430".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);

        engine.run_until_idle().await.unwrap();

        assert!(!engine.is_global_paused());
        assert_eq!(engine.deferred_job_count(), 0);
        let ja = engine.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        let jb = engine.get_job(&id_b).unwrap().unwrap();
        assert_eq!(jb.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );

        let p_hits = primary_state
            .requested_ids
            .lock()
            .iter()
            .filter(|m| **m == missing_mid)
            .count();
        let b_hits = backup_state
            .requested_ids
            .lock()
            .iter()
            .filter(|m| **m == missing_mid)
            .count();
        assert_eq!(p_hits, 1, "430 must not retry on primary");
        assert_eq!(b_hits, 1, "430 must not retry on backup");

        primary.shutdown();
        backup.shutdown();
    }

    // Case 2: Optional primary hits 502, fails over to backup which returns 430 -> confirmed missing
    {
        let fx = build_dual_job_fixtures("opt_prim_502", now_ts - 3600, now_ts - 3600);
        let missing_mid = fx.job_a_mids[1].clone();

        let primary_state = Arc::new(MockNntpState::default());
        primary_state.insert_articles(fx.job_a_articles.clone());
        *primary_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());
        let primary = MockNntpServer::start_plain(primary_state.clone()).await;

        let backup_state = Arc::new(MockNntpState::default());
        backup_state.insert_articles(fx.job_a_articles.clone());
        backup_state.articles.lock().remove(&missing_mid);
        let backup = MockNntpServer::start_plain(backup_state.clone()).await;

        let mut cfg = Config::with_base_dir(tmp.path().join("opt_prim_502"));
        let mut srv_p = local_srv("primary_opt", primary.addr.port(), 2, 0);
        srv_p.optional = true;
        srv_p.username = "u1".into();
        srv_p.password = "p1".into();
        let srv_b = local_srv("backup", backup.addr.port(), 2, 1);
        cfg.servers = vec![srv_p, srv_b];

        let engine = NzbEngine::new(cfg).unwrap();
        let id_a = engine
            .add_nzb_bytes(
                "a.nzb",
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some("JobA_OptPrim502".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids
            .remove(0);

        engine.run_until_idle().await.unwrap();
        assert!(!engine.is_global_paused());
        let ja = engine.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");

        primary.shutdown();
        backup.shutdown();
    }
}

/// Persistent outage on a non-optional backup exhausts bounded per-job retries and fails Job A
/// with an honest provider-unavailable message (not `"Not on your server(s)"`) while never
/// pausing the global queue.
#[tokio::test]
async fn test_job_only_provider_wait_exhaustion_fails_honestly_without_global_pause() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let fx = build_dual_job_fixtures("exhaust_job_wait", now_ts - 3600, now_ts - 3600);
    let missing_mid = fx.job_a_mids[1].clone();

    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(fx.job_a_articles.clone());
    primary_state.articles.lock().remove(&missing_mid);
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("exhaust_job_wait"));
    cfg.max_art_tries = 1;
    let srv_p = local_srv("primary", primary.addr.port(), 1, 0);
    let mut srv_b = local_srv("backup_down", backup.addr.port(), 1, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(10));

    let id_a = engine
        .add_nzb_bytes(
            "a.nzb",
            fx.job_a_nzb.as_bytes(),
            AddJobOptions {
                name: Some("JobA_PersistDown".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    // Run through bounded escalation waves via the real auto-retry expiry path (without sleeping
    // through full exponential durations in CI).
    let mut final_status = JobStatus::Queued;
    for _round in 0..12 {
        engine.run_until_idle().await.unwrap();
        assert!(
            !engine.is_global_paused(),
            "JobOnly backup outage must never pause global queue on any retry round"
        );
        let j = engine.get_job(&id_a).unwrap().unwrap();
        final_status = j.status;
        if final_status == JobStatus::Failed {
            assert!(
                j.fail_message.contains("backup_down")
                    && j.fail_message
                        .contains("temporarily unavailable after repeated retries"),
                "expected honest provider-unavailable failure reason, got {:?}",
                j.fail_message
            );
            assert!(
                !j.fail_message.contains("Not on your server(s)"),
                "must not misreport temporary provider exhaustion as Not on your server(s)"
            );
            break;
        }
        assert!(engine.is_job_provider_deferred(&id_a));
        assert!(engine.expire_provider_waits_for_auto_retry());
    }
    assert_eq!(
        final_status,
        JobStatus::Failed,
        "persistent backup outage must terminate within bounded rounds"
    );

    primary.shutdown();
    backup.shutdown();
}

/// On-demand PAR2 recovery volume fetch obeys the exact same `JobOnly` scheduling contract as
/// normal downloads: when Job A needs a `.vol` recovery volume only available on Backup and
/// Backup hits `502`, Job A defers in `Verifying`, Job B downloads and post-processes to
/// `Completed` immediately on healthy Primary, and once Backup recovers Job A fetches the PAR2
/// volume, repairs in-place, and publishes intact payload with exact SHA-256.
#[tokio::test]
async fn test_par2_on_demand_recovery_volume_uses_job_only_wait_without_blocking_job_b() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let alpha = make_deterministic_bytes(64 * 1024, 0xC33C_0003);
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
    let parsed_a = parse_nzb(nzb_a.as_bytes(), false).unwrap();
    let data_missing_mid = parsed_a
        .document
        .files
        .iter()
        .find(|f| f.filename == "alpha.bin")
        .unwrap()
        .segments[1]
        .message_id
        .clone();
    let vol_mids: Vec<String> = parsed_a
        .document
        .files
        .iter()
        .find(|f| f.filename == "alpha.vol00-02.par2")
        .unwrap()
        .segments
        .iter()
        .map(|s| s.message_id.clone())
        .collect();

    let beta = make_deterministic_bytes(32 * 1024, 0xD44D_0004);
    let beta_sha = sha256_hex(&beta);
    let files_b: Vec<(&str, &[u8])> = vec![("beta.bin", &beta)];
    let (nzb_b, articles_b) = build_nzb_for_files(
        "par2-job-wait-b",
        &files_b,
        16 * 1024,
        NzbMeta::default(),
        "alt.binaries.test",
        now_ts - 3600,
    );

    // Primary misses 1 data segment (so PAR2 repair is needed!) AND misses the PAR2 recovery volume.
    let primary_state = Arc::new(MockNntpState::default());
    primary_state.insert_articles(articles_a.clone());
    primary_state.insert_articles(articles_b.clone());
    primary_state.articles.lock().remove(&data_missing_mid);
    for m in &vol_mids {
        primary_state.articles.lock().remove(m);
    }
    let primary = MockNntpServer::start_plain(primary_state.clone()).await;

    // Backup also lacks the damaged data segment (so repair is genuinely needed),
    // HAS the PAR2 recovery volume, and returns 502 while Job A tries to fetch the recovery volume!
    let backup_state = Arc::new(MockNntpState::default());
    for m in &vol_mids {
        backup_state
            .articles
            .lock()
            .insert(m.clone(), articles_a[m].clone());
    }
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("par2_job_only_wait"));
    cfg.max_art_tries = 2;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_par2", backup.addr.port(), 2, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(15));

    // Phase 1: Download Job A's data (primary+backup both return 430 on data_missing_mid -> moves to Verifying)
    let id_a = engine
        .add_nzb_bytes(
            "job_a_par2.nzb",
            nzb_a.as_bytes(),
            AddJobOptions {
                name: Some("JobA_Par2Wait".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);
    engine.download_next_job().await.unwrap();
    assert_eq!(
        engine.get_job(&id_a).unwrap().unwrap().status,
        JobStatus::Verifying
    );

    // Phase 2: Close warm idle connections so Backup must authenticate fresh, inject 502 BEFORE
    // Job A's PAR2 recovery fetch, and enqueue Job B!
    engine.disconnect_idle_connections().await;
    *backup_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());
    let id_b = engine
        .add_nzb_bytes(
            "job_b.nzb",
            nzb_b.as_bytes(),
            AddJobOptions {
                name: Some("JobB_Healthy".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    engine.run_until_idle().await.unwrap();

    // Global queue MUST NOT pause; Job B MUST complete BOTH download AND post-processing!
    assert!(!engine.is_global_paused());
    let jb = engine.get_job(&id_b).unwrap().unwrap();
    assert_eq!(jb.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
        beta_sha
    );

    // Job A MUST stay deferred in Verifying waiting for backup_par2.
    let ja = engine.get_job(&id_a).unwrap().unwrap();
    assert_eq!(ja.status, JobStatus::Verifying);
    assert!(engine.is_job_provider_deferred(&id_a));

    // Phase 3: Recover Backup and expire deferral -> Job A fetches PAR2 volume, repairs & completes!
    *backup_state.auth_error_always.lock() = None;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let ja_done = engine.get_job(&id_a).unwrap().unwrap();
    assert_eq!(ja_done.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&read_single_bin(&ja_done.final_dir.unwrap(), "alpha.bin")),
        alpha_sha
    );

    primary.shutdown();
    backup.shutdown();
}

/// Multiple queued jobs sharing one degraded backup provider must NOT dilute each other's
/// bounded retry budget, must share one synchronized probe per backoff wave, and must ALL
/// wake immediately (without waiting for stale timers) once any job observes recovery.
#[tokio::test]
async fn test_multiple_jobs_sharing_degraded_backup_preserve_budget_and_wake_together() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());

    let mut job_specs = Vec::new();
    for i in 0..6usize {
        let fx = build_dual_job_fixtures(&format!("multi-{i}"), now_ts - 3600, now_ts - 3600);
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
    // Also prepare a 7th late-arriving job and a healthy Job B on Primary
    let late_fx = build_dual_job_fixtures("multi-late", now_ts - 3600, now_ts - 3600);
    let late_missing = late_fx.job_a_mids[1].clone();
    for (mid, body) in &late_fx.job_a_articles {
        if mid != &late_missing {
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
    primary_state.insert_articles(late_fx.job_b_articles.clone());

    let primary = MockNntpServer::start_plain(primary_state.clone()).await;
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("multi_shared_backup"));
    cfg.max_art_tries = 2;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_shared", backup.addr.port(), 2, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    let engine = NzbEngine::new(cfg).unwrap();
    engine.set_connection_limit_backoff_base(Duration::from_millis(20));

    let mut ids = Vec::new();
    for (i, fx) in job_specs.iter().enumerate() {
        let id = engine
            .add_nzb_bytes(
                &format!("job_{i}.nzb"),
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("SharedJob_{i}")),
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
    let id_b = engine
        .add_nzb_bytes(
            "healthy_b.nzb",
            late_fx.job_b_nzb.as_bytes(),
            AddJobOptions {
                name: Some("HealthyJobB".into()),
                pp: Some(PostProcessLevel::Delete),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .nzo_ids
        .remove(0);

    // Advance through 6 full waves while Backup stays degraded:
    // - Healthy Job B finishes immediately on wave 1.
    // - ALL 6 shared jobs stay Queued (ZERO premature failures!).
    // - Backup receives bounded probes (~1-2 connections per wave, never 6x per wave).
    for wave in 1..=6usize {
        engine.run_until_idle().await.unwrap();
        assert!(
            !engine.is_global_paused(),
            "wave {wave}: must not pause globally"
        );
        if wave == 1 {
            let jb = engine.get_job(&id_b).unwrap().unwrap();
            assert_eq!(jb.status, JobStatus::Completed);
            assert_eq!(
                sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
                late_fx.job_b_sha
            );
        }
        for id in &ids {
            let j = engine.get_job(id).unwrap().unwrap();
            assert_eq!(
                j.status,
                JobStatus::Queued,
                "wave {wave}: job {id} must not fail prematurely while within per-job retry budget"
            );
            assert!(engine.is_job_provider_deferred(id));
        }
        if wave == 5 {
            // Enqueue a 7th job mid-outage; it must align to the active wave without failing.
            let late_id = engine
                .add_nzb_bytes(
                    "late.nzb",
                    late_fx.job_a_nzb.as_bytes(),
                    AddJobOptions {
                        name: Some("SharedJob_Late".into()),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids
                .remove(0);
            ids.push(late_id);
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

    // Clear the outage on Backup and wake ONLY ONE job (via resume_job on ids[0]) —
    // once ids[0] succeeds on Backup, ALL other 6 deferred jobs MUST wake automatically without
    // expiring their timers, and finish in a single `run_until_idle()`!
    *backup_state.auth_error_always.lock() = None;
    engine.resume_job(&ids[0]).unwrap();
    engine.run_until_idle().await.unwrap();

    for (idx, id) in ids.iter().enumerate() {
        let j = engine.get_job(id).unwrap().unwrap();
        assert_eq!(
            j.status,
            JobStatus::Completed,
            "job {idx} ({id}) must wake immediately on provider recovery and complete"
        );
        let expected_sha = if idx < job_specs.len() {
            &job_specs[idx].job_a_sha
        } else {
            &late_fx.job_a_sha
        };
        assert_eq!(
            sha256_hex(&read_single_bin(&j.final_dir.unwrap(), "alpha.bin")),
            *expected_sha
        );
    }

    primary.shutdown();
    backup.shutdown();
}

/// Under production-default backoff (`2s` base, no fast test override), multiple degraded backup
/// jobs ahead of a healthy primary Job B must yield immediately without in-stream 2s+4s stalls,
/// allowing Job B to complete well within a sub-second head-of-line bound.
#[tokio::test]
async fn test_healthy_job_b_completes_promptly_behind_degraded_backup_jobs_with_default_backoff() {
    let tmp = TempDir::new().unwrap();
    let now_ts = Timestamp::now().as_second();

    let primary_state = Arc::new(MockNntpState::default());
    let backup_state = Arc::new(MockNntpState::default());
    *backup_state.auth_error_always.lock() = Some(ERR_502_IP_LIMIT.to_string());

    let mut degraded_fx = Vec::new();
    for i in 0..3usize {
        let fx = build_dual_job_fixtures(&format!("hol-{i}"), now_ts - 3600, now_ts - 3600);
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
        degraded_fx.push(fx);
    }
    primary_state.insert_articles(degraded_fx[0].job_b_articles.clone());

    let primary = MockNntpServer::start_plain(primary_state.clone()).await;
    let backup = MockNntpServer::start_plain(backup_state.clone()).await;

    let mut cfg = Config::with_base_dir(tmp.path().join("hol_default_backoff"));
    cfg.max_art_tries = 3;
    let srv_p = local_srv("primary", primary.addr.port(), 2, 0);
    let mut srv_b = local_srv("backup_hol", backup.addr.port(), 2, 1);
    srv_b.username = "u2".into();
    srv_b.password = "p2".into();
    cfg.servers = vec![srv_p, srv_b];

    // Intentionally keep production default backoff (2s base, 15s pause base)!
    let engine = NzbEngine::new(cfg).unwrap();

    for (i, fx) in degraded_fx.iter().enumerate() {
        engine
            .add_nzb_bytes(
                &format!("hol_{i}.nzb"),
                fx.job_a_nzb.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Degraded_{i}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    let id_b = engine
        .add_nzb_bytes(
            "healthy_b.nzb",
            degraded_fx[0].job_b_nzb.as_bytes(),
            AddJobOptions {
                name: Some("HealthyB_HoL".into()),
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
    let elapsed = t0.elapsed();

    assert!(!engine.is_global_paused());
    let jb = engine.get_job(&id_b).unwrap().unwrap();
    assert_eq!(jb.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
        degraded_fx[0].job_b_sha
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "Job B behind 3 degraded backup jobs must not stall on in-stream retries, took {:?}",
        elapsed
    );

    primary.shutdown();
    backup.shutdown();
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
    for pre_check in [false, true] {
        let dir = TempDir::new().unwrap();
        let short = MockNntpServer::start_plain(Arc::new(MockNntpState::default())).await;
        let long = MockNntpServer::start_plain(Arc::new(MockNntpState::default())).await;
        for (file, server) in doc.files.iter().zip([&long, &short]) {
            for seg in &file.segments {
                let id = &seg.message_id;
                server
                    .state
                    .articles
                    .lock()
                    .insert(id.clone(), articles[id].clone());
            }
        }
        let mut cfg = Config::with_base_dir(dir.path());
        cfg.pre_check = pre_check;
        let mut primary = local_srv("short", short.addr.port(), 1, 0);
        primary.retention_days = 30;
        cfg.servers = vec![primary, local_srv("long", long.addr.port(), 1, 1)];
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes(
                "season.nzb",
                doc.to_xml().as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();
        let job = engine.get_job(&add.nzo_ids[0]).unwrap().unwrap();
        assert_eq!(job.status, JobStatus::Completed, "{}", job.fail_message);
        assert_eq!(job.post_date, Some(doc.files[0].date));
        for (server, excluded) in [(&short, &doc.files[0]), (&long, &doc.files[1])] {
            let log = server.state.commands_log.lock();
            for seg in &excluded.segments {
                assert!(
                    !log.iter().any(|cmd| cmd.contains(&seg.message_id)),
                    "{log:?}"
                );
            }
        }
        short.shutdown();
        long.shutdown();
    }
}
