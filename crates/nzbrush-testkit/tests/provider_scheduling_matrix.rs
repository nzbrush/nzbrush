//! Executable CI regression suite for NZBrush's unified provider scheduling contract
//! (see `docs/PROVIDER_SCHEDULING.md`).
//!
//! Covers dual-job interactions between:
//! - Job A depending on a backup/fill or sole-eligible provider encountering temporary
//!   unavailability (`481` temporary auth backend unavailable or `502` simultaneous IP/connection
//!   limit) followed by controllable recovery, and
//! - Job B whose articles are all served by a healthy primary provider.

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

fn local_srv(name: &str, port: u16, conns: usize, priority: u8) -> ServerConfig {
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

fn make_deterministic_bytes(size: usize, seed: u64) -> Vec<u8> {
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

struct DualJobFixtures {
    job_a_nzb: String,
    job_a_articles: HashMap<String, Vec<u8>>,
    job_a_mids: Vec<String>,
    job_a_sha: String,
    job_b_nzb: String,
    job_b_articles: HashMap<String, Vec<u8>>,
    job_b_sha: String,
}

fn build_dual_job_fixtures(tag: &str, job_a_date: i64, job_b_date: i64) -> DualJobFixtures {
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

fn read_single_bin(dir: &Path, preferred: &str) -> Vec<u8> {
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
    assert_eq!(bins.len(), 1, "expected 1 .bin in {}, got {:?}", dir.display(), bins);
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
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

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
        let jb = engine.store.get_job(&id_b).unwrap().unwrap();
        assert_eq!(jb.status, JobStatus::Completed, "{label}: Job B must complete immediately");
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );

        // Job A MUST be deferred per-job with 3 verified segments and m2 still Pending.
        let ja = engine.store.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Queued, "{label}: Job A must stay Queued");
        assert!(engine.is_job_provider_deferred(&id_a));
        assert!(
            ja.fail_message.contains("Waiting for provider 'backup'"),
            "{label}: unexpected Job A status message: {}",
            ja.fail_message
        );
        let segs_mid = engine.store.get_file_segments(&id_a, 0).unwrap();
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

        let ja_done = engine.store.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja_done.status, JobStatus::Completed, "{label}: Job A must recover & complete");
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
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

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
        let ja = engine.store.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        let jb = engine.store.get_job(&id_b).unwrap().unwrap();
        assert_eq!(jb.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );
        let warnings = engine.store.list_warnings().unwrap();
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
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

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
        assert!(engine.is_global_paused(), "{label}: required backup must pause globally");
        assert_eq!(engine.store.get_job(&id_a).unwrap().unwrap().status, JobStatus::Queued);
        let segs = engine.store.get_file_segments(&id_a, 0).unwrap();
        assert_eq!(segs[1].state, SegmentState::Pending);

        *backup_state.auth_error_always.lock() = None;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(engine.check_timed_pause_expiry());
        engine.run_until_idle().await.unwrap();

        let ja = engine.store.get_job(&id_a).unwrap().unwrap();
        let jb = engine.store.get_job(&id_b).unwrap().unwrap();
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
        engine
            .pool
            .set_connection_limit_backoff_base(Duration::from_millis(15));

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
        let jb = engine.store.get_job(&id_b).unwrap().unwrap();
        assert_eq!(jb.status, JobStatus::Completed);
        assert_eq!(
            sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
            fx.job_b_sha
        );

        let ja = engine.store.get_job(&id_a).unwrap().unwrap();
        assert_eq!(
            ja.status,
            JobStatus::Queued,
            "{label}: sole-eligible backup outage must defer old Job A rather than failing it"
        );
        assert!(engine.is_job_provider_deferred(&id_a));
        let segs_a = engine.store.get_file_segments(&id_a, 0).unwrap();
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

        let ja_done = engine.store.get_job(&id_a).unwrap().unwrap();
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
        let ja = engine.store.get_job(&id_a).unwrap().unwrap();
        assert_eq!(ja.status, JobStatus::Failed);
        assert_eq!(ja.fail_message, "Download failed - Not on your server(s)");
        let jb = engine.store.get_job(&id_b).unwrap().unwrap();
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
        let ja = engine.store.get_job(&id_a).unwrap().unwrap();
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(10));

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
        let j = engine.store.get_job(&id_a).unwrap().unwrap();
        final_status = j.status;
        if final_status == JobStatus::Failed {
            assert!(
                j.fail_message.contains("backup_down")
                    && j.fail_message.contains("temporarily unavailable after repeated retries"),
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

    let par2_paths = create_par2_set(&[alpha_path], &src_dir, "alpha", 16 * 1024, &[(0, 2)]).unwrap();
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(15));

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
        engine.store.get_job(&id_a).unwrap().unwrap().status,
        JobStatus::Verifying
    );

    // Phase 2: Close warm idle connections so Backup must authenticate fresh, inject 502 BEFORE
    // Job A's PAR2 recovery fetch, and enqueue Job B!
    engine.pool.disconnect_idle().await;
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
    let jb = engine.store.get_job(&id_b).unwrap().unwrap();
    assert_eq!(jb.status, JobStatus::Completed);
    assert_eq!(
        sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
        beta_sha
    );

    // Job A MUST stay deferred in Verifying waiting for backup_par2.
    let ja = engine.store.get_job(&id_a).unwrap().unwrap();
    assert_eq!(ja.status, JobStatus::Verifying);
    assert!(engine.is_job_provider_deferred(&id_a));

    // Phase 3: Recover Backup and expire deferral -> Job A fetches PAR2 volume, repairs & completes!
    *backup_state.auth_error_always.lock() = None;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(engine.check_timed_pause_expiry());
    engine.run_until_idle().await.unwrap();

    let ja_done = engine.store.get_job(&id_a).unwrap().unwrap();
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
                primary_state.articles.lock().insert(mid.clone(), body.clone());
            }
            backup_state.articles.lock().insert(mid.clone(), body.clone());
        }
        job_specs.push(fx);
    }
    // Also prepare a 7th late-arriving job and a healthy Job B on Primary
    let late_fx = build_dual_job_fixtures("multi-late", now_ts - 3600, now_ts - 3600);
    let late_missing = late_fx.job_a_mids[1].clone();
    for (mid, body) in &late_fx.job_a_articles {
        if mid != &late_missing {
            primary_state.articles.lock().insert(mid.clone(), body.clone());
        }
        backup_state.articles.lock().insert(mid.clone(), body.clone());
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(20));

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
        assert!(!engine.is_global_paused(), "wave {wave}: must not pause globally");
        if wave == 1 {
            let jb = engine.store.get_job(&id_b).unwrap().unwrap();
            assert_eq!(jb.status, JobStatus::Completed);
            assert_eq!(
                sha256_hex(&read_single_bin(&jb.final_dir.unwrap(), "beta.bin")),
                late_fx.job_b_sha
            );
        }
        for id in &ids {
            let j = engine.store.get_job(id).unwrap().unwrap();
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
        let j = engine.store.get_job(id).unwrap().unwrap();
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
                primary_state.articles.lock().insert(mid.clone(), body.clone());
            }
            backup_state.articles.lock().insert(mid.clone(), body.clone());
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
    let jb = engine.store.get_job(&id_b).unwrap().unwrap();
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
    let jb = engine.store.get_job(&id_b).unwrap().unwrap();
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

    let ja_mid = engine.store.get_job(&id_a).unwrap().unwrap();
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
    assert!(expired, "wave 1 deferral must expire within 5s under default 2s backoff");

    engine.run_until_idle().await.unwrap();
    let elapsed_a = t0.elapsed();

    assert!(!engine.is_global_paused());
    let ja_done = engine.store.get_job(&id_a).unwrap().unwrap();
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
                primary_state.articles.lock().insert(mid.clone(), body.clone());
            }
            backup_state.articles.lock().insert(mid.clone(), body.clone());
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(20));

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
        assert!(!engine.is_global_paused(), "wave {wave}: must not pause globally");
        for id in &ids {
            let j = engine.store.get_job(id).unwrap().unwrap();
            assert_eq!(j.status, JobStatus::Queued, "wave {wave}: job {id} must stay Queued");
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
        let j = engine.store.get_job(id).unwrap().unwrap();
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
            backup_state.articles.lock().insert(mid.clone(), body.clone());
        }
        early_specs.push(fx);
    }
    let late_fx = build_dual_job_fixtures("m18-late", now_ts - 3600, now_ts - 3600);
    for (mid, body) in &late_fx.job_a_articles {
        backup_state.articles.lock().insert(mid.clone(), body.clone());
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(20));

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
                let j = engine.store.get_job(id).unwrap().unwrap();
                assert_eq!(j.status, JobStatus::Queued, "wave {wave}: early job {id} must stay Queued");
                assert!(engine.is_job_provider_deferred(id));
            }
        } else if wave == 9 {
            for id in &early_ids {
                let j = engine.store.get_job(id).unwrap().unwrap();
                assert_eq!(j.status, JobStatus::Failed, "wave 9: early job {id} must exhaust 8-wave budget");
                assert!(
                    j.fail_message
                        .contains("temporarily unavailable after repeated retries"),
                    "wave 9: unexpected failure message for {id}: {:?}",
                    j.fail_message
                );
            }
        }

        if let Some(ref lid) = late_id {
            let jl = engine.store.get_job(lid).unwrap().unwrap();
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
                assert_eq!(jl.status, JobStatus::Failed, "wave 13: late job must fail on wave 13");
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
            primary_state.articles.lock().insert(mid.clone(), body.clone());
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(20));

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
    assert_eq!(engine.store.get_job(&target_id).unwrap().unwrap().status, JobStatus::Queued);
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

            let epoch_before = engine.pool.provider_success_epoch("backup_flap");
            let bodies_before = backup_state.bodies_completed.load(Ordering::SeqCst);
            *backup_state.auth_error_always.lock() = None;
            engine.pool.clear_provider_backoff_for_server("backup_flap");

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
                engine.pool.provider_success_epoch("backup_flap") > epoch_before,
                "wave {wave}: peer success must advance provider_success_epoch"
            );

            engine.pool.disconnect_idle().await;
            *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
            assert!(
                !engine.is_job_provider_deferred(&target_id),
                "wave {wave}: peer success on backup_flap must wake deferred target job"
            );
        } else {
            assert!(engine.expire_provider_waits_for_auto_retry());
        }

        engine.run_until_idle().await.unwrap();
        assert!(!engine.is_global_paused(), "wave {wave}: must never pause globally");

        let jt = engine.store.get_job(&target_id).unwrap().unwrap();
        if wave < 9 {
            assert_eq!(
                jt.status,
                JobStatus::Queued,
                "wave {wave}: target job must stay Queued within its 8-wave budget"
            );
            assert!(engine.is_job_provider_deferred(&target_id));
            let segs = engine.store.get_file_segments(&target_id, 0).unwrap();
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
            primary_state.articles.lock().insert(mid.clone(), body.clone());
        }
        backup_state.articles.lock().insert(mid.clone(), body.clone());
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(20));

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

        let segs = engine.store.get_file_segments(&job_id, 0).unwrap();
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

        let j = engine.store.get_job(&job_id).unwrap().unwrap();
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

            let payload = make_deterministic_bytes(seg_count * 4 * 1024, 0x2100_0000 + seg_count as u64);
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
                    primary_state.articles.lock().insert(mid.clone(), body.clone());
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

            let mut cfg = Config::with_base_dir(tmp.path().join(format!("m21_{label}_{seg_count}")));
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
            engine
                .pool
                .set_connection_limit_backoff_base(Duration::from_millis(20));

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
            let j = engine.store.get_job(&job_id).unwrap().unwrap();
            assert_eq!(
                j.status,
                JobStatus::Completed,
                "M21 ({label}, {seg_count}): must complete in wave 1 via b2, fail_message={:?}",
                j.fail_message
            );
            let segs = engine.store.get_file_segments(&job_id, 0).unwrap();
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
async fn test_par2_fetcher_drains_healthy_primary_segments_before_job_only_481_deferral_and_repairs()
{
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
    engine
        .pool
        .set_connection_limit_backoff_base(Duration::from_millis(20));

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
    let j1 = engine.store.get_job(&job_id).unwrap().unwrap();
    assert_eq!(j1.status, JobStatus::Verifying);

    // Inject persistent 481 on backup before PAR2 on-demand recovery volume fetch.
    engine.pool.disconnect_idle().await;
    *backup_state.auth_error_always.lock() = Some(ERR_481_TEMP_AUTH.to_string());
    let primary_bodies_before_par2 = primary_state.bodies_completed.load(Ordering::SeqCst);

    // Phase 2 (wave 1): Must fetch all (vol_mids.len() - 1) healthy primary PAR2 segments without
    // aborting early, then defer in Verifying with global_paused == false.
    engine.run_until_idle().await.unwrap();
    assert!(!engine.is_global_paused());
    assert!(engine.is_job_provider_deferred(&job_id));
    let j2 = engine.store.get_job(&job_id).unwrap().unwrap();
    assert_eq!(j2.status, JobStatus::Verifying);

    let expected_primary_vol_segs = vol_mids.len() - 1;
    let primary_bodies_after_w1 = primary_state.bodies_completed.load(Ordering::SeqCst);
    assert_eq!(
        primary_bodies_after_w1 - primary_bodies_before_par2,
        expected_primary_vol_segs,
        "PAR2 fetcher must finish all healthy-primary recovery volume segments in wave 1"
    );
    let vol_segs = engine.store.get_file_segments(&job_id, vol_file_idx).unwrap();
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

    let j3 = engine.store.get_job(&job_id).unwrap().unwrap();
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
