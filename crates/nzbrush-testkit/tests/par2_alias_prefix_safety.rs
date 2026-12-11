use nzbrush_core::config::{Config, PostProcessLevel, ServerConfig};
use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::state::JobStatus;
use nzbrush_core::yenc::encode_yenc;
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_testkit::fixtures::sha256_hex;
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::tempdir;

const A_LEN: usize = 1_568_768; // 23 * 65,536 + 61,440 (24 PAR2 slices)
const B_LEN: usize = 2_632_768; // Larger uncovered VHDX sharing identical non-zero first 64 KiB
const C_LEN: usize = 932_768; // Smaller uncovered VHDX sharing identical non-zero first 64 KiB
const PAR2_SLICE_SIZE: u64 = 65_536;
const SEG_SIZE: usize = 393_216; // 6 * 65,536 => 1 missing segment of `a.vhdx` damages <= 6 slices (<= 8 recovery blocks)
const SHARED_HEADER_LEN: usize = 65_536;

fn make_server_cfg(name: &str, addr: std::net::SocketAddr, prio: u8, conns: usize) -> ServerConfig {
    ServerConfig {
        name: name.into(),
        display_name: name.into(),
        host: addr.ip().to_string(),
        port: addr.port(),
        connections: conns,
        priority: prio,
        timeout_secs: 10,
        ..ServerConfig::default()
    }
}

/// Build a realistic non-zero 64 KiB MS-VHDX header region (`"vhdxfile"` magic + deterministic
/// non-zero creator/header/region table bytes across the first 64 KiB) shared verbatim by
/// `a.vhdx`, `b.vhdx`, and `c.vhdx`.
fn build_shared_vhdx_header_64k() -> Vec<u8> {
    let mut hdr = vec![0u8; SHARED_HEADER_LEN];
    hdr[0..8].copy_from_slice(b"vhdxfile");
    // UTF-16LE creator tag at offset 8
    let creator = "nzbrush-vhdx-test-creator";
    for (i, ch) in creator.encode_utf16().enumerate() {
        let off = 8 + i * 2;
        hdr[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    // Non-zero structured header/region metadata throughout the first 64 KiB (including both the
    // first 16 KiB covered by PAR2 `hash_16k` and the full 64 KiB first slice).
    let mut s = 0x5648_4458_2026_1211u64;
    let (chunks, _) = hdr[64..].as_chunks_mut::<8>();
    for chunk in chunks {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *chunk = s.to_le_bytes();
    }
    hdr
}

fn build_vhdx_payload(shared_header: &[u8], total_len: usize, tail_seed: u64) -> Vec<u8> {
    assert!(total_len > shared_header.len());
    let mut out = vec![0u8; total_len];
    out[..shared_header.len()].copy_from_slice(shared_header);
    let mut s = tail_seed ^ 0x9E37_79B9_7F4A_7C15;
    let (chunks, rem) = out[shared_header.len()..].as_chunks_mut::<8>();
    for chunk in chunks {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *chunk = s.to_le_bytes();
    }
    if !rem.is_empty() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        rem.copy_from_slice(&s.to_le_bytes()[..rem.len()]);
    }
    out
}

struct VhdxFixture {
    a_bytes: Vec<u8>,
    b_bytes: Vec<u8>,
    c_bytes: Vec<u8>,
    a_sha256: String,
    b_sha256: String,
    c_sha256: String,
    par2_index_bytes: Vec<u8>,
    par2_vol_bytes: Vec<u8>,
}

fn build_vhdx_fixture() -> VhdxFixture {
    let shared_hdr = build_shared_vhdx_header_64k();
    let a_bytes = build_vhdx_payload(&shared_hdr, A_LEN, 0xAAAA_0001);
    let b_bytes = build_vhdx_payload(&shared_hdr, B_LEN, 0xBBBB_0002);
    let c_bytes = build_vhdx_payload(&shared_hdr, C_LEN, 0xCCCC_0003);
    assert_eq!(&a_bytes[..SHARED_HEADER_LEN], &b_bytes[..SHARED_HEADER_LEN]);
    assert_eq!(&a_bytes[..SHARED_HEADER_LEN], &c_bytes[..SHARED_HEADER_LEN]);

    let tmp = tempdir().unwrap();
    let a_path = tmp.path().join("a.vhdx");
    std::fs::write(&a_path, &a_bytes).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&a_path),
        tmp.path(),
        "a",
        PAR2_SLICE_SIZE,
        &[(0, 8)],
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 2, "expected index + vol0+8 par2 files");
    let idx_path = par2_paths
        .iter()
        .find(|p| p.file_name().and_then(|s| s.to_str()) == Some("a.par2"))
        .expect("a.par2");
    let vol_path = par2_paths
        .iter()
        .find(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.contains(".vol"))
        })
        .expect("a.vol00+08.par2");

    VhdxFixture {
        a_sha256: sha256_hex(&a_bytes),
        b_sha256: sha256_hex(&b_bytes),
        c_sha256: sha256_hex(&c_bytes),
        a_bytes,
        b_bytes,
        c_bytes,
        par2_index_bytes: std::fs::read(idx_path).unwrap(),
        par2_vol_bytes: std::fs::read(vol_path).unwrap(),
    }
}

fn push_multipart_file(
    files: &mut Vec<NzbFile>,
    articles: &mut HashMap<String, Vec<u8>>,
    nzb_filename: &str,
    yenc_name: &str,
    mid_prefix: &str,
    payload: &[u8],
    omit_seg_1based: Option<u32>,
) {
    let total_len = payload.len() as u64;
    let total_parts = payload.len().div_ceil(SEG_SIZE) as u32;
    let whole_crc = crc32fast::hash(payload);
    let mut segs = Vec::with_capacity(total_parts as usize);

    for part_idx in 0..total_parts {
        let part_num = part_idx + 1;
        let start = (part_idx as usize) * SEG_SIZE;
        let end = (start + SEG_SIZE).min(payload.len());
        let chunk = &payload[start..end];
        let fcrc = (part_num == total_parts).then_some(whole_crc);
        let yenc = encode_yenc(
            chunk,
            yenc_name,
            128,
            Some((
                part_num,
                total_parts,
                (start + 1) as u64,
                end as u64,
                total_len,
                fcrc,
            )),
        );
        let mid = format!("{mid_prefix}-seg-{part_num}@vhdx2.invalid");
        segs.push(NzbSegment {
            number: part_num,
            bytes: yenc.len() as u64,
            message_id: mid.clone(),
        });
        if omit_seg_1based != Some(part_num) {
            articles.insert(mid, yenc);
        }
    }

    files.push(NzbFile {
        poster: "poster@vhdx2.invalid".into(),
        date: 1_700_000_000,
        subject: format!(r#""{nzb_filename}" yEnc (1/{total_parts})"#),
        filename: nzb_filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: segs,
    });
}

fn push_single_file(
    files: &mut Vec<NzbFile>,
    articles: &mut HashMap<String, Vec<u8>>,
    nzb_filename: &str,
    yenc_name: &str,
    mid: &str,
    payload: &[u8],
) {
    let yenc = encode_yenc(payload, yenc_name, 128, None);
    let wire_len = yenc.len() as u64;
    articles.insert(mid.to_string(), yenc);
    files.push(NzbFile {
        poster: "poster@vhdx2.invalid".into(),
        date: 1_700_000_000,
        subject: format!(r#""{nzb_filename}" yEnc (1/1)"#),
        filename: nzb_filename.into(),
        groups: vec!["alt.binaries.test".into()],
        segments: vec![NzbSegment {
            number: 1,
            bytes: wire_len,
            message_id: mid.into(),
        }],
    });
}

fn find_published_file(dir: &Path, name: &str) -> Option<PathBuf> {
    if !dir.exists() {
        return None;
    }
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|s| s.to_str()) == Some(name) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_published_file(&p, name) {
                return Some(found);
            }
        }
    }
    None
}

async fn run_case(
    label: &str,
    conns: usize,
    files: Vec<NzbFile>,
    articles: HashMap<String, Vec<u8>>,
) -> (
    tempfile::TempDir,
    nzbrush_core::state::JobRecord,
    Vec<String>,
) {
    let dir = tempdir().unwrap();
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(articles);
    let srv = MockNntpServer::start_plain(state.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.direct_write = true;
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.articles_per_request = if conns == 1 { 1 } else { 4 };
    cfg.servers
        .push(make_server_cfg("primary", srv.addr, 0, conns));

    let nzb_xml = NzbDocument {
        meta: NzbMeta {
            title: Some(format!("{label}_c{conns}")),
            ..Default::default()
        },
        files,
        content_hash: String::new(),
    }
    .to_xml();

    let engine = NzbEngine::new(cfg).unwrap();
    let added = engine
        .add_nzb_bytes(
            &format!("{label}_c{conns}.nzb"),
            nzb_xml.as_bytes(),
            AddJobOptions::default(),
        )
        .await
        .unwrap();
    let nzo_id = added.nzo_ids[0].clone();
    engine.run_until_idle().await.unwrap();

    let job = engine.get_job(&nzo_id).unwrap().unwrap();
    let requested = state.requested_ids.lock().clone();
    srv.shutdown();
    (dir, job, requested)
}

fn collect_all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            } else if p.is_dir() {
                out.extend(collect_all_files(&p));
            }
        }
    }
    out
}

fn assert_published_exact(
    complete_dir: &Path,
    name: &str,
    expected_len: usize,
    expected_sha: &str,
    ctx: &str,
    stage_log: &[nzbrush_core::state::StageLogEntry],
) {
    let path = find_published_file(complete_dir, name).unwrap_or_else(|| {
        let present = collect_all_files(complete_dir);
        panic!(
            "{ctx}: expected published file '{name}' in {} (found={present:?}, stages={stage_log:?})",
            complete_dir.display()
        )
    });
    let actual = std::fs::read(&path).unwrap();
    assert_eq!(
        actual.len(),
        expected_len,
        "{ctx}: '{name}' byte length mismatch (got {}, expected {expected_len})",
        actual.len()
    );
    assert_eq!(
        sha256_hex(&actual),
        expected_sha,
        "{ctx}: '{name}' SHA-256 mismatch"
    );
}

#[tokio::test]
async fn vhdx2_j1_through_j6_serial_and_parallel_preserve_shared_prefix_siblings() {
    let fx = build_vhdx_fixture();

    for conns in [1usize, 4usize] {
        // j1: `obf b`, `obf a`, `obf pa`, `obf pav` (data before PAR2)
        {
            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_b_9f2a.bin",
                "obf_b_9f2a.bin",
                "j1-b",
                &fx.b_bytes,
                None,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_a_1c4d.bin",
                "obf_a_1c4d.bin",
                "j1-a",
                &fx.a_bytes,
                None,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pa_7e01.bin",
                "obf_pa_7e01.bin",
                "j1-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pav_8b32.bin",
                "obf_pav_8b32.bin",
                "j1-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );

            let (dir, job, _) = run_case("vhdx2_j1", conns, files, arts).await;
            let ctx = format!("j1(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "obf_b_9f2a.bin",
                B_LEN,
                &fx.b_sha256,
                &ctx,
                &job.stage_log,
            );
        }

        // j2: `obf pa`, `obf pav`, `obf b` (2.6 MiB), `obf a` (1.56 MiB)
        {
            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pa_7e02.bin",
                "obf_pa_7e02.bin",
                "j2-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pav_8b33.bin",
                "obf_pav_8b33.bin",
                "j2-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_b_9f2b.bin",
                "obf_b_9f2b.bin",
                "j2-b",
                &fx.b_bytes,
                None,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_a_1c4e.bin",
                "obf_a_1c4e.bin",
                "j2-a",
                &fx.a_bytes,
                None,
            );

            let (dir, job, _) = run_case("vhdx2_j2", conns, files, arts).await;
            let ctx = format!("j2(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "obf_b_9f2b.bin",
                B_LEN,
                &fx.b_sha256,
                &ctx,
                &job.stage_log,
            );
        }

        // j3: `obf pa`, `obf pav`, `obf c` (932 KiB), `obf a` (1.56 MiB)
        {
            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pa_7e03.bin",
                "obf_pa_7e03.bin",
                "j3-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pav_8b34.bin",
                "obf_pav_8b34.bin",
                "j3-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_c_3d11.bin",
                "obf_c_3d11.bin",
                "j3-c",
                &fx.c_bytes,
                None,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_a_1c4f.bin",
                "obf_a_1c4f.bin",
                "j3-a",
                &fx.a_bytes,
                None,
            );

            let (dir, job, _) = run_case("vhdx2_j3", conns, files, arts).await;
            let ctx = format!("j3(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "obf_c_3d11.bin",
                C_LEN,
                &fx.c_sha256,
                &ctx,
                &job.stage_log,
            );
        }

        // j4: `a.par2`, `a.vol0+8.par2`, `obf b` (2.6 MiB), `a.vhdx` (1.56 MiB)
        {
            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_single_file(
                &mut files,
                &mut arts,
                "a.par2",
                "a.par2",
                "j4-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "a.vol0+8.par2",
                "a.vol0+8.par2",
                "j4-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_b_9f2c.bin",
                "obf_b_9f2c.bin",
                "j4-b",
                &fx.b_bytes,
                None,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "a.vhdx",
                "a.vhdx",
                "j4-a",
                &fx.a_bytes,
                None,
            );

            let (dir, job, requested) = run_case("vhdx2_j4", conns, files, arts).await;
            let ctx = format!("j4(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            assert!(
                !requested.iter().any(|id| id.contains("j4-pav@")),
                "{ctx}: intact canonical a.vhdx should not trigger recovery PAR2 fetch"
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "obf_b_9f2c.bin",
                B_LEN,
                &fx.b_sha256,
                &ctx,
                &job.stage_log,
            );
        }

        // j5: `obf pa`, `obf pav`, `obf b`, `obf a` (missing 1 segment -> repaired!)
        {
            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pa_7e05.bin",
                "obf_pa_7e05.bin",
                "j5-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pav_8b35.bin",
                "obf_pav_8b35.bin",
                "j5-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_b_9f2d.bin",
                "obf_b_9f2d.bin",
                "j5-b",
                &fx.b_bytes,
                None,
            );
            // Omit segment 2 (6 slices = 393,216 B, repaired by 8 recovery blocks in `obf_pav`)
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_a_1c50.bin",
                "obf_a_1c50.bin",
                "j5-a",
                &fx.a_bytes,
                Some(2),
            );

            let (dir, job, _) = run_case("vhdx2_j5", conns, files, arts).await;
            let ctx = format!("j5(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            let repair_stage = job
                .stage_log
                .iter()
                .find(|s| s.name == "Repair")
                .expect("expected Repair stage entry");
            assert!(
                repair_stage
                    .actions
                    .iter()
                    .any(|a| a.contains("Repaired") || a.contains("Reconstructed")),
                "{ctx}: expected PAR2 repair action for missing segment, got {:?}",
                repair_stage.actions
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "obf_b_9f2d.bin",
                B_LEN,
                &fx.b_sha256,
                &ctx,
                &job.stage_log,
            );
        }

        // j6: `obf pa`, `obf pav`, `obf a` (normal obfuscated single file -> still binds & verifies)
        {
            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pa_7e06.bin",
                "obf_pa_7e06.bin",
                "j6-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "obf_pav_8b36.bin",
                "obf_pav_8b36.bin",
                "j6-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_a_1c51.bin",
                "obf_a_1c51.bin",
                "j6-a",
                &fx.a_bytes,
                None,
            );

            let (dir, job, _) = run_case("vhdx2_j6", conns, files, arts).await;
            let ctx = format!("j6(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            let repair_stage = job
                .stage_log
                .iter()
                .find(|s| s.name == "Repair")
                .expect("expected Repair stage entry");
            assert!(
                repair_stage
                    .actions
                    .iter()
                    .any(|a| a.contains("24/24 slices valid")),
                "{ctx}: expected 24/24 slices valid, got {:?}",
                repair_stage.actions
            );
            assert!(
                !repair_stage.actions.iter().any(|a| a.contains("Repaired ")),
                "{ctx}: expected RS repair to be skipped, got {:?}",
                repair_stage.actions
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
        }

        // j4_same_size: `a.par2`, `a.vol0+8.par2`, `obf_same_len.bin` (EXACT same length as
        // `a.vhdx` and identical first 64 KiB, different tail), `a.vhdx`.
        // Size hints match, so Layer 1 (`register_job_filenames` canonical reservation) MUST
        // prevent `obf_same_len.bin` from stealing `a.vhdx`'s PAR2 `file_id`!
        {
            let shared_hdr = build_shared_vhdx_header_64k();
            let same_len_b = build_vhdx_payload(&shared_hdr, A_LEN, 0xDDDD_0004);
            let same_len_b_sha = sha256_hex(&same_len_b);
            assert_ne!(same_len_b_sha, fx.a_sha256);

            let mut files = Vec::new();
            let mut arts = HashMap::new();
            push_single_file(
                &mut files,
                &mut arts,
                "a.par2",
                "a.par2",
                "j4s-pa@vhdx2.invalid",
                &fx.par2_index_bytes,
            );
            push_single_file(
                &mut files,
                &mut arts,
                "a.vol0+8.par2",
                "a.vol0+8.par2",
                "j4s-pav@vhdx2.invalid",
                &fx.par2_vol_bytes,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "obf_same_len.bin",
                "obf_same_len.bin",
                "j4s-b",
                &same_len_b,
                None,
            );
            push_multipart_file(
                &mut files,
                &mut arts,
                "a.vhdx",
                "a.vhdx",
                "j4s-a",
                &fx.a_bytes,
                None,
            );

            let (dir, job, requested) = run_case("vhdx2_j4_same_size", conns, files, arts).await;
            let ctx = format!("j4_same_size(conns={conns})");
            assert_eq!(
                job.status,
                JobStatus::Completed,
                "{ctx} failed: {}",
                job.fail_message
            );
            assert!(
                job.warnings.is_empty(),
                "{ctx} unexpected warnings: {:?}",
                job.warnings
            );
            assert!(
                !requested.iter().any(|id| id.contains("j4s-pav@")),
                "{ctx}: canonical a.vhdx must verify without fetching recovery PAR2"
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "a.vhdx",
                A_LEN,
                &fx.a_sha256,
                &ctx,
                &job.stage_log,
            );
            assert_published_exact(
                &dir.path().join("complete"),
                "obf_same_len.bin",
                A_LEN,
                &same_len_b_sha,
                &ctx,
                &job.stage_log,
            );
        }
    }
}

#[tokio::test]
async fn resume_with_completed_and_partial_shared_prefix_sibling_preserves_both_files() {
    // Exercises both resume binding paths:
    // - `resolve_par2_spec_from_probe` (already-completed on-disk `obf_b` when `a.par2` is on disk)
    // - `resolve_par2_spec_for_assembler` (partially verified `obf_c` seg 1 on disk when `a.par2` is on disk)
    let fx = build_vhdx_fixture();

    let mut files = Vec::new();
    let mut arts = HashMap::new();
    push_single_file(
        &mut files,
        &mut arts,
        "obf_pa_res.bin",
        "obf_pa_res.bin",
        "res-pa@vhdx2.invalid",
        &fx.par2_index_bytes,
    );
    push_multipart_file(
        &mut files,
        &mut arts,
        "obf_b_res.bin",
        "obf_b_res.bin",
        "res-b",
        &fx.b_bytes,
        None,
    );
    push_multipart_file(
        &mut files,
        &mut arts,
        "obf_c_res.bin",
        "obf_c_res.bin",
        "res-c",
        &fx.c_bytes,
        None,
    );
    push_multipart_file(
        &mut files,
        &mut arts,
        "obf_a_res.bin",
        "obf_a_res.bin",
        "res-a",
        &fx.a_bytes,
        None,
    );

    let dir = tempdir().unwrap();
    let state = Arc::new(MockNntpState::default());
    state.insert_articles(arts);
    let srv = MockNntpServer::start_plain(state.clone()).await;

    let mut cfg = Config::with_base_dir(dir.path());
    cfg.direct_write = true;
    cfg.default_pp = PostProcessLevel::Repair;
    cfg.servers.push(make_server_cfg("primary", srv.addr, 0, 2));

    let nzb_xml = NzbDocument {
        meta: NzbMeta {
            title: Some("vhdx2_resume".into()),
            ..Default::default()
        },
        files,
        content_hash: String::new(),
    }
    .to_xml();

    let nzo_id = {
        let engine = NzbEngine::new(cfg.clone()).unwrap();
        engine.pause_global(None).await;
        let added = engine
            .add_nzb_bytes(
                "vhdx2_resume.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        let id = added.nzo_ids[0].clone();

        let mut job = engine.get_job(&id).unwrap().unwrap();
        std::fs::create_dir_all(&job.work_dir).unwrap();
        // Seed completed `obf_pa_res.bin` (PAR2 index), completed `obf_b_res.bin` (2.63 MiB),
        // and partial segment 1 of `obf_c_res.bin` (393,216 B of 932,768 B) on disk!
        std::fs::write(job.work_dir.join("obf_pa_res.bin"), &fx.par2_index_bytes).unwrap();
        std::fs::write(job.work_dir.join("obf_b_res.bin"), &fx.b_bytes).unwrap();
        std::fs::write(job.work_dir.join("obf_c_res.bin"), &fx.c_bytes[..SEG_SIZE]).unwrap();

        let job_files = engine.get_job_files(&id).unwrap();
        let f_pa = job_files
            .iter()
            .find(|f| f.filename == "obf_pa_res.bin")
            .unwrap();
        let f_b = job_files
            .iter()
            .find(|f| f.filename == "obf_b_res.bin")
            .unwrap();
        let f_c = job_files
            .iter()
            .find(|f| f.filename == "obf_c_res.bin")
            .unwrap();

        engine
            .update_job_file_meta(
                &id,
                f_pa.file_index,
                Some(fx.par2_index_bytes.len() as u64),
                Some(crc32fast::hash(&fx.par2_index_bytes)),
                true,
            )
            .unwrap();
        engine
            .update_job_file_meta(
                &id,
                f_b.file_index,
                Some(B_LEN as u64),
                Some(crc32fast::hash(&fx.b_bytes)),
                true,
            )
            .unwrap();
        engine
            .mark_segments_verified_batch(
                &id,
                f_c.file_index,
                &[(
                    1,
                    0,
                    SEG_SIZE as u64,
                    crc32fast::hash(&fx.c_bytes[..SEG_SIZE]),
                )],
                SEG_SIZE as u64,
            )
            .unwrap();
        engine
            .update_job_file_meta(&id, f_c.file_index, Some(C_LEN as u64), None, false)
            .unwrap();

        job = engine.get_job(&id).unwrap().unwrap();
        job.paused = true;
        job.status = JobStatus::Paused;
        engine.update_job_record(&job).unwrap();
        id
    };

    let engine2 = NzbEngine::new(cfg).unwrap();
    engine2.resume_job(&nzo_id).unwrap();
    engine2.run_until_idle().await.unwrap();

    let job = engine2.get_job(&nzo_id).unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Completed,
        "resume failed: {}",
        job.fail_message
    );
    assert!(
        job.warnings.is_empty(),
        "resume unexpected warnings: {:?}",
        job.warnings
    );

    // Completed `obf_b_res.bin` and verified seg 1 of `obf_c_res.bin` MUST NOT have been re-fetched!
    let requested = state.requested_ids.lock().clone();
    assert!(
        !requested.iter().any(|id| id.contains("res-b-seg-")),
        "completed obf_b_res.bin must not be invalidated/re-fetched by PAR2 probe: {requested:?}"
    );
    assert!(
        !requested.iter().any(|id| id.contains("res-c-seg-1@")),
        "verified seg 1 of obf_c_res.bin must not be invalidated by PAR2 resume bind: {requested:?}"
    );

    let complete = dir.path().join("complete");
    assert_published_exact(
        &complete,
        "a.vhdx",
        A_LEN,
        &fx.a_sha256,
        "resume",
        &job.stage_log,
    );
    assert_published_exact(
        &complete,
        "obf_b_res.bin",
        B_LEN,
        &fx.b_sha256,
        "resume",
        &job.stage_log,
    );
    assert_published_exact(
        &complete,
        "obf_c_res.bin",
        C_LEN,
        &fx.c_sha256,
        "resume",
        &job.stage_log,
    );
    srv.shutdown();
}

#[tokio::test]
async fn obfuscated_early_par2_still_binds_when_seg1_has_plausible_bogus_size_and_seg2_conflicts() {
    // Regression guard for `last_bind_attempt_key` invalidation:
    // Early PAR2 arrives BEFORE obfuscated `data_blob.bin`.
    // - Seg 1 reports a bogus `=ybegin size` (2,000,000) that initially looks wire-plausible vs
    //   NZB `declared_bytes` (~1.6 MiB), so alias binding refuses on Seg 1.
    // - Seg 2 reports a conflicting bogus `=ybegin size` (777,777), flipping
    //   `has_tentative_size_conflict()` from `false -> true`.
    // - The gen-cache key MUST notice the conflict flip and re-attempt binding on Seg 2 even
    //   though no new PAR2 set arrived, completing with exact `a.vhdx` and zero repair!
    let fx = build_vhdx_fixture();
    let mut files = Vec::new();
    let mut arts = HashMap::new();

    push_single_file(
        &mut files,
        &mut arts,
        "a.par2",
        "a.par2",
        "flip-pa@vhdx2.invalid",
        &fx.par2_index_bytes,
    );

    let total_parts = A_LEN.div_ceil(SEG_SIZE) as u32;
    let bogus_sizes: [u64; 4] = [1_500_000, 777_777, 999_999, 555_555];
    let mut segs = Vec::with_capacity(total_parts as usize);
    for part_idx in 0..total_parts {
        let part_num = part_idx + 1;
        let start = (part_idx as usize) * SEG_SIZE;
        let end = (start + SEG_SIZE).min(A_LEN);
        let yenc = encode_yenc(
            &fx.a_bytes[start..end],
            &format!("bogus_{part_num}.tmp"),
            128,
            Some((
                part_num,
                10 + part_num,
                (start + 1) as u64,
                end as u64,
                bogus_sizes[part_idx as usize],
                None,
            )),
        );
        let mid = format!("flip-a-seg-{part_num}@vhdx2.invalid");
        segs.push(NzbSegment {
            number: part_num,
            bytes: yenc.len() as u64,
            message_id: mid.clone(),
        });
        arts.insert(mid, yenc);
    }
    files.push(NzbFile {
        poster: "poster@vhdx2.invalid".into(),
        date: 1_700_000_000,
        subject: r#""data_blob.bin" yEnc (1/4)"#.into(),
        filename: "data_blob.bin".into(),
        groups: vec!["alt.binaries.test".into()],
        segments: segs,
    });

    let (dir, job, _) = run_case("conflict_flip", 1, files, arts).await;
    assert_eq!(
        job.status,
        JobStatus::Completed,
        "conflict-flip obfuscated alias failed: {}",
        job.fail_message
    );
    assert!(
        job.warnings.is_empty(),
        "unexpected warnings: {:?}",
        job.warnings
    );
    let repair_stage = job
        .stage_log
        .iter()
        .find(|s| s.name == "Repair")
        .expect("expected Repair stage entry");
    assert!(
        repair_stage
            .actions
            .iter()
            .any(|a| a.contains("24/24 slices valid")),
        "conflict_flip: expected 24/24 slices valid, got {:?}",
        repair_stage.actions
    );
    assert!(
        repair_stage
            .actions
            .iter()
            .any(|a| a.contains("Reconstructed/realigned [\"a.vhdx\"] (0 recovery slices needed")),
        "conflict_flip: expected zero-copy rename to a.vhdx, got {:?}",
        repair_stage.actions
    );
    // Single short-stemmed output (`a.vhdx`) may be deobfuscated to `<job_title>.vhdx`.
    let complete_dir = dir.path().join("complete");
    let pub_vhdx = find_published_file(&complete_dir, "a.vhdx")
        .or_else(|| find_published_file(&complete_dir, "conflict_flip_c1.vhdx"))
        .unwrap_or_else(|| {
            panic!(
                "conflict_flip: expected published vhdx in {} (found={:?})",
                complete_dir.display(),
                collect_all_files(&complete_dir)
            )
        });
    let actual = std::fs::read(&pub_vhdx).unwrap();
    assert_eq!(actual.len(), A_LEN);
    assert_eq!(sha256_hex(&actual), fx.a_sha256);
}
