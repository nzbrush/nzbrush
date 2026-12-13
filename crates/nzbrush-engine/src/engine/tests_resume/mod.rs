use super::pipeline::{parse_par2_volume_slice_count, select_recovery_volume_batch};
use super::*;
pub(super) use crate::engine::tests::{
    build_ustar_tar, build_yenc_nzb, deterministic_payload, write_executable_script, BuiltYencNzb,
    MockNntpTestServer, NzbFileSpec, NzbFixtureBuilder, TestEngine,
};
use nzbrush_core::archive::{create_7z_volumes, create_rar5_volumes};
use nzbrush_core::rar_recovery::append_rar5_recovery_record;

mod legacy_resume_and_part_crc;
mod obfuscated_containers;
mod obfuscated_par2;
mod par2_index_and_collisions;
mod rar_rr_and_duplicates;
mod restart_recovery;
mod segment_gating_and_aux;
mod sfv_fallback;
mod sfv_round19_and_crc;
mod unpack_and_passwords;

fn read_named_files(paths: &[PathBuf]) -> Vec<(String, Vec<u8>)> {
    paths
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect()
}

fn build_named_files_nzb(
    tag: &str,
    entries: &[(String, Vec<u8>)],
) -> (String, HashMap<String, Vec<u8>>) {
    let mut builder = NzbFixtureBuilder::new(tag);
    for (name, raw) in entries {
        builder = builder.file(name, raw, raw.len().max(1));
    }
    builder.build().into_xml_and_bodies()
}

fn build_fixed_seg_nzb(tag: &str, entries: &[(&str, &[u8])], seg_size: usize) -> BuiltYencNzb {
    let mut builder = NzbFixtureBuilder::new(tag);
    for &(fname, raw) in entries {
        builder = builder.file(fname, raw, seg_size);
    }
    builder.build().into_parts()
}

fn drop_all_file_mids(bodies: &mut HashMap<String, Vec<u8>>, mids: &[String]) {
    for mid in mids {
        assert!(bodies.remove(mid).is_some());
    }
}

fn revert_to_legacy_obf_state(eng: &TestEngine, nzo_id: &str, vol_count: usize) {
    eng.store.clear_postproc_checkpoint(nzo_id).unwrap();
    for idx in 0..vol_count {
        let canon = format!("release.7z.{:03}", idx + 1);
        let obf = format!("obf_{:04}.dat", idx + 1);
        eng.store.rename_job_file(nzo_id, &canon, &obf).unwrap();
    }
}

async fn spawn_7z_password_fixture(
    src_dir: &Path,
    stem: &str,
    entries: &[(&str, &[u8])],
    volume_size: usize,
    password: Option<&str>,
    encrypt_header: bool,
    meta_password: Option<&str>,
) -> (Vec<PathBuf>, String, MockNntpTestServer) {
    let vols = create_7z_volumes(
        entries,
        src_dir,
        stem,
        volume_size,
        password,
        encrypt_header,
    )
    .unwrap();

    let vol_data = read_named_files(&vols);
    let mut builder = NzbFixtureBuilder::new(stem);
    if let Some(mpw) = meta_password {
        builder = builder.password(mpw);
    }
    for (name, raw) in &vol_data {
        builder = builder.file(name, raw, raw.len().max(1));
    }
    let (nzb_xml, bodies) = builder.build().into_xml_and_bodies();
    let srv = MockNntpTestServer::spawn(bodies).await;
    (vols, nzb_xml, srv)
}

fn pp_tag(pp_level: PostProcessLevel) -> &'static str {
    match pp_level {
        PostProcessLevel::Repair => "repair",
        PostProcessLevel::Unpack => "unpack",
        PostProcessLevel::Delete => "delete",
        _ => unreachable!(),
    }
}

fn make_rar5_4vols_in(
    rar_dir: &Path,
    stem: &str,
    payload: &[u8],
    with_rr: bool,
) -> (Vec<PathBuf>, [Vec<u8>; 4]) {
    std::fs::create_dir_all(rar_dir).unwrap();
    let vol_names: Vec<String> = (1..=4).map(|i| format!("{stem}.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload)],
        rar_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    if with_rr {
        for v in &vols {
            append_rar5_recovery_record(v, 6).unwrap();
        }
    }
    let bytes = [
        std::fs::read(&vols[0]).unwrap(),
        std::fs::read(&vols[1]).unwrap(),
        std::fs::read(&vols[2]).unwrap(),
        std::fs::read(&vols[3]).unwrap(),
    ];
    (vols, bytes)
}

fn make_rar5_4vol_set_in(
    src_dir: &Path,
    stem: &str,
    payload_seed: u64,
    with_rr: bool,
) -> (Vec<u8>, Vec<PathBuf>, [Vec<u8>; 4]) {
    let payload = deterministic_payload(payload_seed, 64 * 1024);
    let (vols, bytes) = make_rar5_4vols_in(src_dir, stem, &payload, with_rr);
    (payload, vols, bytes)
}

fn make_rar5_4vol_set(seed: u64) -> (Vec<u8>, [Vec<u8>; 4]) {
    let tmp_src = tempfile::tempdir().unwrap();
    let (payload, _vols, bytes) =
        make_rar5_4vol_set_in(&tmp_src.path().join("src"), "nr", seed, false);
    (payload, bytes)
}

fn format_rar5_4vol_sfv(
    comment: Option<&str>,
    prefix: &str,
    upper: bool,
    vols: &[Vec<u8>; 4],
) -> Vec<u8> {
    let mut out = String::new();
    if let Some(c) = comment {
        out.push_str(c);
        out.push_str("\r\n");
    }
    for (idx, vol_bytes) in vols.iter().enumerate() {
        let base = if upper {
            format!("NR.PART{}.RAR", idx + 1)
        } else {
            format!("nr.part{}.rar", idx + 1)
        };
        out.push_str(&format!(
            "{prefix}{base} {:08x}\r\n",
            crc32fast::hash(vol_bytes)
        ));
    }
    out.into_bytes()
}

async fn run_job_with_bodies(
    bodies: HashMap<String, Vec<u8>>,
    serial: bool,
    direct_unpack: Option<bool>,
    nzb_filename: &str,
    nzb_xml: &str,
    job_name: &str,
    pp: PostProcessLevel,
) -> (TestEngine, String) {
    let srv = MockNntpTestServer::spawn(bodies).await;
    let mut builder = TestEngine::builder().default_pp(PostProcessLevel::Delete);
    builder = if serial {
        builder.serial_server(&srv)
    } else {
        builder.server(&srv, 2)
    };
    if let Some(du) = direct_unpack {
        builder = builder.direct_unpack(du);
    }
    let engine = builder.build();
    let nzo_id = engine
        .add_simple_and_run_idle(nzb_filename, nzb_xml, job_name, pp)
        .await;
    (engine, nzo_id)
}

async fn run_sfv_case(
    tag: &str,
    bodies: HashMap<String, Vec<u8>>,
    nzb_xml: &str,
    pp_level: PostProcessLevel,
    serial: bool,
    direct_unpack: Option<bool>,
) -> (TestEngine, String) {
    let srv = MockNntpTestServer::spawn(bodies).await;
    let mut builder = TestEngine::builder().default_pp(PostProcessLevel::Delete);
    assert!(
        builder.config_ref().sfv_check,
        "{tag}: sfv_check must default to true"
    );
    builder = if serial {
        builder.serial_server(&srv)
    } else {
        builder.server(&srv, 2)
    };
    if let Some(du) = direct_unpack {
        builder = builder.direct_unpack(du);
    }
    let engine = builder.configure(|c| c.sfv_check = true).build();
    let nzo_id = engine
        .add_simple_and_run_idle(
            &format!("{tag}.nzb"),
            nzb_xml,
            &format!("Case_{tag}"),
            pp_level,
        )
        .await;
    (engine, nzo_id)
}

enum SfvDrop {
    None,
    One(usize, usize),
    Range(usize, std::ops::Range<usize>),
    All(usize),
}

async fn run_4k_sfv_files_case(
    tag: &str,
    files: &[(&str, &[u8])],
    drop: SfvDrop,
    pp_level: PostProcessLevel,
    serial: bool,
    direct_unpack: Option<bool>,
) -> (TestEngine, String, Vec<Vec<String>>) {
    let (nzb_xml, mut bodies, file_mids) = build_fixed_seg_nzb(tag, files, 4096);
    match drop {
        SfvDrop::None => {}
        SfvDrop::One(fidx, sidx) => {
            assert!(
                bodies.remove(&file_mids[fidx][sidx]).is_some(),
                "{tag}: missing expected segment ({fidx}, {sidx})"
            );
        }
        SfvDrop::Range(fidx, range) => {
            for sidx in range {
                assert!(
                    bodies.remove(&file_mids[fidx][sidx]).is_some(),
                    "{tag}: missing expected segment ({fidx}, {sidx})"
                );
            }
        }
        SfvDrop::All(fidx) => drop_all_file_mids(&mut bodies, &file_mids[fidx]),
    }
    let (engine, nzo_id) =
        run_sfv_case(tag, bodies, &nzb_xml, pp_level, serial, direct_unpack).await;
    (engine, nzo_id, file_mids)
}

fn assert_failed_empty_complete(engine: &TestEngine, nzo_id: &str, tag: &str) -> JobRecord {
    let done = engine.assert_failed(nzo_id);
    assert!(
        !done.fail_message.is_empty(),
        "{tag}: failed job must record a fail_message"
    );
    assert!(!done.published, "{tag}: failed job must not be published");
    let complete_dir = engine.complete_dir();
    assert!(
        !complete_dir.exists() || std::fs::read_dir(complete_dir).unwrap().next().is_none(),
        "{tag}: complete_dir must remain empty on failed job"
    );
    done
}

fn assert_sfv_failed(engine: &TestEngine, nzo_id: &str, tag: &str, expect_sfv_reason: bool) {
    let done = assert_failed_empty_complete(engine, nzo_id, tag);
    if expect_sfv_reason {
        assert!(
            done.fail_message.contains("SFV"),
            "{tag}: fail_message must mention SFV, got {:?}",
            done.fail_message
        );
    }
}

fn assert_single_extracted_bin(final_dir: &Path, expected_payload: &[u8], tag: &str) {
    let bin_files: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bin_files.len(),
        1,
        "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {bin_files:?}"
    );
    assert_eq!(
        std::fs::read(&bin_files[0]).unwrap(),
        expected_payload,
        "{tag}: extracted payload must be byte-exact"
    );
}

fn assert_rar5_4vol_published_for_pp_with_stem(
    tag: &str,
    final_dir: &Path,
    stem: &str,
    pp_level: PostProcessLevel,
    vols: &[&[u8]; 4],
    payload: &[u8],
) {
    let stray_dup = format!("{stem}.part2.1.rar");
    assert!(
        !final_dir.join(&stray_dup).exists(),
        "{tag}: published dir must NOT contain stray {stray_dup}"
    );
    let entries: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let bin_files: Vec<&PathBuf> = entries
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    let mut published_rars: Vec<String> = entries
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|name| name.ends_with(".rar"))
        .collect();
    published_rars.sort();

    let canonical_rars: Vec<String> = (1..=4).map(|i| format!("{stem}.part{i}.rar")).collect();
    let assert_vols_intact = || {
        assert_eq!(
            published_rars, canonical_rars,
            "{tag}: {pp_level:?} must publish only the 4 canonical RAR volumes"
        );
        for (vol_name, expected_bytes) in canonical_rars.iter().zip(vols.iter()) {
            assert_eq!(
                std::fs::read(final_dir.join(vol_name)).unwrap(),
                *expected_bytes,
                "{tag}: published {vol_name} must match intact original byte-for-byte"
            );
        }
    };

    match pp_level {
        PostProcessLevel::Repair => {
            assert!(
                bin_files.is_empty(),
                "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
            );
            assert_vols_intact();
        }
        PostProcessLevel::Unpack => {
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
            );
            assert_eq!(
                std::fs::read(bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            assert_vols_intact();
        }
        PostProcessLevel::Delete => {
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
            );
            assert_eq!(
                std::fs::read(bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            assert!(
                published_rars.is_empty(),
                "{tag}: pp=Delete must remove all .rar files, got {published_rars:?}"
            );
        }
        _ => unreachable!(),
    }
}

fn assert_rar5_4vol_published_for_pp(
    tag: &str,
    final_dir: &Path,
    pp_level: PostProcessLevel,
    vols: &[&[u8]; 4],
    payload: &[u8],
) {
    assert_rar5_4vol_published_for_pp_with_stem(tag, final_dir, "nr", pp_level, vols, payload);
}

fn assert_colliding_same_bin_outputs(label: &str, final_dir: &Path, c1: &[u8], c2: &[u8]) {
    let mut files = nzbrush_core::sorting::collect_files_recursive(final_dir).unwrap();
    files.sort();
    let rel_names: Vec<String> = files
        .iter()
        .map(|p| {
            p.strip_prefix(final_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        files.len(),
        2,
        "{label}: expected exactly 2 published data files in {}, got {rel_names:?}",
        final_dir.display()
    );
    assert_eq!(
        rel_names,
        vec!["same.1.bin".to_string(), "same.bin".to_string()],
        "{label}: expected disambiguated same.bin + same.1.bin, got {rel_names:?}"
    );
    let b0 = std::fs::read(&files[0]).unwrap();
    let b1 = std::fs::read(&files[1]).unwrap();
    let matches_either_order = (b0.as_slice() == c1 && b1.as_slice() == c2)
        || (b0.as_slice() == c2 && b1.as_slice() == c1);
    assert!(
        matches_either_order,
        "{label}: published files {rel_names:?} must contain both c1 and c2 byte-exact (lens=({}, {}))",
        b0.len(),
        b1.len()
    );
}
