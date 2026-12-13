use super::pipeline::{parse_par2_volume_slice_count, select_recovery_volume_batch};
use super::*;
pub(super) use crate::engine::tests::{
    build_ustar_tar, build_yenc_nzb, deterministic_payload, write_executable_script, BuiltYencNzb,
    MockNntpTestServer, NzbFileSpec, NzbFixtureBuilder, TestEngine,
};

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

async fn spawn_7z_password_fixture(
    src_dir: &Path,
    stem: &str,
    entries: &[(&str, &[u8])],
    volume_size: usize,
    password: Option<&str>,
    encrypt_header: bool,
    meta_password: Option<&str>,
) -> (Vec<PathBuf>, String, MockNntpTestServer) {
    let vols = nzbrush_core::archive::create_7z_volumes(
        entries,
        src_dir,
        stem,
        volume_size,
        password,
        encrypt_header,
    )
    .unwrap();

    let vol_data: Vec<(String, Vec<u8>)> = vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();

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
