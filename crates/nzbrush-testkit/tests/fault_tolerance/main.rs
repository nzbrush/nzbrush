#[path = "../common/mod.rs"]
mod common;
mod publish_and_rar5;

use common::{EngineTestHarness, PostProcEnv};
use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::config::PostProcessLevel;
use nzbrush_core::nzb::parse_nzb;
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar_recovery::{
    append_rar4_recovery_record, append_rar5_recovery_record, create_rar4_rev_volumes,
    create_rar5_rev_volumes,
};
use nzbrush_engine::postproc::PostProcResult;
use nzbrush_testkit::fixtures::{
    build_nzb_from_paths, build_nzb_simple, stored_zip_entries, zip_entries,
};
use std::path::{Path, PathBuf};
use tempfile::tempdir;

fn synth_bytes(len: usize, mul: u32, add: u32, mod_by: Option<u32>) -> Vec<u8> {
    (0..len as u32)
        .map(|i| {
            let v = i.wrapping_mul(mul).wrapping_add(add);
            match mod_by {
                Some(m) => (v % m) as u8,
                None => (v & 0xFF) as u8,
            }
        })
        .collect()
}

fn attach_pp_env_script(
    env: &mut PostProcEnv,
    base: &Path,
    dir_name: &str,
    script_name: &str,
    out_name: &str,
    echo_vars: &str,
) -> PathBuf {
    let script_dir = base.join(dir_name);
    std::fs::create_dir_all(&script_dir).unwrap();
    let marker_out = base.join(out_name);
    let script_path = script_dir.join(script_name);
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\necho \"{echo_vars}\" > \"{}\"\nexit 0\n",
            marker_out.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    env.cfg.script_dir = Some(script_dir);
    env.job.script = script_name.into();
    marker_out
}

#[tokio::test]
async fn test_par2_obfuscated_rename_and_byte_shifted_repair_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) Obfuscated renamed archive with 0 recovery slices -> zero-copy rename + unpack
    {
        let mut env = PostProcEnv::new(&tmp.path().join("case_a"), "obf_rename", false);
        let payload = b"OBFUSCATED_RENAME_ARCHIVE_PAYLOAD_CONTENT_1234567890".repeat(400);
        let zip_bytes = zip_entries(&[("extracted_movie.bin", payload.as_slice())]);

        let canonical_zip = env.work_dir().join("release.zip");
        std::fs::write(&canonical_zip, &zip_bytes).unwrap();
        create_par2_set(
            std::slice::from_ref(&canonical_zip),
            env.work_dir(),
            "release",
            2048,
            &[],
        )
        .unwrap();

        let obf_path = env.work_dir().join("a9f4c12e7701.dat");
        std::fs::rename(&canonical_zip, &obf_path).unwrap();
        assert!(!canonical_zip.exists());

        env.bytes_tried = zip_bytes.len() as u64;
        let (final_dir, _, _, par2_repair) = env
            .run_expect_completed(&[("extracted_movie.bin", payload.as_slice())])
            .await;
        assert_eq!(par2_repair.len(), 1);
        assert_eq!(par2_repair[0].repaired_slices, 0);
        assert_eq!(par2_repair[0].disk_read_bytes, 0);
        assert!(par2_repair[0]
            .repaired_files
            .contains(&"release.zip".to_string()));
        assert!(!final_dir.join("a9f4c12e7701.dat").exists());
        assert!(!final_dir.join("release.par2").exists());
    }

    // (b) Byte-inserted shifted file repaired via rolling CRC32 sliding window + RS
    {
        let mut env = PostProcEnv::new(&tmp.path().join("case_b"), "shifted_file", false);
        let orig = synth_bytes(16_384, 37, 19, Some(251));
        let target = env.work_dir().join("shifted_movie.bin");
        std::fs::write(&target, &orig).unwrap();

        create_par2_set(
            std::slice::from_ref(&target),
            env.work_dir(),
            "shifted",
            2048,
            &[(0, 2)],
        )
        .unwrap();

        let mut shifted = Vec::with_capacity(orig.len() + 37);
        shifted.extend_from_slice(&orig[..120]);
        shifted.extend_from_slice(&[0xEE; 37]);
        shifted.extend_from_slice(&orig[120..]);
        std::fs::write(&target, &shifted).unwrap();

        env.bytes_tried = shifted.len() as u64;
        let (_, _, _, par2_repair) = env
            .run_expect_completed(&[("shifted_movie.bin", orig.as_slice())])
            .await;
        assert_eq!(par2_repair.len(), 1);
        assert_eq!(par2_repair[0].repaired_slices, 1);
    }

    // (c) Real `par2create` CLI interop (when installed on host)
    if let Ok(status) = std::process::Command::new("par2create").arg("-V").output() {
        if status.status.success() {
            let mut env = PostProcEnv::new(&tmp.path().join("case_c"), "par2cli_interop", false);
            let data1 = synth_bytes(32_768, 17, 5, None);
            let data2 = synth_bytes(24_576, 53, 11, None);
            let p1 = env.work_dir().join("clip_a.bin");
            let p2 = env.work_dir().join("clip_b.bin");
            std::fs::write(&p1, &data1).unwrap();
            std::fs::write(&p2, &data2).unwrap();

            let out = std::process::Command::new("par2create")
                .current_dir(env.work_dir())
                .args(["-s4096", "-c4", "interop.par2", "clip_a.bin", "clip_b.bin"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "par2create failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            std::fs::rename(&p1, env.work_dir().join("obf_998877.tmp")).unwrap();
            let mut shifted_b = Vec::with_capacity(data2.len() - 23);
            shifted_b.extend_from_slice(&data2[..100]);
            shifted_b.extend_from_slice(&data2[123..]);
            std::fs::write(&p2, &shifted_b).unwrap();

            env.bytes_tried = (data1.len() + data2.len()) as u64;
            let (final_dir, _, _, _) = env
                .run_expect_completed(&[
                    ("clip_a.bin", data1.as_slice()),
                    ("clip_b.bin", data2.as_slice()),
                ])
                .await;
            assert!(!final_dir.join("obf_998877.tmp").exists());
        }
    }
}

#[tokio::test]
async fn test_rar_recovery_record_and_rev_volume_repair_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) RAR4 embedded Protect+ recovery record repairs corrupted sector 0 header + data sector
    {
        let mut env = PostProcEnv::new(&tmp.path().join("rar4_rr"), "rar4_rr", false);
        let payload = synth_bytes(18_000, 19, 7, None);
        let vols = create_rar4_volumes_real(
            &[("movie.bin", payload.as_slice())],
            env.work_dir(),
            &["movie.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        append_rar4_recovery_record(&vols[0], 4).unwrap();

        let mut raw = std::fs::read(&vols[0]).unwrap();
        raw[0] ^= 0xFF;
        raw[3] ^= 0x55;
        raw[100] ^= 0xAA;
        std::fs::write(&vols[0], &raw).unwrap();

        env.bytes_tried = raw.len() as u64;
        env.run_expect_completed(&[("movie.bin", payload.as_slice())])
            .await;
    }

    // (b) RAR5 embedded GF(2^8) RR repairs corrupted payload sectors
    {
        let mut env = PostProcEnv::new(&tmp.path().join("rar5_rr"), "rar5_rr", false);
        let payload = synth_bytes(32_000, 31, 13, None);
        let vols = create_rar5_volumes(
            &[("episode.mkv", payload.as_slice())],
            env.work_dir(),
            &["episode.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        append_rar5_recovery_record(&vols[0], 3).unwrap();

        let mut raw = std::fs::read(&vols[0]).unwrap();
        raw[4096 + 10] ^= 0xFF;
        raw[8192 + 55] ^= 0x77;
        std::fs::write(&vols[0], &raw).unwrap();

        env.bytes_tried = raw.len() as u64;
        env.run_expect_completed(&[("episode.mkv", payload.as_slice())])
            .await;
    }

    // (c) Multi-volume RAR5 missing part01.rar reconstructed from .rev (GF(2^16)), .rev cleaned up
    {
        let mut env = PostProcEnv::new(&tmp.path().join("rar5_rev"), "rar5_rev", false);
        let payload = synth_bytes(45_000, 43, 23, None);
        let vols = create_rar5_volumes(
            &[("show.bin", payload.as_slice())],
            env.work_dir(),
            &[
                "show.part01.rar".to_string(),
                "show.part02.rar".to_string(),
                "show.part03.rar".to_string(),
            ],
            false,
            None,
        )
        .unwrap();
        let revs = create_rar5_rev_volumes(&vols, 1).unwrap();
        let rev_head = std::fs::read(&revs[0]).unwrap();
        assert_eq!(&rev_head[..8], b"Rar!\x1aRev");

        std::fs::remove_file(&vols[0]).unwrap();
        env.bytes_tried = payload.len() as u64;
        let (_, final_files, _, _) = env
            .run_expect_completed(&[("show.bin", payload.as_slice())])
            .await;
        for f in &final_files {
            let s = f.to_string_lossy().to_ascii_lowercase();
            assert!(!s.ends_with(".rev") && !s.ends_with(".rar"));
        }
    }

    // (d) Multi-volume RAR4 missing part02.rar reconstructed from RecVol3 .rev
    {
        let mut env = PostProcEnv::new(&tmp.path().join("rar4_rev"), "rar4_rev", false);
        let payload = synth_bytes(36_000, 29, 11, None);
        let vols = create_rar4_volumes_real(
            &[("album.bin", payload.as_slice())],
            env.work_dir(),
            &[
                "album.part01.rar".to_string(),
                "album.part02.rar".to_string(),
                "album.part03.rar".to_string(),
            ],
            false,
            None,
        )
        .unwrap();
        let revs = create_rar4_rev_volumes(&vols, 1).unwrap();
        let rev_raw = std::fs::read(&revs[0]).unwrap();
        let n = rev_raw.len();
        assert_eq!(&rev_raw[n - 7..n - 4], &[2, 0, 0]);
        assert_eq!(
            u32::from_le_bytes(rev_raw[n - 4..].try_into().unwrap()),
            crc32fast::hash(&rev_raw[..n - 4])
        );

        std::fs::remove_file(&vols[1]).unwrap();
        env.bytes_tried = payload.len() as u64;
        env.run_expect_completed(&[("album.bin", payload.as_slice())])
            .await;
    }

    // (e) RAR4 final volume HEAD_ENDARC flags & payload corruption repaired via `.rev`
    {
        let mut env = PostProcEnv::new(&tmp.path().join("rar4_rev_last"), "rar4_rev_last", false);
        let payload = synth_bytes(36_000, 41, 5, None);
        let vols = create_rar4_volumes_real(
            &[("final_vol.bin", payload.as_slice())],
            env.work_dir(),
            &[
                "final_vol.part01.rar".to_string(),
                "final_vol.part02.rar".to_string(),
                "final_vol.part03.rar".to_string(),
            ],
            false,
            None,
        )
        .unwrap();
        assert_eq!(create_rar4_rev_volumes(&vols, 1).unwrap().len(), 1);

        let v1_bytes = std::fs::read(&vols[0]).unwrap();
        let v3_bytes = std::fs::read(&vols[2]).unwrap();
        assert_eq!(
            u16::from_le_bytes([v1_bytes[v1_bytes.len() - 17], v1_bytes[v1_bytes.len() - 16]]),
            0x000F
        );
        assert_eq!(
            u16::from_le_bytes([v3_bytes[v3_bytes.len() - 17], v3_bytes[v3_bytes.len() - 16]]),
            0x000E
        );
        assert_eq!(
            u16::from_le_bytes([v1_bytes[v1_bytes.len() - 9], v1_bytes[v1_bytes.len() - 8]]),
            0
        );
        assert_eq!(
            u16::from_le_bytes([v3_bytes[v3_bytes.len() - 9], v3_bytes[v3_bytes.len() - 8]]),
            2
        );

        let mut dmg_last = v3_bytes;
        let mid = dmg_last.len() / 2;
        dmg_last[mid] ^= 0xFF;
        dmg_last[mid + 1] ^= 0xAA;
        std::fs::write(&vols[2], &dmg_last).unwrap();

        env.bytes_tried = payload.len() as u64;
        env.run_expect_completed(&[("final_vol.bin", payload.as_slice())])
            .await;
    }
}

#[tokio::test]
async fn test_nested_archive_inner_par2_repair_and_recursive_unpack_end_to_end() {
    let tmp = tempdir().unwrap();

    let pack_outer_zip = |first_name: &str, first_bytes: Vec<u8>, par2s: &[PathBuf]| -> Vec<u8> {
        let mut items: Vec<(String, Vec<u8>)> = vec![(first_name.into(), first_bytes)];
        for p in par2s {
            items.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            ));
        }
        let refs: Vec<(&str, &[u8])> = items
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        zip_entries(&refs)
    };

    // (a) Outer ZIP contains damaged inner RAR4 + inner PAR2 -> repairs & recursively unpacks
    {
        let mut env = PostProcEnv::new(&tmp.path().join("nested_ok"), "nested_ok", false);
        let inner_stage_dir = tmp.path().join("inner_build");
        std::fs::create_dir_all(&inner_stage_dir).unwrap();

        let secret_payload = b"NESTED_PAR2_REPAIRED_INNER_ARCHIVE_SECRET_CONTENT!".repeat(300);
        let inner_rars = create_rar4_volumes_real(
            &[("final_secret.txt", secret_payload.as_slice())],
            &inner_stage_dir,
            &["inner_pkg.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let inner_par2s = create_par2_set(
            std::slice::from_ref(&inner_rars[0]),
            &inner_stage_dir,
            "inner_pkg",
            2048,
            &[(0, 2)],
        )
        .unwrap();

        let mut damaged_rar = std::fs::read(&inner_rars[0]).unwrap();
        damaged_rar[2500] ^= 0xFF;
        damaged_rar[2501] ^= 0xAA;

        let outer_zip_bytes = pack_outer_zip("inner_pkg.rar", damaged_rar, &inner_par2s);
        std::fs::write(env.work_dir().join("outer.zip"), &outer_zip_bytes).unwrap();

        env.bytes_tried = outer_zip_bytes.len() as u64;
        let (final_dir, _, par2_verify, par2_repair) = env
            .run_expect_completed(&[("final_secret.txt", secret_payload.as_slice())])
            .await;
        assert_eq!(par2_verify.len(), 1);
        assert_eq!(par2_repair.len(), 1);
        assert_eq!(par2_repair[0].repaired_slices, 1);
        assert!(!final_dir.join("inner_pkg.par2").exists());
        assert!(!final_dir.join("inner_pkg.rar").exists());
    }

    // (b) Unrepairable nested PAR2 fails when keep_broken_archives = false
    {
        let mut env = PostProcEnv::new(&tmp.path().join("nested_fail"), "nested_fail", false);
        let inner_dir = tmp.path().join("inner_unrep");
        std::fs::create_dir_all(&inner_dir).unwrap();

        let orig = vec![0x42u8; 8192];
        let payload_path = inner_dir.join("broken_inner.bin");
        std::fs::write(&payload_path, &orig).unwrap();
        let inner_par2s = create_par2_set(
            std::slice::from_ref(&payload_path),
            &inner_dir,
            "broken_inner",
            2048,
            &[],
        )
        .unwrap();

        let mut corrupted = orig;
        corrupted[100] ^= 0xFF;
        let outer_zip_bytes = pack_outer_zip("broken_inner.bin", corrupted, &inner_par2s);
        std::fs::write(env.work_dir().join("outer.zip"), &outer_zip_bytes).unwrap();

        env.bytes_tried = outer_zip_bytes.len() as u64;
        match env.run_ok().await {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("Nested PAR2 repair failed"),
                    "unexpected failure reason: {reason}"
                );
            }
            other => panic!("expected Failed for unrepairable nested PAR2, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_keep_broken_archives_retains_partial_readable_output_end_to_end() {
    let tmp = tempdir().unwrap();

    let good_1 = b"INTACT_FILE_ONE_BEFORE_CORRUPTION".repeat(60);
    let damaged_orig = b"CORRUPT_MIDDLE_ENTRY_MARKER_DATA!".repeat(60);
    let good_2 = b"INTACT_FILE_TWO_AFTER_CORRUPTION!".repeat(60);
    let orig_zip = stored_zip_entries(&[
        ("good_1.txt", good_1.as_slice()),
        ("damaged.txt", damaged_orig.as_slice()),
        ("good_2.txt", good_2.as_slice()),
    ]);
    let mut corrupt_zip = orig_zip.clone();
    let marker = b"CORRUPT_MIDDLE_ENTRY_MARKER_DATA!";
    let pos = corrupt_zip
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("find marker in stored zip");
    corrupt_zip[pos] ^= 0xFF;

    // (a) keep_broken_archives = false -> Failed, nothing published
    {
        let mut env = PostProcEnv::new(&tmp.path().join("kb_false"), "kb_false", false);
        std::fs::write(env.work_dir().join("broken.zip"), &corrupt_zip).unwrap();
        env.bytes_tried = corrupt_zip.len() as u64;
        assert!(matches!(env.run_ok().await, PostProcResult::Failed { .. }));
        assert!(!env.cfg.complete_dir.join("kb_false").exists());
    }

    // (b) keep_broken_archives = true -> CompletedPartial with PP_STATUS=2
    {
        let mut env = PostProcEnv::new(&tmp.path().join("kb_true"), "kb_true", true);
        let marker_out = attach_pp_env_script(
            &mut env,
            tmp.path(),
            "kb_scripts",
            "check_partial.sh",
            "kb_script_env.txt",
            "PP_STATUS=$NZBRUSH_PP_STATUS STATUS=$NZBRUSH_STATUS FAIL_MSG=$NZBRUSH_FAIL_MSG",
        );
        std::fs::write(env.work_dir().join("broken.zip"), &corrupt_zip).unwrap();
        env.bytes_tried = corrupt_zip.len() as u64;

        match env.run_ok().await {
            PostProcResult::CompletedPartial {
                final_dir,
                final_files,
                reason,
                ..
            } => {
                assert!(!reason.is_empty() && !env.job.fail_message.is_empty());
                assert_eq!(final_files.len(), 3);
                assert_eq!(std::fs::read(final_dir.join("good_1.txt")).unwrap(), good_1);
                assert_eq!(std::fs::read(final_dir.join("good_2.txt")).unwrap(), good_2);
                assert!(!final_dir.join("damaged.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("damaged.txt.broken"))
                        .unwrap()
                        .len(),
                    damaged_orig.len()
                );
                assert!(env
                    .store
                    .list_warnings()
                    .unwrap()
                    .iter()
                    .any(|w| w.text.contains("keep_broken")));
                let script_env = std::fs::read_to_string(&marker_out).unwrap();
                assert!(
                    script_env.contains("PP_STATUS=2")
                        && script_env.contains("STATUS=Failed")
                        && script_env.contains("keep_broken_archives"),
                    "got: {script_env}"
                );
            }
            other => panic!("expected CompletedPartial, got {other:?}"),
        }
    }

    // (c) Multi-volume RAR4 missing trailing volume with keep_broken_archives = true
    {
        let mut env = PostProcEnv::new(&tmp.path().join("kb_rar"), "kb_rar", true);
        let payload = b"MULTIVOLUME_RAR_READABLE_PREFIX!!".repeat(500);
        let vols = create_rar4_volumes_real(
            &[("clip.bin", payload.as_slice())],
            env.work_dir(),
            &["clip.part01.rar".to_string(), "clip.part02.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        std::fs::remove_file(vols.last().unwrap()).unwrap();
        env.bytes_tried = payload.len() as u64;

        match env.run_ok().await {
            PostProcResult::CompletedPartial {
                final_dir,
                final_files,
                reason,
                ..
            } => {
                assert!(!reason.is_empty());
                assert_eq!(final_files.len(), 1);
                assert!(!final_dir.join("clip.bin").exists());
                let out = std::fs::read(final_dir.join("clip.bin.broken")).unwrap();
                assert!(!out.is_empty() && out.len() < payload.len());
                assert_eq!(out, &payload[..out.len()]);
                assert!(env
                    .store
                    .list_warnings()
                    .unwrap()
                    .iter()
                    .any(|w| w.text.contains("keep_broken")));
            }
            other => panic!("expected CompletedPartial for truncated RAR, got {other:?}"),
        }
    }

    // (d) Unrepairable PAR2 + corrupt ZIP with keep_broken_archives = true -> PP_STATUS=3
    {
        let mut env = PostProcEnv::new(&tmp.path().join("kb_par2_zip"), "kb_par2_zip", true);
        let marker_out = attach_pp_env_script(
            &mut env,
            tmp.path(),
            "kb_par_scripts",
            "check_both.sh",
            "kb_par_script_env.txt",
            "PP_STATUS=$NZBRUSH_PP_STATUS STATUS=$NZBRUSH_STATUS",
        );

        let zip_path = env.work_dir().join("bundle.zip");
        std::fs::write(&zip_path, &orig_zip).unwrap();
        create_par2_set(
            std::slice::from_ref(&zip_path),
            env.work_dir(),
            "bundle",
            2048,
            &[],
        )
        .unwrap();
        std::fs::write(&zip_path, &corrupt_zip).unwrap();
        env.bytes_tried = corrupt_zip.len() as u64;

        match env.run_ok().await {
            PostProcResult::CompletedPartial {
                final_dir,
                final_files,
                reason,
                ..
            } => {
                assert!(!reason.is_empty() && !env.job.fail_message.is_empty());
                assert_eq!(final_files.len(), 3);
                assert_eq!(std::fs::read(final_dir.join("good_1.txt")).unwrap(), good_1);
                assert_eq!(std::fs::read(final_dir.join("good_2.txt")).unwrap(), good_2);
                assert!(final_dir.join("damaged.txt.broken").exists());
                let warnings = env.store.list_warnings().unwrap();
                assert!(warnings
                    .iter()
                    .any(|w| w.text.contains("PAR2 repair failed")));
                assert!(warnings.iter().any(|w| w.text.contains("keep_broken")));
                let script_env = std::fs::read_to_string(&marker_out).unwrap();
                assert!(
                    script_env.contains("PP_STATUS=3") && script_env.contains("STATUS=Failed"),
                    "got: {script_env}"
                );
            }
            other => panic!("expected CompletedPartial, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_par2_consecutive_dots_and_subdirs_complete_cleanly_end_to_end() {
    let tmp = tempdir().unwrap();

    for (tag, rel_target, par2_base, len, mul, add, flip_off, flip_mask) in [
        (
            "dd_dmg",
            "Show..S01E01.bin",
            "show",
            12_288,
            17,
            3,
            500,
            0xFFu8,
        ),
        ("subdir", "sub/C.bin", "sub_set", 10_240, 23, 9, 200, 0xAAu8),
    ] {
        let mut env = PostProcEnv::new(&tmp.path().join(tag), tag, false);
        let orig = synth_bytes(len, mul, add, None);
        let target = env.work_dir().join(rel_target);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&target, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&target),
            env.work_dir(),
            par2_base,
            2048,
            &[(0, 2)],
        )
        .unwrap();

        let mut damaged = orig.clone();
        damaged[flip_off] ^= flip_mask;
        std::fs::write(&target, &damaged).unwrap();

        env.bytes_tried = orig.len() as u64;
        match env.run_ok().await {
            PostProcResult::Completed { final_files, .. } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(std::fs::read(&final_files[0]).unwrap(), orig);
            }
            other => panic!("expected Completed for {tag}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_multiset_on_demand_recovery_fetch_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) 4 PAR2 sets, ONLY set 0 damaged -> Phase 2 MUST NOT scan sets 1..3!
    {
        let mut env = PostProcEnv::new(&tmp.path().join("mset41"), "mset41", false);
        let payload_len = 65_536usize;
        let mut origs = Vec::new();
        for i in 0..4usize {
            let data = synth_bytes(payload_len, (13 + i * 7) as u32, (i * 19) as u32, None);
            let p = env.work_dir().join(format!("set{i}_data.bin"));
            std::fs::write(&p, &data).unwrap();
            create_par2_set(
                std::slice::from_ref(&p),
                env.work_dir(),
                &format!("set{i}"),
                4096,
                &[(0, 2)],
            )
            .unwrap();
            origs.push(data);
        }

        let mut dmg = origs[0].clone();
        dmg[100] ^= 0xFF;
        std::fs::write(env.work_dir().join("set0_data.bin"), &dmg).unwrap();

        env.bytes_tried = (payload_len * 4) as u64;
        match env.run_ok().await {
            PostProcResult::Completed {
                final_dir,
                par2_verify,
                ..
            } => {
                assert_eq!(par2_verify.len(), 4);
                let total_reread: u64 = par2_verify.iter().map(|v| v.disk_reread_bytes).sum();
                assert!(
                    total_reread <= (payload_len as u64) * 5 + 16_384,
                    "multi-set Phase 2 scanned other sets' files! total_reread={total_reread}"
                );
                for (i, orig) in origs.iter().enumerate() {
                    assert_eq!(
                        std::fs::read(final_dir.join(format!("set{i}_data.bin"))).unwrap(),
                        *orig
                    );
                }
            }
            other => panic!("expected Completed for mset41, got {other:?}"),
        }
    }

    // (b) Multi-set ALL 4 sets damaged with on-demand recovery volume fetch over NNTP
    {
        let src_dir = tempdir().unwrap();
        let mut all_paths: Vec<PathBuf> = Vec::new();
        let mut origs: Vec<Vec<u8>> = Vec::new();
        for i in 0..4usize {
            let data = synth_bytes(8192, (17 + i * 11) as u32, (i * 23) as u32, None);
            let p = src_dir.path().join(format!("multi{i}.bin"));
            std::fs::write(&p, &data).unwrap();
            let par2s = create_par2_set(
                std::slice::from_ref(&p),
                src_dir.path(),
                &format!("multi{i}"),
                2048,
                &[(0, 2)],
            )
            .unwrap();
            all_paths.push(p);
            all_paths.extend(par2s);
            origs.push(data);
        }

        let (nzb_xml, mut articles) = build_nzb_from_paths("mset4-all-dmg", &all_paths, 2048);
        let doc = parse_nzb(nzb_xml.as_bytes(), false).unwrap().document;
        for f in &doc.files {
            if f.filename.starts_with("multi") && f.filename.ends_with(".bin") {
                articles.remove(&f.segments[0].message_id);
            }
        }

        let harness = EngineTestHarness::builder()
            .articles(articles)
            .pp(PostProcessLevel::Repair)
            .build()
            .await;
        let (nzo_id, _) = harness.run_nzb("mset4-all-dmg.nzb", &nzb_xml).await;

        let h = harness.history(&nzo_id);
        assert_eq!(h.status, "Completed", "fail_msg={}", h.fail_message);
        let out_dir = PathBuf::from(&h.storage);
        for (i, orig) in origs.iter().enumerate() {
            assert_eq!(
                std::fs::read(out_dir.join(format!("multi{i}.bin"))).unwrap(),
                *orig
            );
        }
        harness.shutdown();
    }

    // (c) Full NzbEngine history verification for keep_broken_archives=true
    {
        let good = b"ENGINE_HISTORY_INTACT_CONTENT!".repeat(80);
        let bad_orig = b"ENGINE_HISTORY_CORRUPT_MARKER!".repeat(80);
        let mut corrupt_zip = stored_zip_entries(&[
            ("intact.txt", good.as_slice()),
            ("bad_file.txt", bad_orig.as_slice()),
        ]);
        let marker = b"ENGINE_HISTORY_CORRUPT_MARKER!";
        let pos = corrupt_zip
            .windows(marker.len())
            .position(|w| w == marker)
            .unwrap();
        corrupt_zip[pos] ^= 0xFF;

        let (nzb_xml, articles) = build_nzb_simple(
            "kb-engine-hist",
            &[("broken_pkg.zip", corrupt_zip.as_slice())],
            2048,
        );
        let harness = EngineTestHarness::builder()
            .articles(articles)
            .configure(|cfg| cfg.keep_broken_archives = true)
            .build()
            .await;
        let (nzo_id, _) = harness.run_nzb("kb-engine-hist.nzb", &nzb_xml).await;

        let h = harness.history(&nzo_id);
        assert_eq!(h.status, "Failed");
        assert!(h.fail_message.contains("keep_broken_archives"));
        let out_dir = PathBuf::from(&h.storage);
        assert_eq!(std::fs::read(out_dir.join("intact.txt")).unwrap(), good);
        assert!(!out_dir.join("bad_file.txt").exists());
        assert_eq!(
            std::fs::read(out_dir.join("bad_file.txt.broken"))
                .unwrap()
                .len(),
            bad_orig.len()
        );
        harness.shutdown();
    }
}
