use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::config::{Config, PostProcessLevel, Priority, ServerConfig};
use nzbrush_core::error::Result;
use nzbrush_core::nzb::{NzbDocument, NzbMeta};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar_recovery::{
    append_rar4_recovery_record, append_rar5_recovery_record, create_rar4_rev_volumes,
    create_rar5_rev_volumes,
};
use nzbrush_core::state::{JobRecord, JobSource, JobStatus, StateStore};
use nzbrush_engine::engine::{AddJobOptions, NzbEngine};
use nzbrush_engine::fault::FaultInjector;
use nzbrush_engine::postproc::{run_post_processing, Par2VolumeFetcher, PostProcResult};
use nzbrush_testkit::fixtures::{build_nzb_for_files, zip_entries};
use nzbrush_testkit::mock_nntp::{MockNntpServer, MockNntpState};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tempfile::tempdir;

struct NoopFetcher;

impl Par2VolumeFetcher for NoopFetcher {
    async fn fetch_recovery_volumes(
        &self,
        _target_set_id: [u8; 16],
        _needed_slices: usize,
    ) -> Result<(usize, u64)> {
        Ok((0, 0))
    }
}

fn make_test_env(base: &Path, name: &str, keep_broken: bool) -> (Config, Arc<StateStore>, JobRecord) {
    let mut cfg = Config::with_base_dir(base);
    cfg.keep_broken_archives = keep_broken;
    cfg.recursive_unpack = true;
    cfg.flat_unpack = false;
    let work_dir = cfg.download_dir.join(name);
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::create_dir_all(&cfg.admin_dir).unwrap();

    let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
    let job = JobRecord {
        nzo_id: format!("nzo_{name}"),
        name: name.to_string(),
        source: JobSource {
            kind: "local".into(),
            origin: "test".into(),
            original_filename: Some(format!("{name}.nzb")),
        },
        category: "Default".to_string(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status: JobStatus::Verifying,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: format!("hash_{name}"),
        failure_url: None,
        work_dir,
        final_dir: None,
        queue_order: 0,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 0,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    let nzb = NzbDocument {
        meta: NzbMeta::default(),
        files: Vec::new(),
        content_hash: format!("hash_{name}"),
    };
    store.insert_job(&job, &nzb).unwrap();
    (cfg, store, job)
}

#[tokio::test]
async fn test_par2_obfuscated_rename_and_byte_shifted_repair_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) Obfuscated renamed archive with 0 recovery slices -> reconstructed, unpacked, obfuscated file cleaned up
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("case_a"), "obf_rename", false);
        let payload = b"OBFUSCATED_RENAME_ARCHIVE_PAYLOAD_CONTENT_1234567890".repeat(400);
        let zip_bytes = zip_entries(&[("extracted_movie.bin", payload.as_slice())]);

        let canonical_zip = job.work_dir.join("release.zip");
        std::fs::write(&canonical_zip, &zip_bytes).unwrap();
        // Generate index-only PAR2 (0 recovery slices)
        create_par2_set(
            std::slice::from_ref(&canonical_zip),
            &job.work_dir,
            "release",
            2048,
            &[],
        )
        .unwrap();

        // Simulate obfuscated Usenet download filename
        let obf_path = job.work_dir.join("a9f4c12e7701.dat");
        std::fs::rename(&canonical_zip, &obf_path).unwrap();
        assert!(!canonical_zip.exists());

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zip_bytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                par2_repair,
                ..
            } => {
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 0);
                // Pure rename MUST be zero-copy (0 bytes read during repair!)
                assert_eq!(
                    par2_repair[0].disk_read_bytes, 0,
                    "pure obfuscated rename must use zero-copy fs::rename"
                );
                assert!(par2_repair[0].repaired_files.contains(&"release.zip".to_string()));
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("extracted_movie.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("a9f4c12e7701.dat").exists());
                assert!(!final_dir.join("release.par2").exists());
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // (b) Byte-inserted shifted file repaired via rolling CRC32 sliding window + RS
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("case_b"), "shifted_file", false);
        let orig: Vec<u8> = (0..16384u32)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(19)) % 251) as u8)
            .collect();
        let target = job.work_dir.join("shifted_movie.bin");
        std::fs::write(&target, &orig).unwrap();

        create_par2_set(
            std::slice::from_ref(&target),
            &job.work_dir,
            "shifted",
            2048,
            &[(0, 2)],
        )
        .unwrap();

        // Insert 37 junk bytes inside slice 0 so every subsequent slice shifts by +37 bytes!
        let mut shifted = Vec::with_capacity(orig.len() + 37);
        shifted.extend_from_slice(&orig[..120]);
        shifted.extend_from_slice(&[0xEE; 37]);
        shifted.extend_from_slice(&orig[120..]);
        std::fs::write(&target, &shifted).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            shifted.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                par2_repair,
                ..
            } => {
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 1);
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("shifted_movie.bin")).unwrap(),
                    orig
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // (c) Real `par2create` CLI interop (when installed on host)
    if let Ok(status) = std::process::Command::new("par2create")
        .arg("-V")
        .output()
    {
        if status.status.success() {
            let (cfg, store, mut job) =
                make_test_env(&tmp.path().join("case_c"), "par2cli_interop", false);
            let data1: Vec<u8> = (0..32768u32)
                .map(|i| ((i.wrapping_mul(17).wrapping_add(5)) & 0xFF) as u8)
                .collect();
            let data2: Vec<u8> = (0..24576u32)
                .map(|i| ((i.wrapping_mul(53).wrapping_add(11)) & 0xFF) as u8)
                .collect();
            let p1 = job.work_dir.join("clip_a.bin");
            let p2 = job.work_dir.join("clip_b.bin");
            std::fs::write(&p1, &data1).unwrap();
            std::fs::write(&p2, &data2).unwrap();

            let out = std::process::Command::new("par2create")
                .current_dir(&job.work_dir)
                .args(["-s4096", "-c4", "interop.par2", "clip_a.bin", "clip_b.bin"])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "par2create failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            // Rename clip_a.bin to an obfuscated name AND shift clip_b.bin by deleting 23 bytes!
            std::fs::rename(&p1, job.work_dir.join("obf_998877.tmp")).unwrap();
            let mut shifted_b = Vec::with_capacity(data2.len() - 23);
            shifted_b.extend_from_slice(&data2[..100]);
            shifted_b.extend_from_slice(&data2[123..]);
            std::fs::write(&p2, &shifted_b).unwrap();

            let res = run_post_processing(
                &cfg,
                &store,
                &mut job,
                "alt.binaries.test",
                1,
                100,
                (data1.len() + data2.len()) as u64,
                None,
                None,
                None,
                &NoopFetcher,
                &FaultInjector::default(),
                Arc::new(AtomicBool::new(false)),
            )
            .await
            .unwrap();

            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(std::fs::read(final_dir.join("clip_a.bin")).unwrap(), data1);
                    assert_eq!(std::fs::read(final_dir.join("clip_b.bin")).unwrap(), data2);
                    assert!(!final_dir.join("obf_998877.tmp").exists());
                }
                other => panic!("expected Completed for par2create interop, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn test_rar_recovery_record_and_rev_volume_repair_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) RAR4 embedded Protect+ recovery record repairs corrupted sector 0 header + data sector with ZERO PAR2
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("rar4_rr"), "rar4_rr", false);
        let payload: Vec<u8> = (0..18_000u32)
            .map(|i| ((i.wrapping_mul(19).wrapping_add(7)) & 0xFF) as u8)
            .collect();
        let vols = create_rar4_volumes_real(
            &[("movie.bin", payload.as_slice())],
            &job.work_dir,
            &["movie.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        assert_eq!(vols.len(), 1);
        append_rar4_recovery_record(&vols[0], 4).unwrap();

        // Corrupt sector 0 (breaks Rar! magic signature!) so pre-unpack RAR recovery must rescue it!
        let mut raw = std::fs::read(&vols[0]).unwrap();
        raw[0] ^= 0xFF;
        raw[3] ^= 0x55;
        raw[100] ^= 0xAA;
        std::fs::write(&vols[0], &raw).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            raw.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(std::fs::read(final_dir.join("movie.bin")).unwrap(), payload);
            }
            other => panic!("expected Completed after RAR4 Protect+ repair, got {other:?}"),
        }
    }

    // (b) RAR5 embedded GF(2^8) RR repairs corrupted payload sectors with ZERO PAR2
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("rar5_rr"), "rar5_rr", false);
        let payload: Vec<u8> = (0..32_000u32)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(13)) & 0xFF) as u8)
            .collect();
        let vols = create_rar5_volumes(
            &[("episode.mkv", payload.as_slice())],
            &job.work_dir,
            &["episode.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        assert_eq!(vols.len(), 1);
        append_rar5_recovery_record(&vols[0], 3).unwrap();

        // Corrupt two distinct 4096B payload sectors (keeping signature intact so unpack triggers RR!)
        let mut raw = std::fs::read(&vols[0]).unwrap();
        raw[4096 + 10] ^= 0xFF;
        raw[8192 + 55] ^= 0x77;
        std::fs::write(&vols[0], &raw).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            raw.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("episode.mkv")).unwrap(),
                    payload
                );
            }
            other => panic!("expected Completed after RAR5 RR repair, got {other:?}"),
        }
    }

    // (c) Multi-volume RAR5 missing part01.rar completely, reconstructed from .rev (GF(2^16)), .rev cleaned up!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("rar5_rev"), "rar5_rev", false);
        let payload: Vec<u8> = (0..45_000u32)
            .map(|i| ((i.wrapping_mul(43).wrapping_add(23)) & 0xFF) as u8)
            .collect();
        let vols = create_rar5_volumes(
            &[("show.bin", payload.as_slice())],
            &job.work_dir,
            &[
                "show.part01.rar".to_string(),
                "show.part02.rar".to_string(),
                "show.part03.rar".to_string(),
            ],
            false,
            None,
        )
        .unwrap();
        assert_eq!(vols.len(), 3);
        let revs = create_rar5_rev_volumes(&vols, 1).unwrap();
        assert_eq!(revs.len(), 1);
        // Verify official RAR5 `.rev` signature `Rar!\x1aRev`
        let rev_head = std::fs::read(&revs[0]).unwrap();
        assert_eq!(&rev_head[..8], b"Rar!\x1aRev");

        // Delete part01.rar completely!
        std::fs::remove_file(&vols[0]).unwrap();
        assert!(!vols[0].exists());

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(std::fs::read(final_dir.join("show.bin")).unwrap(), payload);
                for f in &final_files {
                    let s = f.to_string_lossy().to_ascii_lowercase();
                    assert!(!s.ends_with(".rev"), "rev file must not be published: {s}");
                    assert!(!s.ends_with(".rar"), "rar file must not be published: {s}");
                }
            }
            other => panic!("expected Completed after RAR5 .rev reconstruction, got {other:?}"),
        }
    }

    // (d) Multi-volume RAR4 missing part02.rar reconstructed from official RecVol3 .rev (GF(2^8) + 7-byte footer)
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("rar4_rev"), "rar4_rev", false);
        let payload: Vec<u8> = (0..36_000u32)
            .map(|i| ((i.wrapping_mul(29).wrapping_add(11)) & 0xFF) as u8)
            .collect();
        let vols = create_rar4_volumes_real(
            &[("album.bin", payload.as_slice())],
            &job.work_dir,
            &[
                "album.part01.rar".to_string(),
                "album.part02.rar".to_string(),
                "album.part03.rar".to_string(),
            ],
            false,
            None,
        )
        .unwrap();
        assert_eq!(vols.len(), 3);
        let revs = create_rar4_rev_volumes(&vols, 1).unwrap();
        assert_eq!(revs.len(), 1);
        // Verify official RecVol3 footer `[data_count-1, rec_count-1, rev_idx, crc32_le]`
        let rev_raw = std::fs::read(&revs[0]).unwrap();
        let n = rev_raw.len();
        assert_eq!(rev_raw[n - 7], 2); // 3 data volumes - 1
        assert_eq!(rev_raw[n - 6], 0); // 1 rev volume - 1
        assert_eq!(rev_raw[n - 5], 0); // rev index 0
        let expected_crc = crc32fast::hash(&rev_raw[..n - 4]);
        assert_eq!(
            u32::from_le_bytes(rev_raw[n - 4..].try_into().unwrap()),
            expected_crc
        );

        std::fs::remove_file(&vols[1]).unwrap();
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(std::fs::read(final_dir.join("album.bin")).unwrap(), payload);
            }
            other => panic!("expected Completed after RAR4 RecVol3 .rev repair, got {other:?}"),
        }
    }

    // (e) RAR4 final volume has HEAD_ENDARC flags 0x0006 (DATACRC|REVSPACE, NO NEXT_VOLUME 0x0001),
    //     and payload corruption inside the FINAL volume is detected via DATACRC and repaired via `.rev`!
    {
        let (cfg, store, mut job) =
            make_test_env(&tmp.path().join("rar4_rev_last"), "rar4_rev_last", false);
        let payload: Vec<u8> = (0..36_000u32)
            .map(|i| ((i.wrapping_mul(41).wrapping_add(5)) & 0xFF) as u8)
            .collect();
        let vols = create_rar4_volumes_real(
            &[("final_vol.bin", payload.as_slice())],
            &job.work_dir,
            &[
                "final_vol.part01.rar".to_string(),
                "final_vol.part02.rar".to_string(),
                "final_vol.part03.rar".to_string(),
            ],
            false,
            None,
        )
        .unwrap();
        let revs = create_rar4_rev_volumes(&vols, 1).unwrap();
        assert_eq!(revs.len(), 1);

        // Verify HEAD_ENDARC flag bits: non-final = 0x0007, final = 0x0006 (no NEXT_VOLUME 0x0001)
        let v1_bytes = std::fs::read(&vols[0]).unwrap();
        let v3_bytes = std::fs::read(&vols[2]).unwrap();
        let v1_eflags =
            u16::from_le_bytes([v1_bytes[v1_bytes.len() - 15], v1_bytes[v1_bytes.len() - 14]]);
        let v3_eflags =
            u16::from_le_bytes([v3_bytes[v3_bytes.len() - 15], v3_bytes[v3_bytes.len() - 14]]);
        assert_eq!(v1_eflags, 0x0007, "non-final RAR4 volume must set NEXT_VOLUME|DATACRC|REVSPACE");
        assert_eq!(v3_eflags, 0x0006, "final RAR4 volume must set DATACRC|REVSPACE without NEXT_VOLUME");

        // Corrupt payload bytes inside the FINAL volume (keeping headers valid!)
        let mut dmg_last = v3_bytes;
        let mid = dmg_last.len() / 2;
        dmg_last[mid] ^= 0xFF;
        dmg_last[mid + 1] ^= 0xAA;
        std::fs::write(&vols[2], &dmg_last).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("final_vol.bin")).unwrap(),
                    payload
                );
            }
            other => {
                panic!("expected Completed after repairing damaged FINAL RAR4 volume via .rev, got {other:?}")
            }
        }
    }
}

#[tokio::test]
async fn test_nested_archive_inner_par2_repair_and_recursive_unpack_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) Outer ZIP contains a damaged inner RAR4 + inner PAR2 set -> nested PAR2 repairs inner RAR4 -> recursive unpack extracts final payload!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("nested_ok"), "nested_ok", false);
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
        assert_eq!(inner_rars.len(), 1);

        let inner_par2s = create_par2_set(
            std::slice::from_ref(&inner_rars[0]),
            &inner_stage_dir,
            "inner_pkg",
            2048,
            &[(0, 2)],
        )
        .unwrap();

        // Corrupt 1 slice inside inner_pkg.rar BEFORE packing it into outer.zip!
        let mut damaged_rar = std::fs::read(&inner_rars[0]).unwrap();
        damaged_rar[2500] ^= 0xFF;
        damaged_rar[2501] ^= 0xAA;

        let mut zip_items: Vec<(String, Vec<u8>)> = vec![("inner_pkg.rar".into(), damaged_rar)];
        for p in &inner_par2s {
            zip_items.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            ));
        }
        let zip_refs: Vec<(&str, &[u8])> = zip_items
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let outer_zip_bytes = zip_entries(&zip_refs);
        std::fs::write(job.work_dir.join("outer.zip"), &outer_zip_bytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            outer_zip_bytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                par2_verify,
                par2_repair,
                ..
            } => {
                assert_eq!(par2_verify.len(), 1);
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 1);
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("final_secret.txt")).unwrap(),
                    secret_payload
                );
                assert!(!final_dir.join("inner_pkg.par2").exists());
                assert!(!final_dir.join("inner_pkg.rar").exists());
            }
            other => panic!("expected Completed after nested PAR2 repair, got {other:?}"),
        }
    }

    // (b) Unrepairable nested PAR2 fails when keep_broken_archives = false
    {
        let (cfg, store, mut job) =
            make_test_env(&tmp.path().join("nested_fail"), "nested_fail", false);
        let inner_dir = tmp.path().join("inner_unrep");
        std::fs::create_dir_all(&inner_dir).unwrap();

        let orig = vec![0x42u8; 8192];
        let payload_path = inner_dir.join("broken_inner.bin");
        std::fs::write(&payload_path, &orig).unwrap();
        // Create index-only PAR2 (0 recovery slices)
        let inner_par2s = create_par2_set(
            std::slice::from_ref(&payload_path),
            &inner_dir,
            "broken_inner",
            2048,
            &[],
        )
        .unwrap();

        let mut corrupted = orig.clone();
        corrupted[100] ^= 0xFF;
        let mut zip_items: Vec<(String, Vec<u8>)> = vec![("broken_inner.bin".into(), corrupted)];
        for p in &inner_par2s {
            zip_items.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(p).unwrap(),
            ));
        }
        let zip_refs: Vec<(&str, &[u8])> = zip_items
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let outer_zip_bytes = zip_entries(&zip_refs);
        std::fs::write(job.work_dir.join("outer.zip"), &outer_zip_bytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            outer_zip_bytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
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

fn stored_zip_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for &(name, data) in entries {
            zw.start_file(name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf.into_inner()
}

#[tokio::test]
async fn test_keep_broken_archives_retains_partial_readable_output_end_to_end() {
    let tmp = tempdir().unwrap();

    // Build a corrupt STORED ZIP: intact good_1.txt, CRC-corrupted damaged.txt, intact good_2.txt
    let good_1 = b"INTACT_FILE_ONE_BEFORE_CORRUPTION".repeat(60);
    let damaged_orig = b"CORRUPT_MIDDLE_ENTRY_MARKER_DATA!".repeat(60);
    let good_2 = b"INTACT_FILE_TWO_AFTER_CORRUPTION!".repeat(60);
    let mut corrupt_zip = stored_zip_entries(&[
        ("good_1.txt", good_1.as_slice()),
        ("damaged.txt", damaged_orig.as_slice()),
        ("good_2.txt", good_2.as_slice()),
    ]);
    let marker = b"CORRUPT_MIDDLE_ENTRY_MARKER_DATA!";
    let pos = corrupt_zip
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("find marker in stored zip");
    corrupt_zip[pos] ^= 0xFF;

    // (a) keep_broken_archives = false -> Failed, nothing published
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("kb_false"), "kb_false", false);
        std::fs::write(job.work_dir.join("broken.zip"), &corrupt_zip).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            corrupt_zip.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(matches!(res, PostProcResult::Failed { .. }));
        assert!(!cfg.complete_dir.join("kb_false").exists());
    }

    // (b) keep_broken_archives = true -> CompletedPartial, intact files keep names, corrupt file gets `.broken`,
    //     non-empty fail_message, and post-processing script receives non-zero status!
    {
        let (mut cfg, store, mut job) = make_test_env(&tmp.path().join("kb_true"), "kb_true", true);
        let script_dir = tmp.path().join("kb_scripts");
        std::fs::create_dir_all(&script_dir).unwrap();
        let marker_out = tmp.path().join("kb_script_env.txt");
        let script_path = script_dir.join("check_partial.sh");
        std::fs::write(
            &script_path,
            format!(
                "#!/bin/sh\necho \"PP_STATUS=$NZBRUSH_PP_STATUS STATUS=$NZBRUSH_STATUS FAIL_MSG=$NZBRUSH_FAIL_MSG\" > \"{}\"\nexit 0\n",
                marker_out.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cfg.script_dir = Some(script_dir);
        job.script = "check_partial.sh".into();
        std::fs::write(job.work_dir.join("broken.zip"), &corrupt_zip).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            corrupt_zip.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::CompletedPartial {
                final_dir,
                final_files,
                reason,
                ..
            } => {
                assert!(!reason.is_empty());
                assert!(!job.fail_message.is_empty());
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
                let warnings = store.list_warnings().unwrap();
                assert!(
                    warnings.iter().any(|w| w.text.contains("keep_broken")),
                    "expected keep_broken warning in store, got {warnings:?}"
                );
                let script_env = std::fs::read_to_string(&marker_out).unwrap();
                assert!(
                    script_env.contains("PP_STATUS=2")
                        && script_env.contains("STATUS=Failed")
                        && script_env.contains("keep_broken_archives"),
                    "PP script must receive non-zero PP_STATUS=2, STATUS=Failed, and FAIL_MSG for partial output, got: {script_env}"
                );
            }
            other => {
                panic!("expected CompletedPartial when keep_broken_archives=true, got {other:?}")
            }
        }
    }

    // (c) Multi-volume RAR4 missing trailing volume (NO PAR2, NO .rev) with keep_broken_archives = true
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("kb_rar"), "kb_rar", true);
        let payload = b"MULTIVOLUME_RAR_READABLE_PREFIX!!".repeat(500);
        let vols = create_rar4_volumes_real(
            &[("clip.bin", payload.as_slice())],
            &job.work_dir,
            &["clip.part01.rar".to_string(), "clip.part02.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        assert!(vols.len() >= 2);
        // Delete trailing volume so archive is unrepairably truncated
        std::fs::remove_file(vols.last().unwrap()).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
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
                let warnings = store.list_warnings().unwrap();
                assert!(warnings.iter().any(|w| w.text.contains("keep_broken")));
            }
            other => panic!(
                "expected CompletedPartial for truncated RAR with keep_broken=true, got {other:?}"
            ),
        }
    }

    // (d) Unrepairable PAR2 + corrupt ZIP with keep_broken_archives = true -> CompletedPartial with
    //     intact files + damaged.txt.broken AND PP_STATUS=3 (1 | 2: both verify & unpack failed)!
    {
        let (mut cfg, store, mut job) =
            make_test_env(&tmp.path().join("kb_par2_zip"), "kb_par2_zip", true);
        let script_dir = tmp.path().join("kb_par_scripts");
        std::fs::create_dir_all(&script_dir).unwrap();
        let marker_out = tmp.path().join("kb_par_script_env.txt");
        let script_path = script_dir.join("check_both.sh");
        std::fs::write(
            &script_path,
            format!(
                "#!/bin/sh\necho \"PP_STATUS=$NZBRUSH_PP_STATUS STATUS=$NZBRUSH_STATUS\" > \"{}\"\nexit 0\n",
                marker_out.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        cfg.script_dir = Some(script_dir);
        job.script = "check_both.sh".into();

        let orig_zip = stored_zip_entries(&[
            ("good_1.txt", good_1.as_slice()),
            ("damaged.txt", damaged_orig.as_slice()),
            ("good_2.txt", good_2.as_slice()),
        ]);
        let zip_path: PathBuf = job.work_dir.join("bundle.zip");
        std::fs::write(&zip_path, &orig_zip).unwrap();
        // Index-only PAR2 (0 recovery blocks -> unrepairable once corrupted)
        create_par2_set(
            std::slice::from_ref(&zip_path),
            &job.work_dir,
            "bundle",
            2048,
            &[],
        )
        .unwrap();
        // Replace bundle.zip with the corrupted copy
        std::fs::write(&zip_path, &corrupt_zip).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            corrupt_zip.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::CompletedPartial {
                final_dir,
                final_files,
                reason,
                ..
            } => {
                assert!(!reason.is_empty());
                assert!(!job.fail_message.is_empty());
                assert_eq!(final_files.len(), 3);
                assert_eq!(std::fs::read(final_dir.join("good_1.txt")).unwrap(), good_1);
                assert_eq!(std::fs::read(final_dir.join("good_2.txt")).unwrap(), good_2);
                assert!(final_dir.join("damaged.txt.broken").exists());
                let warnings = store.list_warnings().unwrap();
                assert!(warnings
                    .iter()
                    .any(|w| w.text.contains("PAR2 repair failed")));
                assert!(warnings.iter().any(|w| w.text.contains("keep_broken")));
                let script_env = std::fs::read_to_string(&marker_out).unwrap();
                assert!(
                    script_env.contains("PP_STATUS=3") && script_env.contains("STATUS=Failed"),
                    "PP script must receive PP_STATUS=3 (1|2) when both PAR2 and unpack fail, got: {script_env}"
                );
            }
            other => {
                panic!("expected CompletedPartial when unrepairable PAR2 + keep_broken=true, got {other:?}")
            }
        }
    }
}

#[tokio::test]
async fn test_par2_consecutive_dots_and_subdirs_complete_cleanly_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) Filename containing `..` (`Show..S01E01.bin`) — intact and damaged both complete cleanly!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("dd_dmg"), "dd_dmg", false);
        let orig: Vec<u8> = (0..12_288u32)
            .map(|i| ((i.wrapping_mul(17).wrapping_add(3)) & 0xFF) as u8)
            .collect();
        let target = job.work_dir.join("Show..S01E01.bin");
        std::fs::write(&target, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&target),
            &job.work_dir,
            "show",
            2048,
            &[(0, 2)],
        )
        .unwrap();

        let mut damaged = orig.clone();
        damaged[500] ^= 0xFF;
        std::fs::write(&target, &damaged).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("Show..S01E01.bin")).unwrap(),
                    orig
                );
            }
            other => panic!("expected Completed for Show..S01E01.bin, got {other:?}"),
        }
    }

    // (b) PAR2 referencing relative subdirectory `sub/C.bin` — completes and publishes cleanly!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("subdir"), "subdir", false);
        let orig: Vec<u8> = (0..10_240u32)
            .map(|i| ((i.wrapping_mul(23).wrapping_add(9)) & 0xFF) as u8)
            .collect();
        let sub_dir = job.work_dir.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let target = sub_dir.join("C.bin");
        std::fs::write(&target, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&target),
            &job.work_dir,
            "sub_set",
            2048,
            &[(0, 2)],
        )
        .unwrap();

        let mut damaged = orig.clone();
        damaged[200] ^= 0xAA;
        std::fs::write(&target, &damaged).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_files, .. } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(std::fs::read(&final_files[0]).unwrap(), orig);
            }
            other => panic!("expected Completed for sub/C.bin PAR2 set, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_multiset_on_demand_recovery_fetch_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) 4 PAR2 sets, ONLY set 0 damaged -> Phase 2 MUST NOT scan sets 1..3!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("mset41"), "mset41", false);
        let payload_len = 65_536usize;
        let mut origs = Vec::new();
        for i in 0..4usize {
            let data: Vec<u8> = (0..payload_len)
                .map(|j| ((j.wrapping_mul(13 + i * 7).wrapping_add(i * 19)) & 0xFF) as u8)
                .collect();
            let p = job.work_dir.join(format!("set{i}_data.bin"));
            std::fs::write(&p, &data).unwrap();
            create_par2_set(
                std::slice::from_ref(&p),
                &job.work_dir,
                &format!("set{i}"),
                4096,
                &[(0, 2)],
            )
            .unwrap();
            origs.push(data);
        }

        // Corrupt 1 slice in set0 only
        let mut dmg = origs[0].clone();
        dmg[100] ^= 0xFF;
        std::fs::write(job.work_dir.join("set0_data.bin"), &dmg).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (payload_len * 4) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_verify,
                ..
            } => {
                assert_eq!(par2_verify.len(), 4);
                let total_reread: u64 = par2_verify.iter().map(|v| v.disk_reread_bytes).sum();
                // Each file is 64 KiB; without streaming PAR2 Phase 1 reads 4*64 KiB = 256 KiB,
                // and damaged set0 rescans itself in Phase 2 (~64 KiB) = <= 340 KiB.
                // Without multi-set exclusion, it would also read sets 1..3 (+192 KiB => >512 KiB).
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

    // (b) Multi-set ALL 4 sets damaged with on-demand recovery volume fetch over NNTP (§7 fix!)
    {
        let src_dir = tempdir().unwrap();
        let run_dir = tempdir().unwrap();
        let mut file_entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut origs: Vec<Vec<u8>> = Vec::new();
        for i in 0..4usize {
            let data: Vec<u8> = (0..8192usize)
                .map(|j| ((j.wrapping_mul(17 + i * 11).wrapping_add(i * 23)) & 0xFF) as u8)
                .collect();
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
            file_entries.push((format!("multi{i}.bin"), data.clone()));
            for pp in par2s {
                file_entries.push((
                    pp.file_name().unwrap().to_string_lossy().into_owned(),
                    std::fs::read(pp).unwrap(),
                ));
            }
            origs.push(data);
        }

        let refs: Vec<(&str, &[u8])> = file_entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let (nzb_xml, articles) = build_nzb_for_files(
            "mset4-all-dmg",
            &refs,
            2048,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );

        // Drop segment 1 of each of the 4 data files (430 Not Found) so ALL 4 sets require on-demand recovery!
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles.clone());
        let doc = nzbrush_core::nzb::parse_nzb(nzb_xml.as_bytes(), false)
            .unwrap()
            .document;
        for f in &doc.files {
            if f.filename.starts_with("multi") && f.filename.ends_with(".bin") {
                st.articles.lock().remove(&f.segments[0].message_id);
            }
        }
        let srv = MockNntpServer::start_plain(st.clone()).await;

        let mut cfg = Config::with_base_dir(run_dir.path());
        cfg.default_pp = PostProcessLevel::Repair;
        cfg.servers = vec![ServerConfig {
            name: "local".into(),
            display_name: "Local".into(),
            host: srv.addr.ip().to_string(),
            port: srv.addr.port(),
            connections: 2,
            priority: 0,
            timeout_secs: 5,
            ..ServerConfig::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes(
                "mset4-all-dmg.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let h = engine
            .store
            .get_history_item(&add.nzo_ids[0])
            .unwrap()
            .unwrap();
        assert_eq!(
            h.status, "Completed",
            "all 4 damaged PAR2 sets must repair via targeted on-demand fetch! fail_msg={}",
            h.fail_message
        );
        let out_dir = PathBuf::from(&h.storage);
        for (i, orig) in origs.iter().enumerate() {
            assert_eq!(
                std::fs::read(out_dir.join(format!("multi{i}.bin"))).unwrap(),
                *orig
            );
        }
        srv.shutdown();
    }

    // (c) Full NzbEngine history verification: keep_broken_archives=true records Failed in history
    //     with non-empty fail_message and storage pointing to the published intact + `.broken` files!
    {
        let run_dir = tempdir().unwrap();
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

        let refs = vec![("broken_pkg.zip", corrupt_zip.as_slice())];
        let (nzb_xml, articles) = build_nzb_for_files(
            "kb-engine-hist",
            &refs,
            2048,
            NzbMeta::default(),
            "alt.binaries.test",
            1_700_000_000,
        );
        let st = Arc::new(MockNntpState::default());
        st.insert_articles(articles);
        let srv = MockNntpServer::start_plain(st).await;

        let mut cfg = Config::with_base_dir(run_dir.path());
        cfg.keep_broken_archives = true;
        cfg.servers = vec![ServerConfig {
            name: "local".into(),
            display_name: "Local".into(),
            host: srv.addr.ip().to_string(),
            port: srv.addr.port(),
            connections: 2,
            priority: 0,
            timeout_secs: 5,
            ..ServerConfig::default()
        }];
        let engine = NzbEngine::new(cfg).unwrap();
        let add = engine
            .add_nzb_bytes(
                "kb-engine-hist.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions::default(),
            )
            .await
            .unwrap();
        engine.run_until_idle().await.unwrap();

        let h = engine
            .store
            .get_history_item(&add.nzo_ids[0])
            .unwrap()
            .unwrap();
        assert_eq!(
            h.status, "Failed",
            "partial broken output must NOT report clean Completed in history"
        );
        assert!(
            h.fail_message.contains("keep_broken_archives"),
            "history fail_message must explain partial retention, got: {}",
            h.fail_message
        );
        let out_dir = PathBuf::from(&h.storage);
        assert_eq!(std::fs::read(out_dir.join("intact.txt")).unwrap(), good);
        assert!(!out_dir.join("bad_file.txt").exists());
        assert_eq!(
            std::fs::read(out_dir.join("bad_file.txt.broken"))
                .unwrap()
                .len(),
            bad_orig.len()
        );
        srv.shutdown();
    }
}

#[tokio::test]
async fn test_publish_preserves_nested_directory_tree_and_bdmv_disc_structure() {
    let tmp = tempdir().unwrap();

    let s1_ep = vec![0x11u8; 70 * 1024];
    let s2_ep = vec![0x22u8; 70 * 1024];
    let extras = vec![0x33u8; 4096];
    let top = vec![0x44u8; 8192];

    // (a) Multi-season ZIP with default `flat_unpack = false` preserves exact subdirectories
    //     and does NOT rename sole files inside subdirectories to the job name!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("tree_zip"), "tree", false);
        let zbytes = stored_zip_entries(&[
            ("Season 1/ep.bin", s1_ep.as_slice()),
            ("Season 2/ep.bin", s2_ep.as_slice()),
            ("Extras/notes.bin", extras.as_slice()),
            ("top.bin", top.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("tree.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 4);
                assert_eq!(
                    std::fs::read(final_dir.join("Season 1/ep.bin")).unwrap(),
                    s1_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Season 2/ep.bin")).unwrap(),
                    s2_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Extras/notes.bin")).unwrap(),
                    extras
                );
                assert_eq!(std::fs::read(final_dir.join("top.bin")).unwrap(), top);
                assert!(!final_dir.join("tree.bin").exists());
                assert!(!final_dir.join("tree.1.bin").exists());
            }
            other => panic!("expected Completed for tree_zip, got {other:?}"),
        }
    }

    // (b) Multi-season RAR4 with default `flat_unpack = false` preserves exact subdirectories
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("tree_rar"), "treerar", false);
        create_rar4_volumes_real(
            &[
                ("Season 1/ep.bin", s1_ep.as_slice()),
                ("Season 2/ep.bin", s2_ep.as_slice()),
                ("Extras/notes.bin", extras.as_slice()),
                ("top.bin", top.as_slice()),
            ],
            &job.work_dir,
            &["treerar.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (s1_ep.len() + s2_ep.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 4);
                assert_eq!(
                    std::fs::read(final_dir.join("Season 1/ep.bin")).unwrap(),
                    s1_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Season 2/ep.bin")).unwrap(),
                    s2_ep
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Extras/notes.bin")).unwrap(),
                    extras
                );
                assert_eq!(std::fs::read(final_dir.join("top.bin")).unwrap(), top);
            }
            other => panic!("expected Completed for tree_rar, got {other:?}"),
        }
    }

    // (c) Blu-ray BDMV/CERTIFICATE + multi-disc album tree preserves exact paths & filenames
    //     and skips deobfuscation so `id.bdmv` is never renamed to the job name!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("tree_bd"), "treebd", false);
        let idx_bdmv = vec![0xA1u8; 4096];
        let m2ts_0 = vec![0xA2u8; 70 * 1024];
        let m2ts_1 = vec![0xA3u8; 70 * 1024];
        let id_bdmv = vec![0xA4u8; 70 * 1024];
        let cd1 = vec![0xB1u8; 8192];
        let cd2 = vec![0xB2u8; 8192];
        let zbytes = stored_zip_entries(&[
            ("Movie.2024/BDMV/index.bdmv", idx_bdmv.as_slice()),
            ("Movie.2024/BDMV/STREAM/00000.m2ts", m2ts_0.as_slice()),
            ("Movie.2024/BDMV/STREAM/00001.m2ts", m2ts_1.as_slice()),
            ("Movie.2024/CERTIFICATE/id.bdmv", id_bdmv.as_slice()),
            ("Album/CD1/01 - Intro.flac", cd1.as_slice()),
            ("Album/CD2/01 - Intro.flac", cd2.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("treebd.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 6);
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/index.bdmv")).unwrap(),
                    idx_bdmv
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/STREAM/00000.m2ts")).unwrap(),
                    m2ts_0
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/STREAM/00001.m2ts")).unwrap(),
                    m2ts_1
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/CERTIFICATE/id.bdmv")).unwrap(),
                    id_bdmv
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Album/CD1/01 - Intro.flac")).unwrap(),
                    cd1
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Album/CD2/01 - Intro.flac")).unwrap(),
                    cd2
                );
                assert!(!final_dir.join("treebd.bdmv").exists());
            }
            other => panic!("expected Completed for tree_bd, got {other:?}"),
        }
    }

    // (d) When `flat_unpack = true`, flattening still works as configured
    {
        let (mut cfg, store, mut job) =
            make_test_env(&tmp.path().join("tree_flat"), "treeflat", false);
        cfg.flat_unpack = true;
        let zbytes = stored_zip_entries(&[
            ("Season 1/ep1.bin", s1_ep.as_slice()),
            ("Season 2/ep2.bin", s2_ep.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("treeflat.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                assert_eq!(std::fs::read(final_dir.join("ep1.bin")).unwrap(), s1_ep);
                assert_eq!(std::fs::read(final_dir.join("ep2.bin")).unwrap(), s2_ep);
                assert!(!final_dir.join("Season 1").exists());
            }
            other => panic!("expected Completed for tree_flat, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_archive_extraction_collision_preserves_all_files_end_to_end() {
    let tmp = tempdir().unwrap();

    let info_a = b"ARCHIVE_A_INFO_CONTENT_DISTINCT_1111!".repeat(64);
    let info_b = b"ARCHIVE_B_INFO_CONTENT_DISTINCT_2222!".repeat(64);
    let a_only = b"ONLY_IN_ARCHIVE_A".repeat(32);
    let b_only = b"ONLY_IN_ARCHIVE_B".repeat(32);

    // (a) Two ZIPs with identical member path `info.bin` -> both preserved (`info.bin` & `info_1.bin`)
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("dupzip"), "dupzip", false);
        let za = stored_zip_entries(&[
            ("info.bin", info_a.as_slice()),
            ("a_only.bin", a_only.as_slice()),
        ]);
        let zb = stored_zip_entries(&[
            ("info.bin", info_b.as_slice()),
            ("b_only.bin", b_only.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("a.zip"), &za).unwrap();
        std::fs::write(job.work_dir.join("b.zip"), &zb).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (za.len() + zb.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 4, "must retain all 4 files without overwriting");
                assert_eq!(std::fs::read(final_dir.join("info.bin")).unwrap(), info_a);
                assert_eq!(std::fs::read(final_dir.join("info_1.bin")).unwrap(), info_b);
                assert_eq!(std::fs::read(final_dir.join("a_only.bin")).unwrap(), a_only);
                assert_eq!(std::fs::read(final_dir.join("b_only.bin")).unwrap(), b_only);
            }
            other => panic!("expected Completed for dupzip, got {other:?}"),
        }
    }

    // (b) Two RAR4 archives with identical member path `info.bin` -> both preserved!
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("duprar"), "duprar", false);
        create_rar4_volumes_real(
            &[
                ("info.bin", info_a.as_slice()),
                ("a_only.bin", a_only.as_slice()),
            ],
            &job.work_dir,
            &["a.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        create_rar4_volumes_real(
            &[
                ("info.bin", info_b.as_slice()),
                ("b_only.bin", b_only.as_slice()),
            ],
            &job.work_dir,
            &["b.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (info_a.len() + info_b.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 4, "must retain all 4 RAR files without overwriting");
                assert_eq!(std::fs::read(final_dir.join("info.bin")).unwrap(), info_a);
                assert_eq!(std::fs::read(final_dir.join("info(1).bin")).unwrap(), info_b);
                assert_eq!(std::fs::read(final_dir.join("a_only.bin")).unwrap(), a_only);
                assert_eq!(std::fs::read(final_dir.join("b_only.bin")).unwrap(), b_only);
                assert!(
                    job.stage_log.iter().any(|s| {
                        s.name == "Unpack"
                            && s.actions
                                .iter()
                                .any(|a| a.contains("Renamed 1 colliding archive member(s)"))
                    }),
                    "Unpack stage log must record collision renames; got {:?}",
                    job.stage_log
                );
            }
            other => panic!("expected Completed for duprar, got {other:?}"),
        }
    }

    // (c) `flat_unpack = true` on a single ZIP and single RAR4 with colliding subdir filenames
    for use_rar in [false, true] {
        let tag = if use_rar { "flat_dup_rar" } else { "flat_dup_zip" };
        let (mut cfg, store, mut job) = make_test_env(&tmp.path().join(tag), tag, false);
        cfg.flat_unpack = true;
        if use_rar {
            create_rar4_volumes_real(
                &[
                    ("Season 1/ep.bin", info_a.as_slice()),
                    ("Season 2/ep.bin", info_b.as_slice()),
                ],
                &job.work_dir,
                &["flat_dup.rar".to_string()],
                false,
                None,
            )
            .unwrap();
        } else {
            let zbytes = stored_zip_entries(&[
                ("Season 1/ep.bin", info_a.as_slice()),
                ("Season 2/ep.bin", info_b.as_slice()),
            ]);
            std::fs::write(job.work_dir.join("flat_dup.zip"), &zbytes).unwrap();
        }

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (info_a.len() + info_b.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2, "{tag}: must preserve both colliding ep.bin files");
                assert_eq!(std::fs::read(final_dir.join("ep.bin")).unwrap(), info_a);
                let second_name = if use_rar { "ep(1).bin" } else { "ep_1.bin" };
                assert_eq!(std::fs::read(final_dir.join(second_name)).unwrap(), info_b);
            }
            other => panic!("expected Completed for {tag}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_single_top_level_wrapper_dir_unwrapping_end_to_end() {
    let tmp = tempdir().unwrap();

    // (a) `subsole`: `Some.Folder/ep.bin` (>= 64 KiB) -> unwraps wrapper & deobfuscates to `subsole.bin`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("subsole"), "subsole", false);
        let payload = vec![0x55u8; 70 * 1024];
        let zbytes = stored_zip_entries(&[("Some.Folder/ep.bin", payload.as_slice())]);
        std::fs::write(job.work_dir.join("subsole.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("subsole.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("Some.Folder").exists());
            }
            other => panic!("expected Completed for subsole, got {other:?}"),
        }
    }

    // (b) `vts`: `Film/VIDEO_TS/...` -> unwraps `Film`, preserves `VIDEO_TS/...`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("vts"), "vts", false);
        let ifo = vec![0x61u8; 4096];
        let vob = vec![0x62u8; 70 * 1024];
        let zbytes = stored_zip_entries(&[
            ("Film/VIDEO_TS/VIDEO_TS.IFO", ifo.as_slice()),
            ("Film/VIDEO_TS/VTS_01_1.VOB", vob.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("vts.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("VIDEO_TS/VIDEO_TS.IFO")).unwrap(),
                    ifo
                );
                assert_eq!(
                    std::fs::read(final_dir.join("VIDEO_TS/VTS_01_1.VOB")).unwrap(),
                    vob
                );
                assert!(!final_dir.join("Film").exists());
            }
            other => panic!("expected Completed for vts, got {other:?}"),
        }
    }

    // (c) `nestzip`: `Disc1/inner.zip` + `Disc1/readme.bin` -> unwraps `Disc1` to job root
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("nestzip"), "nestzip", false);
        let inner_data = vec![0x71u8; 8192];
        let readme = vec![0x72u8; 2048];
        let inner_zip = stored_zip_entries(&[("inner.bin", inner_data.as_slice())]);
        let outer_zip = stored_zip_entries(&[
            ("Disc1/inner.zip", inner_zip.as_slice()),
            ("Disc1/readme.bin", readme.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("nestzip.zip"), &outer_zip).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            outer_zip.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("inner.bin")).unwrap(),
                    inner_data
                );
                assert_eq!(
                    std::fs::read(final_dir.join("readme.bin")).unwrap(),
                    readme
                );
                assert!(!final_dir.join("Disc1").exists());
            }
            other => panic!("expected Completed for nestzip, got {other:?}"),
        }
    }

    // (d) `wrapbd`: `Wrap/Movie.2024/BDMV/...` + `Wrap/Movie.2024/CERTIFICATE/id.bdmv`
    //     -> unwraps AT MOST ONE outer wrapper (`Wrap`), preserving `Movie.2024/BDMV/...`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("wrapbd"), "wrapbd", false);
        let idx = vec![0x81u8; 4096];
        let cert = vec![0x82u8; 2048];
        let zbytes = stored_zip_entries(&[
            ("Wrap/Movie.2024/BDMV/index.bdmv", idx.as_slice()),
            ("Wrap/Movie.2024/CERTIFICATE/id.bdmv", cert.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("wrapbd.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/BDMV/index.bdmv")).unwrap(),
                    idx
                );
                assert_eq!(
                    std::fs::read(final_dir.join("Movie.2024/CERTIFICATE/id.bdmv")).unwrap(),
                    cert
                );
                assert!(!final_dir.join("Wrap").exists());
            }
            other => panic!("expected Completed for wrapbd, got {other:?}"),
        }
    }

    // (e) `wrap2`: `Outer/Inner/ep.bin` -> unwraps ONLY outer `Outer`,
    //     keeps `Inner/`, and deobfuscates sole job payload to `Inner/wrap2.bin`
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("wrap2"), "wrap2", false);
        let payload = vec![0x83u8; 70 * 1024];
        let zbytes = stored_zip_entries(&[("Outer/Inner/ep.bin", payload.as_slice())]);
        std::fs::write(job.work_dir.join("wrap2.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("Inner/wrap2.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("Outer").exists());
            }
            other => panic!("expected Completed for wrap2, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_deobfuscation_rules_across_subdirs_and_multi_file_jobs() {
    let tmp = tempdir().unwrap();

    // (a) `obfmulti` (both flat=false and flat=true): two hex-obfuscated files in `Season 1/` and
    //     `Season 2/` MUST BOTH keep their original hex filenames.
    let hex_a = "0123456789abcdef0123456789abcdef.bin";
    let hex_b = "fedcba9876543210fedcba9876543210.bin";
    let body_a = vec![0xA1u8; 128 * 1024];
    let body_b = vec![0xB2u8; 128 * 1024];
    for flat in [false, true] {
        let tag = if flat { "obfmulti_flat" } else { "obfmulti" };
        let (mut cfg, store, mut job) = make_test_env(&tmp.path().join(tag), "obfmulti", false);
        cfg.flat_unpack = flat;
        let zbytes = stored_zip_entries(&[
            (&format!("Season 1/{hex_a}"), body_a.as_slice()),
            (&format!("Season 2/{hex_b}"), body_b.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("obfmulti.zip"), &zbytes).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                let (pa, pb) = if flat {
                    (final_dir.join(hex_a), final_dir.join(hex_b))
                } else {
                    (
                        final_dir.join("Season 1").join(hex_a),
                        final_dir.join("Season 2").join(hex_b),
                    )
                };
                assert_eq!(std::fs::read(&pa).unwrap(), body_a);
                assert_eq!(std::fs::read(&pb).unwrap(), body_b);
            }
            other => panic!("expected Completed for {tag}, got {other:?}"),
        }
    }

    // (b) `wrapnfo`: `Some.Folder/ep.bin` inside ZIP + top-level `rel.nfo` -> wrapper kept,
    //     sole payload inside subdir renamed to `Some.Folder/wrapnfo.bin`.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("wrapnfo"), "wrapnfo", false);
        let payload = vec![0x91u8; 80 * 1024];
        let nfo = b"Release NFO info\n";
        let zbytes = stored_zip_entries(&[("Some.Folder/ep.bin", payload.as_slice())]);
        std::fs::write(job.work_dir.join("wrapnfo.zip"), &zbytes).unwrap();
        std::fs::write(job.work_dir.join("rel.nfo"), nfo).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            zbytes.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(final_dir.join("Some.Folder/wrapnfo.bin")).unwrap(),
                    payload
                );
                assert_eq!(std::fs::read(final_dir.join("rel.nfo")).unwrap(), nfo);
            }
            other => panic!("expected Completed for wrapnfo, got {other:?}"),
        }
    }

    // (c) `dupmv`: two 5 MiB multi-volume RAR4 sets each containing `info.bin` ->
    //     extracts `info.bin` and `info(1).bin`, then renames dominant `info.bin` -> `dupmv.bin`
    //     while preserving `info(1).bin`.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("dupmv"), "dupmv", false);
        let mv_a = vec![0x31u8; 5 * 1024 * 1024];
        let mv_b = vec![0x42u8; 5 * 1024 * 1024];
        create_rar4_volumes_real(
            &[("info.bin", mv_a.as_slice())],
            &job.work_dir,
            &["a.part1.rar".to_string(), "a.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        create_rar4_volumes_real(
            &[("info.bin", mv_b.as_slice())],
            &job.work_dir,
            &["b.part1.rar".to_string(), "b.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            (mv_a.len() + mv_b.len()) as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 2);
                assert_eq!(std::fs::read(final_dir.join("dupmv.bin")).unwrap(), mv_a);
                assert_eq!(std::fs::read(final_dir.join("info(1).bin")).unwrap(), mv_b);
            }
            other => panic!("expected Completed for dupmv, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_stale_unpack_staging_cleaned_on_restart_and_du_drop() {
    let tmp = tempdir().unwrap();
    let full_movie: Vec<u8> = (0..80 * 1024u32)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
        .collect();
    let stale_partial = vec![0xDEu8; 1024];

    // (a) Post-processing unpack after simulated crash: stale `_UNPACK_<nzo>/movie.bin` MUST be
    //     wiped before fresh extraction so `create_new` never publishes stale partial + `movie_1.bin`.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("stale_pp"), "stale_pp", false);
        create_rar4_volumes_real(
            &[("movie.bin", full_movie.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        std::fs::create_dir_all(&unpack_dir).unwrap();
        std::fs::write(unpack_dir.join("movie.bin"), &stale_partial).unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            full_movie.len() as u64,
            None,
            None,
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(
                    final_files.len(),
                    1,
                    "stale partial file must not survive postproc restart; got {final_files:?}"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("stale_pp.bin")).unwrap(),
                    full_movie
                );
                assert!(!final_dir.join("movie_1.bin").exists());
            }
            other => panic!("expected Completed for stale_pp, got {other:?}"),
        }
    }

    // (b) DirectUnpacker graceful Drop cleanup + crash-restart stale `_UNPACK_` cleanup.
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("stale_du"), "stale_du", false);
        let vols = create_rar4_volumes_real(
            &[("movie.bin", full_movie.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();

        let unpack_dir = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));

        // 1. Graceful shutdown / drop mid-download removes `_UNPACK_` immediately.
        {
            let mut du = nzbrush_core::archive::DirectUnpacker::new(unpack_dir.clone(), false);
            assert!(du.feed_volume(&vols[0]).unwrap());
            assert!(unpack_dir.join("movie.bin").exists());
        }
        assert!(
            !unpack_dir.exists(),
            "dropping unfinished DirectUnpacker must clean up _UNPACK_ staging dir"
        );

        // 2. Simulated SIGKILL leaves stale partial `movie.bin` in `_UNPACK_`; fresh DirectUnpacker
        //    clears stale dir before starting and publishes ONLY the complete file.
        std::fs::create_dir_all(&unpack_dir).unwrap();
        std::fs::write(unpack_dir.join("movie.bin"), &stale_partial).unwrap();

        let mut du = nzbrush_core::archive::DirectUnpacker::new(unpack_dir.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du.finish().expect("fresh DirectUnpacker must finish cleanly");
        assert_eq!(du_rep.extracted_files.len(), 1);
        assert_eq!(du_rep.extracted_files[0], unpack_dir.join("movie.bin"));

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            100,
            full_movie.len() as u64,
            None,
            Some(du_rep),
            None,
            &NoopFetcher,
            &FaultInjector::default(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(
                    final_files.len(),
                    1,
                    "stale partial file must not survive DirectUnpack restart; got {final_files:?}"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("stale_du.bin")).unwrap(),
                    full_movie
                );
                assert!(!final_dir.join("movie_1.bin").exists());
            }
            other => panic!("expected Completed for stale_du, got {other:?}"),
        }
    }
}

#[test]
fn test_real_rar5_fixtures_end_to_end() {
    use nzbrush_core::archive::{
        extract_archive_set, DirectUnpacker, ExtractOutcome, PasswordCandidate,
    };
    use nzbrush_core::rar_recovery::attempt_rar_recovery;

    let fixtures_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/real_rar5");
    let tmp = tempdir().unwrap();

    // Regenerate deterministic synthetic payload (200 KiB & 44 KiB prefix) matching the fixtures.
    let mut rng: u64 = 0x1234_5678_9ABC_DEF0;
    let payload_200k: Vec<u8> = (0..200 * 1024usize)
        .map(|i| {
            if (i & 15) < 2 {
                0x41
            } else {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng & 0xFF) as u8
            }
        })
        .collect();
    let payload_44k = &payload_200k[..44 * 1024];

    let copy_fixture = |name: &str, dest: &Path| -> Vec<PathBuf> {
        std::fs::create_dir_all(dest).unwrap();
        let src_dir = fixtures_root.join(name);
        let mut files = Vec::new();
        for ent in std::fs::read_dir(&src_dir).unwrap() {
            let ent = ent.unwrap();
            let dst = dest.join(ent.file_name());
            std::fs::copy(ent.path(), &dst).unwrap();
            files.push(dst);
        }
        files.sort();
        files
    };

    let good_pw = vec![PasswordCandidate {
        source: "manual".into(),
        value: "TestPass42".into(),
    }];
    let bad_pw = vec![PasswordCandidate {
        source: "manual".into(),
        value: "WrongPass!".into(),
    }];

    // 1. `m3_filter` (RAR5 -m3 with DELTA filter + real RecVol5 .rev): intact, DU, and .rev repair
    {
        let dir = tmp.path().join("m3_filter");
        let files = copy_fixture("m3_filter", &dir);
        let vols: Vec<PathBuf> = files
            .iter()
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rar"))
            .cloned()
            .collect();
        let orig_part2 = std::fs::read(&vols[1]).unwrap();

        // Intact extract + DirectUnpacker
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &files, &out_ok, false, &[]).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_200k);
            }
            other => panic!("m3_filter intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::new(du_ok, false);
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("m3_filter DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_200k
        );

        // Delete part2.rar and reconstruct via real RecVol5 .rev
        std::fs::remove_file(&vols[1]).unwrap();
        let remaining: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        let rep = attempt_rar_recovery(&dir, &remaining, None).unwrap();
        assert!(rep.did_repair(), "real RecVol5 .rev must reconstruct part2");
        assert_eq!(std::fs::read(&vols[1]).unwrap(), orig_part2);
    }

    // 2. `enc_p` (RAR5 -m3 -p with final-volume MAC-CRC32) + Corrupt vs WrongPassword
    {
        let dir = tmp.path().join("enc_p");
        let vols = copy_fixture("enc_p", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pw).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("enc_p intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::with_passwords(du_ok, false, good_pw.clone());
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("enc_p DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Wrong password -> WrongPassword
        match extract_archive_set(&vols[0], &vols, &dir.join("out_badpw"), false, &bad_pw).unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("enc_p wrong pw must return WrongPassword, got {other:?}"),
        }

        // Missing middle volume with RIGHT password -> Corrupt (NOT WrongPassword!)
        let partial_vols = vec![vols[0].clone(), vols[2].clone()];
        match extract_archive_set(
            &partial_vols[0],
            &partial_vols,
            &dir.join("out_missing"),
            false,
            &good_pw,
        )
        .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!("enc_p missing volume with valid password must return Corrupt, got {other:?}"),
        }
    }

    // 3. `enc_hp` (RAR5 -m3 -hp header-encrypted) + corrupt later volume -> Corrupt
    {
        let dir = tmp.path().join("enc_hp");
        let vols = copy_fixture("enc_hp", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pw).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("enc_hp intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::with_passwords(du_ok, false, good_pw.clone());
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("enc_hp DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Corrupt volume 2 bytes while volume 1 header decrypts cleanly -> Corrupt!
        let mut bad_v2 = std::fs::read(&vols[1]).unwrap();
        let mid = bad_v2.len() / 2;
        bad_v2[mid] ^= 0xFF;
        std::fs::write(&vols[1], &bad_v2).unwrap();
        match extract_archive_set(&vols[0], &vols, &dir.join("out_corrupt"), false, &good_pw)
            .unwrap()
        {
            ExtractOutcome::Corrupt(_) => {}
            other => panic!("enc_hp corrupt vol2 with valid password must return Corrupt, got {other:?}"),
        }
    }

    // 4. `htb_plain` (RAR5 -htb BLAKE2sp) intact + 1-bit flip caught by BOTH extract & DU
    {
        let dir = tmp.path().join("htb_plain");
        let vols = copy_fixture("htb_plain", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &[]).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("htb_plain intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::new(du_ok, false);
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("htb_plain DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Flip 1 bit in part2 stored payload -> MUST fail BLAKE2sp in BOTH extract & DU!
        let mut flipped = std::fs::read(&vols[1]).unwrap();
        let pos = flipped.len() / 2;
        flipped[pos] ^= 0x01;
        std::fs::write(&vols[1], &flipped).unwrap();

        match extract_archive_set(&vols[0], &vols, &dir.join("out_flip"), false, &[]).unwrap() {
            ExtractOutcome::Corrupt(msg) => {
                assert!(
                    msg.contains("BLAKE2sp"),
                    "expected BLAKE2sp error, got: {msg}"
                );
            }
            other => panic!("htb_plain flipped bit MUST fail as Corrupt, got {other:?}"),
        }
        let mut du_flip = DirectUnpacker::new(dir.join("du_flip"), false);
        for v in &vols {
            let _ = du_flip.feed_volume(v).unwrap();
        }
        assert!(
            du_flip.finish().is_none(),
            "DirectUnpacker MUST reject htb_plain with flipped bit"
        );
    }

    // 5. `htb_enc_p` (RAR5 -htb -p MAC-BLAKE2sp)
    {
        let dir = tmp.path().join("htb_enc_p");
        let vols = copy_fixture("htb_enc_p", &dir);
        let out_ok = dir.join("out_ok");
        match extract_archive_set(&vols[0], &vols, &out_ok, false, &good_pw).unwrap() {
            ExtractOutcome::Success(r) => {
                assert_eq!(std::fs::read(&r.extracted_files[0]).unwrap(), payload_44k);
            }
            other => panic!("htb_enc_p intact extract failed: {other:?}"),
        }
        let du_ok = dir.join("du_ok");
        let mut du = DirectUnpacker::with_passwords(du_ok, false, good_pw.clone());
        for v in &vols {
            assert!(du.feed_volume(v).unwrap());
        }
        let du_rep = du.finish().expect("htb_enc_p DU must finish");
        assert_eq!(
            std::fs::read(&du_rep.extracted_files[0]).unwrap(),
            payload_44k
        );

        // Wrong password -> WrongPassword
        match extract_archive_set(&vols[0], &vols, &dir.join("out_badpw"), false, &bad_pw).unwrap()
        {
            ExtractOutcome::WrongPassword { encrypted: true } => {}
            other => panic!("htb_enc_p wrong pw must return WrongPassword, got {other:?}"),
        }

        // Flip 1 bit in part2 ciphertext with RIGHT password -> Corrupt (BLAKE2sp mismatch, NOT WrongPassword!)
        let mut flipped = std::fs::read(&vols[1]).unwrap();
        let pos = flipped.len() / 2;
        flipped[pos] ^= 0x01;
        std::fs::write(&vols[1], &flipped).unwrap();

        match extract_archive_set(&vols[0], &vols, &dir.join("out_flip"), false, &good_pw).unwrap()
        {
            ExtractOutcome::Corrupt(msg) => {
                assert!(
                    msg.contains("BLAKE2sp"),
                    "expected BLAKE2sp error on encrypted -htb flip, got: {msg}"
                );
            }
            other => panic!("htb_enc_p flipped bit MUST fail as Corrupt, got {other:?}"),
        }
        let mut du_flip = DirectUnpacker::with_passwords(dir.join("du_flip"), false, good_pw);
        for v in &vols {
            let _ = du_flip.feed_volume(v).unwrap();
        }
        assert!(
            du_flip.finish().is_none(),
            "DirectUnpacker MUST reject htb_enc_p with flipped bit"
        );
    }
}

/// Real RAR 7.23 `-ma5 -m3 -md16m -v20k` set whose payload is a 4 KiB random block, 9 MiB of
/// zeros, 72 KiB of random filler, then the first block again: the last copy is an LZ match
/// ~9 MiB back that is decoded only after more than 8 MiB of output has been emitted, so the
/// decoder must keep the full declared dictionary (not a fixed 4 MiB tail) in both extract paths.
#[test]
fn rar5_dictionary_larger_than_4mib_real_fixture() {
    use nzbrush_core::archive::{extract_archive_set, DirectUnpacker, ExtractOutcome};

    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                (rng & 0xFF) as u8
            })
            .collect()
    };
    let blk = rnd(4096);
    let filler = rnd(72 * 1024);
    let mut payload = blk.clone();
    payload.resize(blk.len() + 9 * 1024 * 1024, 0);
    payload.extend_from_slice(&filler);
    payload.extend_from_slice(&blk);

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/real_rar5/dict16m");
    let tmp = tempdir().unwrap();
    let mut vols = Vec::new();
    for ent in std::fs::read_dir(&src).unwrap() {
        let ent = ent.unwrap();
        let dst = tmp.path().join(ent.file_name());
        std::fs::copy(ent.path(), &dst).unwrap();
        vols.push(dst);
    }
    vols.sort();
    assert_eq!(vols.len(), 4);

    match extract_archive_set(&vols[0], &vols, &tmp.path().join("x"), false, &[]).unwrap() {
        ExtractOutcome::Success(r) => {
            assert!(std::fs::read(&r.extracted_files[0]).unwrap() == payload);
        }
        other => panic!("dict16m extract failed: {other:?}"),
    }
    let mut du = DirectUnpacker::new(tmp.path().join("du"), false);
    for v in &vols {
        assert!(du.feed_volume(v).unwrap());
    }
    let rep = du.finish().expect("dict16m DirectUnpacker must finish");
    assert!(std::fs::read(&rep.extracted_files[0]).unwrap() == payload);
}
