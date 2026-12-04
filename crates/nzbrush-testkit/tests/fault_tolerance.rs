use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};
use nzbrush_core::config::{Config, PostProcessLevel, Priority};
use nzbrush_core::error::Result;
use nzbrush_core::nzb::{NzbDocument, NzbMeta};
use nzbrush_core::par2::create_par2_set;
use nzbrush_core::rar_recovery::{
    append_rar4_recovery_record, append_rar5_recovery_record, create_rar5_rev_volumes,
};
use nzbrush_core::state::{JobRecord, JobSource, JobStatus, StateStore};
use nzbrush_engine::fault::FaultInjector;
use nzbrush_engine::postproc::{run_post_processing, Par2VolumeFetcher, PostProcResult};
use nzbrush_testkit::fixtures::zip_entries;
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

    // (b) keep_broken_archives = true -> Completed, intact + partial readable files published + warning logged
    {
        let (cfg, store, mut job) = make_test_env(&tmp.path().join("kb_true"), "kb_true", true);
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
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 3);
                assert_eq!(std::fs::read(final_dir.join("good_1.txt")).unwrap(), good_1);
                assert_eq!(std::fs::read(final_dir.join("good_2.txt")).unwrap(), good_2);
                assert_eq!(
                    std::fs::read(final_dir.join("damaged.txt")).unwrap().len(),
                    damaged_orig.len()
                );
                let warnings = store.list_warnings().unwrap();
                assert!(
                    warnings.iter().any(|w| w.text.contains("keep_broken")),
                    "expected keep_broken warning in store, got {warnings:?}"
                );
            }
            other => panic!("expected Completed when keep_broken_archives=true, got {other:?}"),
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
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 1);
                let out = std::fs::read(final_dir.join("clip.bin")).unwrap();
                assert!(!out.is_empty() && out.len() < payload.len());
                assert_eq!(out, &payload[..out.len()]);
                let warnings = store.list_warnings().unwrap();
                assert!(warnings.iter().any(|w| w.text.contains("keep_broken")));
            }
            other => panic!("expected Completed for truncated RAR with keep_broken=true, got {other:?}"),
        }
    }

    // (d) Unrepairable PAR2 + corrupt ZIP with keep_broken_archives = true continues to unpack & publishes intact files
    {
        let (cfg, store, mut job) =
            make_test_env(&tmp.path().join("kb_par2_zip"), "kb_par2_zip", true);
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
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 3);
                assert_eq!(std::fs::read(final_dir.join("good_1.txt")).unwrap(), good_1);
                assert_eq!(std::fs::read(final_dir.join("good_2.txt")).unwrap(), good_2);
                let warnings = store.list_warnings().unwrap();
                assert!(warnings
                    .iter()
                    .any(|w| w.text.contains("PAR2 repair failed")));
                assert!(warnings.iter().any(|w| w.text.contains("keep_broken")));
                assert_ne!(job.status, JobStatus::Failed);
            }
            other => {
                panic!("expected Completed when unrepairable PAR2 + keep_broken=true, got {other:?}")
            }
        }
    }
}
