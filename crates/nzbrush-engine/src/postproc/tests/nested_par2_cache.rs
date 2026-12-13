use super::unpack::{run_unpack_stage, UnpackStageOutcome};
use super::*;
use crate::scripts::PostProcScriptContext;
use nzbrush_core::archive::{
    create_7z_volumes, extract_archive_set_with_options, prescan_archive_par2_indices,
    with_nested_par2_extract_observer, ExtractOptions, ExtractOutcome,
};
use nzbrush_core::par2::{
    create_par2_set, load_par2_files, verify_par2_set_with_mode, NestedPar2Cache,
};
use std::io::{Seek, SeekFrom, Write};
use std::sync::Mutex;

#[test]
fn sha256_self_test_nist_abc() {
    let digest = sha256_digest(b"abc");
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert_eq!(digest, expected);
}

#[tokio::test]
async fn nested_par2_stream_verifies_multi_mib_payload_in_both_member_orders_without_reread() {
    // 2.35 MiB payload across 10 PAR2 slices (9 full 256 KiB slices + 1 partial tail slice).
    let payload_len = 2 * 1024 * 1024 + 360 * 1024 + 123;
    let slice_size = 256 * 1024u64;
    let payload = deterministic_payload(payload_len, 0x000A_11CE_5EED_0001);
    let expected_sha = sha256_digest(&payload);

    let par2_build_tmp = tempfile::tempdir().unwrap();
    let src_payload = par2_build_tmp.path().join("payload.bin");
    std::fs::write(&src_payload, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&src_payload),
        par2_build_tmp.path(),
        "payload",
        slice_size,
        &[],
    )
    .unwrap();
    let par2_index_bytes = std::fs::read(&par2_paths[0]).unwrap();

    // Test BOTH member orders across ZIP, TAR, and 7z!
    for &(fmt_kind, par2_first, full_md5_mode) in &[
        ("zip", true, false),
        ("zip", false, false),
        ("zip", false, true),
        ("tar", true, false),
        ("tar", false, true),
        ("7z", false, false),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let job_name = format!("nested_{fmt_kind}_par2first_{par2_first}_md5_{full_md5_mode}");
        let entries: Vec<(&str, &[u8])> = if par2_first {
            vec![
                ("payload.par2", par2_index_bytes.as_slice()),
                ("payload.bin", payload.as_slice()),
            ]
        } else {
            vec![
                ("payload.bin", payload.as_slice()),
                ("payload.par2", par2_index_bytes.as_slice()),
            ]
        };

        let arch_filename = format!("outer.{fmt_kind}");
        let mut h = PostProcTestHarness::new(tmp.path(), &job_name, &[arch_filename.as_str()]);
        h.cfg.par2_full_md5_verify = full_md5_mode;

        match fmt_kind {
            "zip" => {
                h.write_work_file(&arch_filename, &build_test_stored_zip_archive(&entries));
            }
            "tar" => {
                h.write_work_file(&arch_filename, &build_test_tar_archive(&entries, true));
            }
            "7z" => {
                create_7z_volumes(&entries, h.work_dir(), "outer", 0, None, false).unwrap();
            }
            _ => unreachable!(),
        }
        h.mark_all_completed(&[arch_filename.as_str()]);

        let mut outer_rar_recovery_attempted = false;
        let mut par2_verify_reports = Vec::new();
        let mut par2_repair_reports = Vec::new();
        let mut stages = Vec::new();
        let mut partial_broken_reasons = Vec::new();
        let mut partial_broken_pp_status = 0i32;
        let mut broken_output_files = HashSet::new();
        let mut rar_repaired_paths = HashSet::new();
        let mut script_ctx = PostProcScriptContext::default();

        let outcome = run_unpack_stage(
            &h.cfg,
            &h.store,
            &mut h.job,
            None,
            "alt.binaries.test",
            None,
            None,
            &h.faults,
            &h.cancel,
            true,
            false,
            &mut outer_rar_recovery_attempted,
            &mut par2_verify_reports,
            &mut par2_repair_reports,
            &mut stages,
            &mut partial_broken_reasons,
            &mut partial_broken_pp_status,
            &mut broken_output_files,
            &mut rar_repaired_paths,
            &mut script_ctx,
        )
        .await
        .unwrap();

        let out = match outcome {
            UnpackStageOutcome::Continue(o) => o,
            UnpackStageOutcome::Finish(res) => {
                panic!("expected Continue from run_unpack_stage, got Finish({res:?})")
            }
        };
        assert!(out.extracted_any);
        assert_eq!(
            par2_verify_reports.len(),
            1,
            "case=({fmt_kind}, par2_first={par2_first}, md5={full_md5_mode})"
        );
        assert!(par2_repair_reports.is_empty());

        let vrep = &par2_verify_reports[0];
        assert!(!vrep.needs_repair);
        assert_eq!(vrep.total_slices, 10);
        assert_eq!(vrep.valid_slices, 10);
        assert_eq!(vrep.full_md5_verified, full_md5_mode);
        assert!(
            vrep.disk_reread_bytes <= 16_384,
            "case=({fmt_kind}, par2_first={par2_first}, md5={full_md5_mode}): expected disk_reread_bytes <= 16384, got {} (payload_len={payload_len})",
            vrep.disk_reread_bytes
        );
        assert!(
            vrep.files[0].verified_without_reread,
            "case=({fmt_kind}, par2_first={par2_first}, md5={full_md5_mode}): expected verified_without_reread=true"
        );

        let extracted_payload = std::fs::read(out.unpack_staging.join("payload.bin")).unwrap();
        assert_eq!(extracted_payload.len(), payload_len);
        assert_eq!(sha256_digest(&extracted_payload), expected_sha);
        assert!(
            !out.unpack_staging.join("payload.par2").exists(),
            "nested .par2 index should be cleaned after successful verification"
        );
    }
}

#[tokio::test]
async fn nested_par2_obfuscated_inner_file_stream_verifies_and_renames_without_full_reread() {
    let payload_len = 2 * 1024 * 1024 + 180 * 1024 + 77;
    let slice_size = 256 * 1024u64;
    let payload = deterministic_payload(payload_len, 0x0BF0_5CA7_ED99);
    let expected_sha = sha256_digest(&payload);

    let par2_build_tmp = tempfile::tempdir().unwrap();
    let canonical_src = par2_build_tmp.path().join("real_video.mkv");
    std::fs::write(&canonical_src, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&canonical_src),
        par2_build_tmp.path(),
        "inner",
        slice_size,
        &[],
    )
    .unwrap();
    let inner_par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

    // Test both member orders (including obfuscated payload BEFORE `inner.par2`).
    for &par2_first in &[false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let job_name = format!("nested_obf_par2first_{par2_first}");
        let entries: Vec<(&str, &[u8])> = if par2_first {
            vec![
                ("inner.par2", inner_par2_bytes.as_slice()),
                ("9f8e7d6c.bin", payload.as_slice()),
            ]
        } else {
            vec![
                ("9f8e7d6c.bin", payload.as_slice()),
                ("inner.par2", inner_par2_bytes.as_slice()),
            ]
        };

        let mut h = PostProcTestHarness::new(tmp.path(), &job_name, &["outer.zip"]);
        h.write_work_file("outer.zip", &build_test_stored_zip_archive(&entries));
        h.mark_all_completed(&["outer.zip"]);
        let res = h.bytes_tried(payload_len as u64).run_ok().await;

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_verify: par2_verify_reports,
                par2_repair: par2_repair_reports,
                ..
            } => {
                assert_eq!(par2_verify_reports.len(), 1);
                let vrep = &par2_verify_reports[0];
                assert!(
                    vrep.disk_reread_bytes <= 16_384,
                    "par2_first={par2_first}: expected obfuscated inner file disk_reread_bytes <= 16384, got {}",
                    vrep.disk_reread_bytes
                );
                assert!(
                    vrep.files[0].verified_without_reread,
                    "par2_first={par2_first}: expected Phase 2 streaming alias cache hit"
                );

                assert_eq!(par2_repair_reports.len(), 1);
                let rrep = &par2_repair_reports[0];
                assert_eq!(rrep.repaired_slices, 0);
                assert!(rrep.all_zero_copy_renames);
                assert_eq!(rrep.disk_read_bytes, 0);

                assert!(!final_dir.join("9f8e7d6c.bin").exists());
                let final_video = std::fs::read(final_dir.join("real_video.mkv")).unwrap();
                assert_eq!(final_video.len(), payload_len);
                assert_eq!(sha256_digest(&final_video), expected_sha);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn nested_par2_detects_and_repairs_corrupted_inner_payload_slices() {
    let slice_size = 128 * 1024u64;
    let payload_len = (slice_size as usize) * 8 + 19_456; // 9 slices
    let clean_payload = deterministic_payload(payload_len, 0xC0FF_EE7E_CAFE);
    let expected_sha = sha256_digest(&clean_payload);

    let par2_build_tmp = tempfile::tempdir().unwrap();
    let src_payload = par2_build_tmp.path().join("payload.bin");
    std::fs::write(&src_payload, &clean_payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&src_payload),
        par2_build_tmp.path(),
        "payload",
        slice_size,
        &[(0, 2)], // payload.par2 + payload.vol00+02.par2
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 2);
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let vol_name = par2_paths[1]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let vol_bytes = std::fs::read(&par2_paths[1]).unwrap();

    for &damage_two_slices in &[false, true] {
        let mut damaged_payload = clean_payload.clone();
        let s2_off = (2 * slice_size) as usize + 512;
        for b in &mut damaged_payload[s2_off..s2_off + 256] {
            *b ^= 0xA5;
        }
        if damage_two_slices {
            let s6_off = (6 * slice_size) as usize + 1024;
            for b in &mut damaged_payload[s6_off..s6_off + 256] {
                *b ^= 0x5A;
            }
        }
        assert_ne!(sha256_digest(&damaged_payload), expected_sha);

        let expected_damaged = if damage_two_slices {
            vec![2usize, 6usize]
        } else {
            vec![2usize]
        };

        let tmp = tempfile::tempdir().unwrap();
        let mut h = PostProcTestHarness::new(tmp.path(), "nested_corrupt_repair", &["outer.zip"]);
        h.no_deobfuscate();
        let zip_bytes = build_test_stored_zip_archive(&[
            ("payload.bin", damaged_payload.as_slice()),
            ("payload.par2", idx_bytes.as_slice()),
            (vol_name.as_str(), vol_bytes.as_slice()),
        ]);
        h.write_work_file("outer.zip", &zip_bytes);
        h.mark_all_completed(&["outer.zip"]);
        let res = h.bytes_tried(payload_len as u64).run_ok().await;

        match res {
            PostProcResult::Completed {
                final_dir,
                par2_verify: par2_verify_reports,
                par2_repair: par2_repair_reports,
                ..
            } => {
                assert_eq!(par2_verify_reports.len(), 1);
                let vrep = &par2_verify_reports[0];
                assert!(vrep.needs_repair);
                assert!(vrep.repairable);
                assert_eq!(vrep.total_slices, 9);
                assert_eq!(vrep.valid_slices, 9 - expected_damaged.len());
                assert_eq!(vrep.missing_or_damaged_slices, expected_damaged.len());
                assert_eq!(vrep.files[0].damaged_slices, expected_damaged);
                // Phase 1 reads 0 bytes from disk; Phase 2 skips sliding-window scan when 1 slice
                // is damaged (0 bytes) and scans ONLY the 2 damaged intervals (2 * slice_size) when
                // 2 slices are damaged, never re-reading any of the intact slices!
                let max_expected_reread = if damage_two_slices {
                    2 * slice_size
                } else {
                    16_384
                };
                assert!(
                    vrep.disk_reread_bytes <= max_expected_reread,
                    "damage_two={damage_two_slices}: expected disk_reread_bytes <= {max_expected_reread}, got {}",
                    vrep.disk_reread_bytes
                );

                assert_eq!(par2_repair_reports.len(), 1);
                let rrep = &par2_repair_reports[0];
                assert_eq!(rrep.repaired_slices, expected_damaged.len());
                assert!(rrep.verified_after_repair);

                let repaired = std::fs::read(final_dir.join("payload.bin")).unwrap();
                assert_eq!(repaired.len(), payload_len);
                assert_eq!(sha256_digest(&repaired), expected_sha);
            }
            other => panic!("expected Completed after nested PAR2 repair, got {other:?}"),
        }
    }
}

#[test]
fn nested_par2_cache_invalidates_on_middle_byte_mtime_change_prefix_mutation_and_replacement() {
    let slice_size = 128 * 1024u64;
    let payload_len = (slice_size as usize) * 6; // 768 KiB across 6 slices
    let payload = deterministic_payload(payload_len, 0xD15C_60A4_D7E5);

    let par2_build_tmp = tempfile::tempdir().unwrap();
    let src_payload = par2_build_tmp.path().join("payload.bin");
    std::fs::write(&src_payload, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&src_payload),
        par2_build_tmp.path(),
        "payload",
        slice_size,
        &[],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let loaded_sets = load_par2_files(&par2_paths).unwrap();
    let set = loaded_sets.values().next().unwrap().clone();

    let extract_and_seed = |dest_dir: &Path| -> Arc<Mutex<NestedPar2Cache>> {
        let zip_path = dest_dir.parent().unwrap().join("bundle.zip");
        let zip_bytes = build_test_stored_zip_archive(&[
            ("payload.bin", payload.as_slice()),
            ("payload.par2", par2_bytes.as_slice()),
        ]);
        std::fs::write(&zip_path, zip_bytes).unwrap();
        let all_files = vec![zip_path.clone()];

        let cache = Arc::new(Mutex::new(NestedPar2Cache::new()));
        prescan_archive_par2_indices(
            &zip_path,
            &all_files,
            dest_dir,
            false,
            &[],
            &mut cache.lock().unwrap(),
            None,
        );
        let outcome = with_nested_par2_extract_observer(Arc::clone(&cache), || {
            extract_archive_set_with_options(
                &zip_path,
                &all_files,
                dest_dir,
                ExtractOptions::default(),
                &[],
                None,
            )
            .unwrap()
        });
        assert!(matches!(outcome, ExtractOutcome::Success(_)));
        cache
    };

    // 1. Confirm `par2_full_md5_verify = true` mode hits the cache with 0 disk re-read,
    //    then mutate a single byte in the middle of the file (keeping size & prefix unchanged,
    //    advancing mtime) and verify guard invalidation + damage detection.
    {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage_mid");
        let cache = extract_and_seed(&stage);
        let target_path = stage.join("payload.bin");
        assert!(cache
            .lock()
            .unwrap()
            .guard_for_path(&target_path)
            .unwrap()
            .validate_on_disk(&target_path));

        // Initial check in `full_md5_verify = true` mode: 0 disk re-read!
        {
            let mut c = cache.lock().unwrap();
            let verifier = c.checkout_verifier_for_set(&stage, &set);
            assert!(verifier.verified_with_full_md5());
            let vrep = verify_par2_set_with_mode(&set, &stage, Some(&verifier), true).unwrap();
            assert!(!vrep.needs_repair);
            assert_eq!(vrep.disk_reread_bytes, 0);
            assert!(vrep.full_md5_verified);
            c.checkin_verifier_after_verify(&stage, &set, verifier, &vrep);
        }

        // Sleep past coarse OS filesystem timer tick (e.g. 4ms Linux HZ) and flip 1 byte in slice 3
        // (middle of file, well beyond 16 KiB prefix) while keeping file length unchanged.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mid_off = 3 * slice_size + 4096;
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&target_path)
                .unwrap();
            f.seek(SeekFrom::Start(mid_off)).unwrap();
            f.write_all(&[payload[mid_off as usize] ^ 0xFF]).unwrap();
            // Explicitly advance mtime by 1s in case the host FS uses 1-second mtime resolution.
            let bumped = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
            let _ = f.set_modified(bumped);
        }
        assert_eq!(
            std::fs::metadata(&target_path).unwrap().len(),
            payload_len as u64
        );

        let mut c = cache.lock().unwrap();
        let verifier = c.checkout_verifier_for_set(&stage, &set);
        assert!(
            c.guard_for_path(&target_path).is_none(),
            "mtime change on middle-byte mutation must invalidate VerifiedDiskFileGuard"
        );
        let vrep = verify_par2_set_with_mode(&set, &stage, Some(&verifier), true).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.files[0].damaged_slices, vec![3]);
        assert_eq!(vrep.disk_reread_bytes, payload_len as u64);
    }

    // 2. Prefix mutation in first 16 KiB WITH spoofed/restored exact mtime (same inode, same len,
    //    same mtime): `prefix_16k_md5` guard check MUST catch it and invalidate!
    {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage_prefix");
        let cache = extract_and_seed(&stage);
        let target_path = stage.join("payload.bin");
        let orig_modified = std::fs::metadata(&target_path).unwrap().modified().unwrap();

        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&target_path)
                .unwrap();
            f.seek(SeekFrom::Start(512)).unwrap();
            f.write_all(&[payload[512] ^ 0x01]).unwrap();
            f.set_modified(orig_modified).unwrap();
        }

        let mut c = cache.lock().unwrap();
        let verifier = c.checkout_verifier_for_set(&stage, &set);
        assert!(
            c.guard_for_path(&target_path).is_none(),
            "prefix_16k_md5 check must catch in-place prefix mutation even with identical mtime/len/ino"
        );
        let vrep = verify_par2_set_with_mode(&set, &stage, Some(&verifier), false).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.files[0].damaged_slices, vec![0]);
        assert_eq!(vrep.disk_reread_bytes, payload_len as u64);
    }

    // 3. Atomic file replacement (new inode, same filename and same file size): guard MUST invalidate.
    {
        let tmp = tempfile::tempdir().unwrap();
        let stage = tmp.path().join("stage_replace");
        let cache = extract_and_seed(&stage);
        let target_path = stage.join("payload.bin");

        let mut replacement = payload.clone();
        let last_slice_off = (5 * slice_size) as usize + 128;
        replacement[last_slice_off] ^= 0x80;
        let replacement_tmp = stage.join("replacement.tmp");
        std::fs::write(&replacement_tmp, &replacement).unwrap();
        std::fs::rename(&replacement_tmp, &target_path).unwrap();

        let mut c = cache.lock().unwrap();
        let verifier = c.checkout_verifier_for_set(&stage, &set);
        assert!(
            c.guard_for_path(&target_path).is_none(),
            "inode/mtime change from file replacement must invalidate VerifiedDiskFileGuard"
        );
        let vrep = verify_par2_set_with_mode(&set, &stage, Some(&verifier), true).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.files[0].damaged_slices, vec![5]);
        assert_eq!(vrep.disk_reread_bytes, payload_len as u64);
    }
}

#[tokio::test]
async fn nested_par2_parallel_multi_archive_slot_relocation_preserves_stream_cache() {
    // Two independent outer archives unpacked concurrently into parallel slots:
    // `archive_a.zip` holds multi-MiB `payload.bin`, while `archive_b.zip` holds `payload.par2`.
    let payload_len = 2 * 1024 * 1024 + 64 * 1024;
    let slice_size = 256 * 1024u64;
    let payload = deterministic_payload(payload_len, 0x9A4A_11E1_5107);
    let expected_sha = sha256_digest(&payload);

    let par2_build_tmp = tempfile::tempdir().unwrap();
    let src_payload = par2_build_tmp.path().join("payload.bin");
    std::fs::write(&src_payload, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&src_payload),
        par2_build_tmp.path(),
        "payload",
        slice_size,
        &[],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let mut h = PostProcTestHarness::new(
        tmp.path(),
        "parallel_multi_set_nested_par2",
        &["archive_a.zip", "archive_b.zip"],
    );
    h.no_deobfuscate();
    h.write_work_file(
        "archive_a.zip",
        &build_test_stored_zip_archive(&[("payload.bin", payload.as_slice())]),
    );
    h.write_work_file(
        "archive_b.zip",
        &build_test_stored_zip_archive(&[("payload.par2", par2_bytes.as_slice())]),
    );
    h.mark_all_completed(&["archive_a.zip", "archive_b.zip"]);
    let res = h.bytes_tried(payload_len as u64).run_ok().await;

    match res {
        PostProcResult::Completed {
            final_dir,
            par2_verify: par2_verify_reports,
            ..
        } => {
            assert_eq!(par2_verify_reports.len(), 1);
            let vrep = &par2_verify_reports[0];
            assert!(!vrep.needs_repair);
            assert!(
                vrep.disk_reread_bytes <= 16_384,
                "expected parallel slot unpack + pre-scan to avoid disk re-read, got {}",
                vrep.disk_reread_bytes
            );
            assert!(vrep.files[0].verified_without_reread);
            let final_bytes = std::fs::read(final_dir.join("payload.bin")).unwrap();
            assert_eq!(sha256_digest(&final_bytes), expected_sha);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

#[test]
fn nested_par2_prescans_trailing_rar5_par2_and_reuses_disk_verified_files_across_sets() {
    use nzbrush_core::archive::create_rar5_volumes;

    let slice_size = 128 * 1024u64;
    let payload = deterministic_payload((slice_size as usize) * 5, 0x51B1_1265_E755);

    let tmp = tempfile::tempdir().unwrap();
    let build_dir = tmp.path().join("build");
    std::fs::create_dir_all(&build_dir).unwrap();
    let shared_src = build_dir.join("shared.bin");
    let extra_src = build_dir.join("companion.bin");
    std::fs::write(&shared_src, &payload).unwrap();
    std::fs::write(&extra_src, b"companion-metadata-bytes-for-distinct-set-id").unwrap();

    let set_a_paths = create_par2_set(
        std::slice::from_ref(&shared_src),
        &build_dir,
        "set_a",
        slice_size,
        &[],
    )
    .unwrap();
    let set_b_paths = create_par2_set(
        &[shared_src.clone(), extra_src.clone()],
        &build_dir,
        "set_b",
        slice_size,
        &[],
    )
    .unwrap();
    let set_a_bytes = std::fs::read(&set_a_paths[0]).unwrap();

    // 1. Verify non-solid RAR5 pre-scan finds `set_a.par2` even when listed AFTER `shared.bin`.
    let rar_dir = tmp.path().join("rar_dir");
    let rar_vols = create_rar5_volumes(
        &[
            ("shared.bin", payload.as_slice()),
            ("set_a.par2", set_a_bytes.as_slice()),
        ],
        &rar_dir,
        &["outer.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let mut prescanned_cache = NestedPar2Cache::new();
    let reg_cnt = prescan_archive_par2_indices(
        &rar_vols[0],
        &rar_vols,
        &tmp.path().join("stage_rar"),
        false,
        &[],
        &mut prescanned_cache,
        None,
    );
    assert_eq!(reg_cnt, 1);
    assert!(prescanned_cache.has_registered_sets());

    // 2. Verify a disk-verified file in Set A records its guard + slice map so sibling Set B in
    //    the same directory reuses `shared.bin` with 0 re-read bytes!
    let verify_dir = tmp.path().join("verify_dir");
    std::fs::create_dir_all(&verify_dir).unwrap();
    std::fs::copy(&shared_src, verify_dir.join("shared.bin")).unwrap();
    std::fs::copy(&extra_src, verify_dir.join("companion.bin")).unwrap();

    let loaded_a = load_par2_files(&set_a_paths).unwrap();
    let set_a = loaded_a.values().next().unwrap();
    let loaded_b = load_par2_files(&set_b_paths).unwrap();
    let set_b = loaded_b.values().next().unwrap();
    assert_ne!(set_a.set_id, set_b.set_id);

    let mut cache = NestedPar2Cache::new();
    let verifier_a = cache.checkout_verifier_for_set(&verify_dir, set_a);
    let vrep_a = verify_par2_set_with_mode(set_a, &verify_dir, Some(&verifier_a), true).unwrap();
    assert!(!vrep_a.needs_repair);
    assert_eq!(vrep_a.disk_reread_bytes, payload.len() as u64);
    cache.checkin_verifier_after_verify(&verify_dir, set_a, verifier_a, &vrep_a);

    // Sibling Set B shares `shared.bin` (640 KiB) + `companion.bin` (44 B): only the 44-byte
    // unverified `companion.bin` is read from disk (`0` re-read on 640 KiB `shared.bin`!).
    let verifier_b = cache.checkout_verifier_for_set(&verify_dir, set_b);
    let vrep_b = verify_par2_set_with_mode(set_b, &verify_dir, Some(&verifier_b), true).unwrap();
    assert!(!vrep_b.needs_repair);
    assert_eq!(vrep_b.disk_reread_bytes, 44);
}

#[tokio::test]
async fn nested_par2_recursive_two_level_obfuscated_unpack_avoids_reread_across_both_rounds() {
    let slice_size = 128 * 1024u64;
    let movie_len = (slice_size as usize) * 8 + 4096; // > 1 MiB
    let companion_len = (slice_size as usize) * 4; // 512 KiB
    let movie_bytes = deterministic_payload(movie_len, 0x2EC0_2517_E002);
    let companion_bytes = deterministic_payload(companion_len, 0xC099_A210_2001);
    let expected_movie_sha = sha256_digest(&movie_bytes);
    let expected_comp_sha = sha256_digest(&companion_bytes);

    let build_tmp = tempfile::tempdir().unwrap();
    let movie_src = build_tmp.path().join("final_movie.mkv");
    let comp_src = build_tmp.path().join("companion.dat");
    std::fs::write(&movie_src, &movie_bytes).unwrap();
    std::fs::write(&comp_src, &companion_bytes).unwrap();

    // Round 2 PAR2 protects BOTH `final_movie.mkv` (extracted in round 2) AND `companion.dat`
    // (extracted in round 1), proving cross-round cache reuse without re-reading `companion.dat`!
    let round2_par2_paths = create_par2_set(
        &[movie_src.clone(), comp_src.clone()],
        build_tmp.path(),
        "round2",
        slice_size,
        &[],
    )
    .unwrap();
    let round2_par2_bytes = std::fs::read(&round2_par2_paths[0]).unwrap();

    // Inner archive puts `final_movie.mkv` BEFORE `round2.par2`.
    let inner_zip_bytes = build_test_stored_zip_archive(&[
        ("final_movie.mkv", movie_bytes.as_slice()),
        ("round2.par2", round2_par2_bytes.as_slice()),
    ]);
    let inner_zip_src = build_tmp.path().join("inner.zip");
    std::fs::write(&inner_zip_src, &inner_zip_bytes).unwrap();

    // Round 1 PAR2 protects `inner.zip` (which will be obfuscated as `a1b2c3d4.bin` inside outer.zip)
    // and `companion.dat`.
    let round1_par2_paths = create_par2_set(
        &[inner_zip_src.clone(), comp_src.clone()],
        build_tmp.path(),
        "round1",
        slice_size,
        &[],
    )
    .unwrap();
    let round1_par2_bytes = std::fs::read(&round1_par2_paths[0]).unwrap();

    let outer_zip_bytes = build_test_stored_zip_archive(&[
        ("a1b2c3d4.bin", inner_zip_bytes.as_slice()),
        ("companion.dat", companion_bytes.as_slice()),
        ("round1.par2", round1_par2_bytes.as_slice()),
    ]);

    let tmp = tempfile::tempdir().unwrap();
    let mut h = PostProcTestHarness::new(
        tmp.path(),
        "recursive_two_level_nested_par2",
        &["outer.zip"],
    );
    h.no_deobfuscate();
    h.write_work_file("outer.zip", &outer_zip_bytes);
    h.mark_all_completed(&["outer.zip"]);
    let res = h
        .bytes_tried((movie_len + companion_len) as u64)
        .run_ok()
        .await;

    match res {
        PostProcResult::Completed {
            final_dir,
            par2_verify: par2_verify_reports,
            par2_repair: par2_repair_reports,
            ..
        } => {
            assert_eq!(par2_verify_reports.len(), 2);
            assert!(
                par2_verify_reports[0].disk_reread_bytes <= 16_384,
                "round 1 expected <= 16384 disk_reread_bytes, got {}",
                par2_verify_reports[0].disk_reread_bytes
            );
            assert!(
                par2_verify_reports[1].disk_reread_bytes <= 16_384,
                "round 2 expected <= 16384 disk_reread_bytes (reusing companion.dat + streaming final_movie.mkv), got {}",
                par2_verify_reports[1].disk_reread_bytes
            );
            assert_eq!(par2_repair_reports.len(), 1);
            assert!(par2_repair_reports[0].all_zero_copy_renames);

            let out_movie = std::fs::read(final_dir.join("final_movie.mkv")).unwrap();
            let out_comp = std::fs::read(final_dir.join("companion.dat")).unwrap();
            assert_eq!(sha256_digest(&out_movie), expected_movie_sha);
            assert_eq!(sha256_digest(&out_comp), expected_comp_sha);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

fn read_published_single_file(storage: &str, expected_filename: &str) -> Vec<u8> {
    let storage_path = PathBuf::from(storage);
    if storage_path.is_file() {
        assert_eq!(
            storage_path.file_name().and_then(|s| s.to_str()),
            Some(expected_filename)
        );
        if let Some(parent) = storage_path.parent() {
            assert!(!parent.join("movie.par2").exists());
        }
        std::fs::read(&storage_path).unwrap()
    } else {
        assert!(!storage_path.join("movie.par2").exists());
        std::fs::read(storage_path.join(expected_filename)).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_p2_02_e2e_12_combo_zip_rar4_rar5_direct_unpack_nested_par2_zero_reread() {
    use crate::engine::AddJobOptions;
    use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};

    // Exact Codex P2-02 reproducer: 512 KiB `movie.mkv` + 8-slice `movie.par2` across
    // {ZIP, RAR4 compressed, RAR5 compressed} × {DirectUnpack OFF, ON} × {PAR2 before, after}.
    let movie_len = 512 * 1024usize;
    let slice_size = 64 * 1024u64;
    let movie_bytes = deterministic_payload(movie_len, 0x5032_0002_C0DE_CAFE);
    let expected_sha = sha256_digest(&movie_bytes);

    let par2_tmp = tempfile::tempdir().unwrap();
    let movie_src = par2_tmp.path().join("movie.mkv");
    std::fs::write(&movie_src, &movie_bytes).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&movie_src),
        par2_tmp.path(),
        "movie",
        slice_size,
        &[],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[0]).unwrap();

    for fmt in ["zip", "rar4", "rar5"] {
        for par2_before in [true, false] {
            let build_tmp = tempfile::tempdir().unwrap();
            let entries: Vec<(&str, &[u8])> = if par2_before {
                vec![
                    ("movie.par2", par2_bytes.as_slice()),
                    ("movie.mkv", movie_bytes.as_slice()),
                ]
            } else {
                vec![
                    ("movie.mkv", movie_bytes.as_slice()),
                    ("movie.par2", par2_bytes.as_slice()),
                ]
            };

            let archive_files: Vec<(String, PathBuf)> = match fmt {
                "zip" => {
                    let zp = build_tmp.path().join("outer.zip");
                    std::fs::write(&zp, build_test_stored_zip_archive(&entries)).unwrap();
                    vec![("outer.zip".to_string(), zp)]
                }
                "rar4" => create_rar4_volumes_real(
                    &entries,
                    build_tmp.path(),
                    &["outer.part1.rar".to_string(), "outer.part2.rar".to_string()],
                    true,
                    None,
                )
                .unwrap()
                .into_iter()
                .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), p))
                .collect(),
                "rar5" => create_rar5_volumes(
                    &entries,
                    build_tmp.path(),
                    &["outer.part1.rar".to_string(), "outer.part2.rar".to_string()],
                    true,
                    None,
                )
                .unwrap()
                .into_iter()
                .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), p))
                .collect(),
                _ => unreachable!(),
            };

            let tag = format!("p202_{fmt}_pbefore_{par2_before}");
            let (nzb, bodies) =
                build_e2e_nzb_and_yenc_articles(&tag, &archive_files, 32 * 1024, &HashSet::new());
            let bodies_arc = Arc::new(bodies);

            for direct_unpack in [false, true] {
                let case_label =
                    format!("fmt={fmt}, direct_unpack={direct_unpack}, par2_before={par2_before}");
                let run_tmp = tempfile::tempdir().unwrap();
                let (_eng, _id, hist) = run_e2e_direct_unpack_job(
                    run_tmp.path().join("data"),
                    Arc::clone(&bodies_arc),
                    2,
                    "Movie.nzb",
                    &nzb,
                    AddJobOptions {
                        name: Some(format!("Movie_{tag}_du_{direct_unpack}")),
                        ..Default::default()
                    },
                    |cfg| cfg.direct_unpack = direct_unpack,
                )
                .await;

                assert_eq!(
                    hist.status, "Completed",
                    "{case_label}: fail_message={}",
                    hist.fail_message
                );
                let actual_movie = read_published_single_file(&hist.storage, "movie.mkv");
                assert_eq!(actual_movie.len(), movie_len, "{case_label}");
                assert_eq!(sha256_digest(&actual_movie), expected_sha, "{case_label}");

                let perf = hist.perf_telemetry.as_ref().expect("perf_telemetry");
                assert_eq!(
                    perf.par2_reread_bytes, 0,
                    "{case_label}: expected par2_reread_bytes == 0, got {} (stage_log={:?})",
                    perf.par2_reread_bytes, hist.stage_log
                );

                let repair_stage = hist
                    .stage_log
                    .iter()
                    .find(|s| s.name == "Repair")
                    .unwrap_or_else(|| {
                        panic!("{case_label}: missing Repair stage in {:?}", hist.stage_log)
                    });
                assert!(
                    repair_stage
                        .actions
                        .iter()
                        .any(|a| a.contains("8/8 slices valid (reread=0B)")),
                    "{case_label}: expected 8/8 slices valid (reread=0B), got {:?}",
                    repair_stage.actions
                );

                if direct_unpack && fmt != "zip" {
                    let unpack_stage = hist
                        .stage_log
                        .iter()
                        .find(|s| s.name == "Unpack")
                        .expect("Unpack stage");
                    assert!(
                        unpack_stage
                            .actions
                            .iter()
                            .any(|a| a.contains("Direct Unpack completed")),
                        "{case_label}: expected Direct Unpack reuse, got {:?}",
                        unpack_stage.actions
                    );
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rar4_rar5_wrong_password_retry_and_corrupt_inner_slice_repair_never_poison_nested_par2_cache(
) {
    use crate::engine::AddJobOptions;
    use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};

    let movie_len = 512 * 1024usize;
    let slice_size = 64 * 1024u64;
    let clean_movie = deterministic_payload(movie_len, 0x77AA_BBCC_DDEE_0011);
    let expected_sha = sha256_digest(&clean_movie);

    let par2_tmp = tempfile::tempdir().unwrap();
    let movie_src = par2_tmp.path().join("movie.mkv");
    std::fs::write(&movie_src, &clean_movie).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&movie_src),
        par2_tmp.path(),
        "movie",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    assert_eq!(par2_paths.len(), 2);
    let idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let rec_name = par2_paths[1]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let rec_bytes = std::fs::read(&par2_paths[1]).unwrap();

    // 1. Wrong-password retry across RAR4 & RAR5 (`DU OFF` & `DU ON`, `PAR2 after`):
    //    `password_file` lists 2 wrong candidate passwords BEFORE the real password!
    for fmt in ["rar4", "rar5"] {
        let build_tmp = tempfile::tempdir().unwrap();
        let entries: Vec<(&str, &[u8])> = vec![
            ("movie.mkv", clean_movie.as_slice()),
            ("movie.par2", idx_bytes.as_slice()),
        ];
        let vols = if fmt == "rar4" {
            create_rar4_volumes_real(
                &entries,
                build_tmp.path(),
                &["enc.part1.rar".to_string(), "enc.part2.rar".to_string()],
                true,
                Some("real-nested-pw-99"),
            )
            .unwrap()
        } else {
            create_rar5_volumes(
                &entries,
                build_tmp.path(),
                &["enc.part1.rar".to_string(), "enc.part2.rar".to_string()],
                true,
                Some("real-nested-pw-99"),
            )
            .unwrap()
        };
        let archive_files: Vec<(String, PathBuf)> = vols
            .into_iter()
            .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), p))
            .collect();
        let (nzb, bodies) = build_e2e_nzb_and_yenc_articles(
            &format!("pw_retry_{fmt}"),
            &archive_files,
            32 * 1024,
            &HashSet::new(),
        );
        let bodies_arc = Arc::new(bodies);

        for direct_unpack in [false, true] {
            let label = format!("pw_retry fmt={fmt} du={direct_unpack}");
            let run_tmp = tempfile::tempdir().unwrap();
            let pw_file = run_tmp.path().join("passwords.txt");
            std::fs::write(
                &pw_file,
                "wrong-candidate-1\nwrong-candidate-2\nreal-nested-pw-99\n",
            )
            .unwrap();
            let (_eng, _id, hist) = run_e2e_direct_unpack_job(
                run_tmp.path().join("data"),
                Arc::clone(&bodies_arc),
                2,
                "EncMovie.nzb",
                &nzb,
                AddJobOptions::default(),
                |cfg| {
                    cfg.direct_unpack = direct_unpack;
                    cfg.password_file = Some(pw_file);
                },
            )
            .await;

            assert_eq!(
                hist.status, "Completed",
                "{label}: fail={}",
                hist.fail_message
            );
            let actual = read_published_single_file(&hist.storage, "movie.mkv");
            assert_eq!(sha256_digest(&actual), expected_sha, "{label}");
            let perf = hist.perf_telemetry.as_ref().expect("perf_telemetry");
            assert_eq!(
                perf.par2_reread_bytes, 0,
                "{label}: wrong-password retries must never poison cache or force reread (got {})",
                perf.par2_reread_bytes
            );
        }
    }

    // 2. Corrupt-inner-slice detection & repair across RAR4 & RAR5 (`DU OFF` & `DU ON`,
    //    `PAR2 before` & `PAR2 after`): damage 2 inner slices inside `movie.mkv` before packing.
    let mut damaged_movie = clean_movie.clone();
    let s2_off = (2 * slice_size) as usize + 256;
    for b in &mut damaged_movie[s2_off..s2_off + 128] {
        *b ^= 0xCC;
    }
    let s5_off = (5 * slice_size) as usize + 512;
    for b in &mut damaged_movie[s5_off..s5_off + 128] {
        *b ^= 0x33;
    }
    assert_ne!(sha256_digest(&damaged_movie), expected_sha);

    for fmt in ["rar4", "rar5"] {
        for par2_before in [true, false] {
            let build_tmp = tempfile::tempdir().unwrap();
            let entries: Vec<(&str, &[u8])> = if par2_before {
                vec![
                    ("movie.par2", idx_bytes.as_slice()),
                    (rec_name.as_str(), rec_bytes.as_slice()),
                    ("movie.mkv", damaged_movie.as_slice()),
                ]
            } else {
                vec![
                    ("movie.mkv", damaged_movie.as_slice()),
                    ("movie.par2", idx_bytes.as_slice()),
                    (rec_name.as_str(), rec_bytes.as_slice()),
                ]
            };
            let vols = if fmt == "rar4" {
                create_rar4_volumes_real(
                    &entries,
                    build_tmp.path(),
                    &["dmg.part1.rar".to_string(), "dmg.part2.rar".to_string()],
                    true,
                    None,
                )
                .unwrap()
            } else {
                create_rar5_volumes(
                    &entries,
                    build_tmp.path(),
                    &["dmg.part1.rar".to_string(), "dmg.part2.rar".to_string()],
                    true,
                    None,
                )
                .unwrap()
            };
            let archive_files: Vec<(String, PathBuf)> = vols
                .into_iter()
                .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), p))
                .collect();
            let (nzb, bodies) = build_e2e_nzb_and_yenc_articles(
                &format!("dmg_{fmt}_{par2_before}"),
                &archive_files,
                32 * 1024,
                &HashSet::new(),
            );
            let bodies_arc = Arc::new(bodies);

            for direct_unpack in [false, true] {
                let label =
                    format!("inner_repair fmt={fmt} du={direct_unpack} par2_before={par2_before}");
                let run_tmp = tempfile::tempdir().unwrap();
                let (_eng, _id, hist) = run_e2e_direct_unpack_job(
                    run_tmp.path().join("data"),
                    Arc::clone(&bodies_arc),
                    2,
                    "DamagedInner.nzb",
                    &nzb,
                    AddJobOptions::default(),
                    |cfg| cfg.direct_unpack = direct_unpack,
                )
                .await;

                assert_eq!(
                    hist.status, "Completed",
                    "{label}: fail={}",
                    hist.fail_message
                );
                let repaired = read_published_single_file(&hist.storage, "movie.mkv");
                assert_eq!(sha256_digest(&repaired), expected_sha, "{label}");

                let perf = hist.perf_telemetry.as_ref().expect("perf_telemetry");
                // Only the 2 damaged slices (`<= 2 * 64 KiB`) may be scanned in Phase 2 — the 6
                // intact slices must be served from the streaming NestedPar2Cache!
                assert!(
                    perf.par2_reread_bytes <= 2 * slice_size,
                    "{label}: expected par2_reread_bytes <= {}, got {}",
                    2 * slice_size,
                    perf.par2_reread_bytes
                );
                let repair_stage = hist
                    .stage_log
                    .iter()
                    .find(|s| s.name == "Repair")
                    .expect("Repair stage");
                assert!(
                    repair_stage
                        .actions
                        .iter()
                        .any(|a| a.contains("6/8 slices valid")),
                    "{label}: expected 6/8 slices valid before repair, got {:?}",
                    repair_stage.actions
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_unpack_streams_over_8mib_par2_first_and_preserves_cache_across_multiset_slot_parking(
) {
    use crate::engine::AddJobOptions;
    use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};

    // 1. 9 MiB payload (> 8 MiB late-PAR2 retention cap!) with `movie.par2` BEFORE `movie.mkv`
    //    on both compressed RAR4 and compressed RAR5 with `DirectUnpack ON` -> pure O(1)-RAM
    //    streaming verification (`par2_reread_bytes == 0`).
    let large_len = 9 * 1024 * 1024usize;
    let large_slice = 512 * 1024u64;
    let large_movie = deterministic_payload(large_len, 0x9988_7766_5544_3322);
    let large_sha = sha256_digest(&large_movie);

    let par2_tmp = tempfile::tempdir().unwrap();
    let large_src = par2_tmp.path().join("movie.mkv");
    std::fs::write(&large_src, &large_movie).unwrap();
    let large_par2_paths = create_par2_set(
        std::slice::from_ref(&large_src),
        par2_tmp.path(),
        "movie",
        large_slice,
        &[],
    )
    .unwrap();
    let large_par2_bytes = std::fs::read(&large_par2_paths[0]).unwrap();

    for fmt in ["rar4", "rar5"] {
        let build_tmp = tempfile::tempdir().unwrap();
        let entries: Vec<(&str, &[u8])> = vec![
            ("movie.par2", large_par2_bytes.as_slice()),
            ("movie.mkv", large_movie.as_slice()),
        ];
        let vols = if fmt == "rar4" {
            // Single volume so `movie.par2` completes sequentially before 9 MiB `movie.mkv` begins.
            create_rar4_volumes_real(
                &entries,
                build_tmp.path(),
                &["large.rar".to_string()],
                true,
                None,
            )
            .unwrap()
        } else {
            create_rar5_volumes(
                &entries,
                build_tmp.path(),
                &["large.rar".to_string()],
                true,
                None,
            )
            .unwrap()
        };
        let archive_files: Vec<(String, PathBuf)> = vols
            .into_iter()
            .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), p))
            .collect();
        let (nzb, bodies) = build_e2e_nzb_and_yenc_articles(
            &format!("large9m_{fmt}"),
            &archive_files,
            256 * 1024,
            &HashSet::new(),
        );
        let run_tmp = tempfile::tempdir().unwrap();
        let (_eng, _id, hist) = run_e2e_direct_unpack_job(
            run_tmp.path().join("data"),
            Arc::new(bodies),
            2,
            "Large9M.nzb",
            &nzb,
            AddJobOptions::default(),
            |_| {},
        )
        .await;

        assert_eq!(hist.status, "Completed");
        let actual = read_published_single_file(&hist.storage, "movie.mkv");
        assert_eq!(sha256_digest(&actual), large_sha);
        assert_eq!(
            hist.perf_telemetry.as_ref().unwrap().par2_reread_bytes,
            0,
            "9 MiB PAR2-first {fmt} DirectUnpack must stream-verify with 0 disk reread"
        );
    }

    // 2. Multi-set `DirectUnpacker` where Set 0 (`Z_Set.rar`, inline root) downloads BEFORE Set 1
    //    (`A_Set.rar`, `.du_set_1`), forcing `du_reuse.rs` to park inline root Set 0 into
    //    `.du_set_0` and relocate Set 1 -> root then Set 0 -> root, while Set 0 holds `ep2.mkv`
    //    and Set 1 holds `ep1.mkv` + `season.par2` (`DU ON + cross-set PAR2 after`!).
    let ep1 = deterministic_payload(256 * 1024, 0x1111_2222_3333_4444);
    let ep2 = deterministic_payload(256 * 1024, 0x5555_6666_7777_8888);
    let ms_tmp = tempfile::tempdir().unwrap();
    let ep1_src = ms_tmp.path().join("ep1.mkv");
    let ep2_src = ms_tmp.path().join("ep2.mkv");
    std::fs::write(&ep1_src, &ep1).unwrap();
    std::fs::write(&ep2_src, &ep2).unwrap();
    let season_par2 =
        create_par2_set(&[ep1_src, ep2_src], ms_tmp.path(), "season", 64 * 1024, &[]).unwrap();
    let season_par2_bytes = std::fs::read(&season_par2[0]).unwrap();

    let build_ms = tempfile::tempdir().unwrap();
    let z_vols = create_rar5_volumes(
        &[("ep2.mkv", ep2.as_slice())],
        build_ms.path(),
        &["Z_Set.rar".to_string()],
        true,
        None,
    )
    .unwrap();
    let a_vols = create_rar5_volumes(
        &[
            ("ep1.mkv", ep1.as_slice()),
            ("season.par2", season_par2_bytes.as_slice()),
        ],
        build_ms.path(),
        &["A_Set.rar".to_string()],
        true,
        None,
    )
    .unwrap();
    let ms_files = vec![
        ("Z_Set.rar".to_string(), z_vols[0].clone()),
        ("A_Set.rar".to_string(), a_vols[0].clone()),
    ];
    let (nzb, bodies) = build_e2e_nzb_and_yenc_articles(
        "multiset_park_par2",
        &ms_files,
        32 * 1024,
        &HashSet::new(),
    );
    let run_ms = tempfile::tempdir().unwrap();
    let (_eng, _id, hist) = run_e2e_direct_unpack_job(
        run_ms.path().join("data"),
        Arc::new(bodies),
        1,
        "SeasonNested.nzb",
        &nzb,
        AddJobOptions::default(),
        |_| {},
    )
    .await;

    assert_eq!(hist.status, "Completed");
    let final_dir = PathBuf::from(&hist.storage);
    assert_eq!(
        sha256_digest(&std::fs::read(final_dir.join("ep1.mkv")).unwrap()),
        sha256_digest(&ep1)
    );
    assert_eq!(
        sha256_digest(&std::fs::read(final_dir.join("ep2.mkv")).unwrap()),
        sha256_digest(&ep2)
    );
    assert_eq!(
        hist.perf_telemetry.as_ref().unwrap().par2_reread_bytes,
        0,
        "cross-set DirectUnpack inline-root parking (.du_set_0) + .du_set_1 merge must verify with 0 reread"
    );
}
