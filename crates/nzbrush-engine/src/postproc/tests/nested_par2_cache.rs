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

/// Standard FIPS 180-4 SHA-256 digest for exact payload integrity verification in tests.
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn generate_deterministic_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = s.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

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
    let payload = generate_deterministic_payload(0x000A_11CE_5EED_0001, payload_len);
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
        let (mut cfg, store, mut job) =
            make_postproc_test_env(tmp.path(), &job_name, &[arch_filename.as_str()]);
        cfg.par2_full_md5_verify = full_md5_mode;

        match fmt_kind {
            "zip" => {
                let bytes = build_test_stored_zip_archive(&entries);
                std::fs::write(job.work_dir.join(&arch_filename), bytes).unwrap();
            }
            "tar" => {
                let bytes = build_test_tar_archive(&entries, true);
                std::fs::write(job.work_dir.join(&arch_filename), bytes).unwrap();
            }
            "7z" => {
                create_7z_volumes(&entries, &job.work_dir, "outer", 0, None, false).unwrap();
            }
            _ => unreachable!(),
        }
        mark_all_nzb_files_completed(
            &store,
            &job.nzo_id,
            &job.work_dir,
            &[arch_filename.as_str()],
        );

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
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
            &cfg,
            &store,
            &mut job,
            None,
            "alt.binaries.test",
            None,
            None,
            &faults,
            &cancel,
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
    let payload = generate_deterministic_payload(0x0BF0_5CA7_ED99, payload_len);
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

        let (cfg, store, mut job) = make_postproc_test_env(tmp.path(), &job_name, &["outer.zip"]);
        let zip_bytes = build_test_stored_zip_archive(&entries);
        std::fs::write(job.work_dir.join("outer.zip"), zip_bytes).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &["outer.zip"]);

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload_len as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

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
    let clean_payload = generate_deterministic_payload(0xC0FF_EE7E_CAFE, payload_len);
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
        let (mut cfg, store, mut job) =
            make_postproc_test_env(tmp.path(), "nested_corrupt_repair", &["outer.zip"]);
        cfg.deobfuscate_final_filenames = false;
        let zip_bytes = build_test_stored_zip_archive(&[
            ("payload.bin", damaged_payload.as_slice()),
            ("payload.par2", idx_bytes.as_slice()),
            (vol_name.as_str(), vol_bytes.as_slice()),
        ]);
        std::fs::write(job.work_dir.join("outer.zip"), zip_bytes).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &["outer.zip"]);

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload_len as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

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
    let payload = generate_deterministic_payload(0xD15C_60A4_D7E5, payload_len);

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
    let payload = generate_deterministic_payload(0x9A4A_11E1_5107, payload_len);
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
    let (mut cfg, store, mut job) = make_postproc_test_env(
        tmp.path(),
        "parallel_multi_set_nested_par2",
        &["archive_a.zip", "archive_b.zip"],
    );
    cfg.deobfuscate_final_filenames = false;
    std::fs::write(
        job.work_dir.join("archive_a.zip"),
        build_test_stored_zip_archive(&[("payload.bin", payload.as_slice())]),
    )
    .unwrap();
    std::fs::write(
        job.work_dir.join("archive_b.zip"),
        build_test_stored_zip_archive(&[("payload.par2", par2_bytes.as_slice())]),
    )
    .unwrap();
    mark_all_nzb_files_completed(
        &store,
        &job.nzo_id,
        &job.work_dir,
        &["archive_a.zip", "archive_b.zip"],
    );

    let faults = FaultInjector::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        payload_len as u64,
        None,
        None,
        None,
        &NoopPar2Fetcher,
        &faults,
        cancel,
    )
    .await
    .unwrap();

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
    let payload = generate_deterministic_payload(0x51B1_1265_E755, (slice_size as usize) * 5);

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
    let movie_bytes = generate_deterministic_payload(0x2EC0_2517_E002, movie_len);
    let companion_bytes = generate_deterministic_payload(0xC099_A210_2001, companion_len);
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
    let (mut cfg, store, mut job) = make_postproc_test_env(
        tmp.path(),
        "recursive_two_level_nested_par2",
        &["outer.zip"],
    );
    cfg.deobfuscate_final_filenames = false;
    cfg.recursive_unpack = true;
    std::fs::write(job.work_dir.join("outer.zip"), outer_zip_bytes).unwrap();
    mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &["outer.zip"]);

    let faults = FaultInjector::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        (movie_len + companion_len) as u64,
        None,
        None,
        None,
        &NoopPar2Fetcher,
        &faults,
        cancel,
    )
    .await
    .unwrap();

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
