use super::super::packets::*;
use super::super::repair::*;
use super::super::streaming::*;
use super::super::verify::*;
use std::collections::HashSet;
use tempfile::tempdir;

fn gen_unique_par2_bytes(len: usize, mut state: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[test]
fn test_phase2_streaming_cache_full_hit_multi_file_obfuscated_and_zero_copy_rename() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    // 3 files of distinct sizes (including a partial tail slice), totaling 775,163 bytes (~757 KiB).
    let files_spec: [(&str, &str, usize, u64); 3] = [
        (
            "movie.part01.rar",
            "obf_a1b2c3d4.bin",
            16 * 16_384,
            0x1111_2222_3333_4445,
        ),
        (
            "movie.part02.rar",
            "obf_e5f60718.bin",
            18 * 16_384 + 5_115,
            0x5555_6666_7777_8889,
        ),
        (
            "movie.part03.rar",
            "obf_9a0b1c2d.bin",
            13 * 16_384,
            0x9999_AAAA_BBBB_CCCD,
        ),
    ];

    let mut canon_paths = Vec::new();
    let mut datas = Vec::new();
    for &(canon, _, len, seed) in &files_spec {
        let data = gen_unique_par2_bytes(len, seed);
        let p = dir.path().join(canon);
        std::fs::write(&p, &data).unwrap();
        canon_paths.push(p);
        datas.push(data);
    }
    let total_file_bytes: u64 = datas.iter().map(|d| d.len() as u64).sum();

    let par2_paths = create_par2_set(
        &canon_paths,
        dir.path(),
        "obf_multi_stream",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Obfuscate all 3 files on disk and populate `StreamingPar2Verifier` via `hash_16k` alias bind.
    let mut obf_paths = Vec::new();
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    for (idx, &(_, obf, _, _)) in files_spec.iter().enumerate() {
        let obf_path = dir.path().join(obf);
        std::fs::rename(&canon_paths[idx], &obf_path).unwrap();
        let bound = sv
            .try_bind_by_prefix(obf, &datas[idx][..16_384], None)
            .expect("obfuscated file must bind by unique hash_16k");
        assert_eq!(bound.length, datas[idx].len() as u64);
        sv.feed_contiguous_range(obf, 0, &datas[idx], datas[idx].len() as u64);
        obf_paths.push(obf_path);
    }

    // Baseline without streaming cache reads all 16 KiB prefixes + full file bodies.
    let baseline = verify_par2_set_with_exclusions_and_threads_cancellable(
        set,
        dir.path(),
        None,
        false,
        &HashSet::new(),
        0,
        None,
    )
    .unwrap();
    assert_eq!(baseline.missing_or_damaged_slices, 0);
    assert_eq!(
        baseline.disk_reread_bytes,
        (16_384 * files_spec.len() as u64) + total_file_bytes
    );
    assert!(baseline.files.iter().all(|f| !f.verified_without_reread));

    // Path 1: single-set combined `verify_par2_set_with_exclusions_and_threads_cancellable`.
    let vrep_combined = verify_par2_set_with_exclusions_and_threads_cancellable(
        set,
        dir.path(),
        Some(&sv),
        false,
        &HashSet::new(),
        0,
        None,
    )
    .unwrap();
    assert_eq!(vrep_combined.missing_or_damaged_slices, 0);
    assert_eq!(vrep_combined.valid_slices, vrep_combined.total_slices);
    assert!(vrep_combined.needs_repair);
    assert!(vrep_combined.repairable);
    assert_eq!(
        vrep_combined.disk_reread_bytes,
        16_384 * files_spec.len() as u64,
        "full streaming hit must only read 16 KiB prefix per obfuscated file ({}B vs baseline {}B)",
        vrep_combined.disk_reread_bytes,
        baseline.disk_reread_bytes
    );
    for (idx, &(canon, _, _, _)) in files_spec.iter().enumerate() {
        let st = vrep_combined
            .files
            .iter()
            .find(|f| f.filename == canon)
            .unwrap();
        assert!(
            st.verified_without_reread,
            "{canon} verified_without_reread"
        );
        assert_eq!(st.matched_source_path.as_ref(), Some(&obf_paths[idx]));
        assert!(st.damaged_slices.is_empty());
        assert!(st.needs_reconstruction);
    }

    // Path 2: explicit Phase 1 + `verify_par2_set_phase2_with_streaming_cancellable`.
    let mut vrep_explicit =
        verify_par2_set_phase1_cancellable(set, dir.path(), Some(&sv), false, None).unwrap();
    assert_eq!(vrep_explicit.disk_reread_bytes, 0);
    assert!(vrep_explicit.needs_repair);
    verify_par2_set_phase2_with_streaming_cancellable(
        set,
        dir.path(),
        &mut vrep_explicit,
        Some(&sv),
        &HashSet::new(),
        None,
    )
    .unwrap();
    assert_eq!(vrep_explicit.missing_or_damaged_slices, 0);
    assert_eq!(vrep_explicit.valid_slices, vrep_explicit.total_slices);
    assert_eq!(
        vrep_explicit.disk_reread_bytes,
        16_384 * files_spec.len() as u64
    );
    for (idx, &(canon, _, _, _)) in files_spec.iter().enumerate() {
        let st = vrep_explicit
            .files
            .iter()
            .find(|f| f.filename == canon)
            .unwrap();
        assert!(
            st.verified_without_reread,
            "{canon} verified_without_reread"
        );
        assert_eq!(st.matched_source_path.as_ref(), Some(&obf_paths[idx]));
        assert!(st.damaged_slices.is_empty());
    }

    // Zero-copy rename via `repair_par2_set_cancellable` completes cleanly with 0 disk read bytes.
    let rrep =
        repair_par2_set_cancellable(set, dir.path(), &vrep_explicit, true, 0, 64, None).unwrap();
    assert_eq!(rrep.repaired_slices, 0);
    assert_eq!(rrep.disk_read_bytes, 0);
    assert!(rrep.verified_after_repair);
    assert!(rrep.all_zero_copy_renames);
    for (idx, p) in canon_paths.iter().enumerate() {
        assert_eq!(std::fs::read(p).unwrap(), datas[idx]);
        assert!(!obf_paths[idx].exists());
    }
}

#[test]
fn test_phase2_streaming_cache_partial_hit_reads_only_uncached_slices() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;
    // 8 full slices + 1 partial tail slice (3,333 bytes) = 9 slices total (134,405 bytes).
    let tail_len = 3_333usize;
    let total_len = 8 * slice_size as usize + tail_len;
    let data = gen_unique_par2_bytes(total_len, 0x243F_6A88_85A3_08D3);

    let canon = dir.path().join("partial_target.mkv");
    std::fs::write(&canon, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&canon),
        dir.path(),
        "obf_partial",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let obf_name = "778899aabbcc.dat";
    let obf_path = dir.path().join(obf_name);
    std::fs::rename(&canon, &obf_path).unwrap();

    // Cache non-contiguous slices [0, 1, 2, 3, 6] -> leaves [4, 5, 7, 8] uncached
    // (exercises both sequential uncached reads and seeking over cached slice 6 + partial tail).
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    sv.try_bind_by_prefix(obf_name, &data[..16_384], None)
        .expect("must bind obfuscated alias");
    sv.feed_contiguous_range(
        obf_name,
        0,
        &data[..4 * slice_size as usize],
        total_len as u64,
    );
    sv.feed_contiguous_range(
        obf_name,
        6 * slice_size,
        &data[6 * slice_size as usize..7 * slice_size as usize],
        total_len as u64,
    );

    let uncached_bytes = 3 * slice_size + tail_len as u64;
    let vrep = verify_par2_set_cancellable(set, dir.path(), Some(&sv), false, None).unwrap();
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert_eq!(vrep.valid_slices, 9);
    assert_eq!(
        vrep.disk_reread_bytes,
        16_384 + uncached_bytes,
        "partial hit must read only 16 KiB prefix + uncached slices (not full {}B file)",
        total_len
    );
    assert!(vrep.disk_reread_bytes < 16_384 + total_len as u64);
    assert!(!vrep.files[0].verified_without_reread);
    assert_eq!(vrep.files[0].matched_source_path.as_ref(), Some(&obf_path));
    assert!(vrep.files[0].damaged_slices.is_empty());

    let rrep = repair_par2_set_cancellable(set, dir.path(), &vrep, true, 0, 64, None).unwrap();
    assert_eq!(rrep.repaired_slices, 0);
    assert_eq!(rrep.disk_read_bytes, 0);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&canon).unwrap(), data);
    assert!(!obf_path.exists());
}

#[test]
fn test_phase2_streaming_cache_negative_corrupt_uncached_and_cached_false() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;
    let total_len = 8 * slice_size as usize;
    let data = gen_unique_par2_bytes(total_len, 0x1319_8A2E_0370_7345);

    let canon = dir.path().join("neg_ctrl.bin");
    std::fs::write(&canon, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&canon),
        dir.path(),
        "neg_ctrl",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let obf_name = "dead00beef.bin";
    let obf_path = dir.path().join(obf_name);
    std::fs::remove_file(&canon).unwrap();

    // Negative control 1: partial cache [0..4] + corrupted uncached slice 6 on disk.
    // Fast pass must detect mismatch, fall back cleanly to full-disk check, and report exact slice 6.
    let mut corrupt_s6 = data.clone();
    corrupt_s6[6 * slice_size as usize + 123] ^= 0xFF;
    std::fs::write(&obf_path, &corrupt_s6).unwrap();

    let mut sv_partial = StreamingPar2Verifier::default();
    sv_partial.register_set(set);
    sv_partial
        .try_bind_by_prefix(obf_name, &data[..16_384], None)
        .unwrap();
    sv_partial.feed_contiguous_range(
        obf_name,
        0,
        &data[..4 * slice_size as usize],
        total_len as u64,
    );

    let vrep1 =
        verify_par2_set_cancellable(set, dir.path(), Some(&sv_partial), false, None).unwrap();
    assert!(vrep1.needs_repair);
    assert!(vrep1.repairable);
    assert_eq!(vrep1.missing_or_damaged_slices, 1);
    assert_eq!(vrep1.files[0].damaged_slices, vec![6]);
    assert!(!vrep1.files[0].verified_without_reread);
    assert_eq!(vrep1.files[0].matched_source_path.as_ref(), Some(&obf_path));
    assert!(vrep1.disk_reread_bytes >= 16_384 + total_len as u64);

    // Negative control 2a: `sv` contains a `false` cached slice (slice 3) while disk is actually intact.
    // Must bypass streaming fast pass, run full-disk check, and report intact (0 damaged).
    std::fs::write(&obf_path, &data).unwrap();
    let mut sv_false = StreamingPar2Verifier::default();
    sv_false.register_set(set);
    sv_false
        .try_bind_by_prefix(obf_name, &data[..16_384], None)
        .unwrap();
    let cached_with_false: Vec<(usize, bool)> = (0..8).map(|s| (s, s != 3)).collect();
    sv_false.record_verified_slices(obf_name, &cached_with_false);

    let vrep2a =
        verify_par2_set_cancellable(set, dir.path(), Some(&sv_false), false, None).unwrap();
    assert_eq!(vrep2a.missing_or_damaged_slices, 0);
    assert_eq!(vrep2a.valid_slices, 8);
    assert!(!vrep2a.files[0].verified_without_reread);
    assert_eq!(
        vrep2a.disk_reread_bytes,
        16_384 + total_len as u64,
        "cached false slice must force full-disk verification"
    );

    // Negative control 2b: `sv` contains a `false` cached slice AND disk slice 3 is genuinely corrupt.
    let mut corrupt_s3 = data.clone();
    corrupt_s3[3 * slice_size as usize + 77] ^= 0xAA;
    std::fs::write(&obf_path, &corrupt_s3).unwrap();
    let vrep2b =
        verify_par2_set_cancellable(set, dir.path(), Some(&sv_false), false, None).unwrap();
    assert_eq!(vrep2b.missing_or_damaged_slices, 1);
    assert_eq!(vrep2b.files[0].damaged_slices, vec![3]);
    assert!(!vrep2b.files[0].verified_without_reread);
    assert!(vrep2b.disk_reread_bytes >= 16_384 + total_len as u64);
}

#[test]
fn test_phase2_streaming_cache_negative_full_md5_detects_tampered_disk() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;
    let total_len = 6 * slice_size as usize;
    let data = gen_unique_par2_bytes(total_len, 0xA409_3822_299F_31D1);

    let canon = dir.path().join("strict_md5.bin");
    std::fs::write(&canon, &data).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&canon),
        dir.path(),
        "strict_md5",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let obf_name = "cafef00d.bin";
    let obf_path = dir.path().join(obf_name);
    std::fs::remove_file(&canon).unwrap();

    // Populate `sv` with ALL slices cached `true` from the clean original bytes.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    sv.try_bind_by_prefix(obf_name, &data[..16_384], None)
        .unwrap();
    sv.feed_contiguous_range(obf_name, 0, &data, total_len as u64);

    // Tamper disk bytes past 16 KiB (slice 4) while keeping first 16 KiB intact so `hash_16k` matches!
    let mut tampered = data.clone();
    tampered[4 * slice_size as usize + 512] ^= 0xFF;
    std::fs::write(&obf_path, &tampered).unwrap();

    // Negative control 3: `full_md5_verify == true` MUST ignore streaming cache, read full file
    // from disk, and catch the tampered slice!
    let vrep = verify_par2_set_cancellable(set, dir.path(), Some(&sv), true, None).unwrap();
    assert!(vrep.full_md5_verified);
    assert_eq!(vrep.missing_or_damaged_slices, 1);
    assert_eq!(vrep.files[0].damaged_slices, vec![4]);
    assert!(!vrep.files[0].verified_without_reread);
    assert!(vrep.disk_reread_bytes >= 16_384 + total_len as u64);

    // Also verify explicit Phase 1 (`full_md5 = true`) + `verify_par2_set_phase2_with_streaming_cancellable`.
    let mut vrep_p2 =
        verify_par2_set_phase1_cancellable(set, dir.path(), Some(&sv), true, None).unwrap();
    verify_par2_set_phase2_with_streaming_cancellable(
        set,
        dir.path(),
        &mut vrep_p2,
        Some(&sv),
        &HashSet::new(),
        None,
    )
    .unwrap();
    assert_eq!(vrep_p2.missing_or_damaged_slices, 1);
    assert_eq!(vrep_p2.files[0].damaged_slices, vec![4]);
    assert!(!vrep_p2.files[0].verified_without_reread);
    assert!(vrep_p2.disk_reread_bytes >= 16_384 + total_len as u64);
}

#[test]
fn test_phase2_streaming_cache_negative_zero_prefix_mismatched_set_and_subdir_key() {
    let slice_size = 16_384u64;

    // Negative control 4: all-zero 16 KiB prefix (ISO-like image) refuses streaming alias cache.
    {
        let dir = tempdir().unwrap();
        let mut iso = vec![0u8; 4 * slice_size as usize];
        iso[16_384..].copy_from_slice(&gen_unique_par2_bytes(
            3 * slice_size as usize,
            0x082E_FA98_EC4E_6C89,
        ));
        iso[16_384..16_390].copy_from_slice(b"\x01CD001");
        let canon = dir.path().join("disc.iso");
        std::fs::write(&canon, &iso).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&canon),
            dir.path(),
            "zero_iso",
            slice_size,
            &[],
        )
        .unwrap();
        let sets = load_par2_files(&par2_paths).unwrap();
        let set = sets.values().next().unwrap();
        let fid = set.recovery_file_ids[0];
        let desc = &set.files[&fid];
        let csums = &set.checksums[&fid];

        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(set);
        sv.feed_contiguous_range("disc.iso", 0, &iso, iso.len() as u64);
        // Even for a canonically registered zero-prefix file with cached slices,
        // `get_cached_slice_status_for_verified_alias` MUST return `None`.
        assert!(
            sv.get_cached_slice_status_for_verified_alias(
                "disc.iso",
                &fid,
                desc.length,
                set.slice_size,
                desc.hash_16k,
                csums,
            )
            .is_none(),
            "all-zero 16 KiB prefix must always be refused by verified-alias cache lookup"
        );

        let obf = dir.path().join("obf_iso.bin");
        std::fs::rename(&canon, &obf).unwrap();
        assert!(sv
            .try_bind_by_prefix("obf_iso.bin", &iso[..16_384], None)
            .is_none());

        let vrep = verify_par2_set_cancellable(set, dir.path(), Some(&sv), false, None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert!(!vrep.files[0].verified_without_reread);
        assert_eq!(vrep.disk_reread_bytes, 16_384 + iso.len() as u64);
    }

    // Negative control 5: same `file_id` across two PAR2 sets with different `slice_size` / checksums
    // (plus snapshot-only empty `specs_by_id` guard).
    {
        let root = tempdir().unwrap();
        let dir1 = root.path().join("s1");
        let dir2 = root.path().join("s2");
        let work = root.path().join("work");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        let data = gen_unique_par2_bytes(4 * 16_384, 0x4528_21E6_38D0_1377);
        let p1 = dir1.join("shared_target.bin");
        let p2 = dir2.join("shared_target.bin");
        std::fs::write(&p1, &data).unwrap();
        std::fs::write(&p2, &data).unwrap();

        let par1 = create_par2_set(&[p1], &dir1, "set16k", 16_384, &[]).unwrap();
        let par2 = create_par2_set(&[p2], &dir2, "set32k", 32_768, &[]).unwrap();
        let set1 = load_par2_files(&par1)
            .unwrap()
            .into_values()
            .next()
            .unwrap();
        let set2 = load_par2_files(&par2)
            .unwrap()
            .into_values()
            .next()
            .unwrap();
        let fid1 = set1.recovery_file_ids[0];
        let fid2 = set2.recovery_file_ids[0];
        assert_eq!(
            fid1, fid2,
            "same file across different slice sizes shares PAR2 file_id"
        );
        assert_ne!(set1.slice_size, set2.slice_size);

        let obf_name = "obf_shared.bin";
        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(&set1);
        sv.try_bind_by_prefix(obf_name, &data[..16_384], None)
            .unwrap();
        sv.feed_contiguous_range(obf_name, 0, &data, data.len() as u64);

        let desc1 = &set1.files[&fid1];
        let csums1 = &set1.checksums[&fid1];
        let desc2 = &set2.files[&fid2];
        let csums2 = &set2.checksums[&fid2];

        // Exact match on `set1` succeeds.
        assert!(sv
            .get_cached_slice_status_for_verified_alias(
                obf_name,
                &fid1,
                desc1.length,
                set1.slice_size,
                desc1.hash_16k,
                csums1,
            )
            .is_some());

        // Mismatched `slice_size` / checksums on `set2` MUST be refused.
        assert!(
            sv.get_cached_slice_status_for_verified_alias(
                obf_name,
                &fid2,
                desc2.length,
                set2.slice_size,
                desc2.hash_16k,
                csums2,
            )
            .is_none(),
            "same file_id with different slice_size must be refused"
        );

        // Same `slice_size` + `file_id` but tampered checksum table MUST be refused.
        let mut bad_csums = csums1.clone();
        bad_csums[1].crc32 ^= 1;
        assert!(
            sv.get_cached_slice_status_for_verified_alias(
                obf_name,
                &fid1,
                desc1.length,
                set1.slice_size,
                desc1.hash_16k,
                &bad_csums,
            )
            .is_none(),
            "checksum-table mismatch must be refused"
        );

        // Snapshot-only verifier (`specs_by_id.is_empty()`) MUST refuse verified-alias lookup.
        let snap = sv.export_snapshot(false);
        let mut sv_snap_only = StreamingPar2Verifier::default();
        sv_snap_only.restore_snapshot(&snap);
        assert!(
            sv_snap_only
                .get_cached_slice_status_for_verified_alias(
                    obf_name,
                    &fid1,
                    desc1.length,
                    set1.slice_size,
                    desc1.hash_16k,
                    csums1,
                )
                .is_none(),
            "snapshot-only verifier with empty specs_by_id must refuse verified-alias lookup"
        );

        // End-to-end Phase 2 against `set2` with tampered slice 1 on disk must NOT trust `set1`'s cache!
        let mut tampered_s1 = data.clone();
        tampered_s1[40_000] ^= 0xFF;
        std::fs::write(work.join(obf_name), &tampered_s1).unwrap();
        let vrep2 = verify_par2_set_cancellable(&set2, &work, Some(&sv), false, None).unwrap();
        assert_eq!(vrep2.missing_or_damaged_slices, 1);
        assert_eq!(vrep2.files[0].damaged_slices, vec![1]);
        assert!(!vrep2.files[0].verified_without_reread);
        assert!(vrep2.disk_reread_bytes >= 16_384 + data.len() as u64);
    }

    // Negative control 6: subdirectory obfuscated file `sub/obf.bin` vs flat `obf.bin`.
    // Exact relative-path key is required; flat `obf.bin` cache must NOT match `sub/obf.bin`.
    {
        let dir = tempdir().unwrap();
        let data = gen_unique_par2_bytes(4 * slice_size as usize, 0xBE54_66CF_34E9_0C6D);
        let canon = dir.path().join("release_video.mkv");
        std::fs::write(&canon, &data).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&canon),
            dir.path(),
            "subdir_key",
            slice_size,
            &[],
        )
        .unwrap();
        let sets = load_par2_files(&par2_paths).unwrap();
        let set = sets.values().next().unwrap();
        std::fs::remove_file(&canon).unwrap();

        // Populate `sv` under flat key `"obf.bin"` ONLY.
        let mut sv_flat = StreamingPar2Verifier::default();
        sv_flat.register_set(set);
        sv_flat
            .try_bind_by_prefix("obf.bin", &data[..16_384], None)
            .unwrap();
        sv_flat.feed_contiguous_range("obf.bin", 0, &data, data.len() as u64);

        // Place tampered file at `sub/obf.bin` (intact first 16 KiB, corrupt slice 2).
        let sub_dir = dir.path().join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let sub_obf = sub_dir.join("obf.bin");
        let mut tampered_sub = data.clone();
        tampered_sub[2 * slice_size as usize + 64] ^= 0xFF;
        std::fs::write(&sub_obf, &tampered_sub).unwrap();

        let vrep_miss =
            verify_par2_set_cancellable(set, dir.path(), Some(&sv_flat), false, None).unwrap();
        assert_eq!(
            vrep_miss.missing_or_damaged_slices, 1,
            "flat obf.bin cache must NOT match sub/obf.bin"
        );
        assert_eq!(vrep_miss.files[0].damaged_slices, vec![2]);
        assert!(!vrep_miss.files[0].verified_without_reread);
        assert!(vrep_miss.disk_reread_bytes >= 16_384 + data.len() as u64);

        // When `sub/obf.bin` IS intact and bound under exact relative key `"sub/obf.bin"`, cache hits!
        std::fs::write(&sub_obf, &data).unwrap();
        let mut sv_exact = StreamingPar2Verifier::default();
        sv_exact.register_set(set);
        sv_exact
            .try_bind_by_prefix("sub/obf.bin", &data[..16_384], None)
            .unwrap();
        sv_exact.feed_contiguous_range("sub/obf.bin", 0, &data, data.len() as u64);

        let vrep_hit =
            verify_par2_set_cancellable(set, dir.path(), Some(&sv_exact), false, None).unwrap();
        assert_eq!(vrep_hit.missing_or_damaged_slices, 0);
        assert!(vrep_hit.files[0].verified_without_reread);
        assert_eq!(
            vrep_hit.files[0].matched_source_path.as_ref(),
            Some(&sub_obf)
        );
        assert_eq!(vrep_hit.disk_reread_bytes, 16_384);
    }
}

#[test]
fn test_compute_repair_stripe_and_batch_single_pass_and_budget_invariants() {
    let assert_within_effective_budget = |slice_size: usize, m: usize, max_memory_mb: usize| {
        let (stripe_size, batch_cap) =
            compute_repair_stripe_and_batch(slice_size, m, max_memory_mb);
        let effective_budget = max_memory_mb.max(1) * 1024 * 1024 * 3 / 4;
        let peak = (2 * m.max(1) + 2 * batch_cap) * stripe_size;
        assert_eq!(
            stripe_size % 2,
            0,
            "stripe_size must stay even for GF(2^16)"
        );
        assert!((1..=8).contains(&batch_cap));
        assert!(
            peak <= effective_budget,
            "peak buffer bytes ({peak}) exceeded effective_budget ({effective_budget}) for slice={slice_size}, m={m}, mem={max_memory_mb}MiB (stripe={stripe_size}, batch={batch_cap})"
        );
        (stripe_size, batch_cap)
    };

    // Existing tight-memory cases preserve exact peak <= effective_budget invariant.
    let (s_256, b_256) = assert_within_effective_budget(768_000, 100, 256);
    assert_eq!(s_256, 768_000);
    assert_eq!(b_256, 8);

    let (s_64, _) = assert_within_effective_budget(768_000, 140, 64);
    assert!(s_64 < 768_000);

    let (s_1, _) = assert_within_effective_budget(131_072, 10, 1);
    assert!(s_1 < 131_072);

    // Typical large-slice cases now fit in 1 single sequential pass (stripe_size == slice_size).
    for (slice_size, m, mem_mb) in [
        (3 * 1024 * 1024, 6, 256),
        (4 * 1024 * 1024, 6, 256),
        (8 * 1024 * 1024, 2, 256),
    ] {
        let (stripe_size, _) = assert_within_effective_budget(slice_size, m, mem_mb);
        assert_eq!(
            stripe_size, slice_size,
            "expected single-pass stripe_size == slice_size for slice={slice_size}, m={m}, mem={mem_mb}MiB"
        );
    }

    // Very large m with large slices gracefully splits into multiple stripes within effective_budget.
    let (s_large_m, _) = assert_within_effective_budget(4 * 1024 * 1024, 80, 256);
    assert!(
        s_large_m < 4 * 1024 * 1024,
        "m=80 with 4 MiB slices at 256 MiB must reduce stripe_size below slice_size"
    );

    // Slices above 16 MiB clamp cleanly at 16 MiB while honoring effective_budget.
    let (s_clamp, _) = assert_within_effective_budget(24 * 1024 * 1024, 1, 256);
    assert_eq!(s_clamp, 16 * 1024 * 1024);
}

#[test]
fn test_disk_signature_freshness_guard_phase1_and_phase2() {
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom, Write};
    use std::time::Duration;

    let slice_size = 16_384u64;
    let total_len = 4 * slice_size as usize;

    // 1. Phase 1 (canonical filename): intact cache hit, mtime tamper rejection, inode-replace rejection.
    {
        let dir = tempdir().unwrap();
        let data = gen_unique_par2_bytes(total_len, 0x1111_2222_3333_4444);
        let canon = dir.path().join("canon_guard.bin");
        std::fs::write(&canon, &data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&canon),
            dir.path(),
            "sig_guard_p1",
            slice_size,
            &[],
        )
        .unwrap();
        let set = load_par2_files(&par2_paths)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(&set);
        sv.feed_contiguous_range("canon_guard.bin", 0, &data, data.len() as u64);
        // Unrecorded signature defaults to true for legacy callers.
        assert!(sv.disk_signature_matches("canon_guard.bin", &canon));
        sv.record_file_disk_signature("canon_guard.bin", &canon);
        assert!(sv.disk_signature_matches("canon_guard.bin", &canon));

        // Intact canonical file: 0-reread streaming cache hit in Phase 1.
        let vrep_ok =
            verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
        assert_eq!(vrep_ok.missing_or_damaged_slices, 0);
        assert!(vrep_ok.files[0].verified_without_reread);
        assert_eq!(vrep_ok.disk_reread_bytes, 0);

        // Tamper 1 byte in slice 2 (past first 16 KiB) IN-PLACE (same length, same inode, bumped mtime).
        let orig_meta = std::fs::metadata(&canon).unwrap();
        let orig_mtime = orig_meta.modified().unwrap();
        #[cfg(unix)]
        let orig_ino = {
            use std::os::unix::fs::MetadataExt;
            orig_meta.ino()
        };
        let tamper_off = 2 * slice_size + 123;
        {
            let mut f = OpenOptions::new().write(true).open(&canon).unwrap();
            f.seek(SeekFrom::Start(tamper_off)).unwrap();
            f.write_all(&[data[tamper_off as usize] ^ 0xFF]).unwrap();
            f.set_modified(orig_mtime + Duration::from_secs(2)).unwrap();
        }
        let mtime_meta = std::fs::metadata(&canon).unwrap();
        assert_eq!(mtime_meta.len(), data.len() as u64);
        assert_ne!(mtime_meta.modified().unwrap(), orig_mtime);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(mtime_meta.ino(), orig_ino);
        }
        assert!(!sv.disk_signature_matches("canon_guard.bin", &canon));

        let vrep_mtime =
            verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
        assert_eq!(vrep_mtime.missing_or_damaged_slices, 1);
        assert_eq!(vrep_mtime.files[0].damaged_slices, vec![2]);
        assert!(!vrep_mtime.files[0].verified_without_reread);
        assert_eq!(vrep_mtime.disk_reread_bytes, data.len() as u64);

        // Replaced inode with IDENTICAL length AND IDENTICAL mtime, tampered byte in slice 3.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::write(&canon, &data).unwrap();
            sv.record_file_disk_signature("canon_guard.bin", &canon);
            let base_meta = std::fs::metadata(&canon).unwrap();
            let base_mtime = base_meta.modified().unwrap();
            let base_ino = base_meta.ino();

            let mut tampered = data.clone();
            tampered[3 * slice_size as usize + 77] ^= 0xAA;
            let sibling = dir.path().join("canon_guard.bin.replace_tmp");
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&sibling)
                    .unwrap();
                f.write_all(&tampered).unwrap();
                f.set_modified(base_mtime).unwrap();
            }
            std::fs::rename(&sibling, &canon).unwrap();

            let repl_meta = std::fs::metadata(&canon).unwrap();
            assert_eq!(repl_meta.len(), data.len() as u64);
            assert_eq!(repl_meta.modified().unwrap(), base_mtime);
            assert_ne!(repl_meta.ino(), base_ino);
            assert!(!sv.disk_signature_matches("canon_guard.bin", &canon));

            let vrep_ino =
                verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
            assert_eq!(vrep_ino.missing_or_damaged_slices, 1);
            assert_eq!(vrep_ino.files[0].damaged_slices, vec![3]);
            assert!(!vrep_ino.files[0].verified_without_reread);
            assert_eq!(vrep_ino.disk_reread_bytes, data.len() as u64);
        }

        // `invalidate_byte_range` and `clear_file_state` must clear recorded disk signatures.
        sv.invalidate_byte_range("canon_guard.bin", 0, 16);
        assert!(
            sv.disk_signature_matches("canon_guard.bin", &canon),
            "invalidate_byte_range must clear stale disk signature"
        );
        sv.record_file_disk_signature("canon_guard.bin", &canon);
        let other_tmp = dir.path().join("other_missing.bin");
        assert!(!sv.disk_signature_matches("canon_guard.bin", &other_tmp));
        sv.clear_file_state("canon_guard.bin");
        assert!(
            sv.disk_signature_matches("canon_guard.bin", &other_tmp),
            "clear_file_state must remove recorded disk signature"
        );
    }

    // 2. Phase 2 (obfuscated alias file): intact cache hit, mtime tamper rejection, inode-replace rejection.
    {
        let dir = tempdir().unwrap();
        let data = gen_unique_par2_bytes(total_len, 0x5555_6666_7777_8888);
        let canon = dir.path().join("release_payload.rar");
        std::fs::write(&canon, &data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&canon),
            dir.path(),
            "sig_guard_p2",
            slice_size,
            &[],
        )
        .unwrap();
        let set = load_par2_files(&par2_paths)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf_name = "obf_payload_99.bin";
        let obf = dir.path().join(obf_name);
        std::fs::rename(&canon, &obf).unwrap();

        let mut sv = StreamingPar2Verifier::default();
        sv.register_set(&set);
        sv.try_bind_by_prefix(obf_name, &data[..16_384], None)
            .unwrap();
        sv.feed_contiguous_range(obf_name, 0, &data, data.len() as u64);
        sv.record_file_disk_signature(obf_name, &obf);

        // Intact obfuscated file: Phase 2 hits streaming cache with 0 body reread (only 16 KiB hash_16k).
        let vrep_ok =
            verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
        assert_eq!(vrep_ok.missing_or_damaged_slices, 0);
        assert!(vrep_ok.files[0].verified_without_reread);
        assert_eq!(vrep_ok.disk_reread_bytes, 16_384);

        // Tamper slice 2 (past first 16 KiB) IN-PLACE (same length, same inode, bumped mtime).
        let orig_meta = std::fs::metadata(&obf).unwrap();
        let orig_mtime = orig_meta.modified().unwrap();
        #[cfg(unix)]
        let orig_ino = {
            use std::os::unix::fs::MetadataExt;
            orig_meta.ino()
        };
        let tamper_off = 2 * slice_size + 250;
        {
            let mut f = OpenOptions::new().write(true).open(&obf).unwrap();
            f.seek(SeekFrom::Start(tamper_off)).unwrap();
            f.write_all(&[data[tamper_off as usize] ^ 0xFF]).unwrap();
            f.set_modified(orig_mtime + Duration::from_secs(2)).unwrap();
        }
        let mtime_meta = std::fs::metadata(&obf).unwrap();
        assert_eq!(mtime_meta.len(), data.len() as u64);
        assert_ne!(mtime_meta.modified().unwrap(), orig_mtime);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(mtime_meta.ino(), orig_ino);
        }

        let vrep_mtime =
            verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
        assert_eq!(vrep_mtime.missing_or_damaged_slices, 1);
        assert_eq!(vrep_mtime.files[0].damaged_slices, vec![2]);
        assert!(!vrep_mtime.files[0].verified_without_reread);
        assert!(vrep_mtime.disk_reread_bytes >= 16_384 + data.len() as u64);

        // Replaced inode with IDENTICAL length AND IDENTICAL mtime, tampered byte in slice 3.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::write(&obf, &data).unwrap();
            sv.record_file_disk_signature(obf_name, &obf);
            let base_meta = std::fs::metadata(&obf).unwrap();
            let base_mtime = base_meta.modified().unwrap();
            let base_ino = base_meta.ino();

            let mut tampered = data.clone();
            tampered[3 * slice_size as usize + 512] ^= 0x55;
            let sibling = dir.path().join("obf_payload_99.bin.replace_tmp");
            {
                let mut f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&sibling)
                    .unwrap();
                f.write_all(&tampered).unwrap();
                f.set_modified(base_mtime).unwrap();
            }
            std::fs::rename(&sibling, &obf).unwrap();

            let repl_meta = std::fs::metadata(&obf).unwrap();
            assert_eq!(repl_meta.len(), data.len() as u64);
            assert_eq!(repl_meta.modified().unwrap(), base_mtime);
            assert_ne!(repl_meta.ino(), base_ino);

            let vrep_ino =
                verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
            assert_eq!(vrep_ino.missing_or_damaged_slices, 1);
            assert_eq!(vrep_ino.files[0].damaged_slices, vec![3]);
            assert!(!vrep_ino.files[0].verified_without_reread);
            assert!(vrep_ino.disk_reread_bytes >= 16_384 + data.len() as u64);

            // Same inode, identical length, and RESTORED identical mtime (`touch -r` / `rsync -t`
            // pattern): Unix `ctime` still advances on write + utimensat and invalidates the cache.
            std::fs::write(&obf, &data).unwrap();
            sv.record_file_disk_signature(obf_name, &obf);
            let ctime_base_meta = std::fs::metadata(&obf).unwrap();
            let ctime_base_mtime = ctime_base_meta.modified().unwrap();
            let ctime_base_ino = ctime_base_meta.ino();
            let ctime_base_pair = (ctime_base_meta.ctime(), ctime_base_meta.ctime_nsec());
            std::thread::sleep(Duration::from_millis(5));
            let ctime_off = 2 * slice_size + 777;
            {
                let mut f = OpenOptions::new().write(true).open(&obf).unwrap();
                f.seek(SeekFrom::Start(ctime_off)).unwrap();
                f.write_all(&[data[ctime_off as usize] ^ 0xAA]).unwrap();
                f.set_modified(ctime_base_mtime).unwrap();
            }
            let ctime_after_meta = std::fs::metadata(&obf).unwrap();
            assert_eq!(ctime_after_meta.len(), data.len() as u64);
            assert_eq!(ctime_after_meta.ino(), ctime_base_ino);
            assert_eq!(ctime_after_meta.modified().unwrap(), ctime_base_mtime);
            if (ctime_after_meta.ctime(), ctime_after_meta.ctime_nsec()) != ctime_base_pair {
                let vrep_ctime =
                    verify_par2_set_cancellable(&set, dir.path(), Some(&sv), false, None).unwrap();
                assert_eq!(vrep_ctime.missing_or_damaged_slices, 1);
                assert_eq!(vrep_ctime.files[0].damaged_slices, vec![2]);
                assert!(!vrep_ctime.files[0].verified_without_reread);
                assert!(vrep_ctime.disk_reread_bytes >= 16_384 + data.len() as u64);
            }
        }
    }
}
