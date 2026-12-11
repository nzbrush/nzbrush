use super::packets::*;
use super::repair::*;
use super::streaming::*;
use super::verify::*;
use crate::error::NzbError;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use tempfile::tempdir;

#[test]
fn test_repair_and_verify_cancellable_abort_immediately() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("cancel.bin");
    let data: Vec<u8> = (0..16_384).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "cancel_test",
        2048,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Corrupt slice 0 on disk
    let mut corrupt = data.clone();
    corrupt[0..64].fill(0xAA);
    std::fs::write(&f1, &corrupt).unwrap();

    let cancel = AtomicBool::new(true);
    assert!(matches!(
        verify_par2_set_cancellable(set, dir.path(), None, false, Some(&cancel)),
        Err(NzbError::Cancelled)
    ));

    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(matches!(
        repair_par2_set_cancellable(set, dir.path(), &vrep, true, 0, 64, Some(&cancel)),
        Err(NzbError::Cancelled)
    ));
}

#[test]
fn test_file_backed_recovery_and_tight_memory_multi_stripe_repair() {
    // Verify stripe + batch sizing across default and constrained memory budgets.
    let (stripe_256, batch_256) = compute_repair_stripe_and_batch(768_000, 100, 256);
    assert_eq!(stripe_256, 768_000);
    assert_eq!(batch_256, 8);

    let (stripe_64, batch_64) = compute_repair_stripe_and_batch(768_000, 140, 64);
    assert!(
        stripe_64 < 768_000,
        "64 MiB budget must split into multiple stripes"
    );
    assert_eq!(stripe_64 % 2, 0);
    let peak_64 = (2 * 140 + 2 * batch_64) * stripe_64;
    assert!(
        peak_64 <= 48 * 1024 * 1024,
        "64 MiB budget peak buffer allocation ({peak_64}) exceeded 48 MiB effective cap"
    );

    let (stripe_1, batch_1) = compute_repair_stripe_and_batch(131_072, 10, 1);
    assert!(
        stripe_1 < 131_072,
        "1 MiB budget must force multi-stripe repair"
    );
    assert_eq!(stripe_1 % 2, 0);
    assert!((2 * 10 + 2 * batch_1) * stripe_1 <= 1024 * 1024);

    // End-to-end file-backed recovery + multi-stripe repair at max_memory_mb = 1.
    let dir = tempdir().unwrap();
    let slice_size = 131_072u64; // 128 KiB -> forces >4 stripes with m = 10 and 1 MiB budget
    let f1 = dir.path().join("alpha.bin");
    let f2 = dir.path().join("beta.bin");
    // 12 slices in alpha.bin (1.5 MiB) + partial trailing slice in beta.bin (4.3 slices)
    let data1: Vec<u8> = (0..(12 * slice_size as usize))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let data2: Vec<u8> = (0..(4 * slice_size as usize + 37_123))
        .map(|i| ((i.wrapping_mul(17).wrapping_add(113) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "tight_mem",
        slice_size,
        &[(0, 6), (6, 6)],
    )
    .unwrap();

    // Inject leading junk + a corrupted fake recovery packet before the second volume's data
    // to verify streaming file scanning handles misaligned magic and corrupted packets cleanly.
    let vol2_path = par2_paths
        .iter()
        .find(|p| p.to_string_lossy().contains("vol06+06"))
        .unwrap()
        .clone();
    let orig_vol2 = std::fs::read(&vol2_path).unwrap();
    let mut mangled_vol2 = vec![0xDEu8; 97];
    // Append a copy of the first packet with a flipped payload byte (bad MD5)
    let first_pkt_len = u64::from_le_bytes(orig_vol2[8..16].try_into().unwrap()) as usize;
    let mut corrupted_pkt = orig_vol2[..first_pkt_len].to_vec();
    corrupted_pkt[first_pkt_len - 1] ^= 0xFF;
    mangled_vol2.extend_from_slice(&corrupted_pkt);
    mangled_vol2.extend_from_slice(&[0xADu8; 31]);
    mangled_vol2.extend_from_slice(&orig_vol2);
    std::fs::write(&vol2_path, &mangled_vol2).unwrap();

    // Load index + first volume via load_par2_files, then merge second volume via
    // load_recovery_slices_from_files. All slices must be File-backed.
    let index_and_vol1: Vec<PathBuf> = par2_paths
        .iter()
        .filter(|p| *p != &vol2_path)
        .cloned()
        .collect();
    let mut sets = load_par2_files(&index_and_vol1).unwrap();
    let mut set = sets.drain().next().unwrap().1;
    assert_eq!(set.recovery_slice_count(), 6);
    assert!(set.recovery_slices.values().all(
        |v| matches!(v, Par2RecoverySliceData::File { len, .. } if *len == slice_size as usize)
    ));

    let added =
        load_recovery_slices_from_files(&mut set, std::slice::from_ref(&vol2_path)).unwrap();
    assert_eq!(added, 6);
    assert_eq!(set.recovery_slice_count(), 12);
    assert!(set.recovery_slices.values().all(
        |v| matches!(v, Par2RecoverySliceData::File { len, .. } if *len == slice_size as usize)
    ));

    // Corrupt 8 slices in alpha.bin and 2 slices (including the final partial slice) in beta.bin
    // => m = 10 missing slices, exercising multi-stripe + 4-way MD5 + partial tail slice.
    let mut bad1 = data1.clone();
    for s_idx in [0usize, 1, 3, 4, 6, 7, 9, 11] {
        let off = s_idx * slice_size as usize;
        bad1[off..off + 256].fill(0x5A);
    }
    std::fs::write(&f1, &bad1).unwrap();

    let mut bad2 = data2.clone();
    bad2[slice_size as usize..slice_size as usize + 512].fill(0xC3);
    let last_off = 4 * slice_size as usize;
    bad2[last_off..last_off + 128].fill(0x99);
    std::fs::write(&f2, &bad2).unwrap();

    let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 10);

    let rrep = repair_par2_set_with_limits(&set, dir.path(), &vrep, true, 4, 1).unwrap();
    assert_eq!(rrep.repaired_slices, 10);
    assert!(rrep.verified_after_repair);
    assert!(
        rrep.stripes > 1,
        "1 MiB budget on 128 KiB slices with m=10 must run multiple stripes (got {})",
        rrep.stripes
    );
    assert_eq!(rrep.stripe_size, stripe_1);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert_eq!(std::fs::read(&f2).unwrap(), data2);

    let vrep_after = verify_par2_set(&set, dir.path(), None).unwrap();
    assert!(!vrep_after.needs_repair);
    assert_eq!(vrep_after.missing_or_damaged_slices, 0);
}

#[test]
fn test_rolling_crc32_matches_crc32fast_every_offset() {
    let data: Vec<u8> = (0..12_345)
        .map(|i| ((i * 131 + (i >> 3) * 17 + 29) & 0xFF) as u8)
        .collect();

    // Small, odd, power-of-two, and large window sizes
    for &w in &[1usize, 4, 7, 13, 64, 255, 513, 4096, 8193] {
        let mut roller = RollingCrc32::new(w);
        roller.reset(&data[..w]);
        assert_eq!(
            roller.value(),
            crc32fast::hash(&data[..w]),
            "initial window mismatch for w={w}"
        );
        for i in 0..(data.len() - w) {
            let got = roller.roll(data[i], data[i + w]);
            let expected = crc32fast::hash(&data[i + 1..i + 1 + w]);
            assert_eq!(
                got,
                expected,
                "rolling CRC32 mismatch for w={w} at offset {}",
                i + 1
            );
        }
    }
}

#[test]
fn test_par2_recovers_obfuscated_renamed_file_with_zero_recovery_slices() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("release_movie.mkv");
    let f2 = dir.path().join("release_notes.nfo");
    // > 16 KiB with partial tail slice, plus a small file < 16 KiB
    let data1: Vec<u8> = (0..25_123)
        .map(|i| ((i * 53 + (i >> 5) * 11 + 7) & 0xFF) as u8)
        .collect();
    let data2: Vec<u8> = (0..1_777).map(|i| ((i * 19 + 41) & 0xFF) as u8).collect();
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    // Generate index .par2 ONLY (0 recovery slices!)
    let par2_paths =
        create_par2_set(&[f1.clone(), f2.clone()], dir.path(), "obf_zero", 2048, &[]).unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();
    assert_eq!(set.recovery_slice_count(), 0);

    // Obfuscate filenames on disk
    let obf1 = dir.path().join("a9f4c2e1b8074d61.bin");
    let obf2 = dir.path().join("7c11e2a0098410ff.dat");
    std::fs::rename(&f1, &obf1).unwrap();
    std::fs::rename(&f2, &obf2).unwrap();

    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert_eq!(vrep.valid_slices, vrep.total_slices);
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert!(vrep.files.iter().all(|f| f.needs_reconstruction));
    assert!(vrep.files.iter().all(|f| f.matched_source_path.is_some()));

    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 0);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert_eq!(std::fs::read(&f2).unwrap(), data2);
    assert!(!obf1.exists(), "obfuscated source file should be removed");
    assert!(!obf2.exists(), "obfuscated source file should be removed");

    // Subsequent verify should be clean with 0 repair needed
    let vrep_after = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(!vrep_after.needs_repair);
    assert_eq!(vrep_after.missing_or_damaged_slices, 0);
}

#[test]
fn test_par2_recovers_renamed_and_damaged_file_with_rs_repair() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("archive.r00");
    let f2 = dir.path().join("archive.r01");
    let slice_size = 2048u64;
    // 12 full slices (24 KiB) + partial tail slice so `hash_16k` covers slices 0..8
    // and every slice has distinct non-repeating content.
    let data1: Vec<u8> = (0..(12 * slice_size as usize + 733))
        .map(|i| {
            ((i.wrapping_mul(71) ^ (i >> 8).wrapping_mul(37) ^ (i >> 12).wrapping_mul(19)) & 0xFF)
                as u8
        })
        .collect();
    let data2: Vec<u8> = (0..(4 * slice_size as usize))
        .map(|i| ((i.wrapping_mul(29) ^ (i >> 9).wrapping_mul(53) ^ 17) & 0xFF) as u8)
        .collect();
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "renamed_dmg",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Case A: Rename archive.r00 AND corrupt 2 slices beyond 16 KiB (slices 9 and 11)
    // -> Step 2a `hash_16k` matches immediately, recovers 11 intact slices, RS repairs 2.
    let mut damaged1 = data1.clone();
    damaged1[9 * slice_size as usize + 100] ^= 0xFF;
    damaged1[11 * slice_size as usize + 50] ^= 0xAA;
    std::fs::remove_file(&f1).unwrap();
    let obf1 = dir.path().join("deadbeef00112233");
    std::fs::write(&obf1, &damaged1).unwrap();

    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 2);
    let st1 = vrep
        .files
        .iter()
        .find(|f| f.filename == "archive.r00")
        .unwrap();
    assert_eq!(st1.damaged_slices, vec![9, 11]);
    assert_eq!(st1.matched_source_path.as_ref(), Some(&obf1));
    assert!(st1.needs_reconstruction);

    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 2);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert_eq!(std::fs::read(&f2).unwrap(), data2);
    assert!(!obf1.exists(), "consumed obfuscated file should be removed");

    // Case B: Rename archive.r00 AND corrupt slice 0 (breaks `hash_16k`!) + slice 10
    // -> Step 2b sliding window recovers all 11 intact slices (including tail slice 12), RS repairs 2.
    let mut damaged_hdr = data1.clone();
    damaged_hdr[42] ^= 0xFF;
    damaged_hdr[10 * slice_size as usize + 99] ^= 0x55;
    std::fs::remove_file(&f1).unwrap();
    let obf2 = dir.path().join("cafebabe44556677");
    std::fs::write(&obf2, &damaged_hdr).unwrap();

    let vrep2 = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep2.needs_repair);
    assert!(vrep2.repairable);
    assert_eq!(vrep2.missing_or_damaged_slices, 2);
    let st2 = vrep2
        .files
        .iter()
        .find(|f| f.filename == "archive.r00")
        .unwrap();
    assert_eq!(st2.damaged_slices, vec![0, 10]);
    assert_eq!(st2.matched_source_path.as_ref(), Some(&obf2));
    assert!(st2.needs_reconstruction);

    let rrep2 = repair_par2_set(set, dir.path(), &vrep2, true).unwrap();
    assert_eq!(rrep2.repaired_slices, 2);
    assert!(rrep2.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert!(!obf2.exists(), "consumed obfuscated file should be removed");
}

#[test]
fn test_par2_sliding_window_recovers_byte_inserted_and_deleted_shifted_files() {
    let dir = tempdir().unwrap();
    let f_ins = dir.path().join("inserted.bin");
    let f_del = dir.path().join("deleted.bin");
    let slice_size = 1024u64;
    // 8 full slices + partial tail slice in both files
    let data_ins: Vec<u8> = (0..(8 * slice_size as usize + 317))
        .map(|i| ((i.wrapping_mul(67) ^ (i >> 6).wrapping_mul(31) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let data_del: Vec<u8> = (0..(8 * slice_size as usize + 511))
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 5).wrapping_mul(19) ^ 0xA5) & 0xFF) as u8)
        .collect();
    std::fs::write(&f_ins, &data_ins).unwrap();
    std::fs::write(&f_del, &data_del).unwrap();

    // Only 2 recovery slices total: 1 for the edited slice in `inserted.bin`, 1 for `deleted.bin`!
    let par2_paths = create_par2_set(
        &[f_ins.clone(), f_del.clone()],
        dir.path(),
        "shifted",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Insert 37 bytes in the middle of slice 2 of `inserted.bin` (shifting slices 3..=8 right by +37)
    let mut shifted_ins = Vec::with_capacity(data_ins.len() + 37);
    let ins_pos = 2 * slice_size as usize + 213;
    shifted_ins.extend_from_slice(&data_ins[..ins_pos]);
    shifted_ins.extend_from_slice(&[0xEEu8; 37]);
    shifted_ins.extend_from_slice(&data_ins[ins_pos..]);
    std::fs::write(&f_ins, &shifted_ins).unwrap();

    // Delete 29 bytes in the middle of slice 3 of `deleted.bin` (shifting slices 4..=8 left by -29)
    let mut shifted_del = Vec::with_capacity(data_del.len() - 29);
    let del_pos = 3 * slice_size as usize + 400;
    shifted_del.extend_from_slice(&data_del[..del_pos]);
    shifted_del.extend_from_slice(&data_del[del_pos + 29..]);
    std::fs::write(&f_del, &shifted_del).unwrap();

    // Without sliding-window recovery, 7 + 6 = 13 slices would appear damaged (unrepairable with 2 blocks).
    // With sliding-window recovery, ONLY slice 2 of `inserted.bin` and slice 3 of `deleted.bin` remain damaged!
    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 2);

    let st_ins = vrep
        .files
        .iter()
        .find(|f| f.filename == "inserted.bin")
        .unwrap();
    assert_eq!(st_ins.damaged_slices, vec![2]);
    assert!(st_ins.needs_reconstruction);
    assert_eq!(st_ins.relocated_slices[&3].byte_offset, 3 * slice_size + 37);
    assert_eq!(st_ins.relocated_slices[&8].byte_offset, 8 * slice_size + 37);

    let st_del = vrep
        .files
        .iter()
        .find(|f| f.filename == "deleted.bin")
        .unwrap();
    assert_eq!(st_del.damaged_slices, vec![3]);
    assert!(st_del.needs_reconstruction);
    assert_eq!(st_del.relocated_slices[&4].byte_offset, 4 * slice_size - 29);
    assert_eq!(st_del.relocated_slices[&8].byte_offset, 8 * slice_size - 29);

    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 2);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f_ins).unwrap(), data_ins);
    assert_eq!(std::fs::read(&f_del).unwrap(), data_del);

    let vrep_after = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(!vrep_after.needs_repair);
    assert_eq!(vrep_after.missing_or_damaged_slices, 0);
}

#[test]
fn test_par2_sliding_window_respects_cancellation() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("cancel_shift.bin");
    let slice_size = 4096u64;
    let data: Vec<u8> = (0..(16 * slice_size as usize))
        .map(|i| ((i.wrapping_mul(37) + 13) & 0xFF) as u8)
        .collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "cancel_slide",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Direct sliding-window scanner cancellation check
    let extra = dir.path().join("large_extra.dat");
    let junk: Vec<u8> = vec![0x42u8; 512 * 1024];
    std::fs::write(&extra, &junk).unwrap();

    let mut roller = RollingCrc32::new(slice_size as usize);
    let mut full_crc_map: FullSliceCrcMap = HashMap::new();
    full_crc_map.insert(0xDEAD_BEEF, vec![(0, 0, [0u8; 16])]);
    let mut crc_bitmap: Crc32Bitmap = [0u64; 4096];
    crc_bitmap_set(&mut crc_bitmap, 0xDEAD_BEEF);
    let mut still_damaged = std::collections::HashSet::from([(0usize, 0usize)]);
    let mut hits = Vec::new();
    let mut scan_buf = Vec::new();
    let mut reread_bytes = 0u64;
    let mut last_match_end = None;
    let cancel = AtomicBool::new(true);
    let mut ctx = SlidingScanContext {
        slice_size: slice_size as usize,
        crc_bitmap: &crc_bitmap,
        full_crc_map: &full_crc_map,
        still_damaged: &mut still_damaged,
        hits: &mut hits,
        cancel: Some(&cancel),
    };
    let res = scan_file_range_sliding_window(
        &extra,
        0,
        junk.len() as u64,
        &mut scan_buf,
        &mut roller,
        &mut ctx,
        &mut reread_bytes,
        &mut last_match_end,
    );
    assert!(matches!(res, Err(NzbError::Cancelled)));
    assert_eq!(reread_bytes, 0);

    // Also test cancellation during pure-reconstruction (`m == 0`) repair
    let obf = dir.path().join("obf_cancel.dat");
    std::fs::rename(&f1, &obf).unwrap();
    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    let rep_res = repair_par2_set_cancellable(set, dir.path(), &vrep, true, 0, 64, Some(&cancel));
    assert!(matches!(rep_res, Err(NzbError::Cancelled)));
    assert!(obf.exists(), "cancelled repair must not remove source file");
}

#[test]
fn test_par2_safe_target_paths_and_non_fatal_unsafe_filenames() {
    let parent_dir = tempdir().unwrap();
    let work_dir = parent_dir.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    // Valid filenames including consecutive dots and nested relative subdirs (`/` and `\`)
    assert_eq!(
        safe_par2_target_path(&work_dir, "Show..S01E01.bin").unwrap(),
        work_dir.join("Show..S01E01.bin")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "Name...mkv").unwrap(),
        work_dir.join("Name...mkv")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "sub/C.bin").unwrap(),
        work_dir.join("sub").join("C.bin")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "sub\\C.bin").unwrap(),
        work_dir.join("sub").join("C.bin")
    );

    // Traversal/absolute paths are sanitized strictly inside `work_dir` (matching par2cmdline)
    assert_eq!(
        safe_par2_target_path(&work_dir, "../escape.bin").unwrap(),
        work_dir.join("%2E%2E").join("escape.bin")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "/etc/passwd").unwrap(),
        work_dir.join("etc").join("passwd")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "a\\..\\b.bin").unwrap(),
        work_dir.join("a").join("%2E%2E").join("b.bin")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "C:\\dir\\file.bin").unwrap(),
        work_dir.join("C%3A").join("dir").join("file.bin")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "..").unwrap(),
        work_dir.join("%2E%2E")
    );
    assert_eq!(
        safe_par2_target_path(&work_dir, "/").unwrap(),
        work_dir.join("%2F")
    );

    // Truly unrepresentable filenames are still rejected cleanly
    let bad_names = ["bad\0name", ".", ""];
    for bad in bad_names {
        assert!(
            safe_par2_target_path(&work_dir, bad).is_err(),
            "expected safe_par2_target_path to reject {bad:?}"
        );
    }

    // End-to-end verify + repair for valid filenames containing `..` and relative subdirs
    let slice_size = 1024u64;
    let data_dots: Vec<u8> = (0..4096).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let data_ellip: Vec<u8> = (0..3500).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let data_sub_unix: Vec<u8> = (0..4096).map(|i| ((i * 41 + 11) & 0xFF) as u8).collect();
    let data_sub_win: Vec<u8> = (0..4096).map(|i| ((i * 53 + 13) & 0xFF) as u8).collect();

    let p_dots = work_dir.join("Show..S01E01.bin");
    let p_ellip = work_dir.join("Name...mkv");
    let p_tmp_c = work_dir.join("C.bin");
    let p_tmp_d = work_dir.join("D.bin");
    std::fs::write(&p_dots, &data_dots).unwrap();
    std::fs::write(&p_ellip, &data_ellip).unwrap();
    std::fs::write(&p_tmp_c, &data_sub_unix).unwrap();
    std::fs::write(&p_tmp_d, &data_sub_win).unwrap();

    let par2_paths = create_par2_set(
        &[
            p_dots.clone(),
            p_ellip.clone(),
            p_tmp_c.clone(),
            p_tmp_d.clone(),
        ],
        &work_dir,
        "valid_names",
        slice_size,
        &[(0, 4)],
    )
    .unwrap();
    let mut sets = load_par2_files(&par2_paths).unwrap();
    let mut set = sets.drain().next().unwrap().1;

    // Re-target C.bin -> "sub/C.bin" and D.bin -> "sub\\D.bin" in metadata
    for desc in set.files.values_mut() {
        if desc.filename == "C.bin" {
            desc.filename = "sub/C.bin".to_string();
        } else if desc.filename == "D.bin" {
            desc.filename = "sub\\D.bin".to_string();
        }
    }
    // Move C.bin into `sub/C.bin` and damage 1 slice; leave D.bin obfuscated at top-level
    // so repair must create `sub/` (and reconstruct/rename both into `sub/`).
    let sub_dir = work_dir.join("sub");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let sub_c = sub_dir.join("C.bin");
    let mut dmg_c = data_sub_unix.clone();
    dmg_c[512] ^= 0xFF;
    std::fs::write(&sub_c, &dmg_c).unwrap();
    std::fs::remove_file(&p_tmp_c).unwrap();

    // Damage 1 slice in `Show..S01E01.bin` as well
    let mut dmg_dots = data_dots.clone();
    dmg_dots[100] ^= 0xAA;
    std::fs::write(&p_dots, &dmg_dots).unwrap();

    // Obfuscate D.bin to trigger subdirectory creation/rename on Windows-style `sub\D.bin`
    let obf_d = work_dir.join("obf_win_sub.dat");
    std::fs::rename(&p_tmp_d, &obf_d).unwrap();

    let vrep = verify_par2_set_cancellable(&set, &work_dir, None, false, None).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 2);
    assert!(vrep.files.iter().all(|f| !f.unsafe_path));

    let rrep = repair_par2_set_cancellable(&set, &work_dir, &vrep, true, 0, 64, None).unwrap();
    assert_eq!(rrep.repaired_slices, 2);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&p_dots).unwrap(), data_dots);
    assert_eq!(std::fs::read(&p_ellip).unwrap(), data_ellip);
    assert_eq!(std::fs::read(&sub_c).unwrap(), data_sub_unix);
    assert_eq!(std::fs::read(sub_dir.join("D.bin")).unwrap(), data_sub_win);
    assert!(!obf_d.exists());

    // A PAR2 set containing `A.bin` + `../X.bin` (with `XXXX.bin` on disk) must
    // sanitize `../X.bin` to `work_dir/%2E%2E/X.bin`, repair `A.bin` if damaged, never
    // touch parent directory, and complete cleanly!
    {
        let p35_dir = parent_dir.path().join("p35_work");
        std::fs::create_dir_all(&p35_dir).unwrap();
        let data_a: Vec<u8> = (0..4096).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
        let data_x: Vec<u8> = (0..4096).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
        let fa = p35_dir.join("A.bin");
        let fx = p35_dir.join("XXXX.bin");
        std::fs::write(&fa, &data_a).unwrap();
        std::fs::write(&fx, &data_x).unwrap();
        let par2_p35 =
            create_par2_set(&[fa.clone(), fx.clone()], &p35_dir, "p35", 1024, &[(0, 2)]).unwrap();
        let mut psets = load_par2_files(&par2_p35).unwrap();
        let mut pset = psets.drain().next().unwrap().1;
        for desc in pset.files.values_mut() {
            if desc.filename == "XXXX.bin" {
                desc.filename = "../X.bin".to_string();
            }
        }
        // Damage 1 slice in A.bin while XXXX.bin is intact under its obfuscated name
        let mut dmg_a = data_a.clone();
        dmg_a[100] ^= 0xFF;
        std::fs::write(&fa, &dmg_a).unwrap();

        let vrep = verify_par2_set_cancellable(&pset, &p35_dir, None, false, None).unwrap();
        assert!(vrep.needs_repair);
        assert!(vrep.repairable);
        assert_eq!(vrep.missing_or_damaged_slices, 1);

        let rrep = repair_par2_set_cancellable(&pset, &p35_dir, &vrep, true, 0, 64, None).unwrap();
        assert_eq!(rrep.repaired_slices, 1);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&fa).unwrap(), data_a);
        assert_eq!(
            std::fs::read(p35_dir.join("%2E%2E").join("X.bin")).unwrap(),
            data_x
        );
        assert!(!parent_dir.path().join("X.bin").exists());
    }

    // Now verify truly unrepresentable filenames (`"bad\0name"`, `"."`, `""`):
    // `verify_par2_set_cancellable` MUST return Ok (non-fatal!) with `unsafe_path == true`
    // and `repairable == false`, and repair MUST refuse to write outside `work_dir`.
    let unsafe_dir = parent_dir.path().join("unsafe_work");
    std::fs::create_dir_all(&unsafe_dir).unwrap();
    let f_safe = unsafe_dir.join("safe.bin");
    let data_safe: Vec<u8> = (0..4096).map(|i| (i * 11) as u8).collect();
    std::fs::write(&f_safe, &data_safe).unwrap();

    let par2_unsafe = create_par2_set(
        std::slice::from_ref(&f_safe),
        &unsafe_dir,
        "unsafe_set",
        1024,
        &[(0, 4)],
    )
    .unwrap();
    let mut usets = load_par2_files(&par2_unsafe).unwrap();
    let mut uset = usets.drain().next().unwrap().1;
    let fid = uset.recovery_file_ids[0];

    let forged_report = Par2VerifyReport {
        set_id: uset.set_id_hex(),
        total_slices: 4,
        valid_slices: 0,
        missing_or_damaged_slices: 4,
        available_recovery_slices: 4,
        repairable: true,
        needs_repair: true,
        disk_reread_bytes: 0,
        files: Vec::new(),
        full_md5_verified: false,
    };

    for bad_name in bad_names {
        uset.files.get_mut(&fid).unwrap().filename = bad_name.to_string();
        let vrep = verify_par2_set_cancellable(&uset, &unsafe_dir, None, false, None)
            .unwrap_or_else(|e| {
                panic!("verify must not fail with Err on unsafe filename {bad_name:?}: {e}")
            });
        assert!(
            vrep.needs_repair,
            "unsafe filename {bad_name:?} should need repair"
        );
        assert!(
            !vrep.repairable,
            "unsafe filename {bad_name:?} must not be marked repairable"
        );
        assert_eq!(vrep.files.len(), 1);
        assert!(vrep.files[0].unsafe_path);
        assert!(!vrep.files[0].present);
        assert!(!vrep.files[0].needs_reconstruction);
        assert_eq!(vrep.files[0].valid_slices, 0);

        // Even with a forged `repairable: true` report, repair must refuse and never escape!
        assert!(
            repair_par2_set_cancellable(&uset, &unsafe_dir, &vrep, true, 0, 64, None).is_err(),
            "repair must reject unrepairable unsafe filename {bad_name:?}"
        );
        assert!(
            repair_par2_set_cancellable(&uset, &unsafe_dir, &forged_report, true, 0, 64, None)
                .is_err(),
            "repair must reject unsafe filename {bad_name:?} even with forged report"
        );
        assert!(
            !parent_dir.path().join("escape.bin").exists(),
            "repair must never write outside work_dir"
        );
    }
}

#[test]
fn test_par2_zero_copy_rename_preserves_inode_and_reads_zero_bytes() {
    let dir = tempdir().unwrap();
    let slice_size = 4096u64;
    // 64 KiB + partial tail slice so `hash_16k` and multi-slice sequential pass are exercised
    let data: Vec<u8> = (0..(16 * slice_size as usize + 517))
        .map(|i| ((i.wrapping_mul(61) ^ (i >> 7).wrapping_mul(23) ^ 0x3C) & 0xFF) as u8)
        .collect();

    for full_md5 in [false, true] {
        let sub = dir
            .path()
            .join(if full_md5 { "full_md5" } else { "crc_first" });
        std::fs::create_dir_all(&sub).unwrap();
        let target = sub.join("movie_release.mkv");
        std::fs::write(&target, &data).unwrap();

        let par2_paths = create_par2_set(
            std::slice::from_ref(&target),
            &sub,
            "zerocopy",
            slice_size,
            &[],
        )
        .unwrap();
        let sets = load_par2_files(&par2_paths).unwrap();
        let set = sets.values().next().unwrap();

        let obf = sub.join("9f8e7d6c5b4a3210.bin");
        std::fs::rename(&target, &obf).unwrap();

        #[cfg(unix)]
        let orig_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&obf).unwrap().ino()
        };

        let vrep = verify_par2_set_cancellable(set, &sub, None, full_md5, None).unwrap();
        assert!(vrep.needs_repair);
        assert!(vrep.repairable);
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert_eq!(vrep.files[0].matched_source_path.as_ref(), Some(&obf));
        // Single sequential read pass (+ 16 KiB hash_16k), never 2x file length
        assert!(
            vrep.disk_reread_bytes <= (data.len() as u64) + 16_384,
            "Phase 2a should read renamed file in a single pass (got {} bytes for {} byte file)",
            vrep.disk_reread_bytes,
            data.len()
        );

        let rrep = repair_par2_set(set, &sub, &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(
            rrep.disk_read_bytes, 0,
            "pure rename must be zero-copy (disk_read_bytes == 0, full_md5={full_md5})"
        );
        assert_eq!(rrep.repaired_files, vec!["movie_release.mkv".to_string()]);
        assert!(target.is_file());
        assert!(!obf.exists());
        assert_eq!(std::fs::read(&target).unwrap(), data);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(
                std::fs::metadata(&target).unwrap().ino(),
                orig_ino,
                "zero-copy rename must preserve inode (full_md5={full_md5})"
            );
        }
    }
}

#[test]
fn test_par2_phase2_exclusion_skips_other_sets_files() {
    let dir = tempdir().unwrap();
    let slice_size = 2048u64;

    // Set A: small file that will be damaged
    let file_a = dir.path().join("set_a.bin");
    let data_a: Vec<u8> = (0..(6 * slice_size as usize))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 6).wrapping_mul(17) ^ 0x11) & 0xFF) as u8)
        .collect();
    std::fs::write(&file_a, &data_a).unwrap();

    // Set B: much larger intact file owned by a separate PAR2 set in the same directory
    let file_b = dir.path().join("set_b_large.bin");
    let data_b: Vec<u8> = (0..(128 * slice_size as usize))
        .map(|i| ((i.wrapping_mul(73) ^ (i >> 8).wrapping_mul(41) ^ 0x99) & 0xFF) as u8)
        .collect();
    std::fs::write(&file_b, &data_b).unwrap();

    let par2_a = create_par2_set(
        std::slice::from_ref(&file_a),
        dir.path(),
        "set_a",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let par2_b = create_par2_set(
        std::slice::from_ref(&file_b),
        dir.path(),
        "set_b",
        slice_size,
        &[(0, 1)],
    )
    .unwrap();

    let sets_a = load_par2_files(&par2_a).unwrap();
    let set_a = sets_a.values().next().unwrap();
    let sets_b = load_par2_files(&par2_b).unwrap();
    let set_b = sets_b.values().next().unwrap();

    // Corrupt 1 slice in Set A so Phase 2b would scan all non-excluded extra files
    let mut dmg_a = data_a.clone();
    dmg_a[2 * slice_size as usize + 123] ^= 0xFF;
    std::fs::write(&file_a, &dmg_a).unwrap();

    // Run Phase 1 on both sets
    let mut vrep_a =
        verify_par2_set_phase1_cancellable(set_a, dir.path(), None, false, None).unwrap();
    let vrep_b = verify_par2_set_phase1_cancellable(set_b, dir.path(), None, false, None).unwrap();
    assert!(vrep_a.needs_repair);
    assert_eq!(vrep_a.missing_or_damaged_slices, 1);
    assert!(!vrep_b.needs_repair);

    let owned_by_b = par2_report_owned_paths(dir.path(), &vrep_b);
    assert_eq!(owned_by_b, vec![file_b.clone()]);
    let exclude: HashSet<PathBuf> = owned_by_b.into_iter().collect();

    // Run Phase 2 on Set A WITH Set B's owned files excluded: Set B must NOT be read!
    let reread_before_p2 = vrep_a.disk_reread_bytes;
    verify_par2_set_phase2_cancellable(set_a, dir.path(), &mut vrep_a, &exclude, None).unwrap();
    assert_eq!(
        vrep_a.disk_reread_bytes, reread_before_p2,
        "Phase 2 with exclusions must not read excluded set B file"
    );

    // Also test combined `verify_par2_set_with_exclusions_cancellable` vs unexcluded verify
    let vrep_with_excl =
        verify_par2_set_with_exclusions_cancellable(set_a, dir.path(), None, false, &exclude, None)
            .unwrap();
    let vrep_no_excl = verify_par2_set_cancellable(set_a, dir.path(), None, false, None).unwrap();
    assert!(
        vrep_with_excl.disk_reread_bytes < data_b.len() as u64,
        "excluded verify must not include set_b_large.bin ({} bytes), got {}",
        data_b.len(),
        vrep_with_excl.disk_reread_bytes
    );
    assert!(
        vrep_no_excl.disk_reread_bytes >= vrep_with_excl.disk_reread_bytes + data_b.len() as u64,
        "unexcluded verify should have scanned set_b_large.bin"
    );
}

#[test]
fn test_large_slice_chunked_multilane_and_parallel_phase1_verify() {
    // 6 x 1.5 MiB slices = 9 MiB (> 4 MiB threshold and slice_size > 1 MiB) exercises BOTH
    // chunked multi-lane `verify_slice_group_at` AND multi-threaded Phase 1 verification.
    let dir = tempdir().unwrap();
    let slice_size = 1_572_864u64; // 1.5 MiB
    let file_path = dir.path().join("large_slices.bin");
    let total_len = (6 * slice_size as usize) + 65_536; // 6 full slices + 1 partial tail slice
    let data: Vec<u8> = (0..total_len)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(17) ^ (i >> 9)) & 0xFF) as u8)
        .collect();
    std::fs::write(&file_path, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&file_path),
        dir.path(),
        "large_multilane",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let v1 =
        verify_par2_set_with_threads_cancellable(set, dir.path(), None, true, 1, None).unwrap();
    let v4 =
        verify_par2_set_with_threads_cancellable(set, dir.path(), None, true, 4, None).unwrap();
    assert!(!v1.needs_repair);
    assert!(!v4.needs_repair);
    assert_eq!(v1.valid_slices, 7);
    assert_eq!(v4.valid_slices, 7);
    assert_eq!(v1.disk_reread_bytes, total_len as u64);
    assert_eq!(v4.disk_reread_bytes, total_len as u64);

    // Corrupt slice 3 inside the 6-slice chunked multi-lane group and verify detection + repair
    let mut damaged = data.clone();
    damaged[3 * (slice_size as usize) + 900_123] ^= 0x80;
    std::fs::write(&file_path, &damaged).unwrap();

    let vd1 = verify_par2_set_phase1_with_threads_cancellable(set, dir.path(), None, true, 1, None)
        .unwrap();
    let vd4 = verify_par2_set_phase1_with_threads_cancellable(set, dir.path(), None, true, 4, None)
        .unwrap();
    assert_eq!(vd1.files[0].damaged_slices, vec![3]);
    assert_eq!(vd4.files[0].damaged_slices, vec![3]);
    assert_eq!(vd1.disk_reread_bytes, vd4.disk_reread_bytes);

    let rrep = repair_par2_set_cancellable(set, dir.path(), &vd4, true, 2, 64, None).unwrap();
    assert_eq!(rrep.repaired_slices, 1);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&file_path).unwrap(), data);
}

#[test]
fn test_try_bind_by_prefix_unambiguous_and_ambiguous_guard() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    // Two distinct files with distinct first-16 KiB prefixes
    let f1 = dir.path().join("vol01.bin");
    let f2 = dir.path().join("vol02.bin");
    let d1: Vec<u8> = (0..40_000).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let d2: Vec<u8> = (0..52_000).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();
    std::fs::write(&f2, &d2).unwrap();

    let par2_paths = create_par2_set(&[f1, f2], dir.path(), "bind_test", slice_size, &[]).unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);

    // Obfuscated filename binds unambiguously via first 16 KiB MD5
    assert!(sv.file_spec("obf_alpha.dat").is_none());
    let spec1 = sv
        .try_bind_by_prefix("obf_alpha.dat", &d1[..16_384], None)
        .expect("unique hash_16k must bind");
    assert_eq!(spec1.length, 40_000);
    assert_eq!(sv.file_spec("obf_alpha.dat").unwrap().length, 40_000);

    // Snapshot roundtrip preserves alias even when `restore_snapshot` runs before `register_set`
    let frags =
        compute_par2_range_crc_fragments(&spec1, 0, &d1, spec1.length, Some(crc32fast::hash(&d1)));
    sv.record_slice_crc_fragments("obf_alpha.dat", &frags);
    assert_eq!(sv.streaming_verified_slices, 3);

    let snap = sv.export_snapshot(false);
    let mut sv_restored = StreamingPar2Verifier::default();
    sv_restored.restore_snapshot(&snap);
    sv_restored.register_set(set);
    assert_eq!(
        sv_restored.file_spec("obf_alpha.dat").unwrap().length,
        40_000
    );
    assert_eq!(sv_restored.streaming_verified_slices, 3);

    // Ambiguity guard: two distinct volumes sharing identical first 16 KiB (different total sizes)
    // must NOT bind by `hash_16k`, and two sets declaring the same canonical filename with distinct
    // `file_id`s must NOT bind by filename alone!
    let dir_amb = tempdir().unwrap();
    let shared_16k: Vec<u8> = (0..16_384).map(|i| ((i * 53 + 9) & 0xFF) as u8).collect();
    let mut a_bytes = shared_16k.clone();
    a_bytes.extend((0..16_384).map(|i| (i & 0xFF) as u8)); // 32,768 B
    let mut b_bytes = shared_16k.clone();
    b_bytes.extend((0..32_768).map(|i| ((i ^ 0xAA) & 0xFF) as u8)); // 49,152 B

    let fa = dir_amb.path().join("dup_prefix_a.bin");
    let fb = dir_amb.path().join("dup_prefix_b.bin");
    std::fs::write(&fa, &a_bytes).unwrap();
    std::fs::write(&fb, &b_bytes).unwrap();

    let par2_amb =
        create_par2_set(&[fa, fb], dir_amb.path(), "amb_prefix", slice_size, &[]).unwrap();
    let sets_amb = load_par2_files(&par2_amb).unwrap();
    let mut sv_amb = StreamingPar2Verifier::default();
    for s in sets_amb.values() {
        sv_amb.register_set(s);
    }
    assert!(
        sv_amb
            .try_bind_by_prefix("mystery_vol.bin", &shared_16k, None)
            .is_none(),
        "ambiguous hash_16k shared by two volumes must stay undetermined"
    );

    // Duplicate canonical filename across two sets
    let dir_s1 = tempdir().unwrap();
    let dir_s2 = tempdir().unwrap();
    let same1 = dir_s1.path().join("same.bin");
    let same2 = dir_s2.path().join("same.bin");
    std::fs::write(&same1, &d1).unwrap();
    std::fs::write(&same2, &d2).unwrap();
    let p_s1 = create_par2_set(&[same1], dir_s1.path(), "s1", slice_size, &[]).unwrap();
    let p_s2 = create_par2_set(&[same2], dir_s2.path(), "s2", slice_size, &[]).unwrap();
    let mut sv_dup_name = StreamingPar2Verifier::default();
    for s in load_par2_files(&p_s1).unwrap().values() {
        sv_dup_name.register_set(s);
    }
    for s in load_par2_files(&p_s2).unwrap().values() {
        sv_dup_name.register_set(s);
    }
    assert!(
        sv_dup_name.file_spec("same.bin").is_none(),
        "colliding canonical filename across two distinct PAR2 sets must be treated as ambiguous"
    );
}

#[test]
fn test_par2_metadata_only_loader_generation_and_no_basename_collision() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;
    let f1 = dir.path().join("vol1.bin");
    let d1: Vec<u8> = (0..40_000).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "meta_only",
        slice_size,
        &[(0, 4)],
    )
    .unwrap();
    let rec_vol = par2_paths
        .iter()
        .find(|p| p.to_string_lossy().contains("vol00+04"))
        .unwrap()
        .clone();

    // Flip a byte inside the first `RecvSlic` recovery block body (`b"PAR 2.0\0RecvSlic"` + 24).
    // `load_par2_metadata_files` skips `RecvSlic` bodies via `seek` without hashing recovery data,
    // whereas full `load_par2_files` validates `RecvSlic` packet MD5s and drops corrupted slices.
    let mut raw_vol = std::fs::read(&rec_vol).unwrap();
    let recv_type_pos = raw_vol
        .windows(16)
        .position(|w| w == b"PAR 2.0\0RecvSlic")
        .expect("RecvSlic packet header");
    raw_vol[recv_type_pos + 24] ^= 0x55;
    std::fs::write(&rec_vol, &raw_vol).unwrap();

    let meta_sets = load_par2_metadata_files(std::slice::from_ref(&rec_vol)).unwrap();
    let meta_set = meta_sets.values().next().unwrap();
    assert_eq!(meta_set.files.len(), 1);
    assert_eq!(meta_set.recovery_slice_count(), 0);

    let full_sets = load_par2_files(std::slice::from_ref(&rec_vol)).unwrap();
    let full_set = full_sets.values().next().unwrap();
    assert!(
        full_set.recovery_slice_count() < 4,
        "corrupted RecvSlic packet must be rejected by full recovery loader"
    );

    // Generation counter increments only when new file descriptors are registered, and subdir
    // basename collisions do not match without `hash_16k` confirmation.
    let mut sv = StreamingPar2Verifier::default();
    assert_eq!(sv.registration_generation(), 0);
    sv.register_set(meta_set);
    let gen1 = sv.registration_generation();
    assert_eq!(gen1, 1);
    sv.register_set(meta_set);
    assert_eq!(
        sv.registration_generation(),
        gen1,
        "re-registering identical PAR2 set must not bump generation"
    );

    assert!(
        sv.file_spec("nested/vol1.bin").is_none(),
        "non-exact path sharing only basename must not auto-match before hash_16k confirmation"
    );
    let digest = StreamingPar2Verifier::compute_prefix_16k_md5(&d1[..16_384]).unwrap();
    let bound = sv
        .try_bind_by_digest_16k("nested/vol1.bin", digest)
        .expect("cryptographic hash_16k digest must bind alias");
    assert_eq!(bound.length, 40_000);
    assert_eq!(sv.file_spec("nested/vol1.bin").unwrap().length, 40_000);
}

#[test]
fn test_par2_metadata_only_loader_rescans_metadata_hidden_by_bogus_recvslic_length() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("hidden.bin");
    let d1: Vec<u8> = (0..40_000).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "hidden",
        16_384,
        &[(0, 1)],
    )
    .unwrap();
    let index = par2_paths
        .iter()
        .find(|p| !p.to_string_lossy().contains(".vol"))
        .unwrap();
    let idx_bytes = std::fs::read(index).unwrap();
    let clean = load_par2_files(std::slice::from_ref(index)).unwrap();
    let clean_set = clean.values().next().unwrap();
    assert_eq!(clean_set.files.len(), 1);

    // A `RecvSlic` header with a zero MD5 and an in-bounds bogus `pkt_len` that spans over every
    // genuine metadata packet of the index file.
    let bogus_header = |pkt_len: u64| {
        let mut h = Vec::with_capacity(68);
        h.extend_from_slice(b"PAR2\0PKT");
        h.extend_from_slice(&pkt_len.to_le_bytes());
        h.extend_from_slice(&[0u8; 16]);
        h.extend_from_slice(&clean_set.set_id);
        h.extend_from_slice(b"PAR 2.0\0RecvSlic");
        h.extend_from_slice(&0u32.to_le_bytes());
        h
    };
    let idx_len = idx_bytes.len() as u64;
    let cases = [
        // Skip lands 4 bytes into trailing junk (not on a packet magic).
        ("lands_in_junk", 68 + idx_len + 4, vec![0xEEu8; 16]),
        // Skip ends exactly at EOF, swallowing every metadata packet in the file.
        ("swallows_to_eof", 68 + idx_len, Vec::new()),
    ];
    for (label, pkt_len, trailer) in cases {
        let mut raw = bogus_header(pkt_len);
        raw.extend_from_slice(&idx_bytes);
        raw.extend_from_slice(&trailer);
        let path = dir.path().join(format!("{label}.par2"));
        std::fs::write(&path, &raw).unwrap();

        let meta = load_par2_metadata_files(std::slice::from_ref(&path)).unwrap();
        let set = meta
            .get(&clean_set.set_id)
            .unwrap_or_else(|| panic!("{label}: metadata hidden by bogus RecvSlic not recovered"));
        assert_eq!(set.slice_size, clean_set.slice_size, "{label}");
        assert_eq!(
            set.recovery_file_ids, clean_set.recovery_file_ids,
            "{label}"
        );
        assert_eq!(set.files.len(), 1, "{label}");
        let desc = set.files.values().next().unwrap();
        assert_eq!(desc.length, 40_000, "{label}");
        assert_eq!(desc.filename, "hidden.bin", "{label}");
    }
}

#[test]
fn test_par2_phase2_sliding_window_8mib_slice_linear_time() {
    use std::time::{Duration, Instant};

    // Fast deterministic non-repeating byte generator (8 bytes/iter).
    fn gen_bytes(len: usize, mut state: u64) -> Vec<u8> {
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

    // 1. Regression test for `slice_size >= 8 MiB`: previously `buf_cap` collapsed to `w`,
    //    forcing 1-byte refills with O(N * w) memmoves + CRC32 resets (hours on a 17 MiB file).
    let dir = tempdir().unwrap();
    let slice_size = 8 * 1024 * 1024u64; // 8 MiB
    let slice_usize = slice_size as usize;
    let f1 = dir.path().join("remux_8mib.bin");

    let original = gen_bytes(2 * slice_usize, 0x9E37_79B9_7F4A_7C15);
    std::fs::write(&f1, &original).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "slide_8mib",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Replace slice 0 with `8 MiB + shift` unaligned junk bytes followed by intact slice 1,
    // creating a ~17 MiB file so Phase 2 must scan > 9 MiB byte-by-byte across multiple refill
    // boundaries before matching slice 1 at unaligned offset `8 MiB + 1 MiB + 37`.
    let shift = 1024 * 1024 + 37usize; // 1 MiB + 37 bytes
    let expected_off = slice_usize + shift;
    let mut shifted = gen_bytes(expected_off, 0xD1B5_4A32_D192_ED03);
    shifted.extend_from_slice(&original[slice_usize..2 * slice_usize]);
    assert_eq!(shifted.len(), 2 * slice_usize + shift);
    std::fs::write(&f1, &shifted).unwrap();

    let mut vrep = verify_par2_set_phase1_cancellable(set, dir.path(), None, false, None).unwrap();
    assert!(vrep.needs_repair);
    assert_eq!(vrep.valid_slices, 0);
    assert_eq!(vrep.files[0].damaged_slices, vec![0, 1]);

    let reread_before_p2 = vrep.disk_reread_bytes;
    let started = Instant::now();
    verify_par2_set_phase2_cancellable(set, dir.path(), &mut vrep, &HashSet::new(), None).unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "Phase 2 8 MiB sliding-window scan took {elapsed:?} (expected linear time < 5s)"
    );
    assert_eq!(vrep.valid_slices, 1);
    assert_eq!(vrep.missing_or_damaged_slices, 1);
    assert_eq!(vrep.files[0].valid_slices, 1);
    assert_eq!(vrep.files[0].damaged_slices, vec![0]);
    assert!(vrep.files[0].needs_reconstruction);

    let loc = vrep.files[0]
        .relocated_slices
        .get(&1)
        .expect("unaligned shifted 8 MiB slice 1 must be recovered");
    assert_eq!(loc.source_path, f1);
    assert_eq!(loc.byte_offset, expected_off as u64);
    assert_eq!(loc.byte_len, slice_usize);

    let p2_reread = vrep.disk_reread_bytes - reread_before_p2;
    assert_eq!(
        p2_reread,
        shifted.len() as u64,
        "Phase 2 must read the ~17 MiB file in a single linear pass (got {p2_reread} bytes)"
    );

    // 2. Boundary precision check: verify exact rolling-CRC32 recovery right across buffer refill
    //    boundaries (first byte after `need_refill_roll`, exact end-of-buffer match, and first
    //    byte after post-match refill).
    let bdir = tempdir().unwrap();
    let bw = 1024usize;
    let bf = bdir.path().join("boundary.bin");
    let borig = gen_bytes(4 * bw, 0xA5A5_1234_5678_9ABC);
    std::fs::write(&bf, &borig).unwrap();
    let bpar2 = create_par2_set(
        std::slice::from_ref(&bf),
        bdir.path(),
        "refill_boundary",
        bw as u64,
        &[],
    )
    .unwrap();
    let bsets = load_par2_files(&bpar2).unwrap();
    let bset = bsets.values().next().unwrap();

    // For `w = 1024`, `headroom = 256 KiB` and `buf_cap = 256 KiB + 1024`:
    // - `off1 = 256 KiB + 1`: first offset evaluated immediately after `need_refill_roll`
    // - `off2 = 512 KiB`: last offset of Fill 2 (`cursor + w == valid_len` on match)
    // - `off3 = 512 KiB + 1024`: first offset immediately after post-match refill
    let off1 = 256 * 1024 + 1;
    let off2 = 512 * 1024;
    let off3 = 512 * 1024 + bw;
    let mut bshifted = gen_bytes(off3 + bw + 64, 0x517C_C1B7_2722_0A95);
    bshifted[off1..off1 + bw].copy_from_slice(&borig[bw..2 * bw]);
    bshifted[off2..off2 + bw].copy_from_slice(&borig[2 * bw..3 * bw]);
    bshifted[off3..off3 + bw].copy_from_slice(&borig[3 * bw..4 * bw]);
    std::fs::write(&bf, &bshifted).unwrap();

    let bvrep = verify_par2_set(bset, bdir.path(), None).unwrap();
    assert_eq!(bvrep.valid_slices, 3);
    assert_eq!(bvrep.files[0].damaged_slices, vec![0]);
    assert_eq!(bvrep.files[0].relocated_slices[&1].byte_offset, off1 as u64);
    assert_eq!(bvrep.files[0].relocated_slices[&2].byte_offset, off2 as u64);
    assert_eq!(bvrep.files[0].relocated_slices[&3].byte_offset, off3 as u64);
}

#[test]
fn test_try_bind_by_digest_16k_refuses_all_zero_prefix() {
    use md5::{Digest, Md5};

    // Confirm cached `zero_16k_md5()` matches `MD5([0u8; 16384])` exactly.
    let zero_md5: [u8; 16] = Md5::digest([0u8; 16_384]).into();
    assert_eq!(zero_16k_md5(), zero_md5);

    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    // ISO 9660-like image: 32 KiB all-zero system area followed by non-zero volume descriptor.
    let mut iso_a = vec![0u8; 48 * 1024];
    iso_a[32_768..32_774].copy_from_slice(b"\x01CD001");
    for (i, b) in iso_a[32_774..].iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    let f_iso = dir.path().join("a.iso");
    std::fs::write(&f_iso, &iso_a).unwrap();

    // Short all-zero file (< 16 KiB) and empty 0-byte file.
    let f_short_zero = dir.path().join("zeros_short.bin");
    std::fs::write(&f_short_zero, vec![0u8; 4096]).unwrap();
    let f_empty = dir.path().join("empty.bin");
    std::fs::write(&f_empty, []).unwrap();

    let par2_paths = create_par2_set(
        &[f_iso, f_short_zero, f_empty],
        dir.path(),
        "zero_prefix_iso",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);

    // Exact canonical names MUST still resolve via `file_spec`.
    let spec_a = sv
        .file_spec("a.iso")
        .expect("exact canonical name a.iso must still resolve");
    assert_eq!(spec_a.length, iso_a.len() as u64);
    assert_eq!(
        sv.try_bind_by_digest_16k("a.iso", zero_md5)
            .expect("canonical a.iso already resolves")
            .file_id,
        spec_a.file_id
    );
    assert_eq!(sv.file_spec("zeros_short.bin").unwrap().length, 4096);
    assert_eq!(sv.file_spec("empty.bin").unwrap().length, 0);

    // Another ISO (`b.iso`) sharing the all-zero 16 KiB prefix MUST NOT bind to `a.iso`.
    assert!(
        sv.try_bind_by_digest_16k("b.iso", zero_md5).is_none(),
        "try_bind_by_digest_16k must refuse all-zero 16 KiB digest"
    );
    assert!(sv.file_spec("b.iso").is_none());

    assert!(
        sv.try_bind_by_prefix("b.iso", &vec![0u8; 32_768], None)
            .is_none(),
        "try_bind_by_prefix must refuse >=16 KiB all-zero prefix"
    );
    assert!(sv.file_spec("b.iso").is_none());

    // Short all-zero file and 0-byte file MUST NOT bind by prefix either.
    assert!(
        sv.try_bind_by_prefix("other_short.bin", &vec![0u8; 4096], Some(4096))
            .is_none(),
        "try_bind_by_prefix must refuse short (<16 KiB) all-zero prefix"
    );
    assert!(sv.file_spec("other_short.bin").is_none());

    assert!(
        sv.try_bind_by_prefix("other_empty.bin", &[], Some(0))
            .is_none(),
        "try_bind_by_prefix must refuse empty 0-byte prefix"
    );
    assert!(sv.file_spec("other_empty.bin").is_none());
}

#[test]
fn test_try_bind_by_digest_16k_refuses_duplicate_fid_binding() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    let f_vol = dir.path().join("vol1.bin");
    let d_vol: Vec<u8> = (0..40_000).map(|i| ((i * 23 + 17) & 0xFF) as u8).collect();
    std::fs::write(&f_vol, &d_vol).unwrap();

    let f_small = dir.path().join("small.bin");
    let d_small: Vec<u8> = (0..2048).map(|i| ((i * 41 + 9) & 0xFF) as u8).collect();
    std::fs::write(&f_small, &d_small).unwrap();

    let par2_paths = create_par2_set(
        &[f_vol, f_small],
        dir.path(),
        "dup_fid_guard",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let digest = StreamingPar2Verifier::compute_prefix_16k_md5(&d_vol[..16_384]).unwrap();

    // 1. Once `"obf_1"` binds `fid_1`, a second distinct `"obf_2"` with the same digest MUST fail.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);

    let bound_1 = sv
        .try_bind_by_digest_16k("obf_1", digest)
        .expect("first obfuscated alias for vol1.bin must succeed");
    assert_eq!(bound_1.length, d_vol.len() as u64);
    assert_eq!(
        sv.try_bind_by_digest_16k("obf_1", digest)
            .expect("idempotent re-bind for same filename must succeed")
            .file_id,
        bound_1.file_id
    );
    assert!(
        sv.try_bind_by_digest_16k("obf_2", digest).is_none(),
        "second distinct filename must not bind to an already-aliased file_id"
    );
    assert!(
        sv.try_bind_by_prefix("obf_3", &d_vol[..16_384], None)
            .is_none(),
        "try_bind_by_prefix must also refuse already-aliased file_id"
    );
    assert!(sv.file_spec("obf_2").is_none());
    assert!(sv.file_spec("obf_3").is_none());
    assert_eq!(sv.file_spec("obf_1").unwrap().file_id, bound_1.file_id);

    // Same duplicate-fid guard for short (<16 KiB) non-zero files.
    let bound_small = sv
        .try_bind_by_prefix("obf_small_1", &d_small, Some(d_small.len() as u64))
        .expect("first short non-zero alias must succeed");
    assert_eq!(bound_small.length, d_small.len() as u64);
    assert!(
        sv.try_bind_by_prefix("obf_small_2", &d_small, Some(d_small.len() as u64))
            .is_none(),
        "second distinct short filename must not bind to already-aliased file_id"
    );
    assert!(sv.file_spec("obf_small_2").is_none());

    // 2. If canonical `"vol1.bin"` already has verified streaming progress, binding `"other_file"`
    //    with the same `digest_16k` MUST return `None`.
    let mut sv_verified = StreamingPar2Verifier::default();
    sv_verified.register_set(set);
    let canon_spec = sv_verified.file_spec("vol1.bin").unwrap();
    let hits = verify_par2_range(&canon_spec, 0, &d_vol[..16_384], d_vol.len() as u64);
    assert_eq!(hits, vec![(0, true)]);
    sv_verified.record_verified_slices("vol1.bin", &hits);
    assert!(sv_verified.has_file_progress("vol1.bin"));
    assert!(
        sv_verified
            .try_bind_by_digest_16k("other_file", digest)
            .is_none(),
        "must not bind alias when canonical filename already has verified streaming progress"
    );
    assert!(sv_verified
        .try_bind_by_prefix("other_file", &d_vol[..16_384], None)
        .is_none());
    assert!(sv_verified.file_spec("other_file").is_none());

    // 3. Same check when canonical `"vol1.bin"` has only partial (in-progress) CRC fragments,
    //    and for short canonical `"small.bin"` with progress.
    let mut sv_partial = StreamingPar2Verifier::default();
    sv_partial.register_set(set);
    let partial_frags = compute_par2_range_crc_fragments(
        &canon_spec,
        0,
        &d_vol[..4096],
        d_vol.len() as u64,
        Some(crc32fast::hash(&d_vol[..4096])),
    );
    sv_partial.record_slice_crc_fragments("vol1.bin", &partial_frags);
    assert!(sv_partial.has_file_progress("vol1.bin"));
    assert!(
        sv_partial
            .try_bind_by_digest_16k("other_partial", digest)
            .is_none(),
        "must not bind alias when canonical filename already has partial CRC progress"
    );

    let small_spec = sv_partial.file_spec("small.bin").unwrap();
    let small_hits = verify_par2_range(&small_spec, 0, &d_small, d_small.len() as u64);
    sv_partial.record_verified_slices("small.bin", &small_hits);
    assert!(sv_partial.has_file_progress("small.bin"));
    assert!(
        sv_partial
            .try_bind_by_prefix("other_small", &d_small, Some(d_small.len() as u64))
            .is_none(),
        "must not bind short alias when canonical short filename already has progress"
    );
}

#[test]
fn test_register_set_revokes_colliding_alias_and_rejects_poisoned_snapshot_aliases() {
    let slice_size = 16_384u64;
    let shared_16k: Vec<u8> = (0..16_384).map(|i| ((i * 59 + 13) & 0xFF) as u8).collect();

    // Set 1: `tpl_a.bin` (40 KiB, starts with `shared_16k`), `unique.bin`, and `other_u.bin`.
    let dir1 = tempdir().unwrap();
    let mut tpl_a = shared_16k.clone();
    tpl_a.extend((0..24_000).map(|i| ((i * 7 + 1) & 0xFF) as u8));
    let unique_data: Vec<u8> = (0..32_768).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
    let other_u_data: Vec<u8> = (0..32_768).map(|i| ((i * 31 + 3) & 0xFF) as u8).collect();
    let f_tpl_a = dir1.path().join("tpl_a.bin");
    let f_unique = dir1.path().join("unique.bin");
    let f_other_u = dir1.path().join("other_u.bin");
    std::fs::write(&f_tpl_a, &tpl_a).unwrap();
    std::fs::write(&f_unique, &unique_data).unwrap();
    std::fs::write(&f_other_u, &other_u_data).unwrap();
    let p1 = create_par2_set(
        &[f_tpl_a, f_unique, f_other_u],
        dir1.path(),
        "s1",
        slice_size,
        &[],
    )
    .unwrap();
    let sets1 = load_par2_files(&p1).unwrap();
    let set1 = sets1.values().next().unwrap();

    // Set 2: `tpl_b.bin` (60 KiB, ALSO starts with `shared_16k`!) and `a.iso` (zero 16 KiB prefix).
    let dir2 = tempdir().unwrap();
    let mut tpl_b = shared_16k.clone();
    tpl_b.extend((0..44_000).map(|i| (((i * 11) ^ 0xA5) & 0xFF) as u8));
    let mut iso_a = vec![0u8; 40_000];
    iso_a[20_000..20_005].copy_from_slice(b"CD001");
    let f_tpl_b = dir2.path().join("tpl_b.bin");
    let f_iso_a = dir2.path().join("a.iso");
    std::fs::write(&f_tpl_b, &tpl_b).unwrap();
    std::fs::write(&f_iso_a, &iso_a).unwrap();
    let p2 = create_par2_set(&[f_tpl_b, f_iso_a], dir2.path(), "s2", slice_size, &[]).unwrap();
    let sets2 = load_par2_files(&p2).unwrap();
    let set2 = sets2.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set1);

    let shared_digest = StreamingPar2Verifier::compute_prefix_16k_md5(&shared_16k).unwrap();
    let other_u_digest = StreamingPar2Verifier::compute_prefix_16k_md5(&other_u_data).unwrap();

    // Bind obfuscated alias for `tpl_a.bin` and a non-colliding alias for `other_u.bin`, plus
    // record verified progress on canonical `unique.bin` and on `obf_mystery.bin`.
    let bound_mystery = sv
        .try_bind_by_digest_16k("obf_mystery.bin", shared_digest)
        .expect("unique hash_16k before Set 2 arrives");
    assert_eq!(bound_mystery.length, tpl_a.len() as u64);
    let bound_other = sv
        .try_bind_by_digest_16k("obf_other.bin", other_u_digest)
        .expect("non-colliding alias must bind");
    assert_eq!(bound_other.length, other_u_data.len() as u64);

    let unique_spec = sv.file_spec("unique.bin").unwrap();
    let unique_hits = verify_par2_range(&unique_spec, 0, &unique_data, unique_data.len() as u64);
    sv.record_verified_slices("unique.bin", &unique_hits);
    let mystery_hits = verify_par2_range(&bound_mystery, 0, &shared_16k, tpl_a.len() as u64);
    sv.record_verified_slices("obf_mystery.bin", &mystery_hits);
    assert_eq!(sv.streaming_verified_slices, 3);

    // Register Set 2 introducing `tpl_b.bin` with colliding `hash_16k`:
    // `obf_mystery.bin` must be revoked and cleared, while canonical progress and non-colliding
    // aliases stay intact!
    sv.register_set(set2);
    assert!(
        sv.file_spec("obf_mystery.bin").is_none(),
        "late-arriving colliding hash_16k must revoke non-canonical alias"
    );
    assert!(!sv.has_file_progress("obf_mystery.bin"));
    assert!(sv
        .try_bind_by_digest_16k("obf_mystery.bin", shared_digest)
        .is_none());
    assert_eq!(sv.streaming_verified_slices, 2);
    assert!(sv.has_file_progress("unique.bin"));
    assert_eq!(
        sv.file_spec("tpl_a.bin").unwrap().length,
        tpl_a.len() as u64
    );
    assert_eq!(
        sv.file_spec("tpl_b.bin").unwrap().length,
        tpl_b.len() as u64
    );
    assert_eq!(
        sv.file_spec("obf_other.bin").unwrap().file_id,
        bound_other.file_id
    );

    // Poisoned legacy snapshot with a zero-prefix alias (`b.iso -> a.iso`) and duplicate aliases
    // (`dup_1`, `dup_2 -> other_u.bin`) must be rejected regardless of register/restore order.
    let iso_fid_hex = hex::encode(sv.file_spec("a.iso").unwrap().file_id);
    let other_fid_hex = hex::encode(bound_other.file_id);
    let mut poisoned = StreamingPar2Snapshot::default();
    poisoned.aliases.insert("b.iso".into(), iso_fid_hex);
    poisoned
        .aliases
        .insert("dup_1".into(), other_fid_hex.clone());
    poisoned.aliases.insert("dup_2".into(), other_fid_hex);
    poisoned.verified.insert("b.iso".into(), vec![(0, true)]);

    for register_first in [true, false] {
        let mut sv_snap = StreamingPar2Verifier::default();
        if register_first {
            sv_snap.register_set(set1);
            sv_snap.register_set(set2);
            sv_snap.restore_snapshot(&poisoned);
        } else {
            sv_snap.restore_snapshot(&poisoned);
            sv_snap.register_set(set1);
            sv_snap.register_set(set2);
        }
        assert!(
            sv_snap.file_spec("b.iso").is_none(),
            "zero-prefix alias in snapshot must be rejected (register_first={register_first})"
        );
        assert!(!sv_snap.has_file_progress("b.iso"));
        assert!(
            sv_snap.file_spec("dup_1").is_none() && sv_snap.file_spec("dup_2").is_none(),
            "duplicate aliases for same file_id in snapshot must be rejected (register_first={register_first})"
        );
    }
}

#[test]
fn streaming_cache_isolated_across_sets_sharing_filename_or_alias() {
    let dir = tempfile::tempdir().unwrap();
    let d1 = dir.path().join("set1");
    let d2 = dir.path().join("set2");
    std::fs::create_dir_all(&d1).unwrap();
    std::fs::create_dir_all(&d2).unwrap();

    // Two distinct PAR2 sets both protect a file named `same.bin` of identical length (32 KiB)
    // but completely different contents.
    let bytes1: Vec<u8> = (0..32_768usize)
        .map(|i| ((i.wrapping_mul(31) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let bytes2: Vec<u8> = (0..32_768usize)
        .map(|i| ((i.wrapping_mul(73) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let p1 = d1.join("same.bin");
    let p2 = d2.join("same.bin");
    std::fs::write(&p1, &bytes1).unwrap();
    std::fs::write(&p2, &bytes2).unwrap();

    let par1 = create_par2_set(&[p1], &d1, "s1", 16_384, &[]).unwrap();
    let par2 = create_par2_set(&[p2], &d2, "s2", 16_384, &[]).unwrap();
    let sets1 = load_par2_files(&par1).unwrap();
    let sets2 = load_par2_files(&par2).unwrap();
    let set1 = sets1.values().next().unwrap();
    let set2 = sets2.values().next().unwrap();
    let fid1 = set1.recovery_file_ids[0];
    let fid2 = set2.recovery_file_ids[0];
    assert_ne!(fid1, fid2);

    // 1) Set1 registers first, streaming verifies `same.bin` against set1, then set2 arrives
    //    making `same.bin` ambiguous. Neither set may reuse stale un-bound cache, and verify on
    //    set2 against d1 (which contains set1's bytes!) MUST fail disk check.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set1);
    sv.feed_contiguous_range("same.bin", 0, &bytes1, bytes1.len() as u64);
    assert_eq!(
        sv.get_cached_slice_status_for_file("same.bin", &fid1)
            .map(|m| m.len()),
        Some(2)
    );
    sv.register_set(set2);
    assert!(sv.file_spec("same.bin").is_none());
    assert!(sv
        .get_cached_slice_status_for_file("same.bin", &fid1)
        .is_none());
    assert!(sv
        .get_cached_slice_status_for_file("same.bin", &fid2)
        .is_none());

    // 2) Explicitly disambiguating `same.bin` to `fid1` via `hash_16k` caches ONLY for `fid1`.
    let bound = sv.try_bind_by_prefix("same.bin", &bytes1, None).unwrap();
    assert_eq!(bound.file_id, fid1);
    sv.feed_contiguous_range("same.bin", 0, &bytes1, bytes1.len() as u64);
    assert!(sv
        .get_cached_slice_status_for_file("same.bin", &fid1)
        .is_some());
    assert!(
        sv.get_cached_slice_status_for_file("same.bin", &fid2)
            .is_none(),
        "cached slices for fid1 must never be returned when verifying fid2"
    );

    let rep2 = verify_par2_set(set2, &d1, Some(&sv)).unwrap();
    assert_eq!(
        rep2.valid_slices, 0,
        "set2 verification must NOT falsely trust set1's cached slices on same.bin"
    );
    assert_eq!(rep2.missing_or_damaged_slices, 2);

    // 3) Snapshot-only restore (no `register_set`, matching `restore_postproc_par2` restart):
    //    `verified_file_ids` preserves `reread=0B` for `fid1` while still rejecting `fid2`.
    let snap = sv.export_snapshot(false);
    let mut sv_restart = StreamingPar2Verifier::default();
    sv_restart.restore_snapshot(&snap);
    assert!(sv_restart
        .get_cached_slice_status_for_file("same.bin", &fid1)
        .is_some());
    assert!(sv_restart
        .get_cached_slice_status_for_file("same.bin", &fid2)
        .is_none());
    let rep1_restart = verify_par2_set(set1, &d1, Some(&sv_restart)).unwrap();
    assert_eq!(rep1_restart.disk_reread_bytes, 0);
    assert_eq!(rep1_restart.valid_slices, 2);
    let rep2_restart = verify_par2_set(set2, &d1, Some(&sv_restart)).unwrap();
    assert_eq!(rep2_restart.valid_slices, 0);
}

#[test]
fn test_register_job_filenames_reserves_canonical_and_revokes_conflicting_alias() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    let d_vhdx: Vec<u8> = (0..65_536).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let d_small: Vec<u8> = (0..4_096).map(|i| ((i * 53 + 11) & 0xFF) as u8).collect();
    let f_vhdx = dir.path().join("a.vhdx");
    let f_small = dir.path().join("small.bin");
    std::fs::write(&f_vhdx, &d_vhdx).unwrap();
    std::fs::write(&f_small, &d_small).unwrap();

    let par2_paths =
        create_par2_set(&[f_vhdx, f_small], dir.path(), "canon_res", slice_size, &[]).unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();
    let digest_vhdx = StreamingPar2Verifier::compute_prefix_16k_md5(&d_vhdx[..16_384]).unwrap();

    // 1. Canonical filenames registered in `job_filenames` block non-canonical alias binding.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    sv.register_job_filenames(["a.vhdx", "obf_b", "small.bin", "obf_small"]);

    assert!(
        sv.try_bind_by_digest_16k("obf_b", digest_vhdx).is_none(),
        "non-canonical obf_b must not steal fid whose canonical name a.vhdx is in job_filenames"
    );
    assert!(
        sv.try_bind_by_prefix("obf_b", &d_vhdx[..16_384], None)
            .is_none(),
        "try_bind_by_prefix must also refuse stealing reserved canonical a.vhdx"
    );
    assert!(
        sv.try_bind_by_prefix("obf_small", &d_small, Some(d_small.len() as u64))
            .is_none(),
        "short non-canonical alias must not steal reserved canonical small.bin"
    );
    assert!(sv.file_spec("obf_b").is_none());
    assert!(sv.file_spec("obf_small").is_none());
    assert_eq!(sv.file_spec("a.vhdx").unwrap().length, d_vhdx.len() as u64);
    assert_eq!(
        sv.file_spec("small.bin").unwrap().length,
        d_small.len() as u64
    );

    // 2. Late `register_job_filenames` revokes an already-bound conflicting alias, clears its
    //    cached streaming progress, and bumps `registration_generation()`.
    let mut sv_late = StreamingPar2Verifier::default();
    sv_late.register_set(set);
    let bound = sv_late
        .try_bind_by_digest_16k("obf_b", digest_vhdx)
        .expect("binds when job_filenames does not include a.vhdx");
    let hits = verify_par2_range(&bound, 0, &d_vhdx[..16_384], d_vhdx.len() as u64);
    sv_late.record_verified_slices("obf_b", &hits);
    assert_eq!(sv_late.streaming_verified_slices, 1);
    let gen_before = sv_late.registration_generation();

    sv_late.register_job_filenames(["a.vhdx", "obf_b"]);
    assert!(
        sv_late.file_spec("obf_b").is_none(),
        "register_job_filenames must revoke alias whose canonical name is present in job"
    );
    assert!(!sv_late.has_file_progress("obf_b"));
    assert_eq!(sv_late.streaming_verified_slices, 0);
    assert_ne!(sv_late.registration_generation(), gen_before);

    // 3. Snapshot alias restoration rejects reserved canonical aliases in all call orderings.
    let fid_hex = hex::encode(bound.file_id);
    let mut snap = StreamingPar2Snapshot::default();
    snap.aliases.insert("obf_b".into(), fid_hex);
    snap.verified.insert("obf_b".into(), vec![(0, true)]);

    for order in 0..3 {
        let mut sv_snap = StreamingPar2Verifier::default();
        match order {
            0 => {
                sv_snap.register_job_filenames(["a.vhdx", "obf_b"]);
                sv_snap.register_set(set);
                sv_snap.restore_snapshot(&snap);
            }
            1 => {
                sv_snap.register_job_filenames(["a.vhdx", "obf_b"]);
                sv_snap.restore_snapshot(&snap);
                sv_snap.register_set(set);
            }
            _ => {
                sv_snap.register_set(set);
                sv_snap.restore_snapshot(&snap);
                sv_snap.register_job_filenames(["a.vhdx", "obf_b"]);
            }
        }
        assert!(
            sv_snap.file_spec("obf_b").is_none(),
            "reserved canonical alias from snapshot must be rejected (order={order})"
        );
        assert!(
            !sv_snap.has_file_progress("obf_b"),
            "rejected snapshot alias must clear cached progress (order={order})"
        );
    }

    // 4. Ambiguous canonical filename across two sets (`same.bin`) still allows `same.bin` itself
    //    to disambiguate via prefix, and once `same.bin` binds `fid1`, another file may bind `fid2`.
    let d1_dir = dir.path().join("amb1");
    let d2_dir = dir.path().join("amb2");
    std::fs::create_dir_all(&d1_dir).unwrap();
    std::fs::create_dir_all(&d2_dir).unwrap();
    let bytes1: Vec<u8> = (0..32_768).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let bytes2: Vec<u8> = (0..32_768).map(|i| ((i * 71 + 9) & 0xFF) as u8).collect();
    let p1 = d1_dir.join("same.bin");
    let p2 = d2_dir.join("same.bin");
    std::fs::write(&p1, &bytes1).unwrap();
    std::fs::write(&p2, &bytes2).unwrap();
    let par1 = create_par2_set(&[p1], &d1_dir, "amb1", slice_size, &[]).unwrap();
    let par2 = create_par2_set(&[p2], &d2_dir, "amb2", slice_size, &[]).unwrap();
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

    let mut sv_amb = StreamingPar2Verifier::default();
    sv_amb.register_job_filenames(["same.bin", "other.bin"]);
    sv_amb.register_set(&set1);
    sv_amb.register_set(&set2);
    assert!(sv_amb.file_spec("same.bin").is_none());
    assert!(
        sv_amb
            .try_bind_by_prefix("other.bin", &bytes2, None)
            .is_none(),
        "before same.bin disambiguates, other.bin must not claim either fid named same.bin"
    );
    let b1 = sv_amb
        .try_bind_by_prefix("same.bin", &bytes1, None)
        .expect("same.bin itself must disambiguate to fid1");
    assert_eq!(b1.file_id, set1.recovery_file_ids[0]);
    let b2 = sv_amb
        .try_bind_by_prefix("other.bin", &bytes2, None)
        .expect("once same.bin owns fid1, other.bin may bind fid2");
    assert_eq!(b2.file_id, set2.recovery_file_ids[0]);
}

#[test]
fn test_try_bind_by_digest_16k_with_size_hint_guards_mismatched_sizes() {
    let dir = tempdir().unwrap();
    let slice_size = 65_536u64;
    let a_len = 196_608usize; // 3 slices
    let a_bytes: Vec<u8> = (0..a_len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    let f_a = dir.path().join("a.vhdx");
    std::fs::write(&f_a, &a_bytes).unwrap();

    let par2_paths = create_par2_set(&[f_a], dir.path(), "size_hint", slice_size, &[]).unwrap();
    let set = load_par2_files(&par2_paths)
        .unwrap()
        .into_values()
        .next()
        .unwrap();
    let digest = StreamingPar2Verifier::compute_prefix_16k_md5(&a_bytes[..16_384]).unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(&set);

    // Larger and smaller consistent declared sizes MUST be refused for non-canonical aliases.
    assert!(
        sv.try_bind_by_digest_16k_with_size_hint("obf_b", digest, Some(300_000), Some(65_536),)
            .is_none(),
        "larger consistent declared size must not bind to a.vhdx"
    );
    assert!(
        sv.try_bind_by_digest_16k_with_size_hint("obf_c", digest, Some(100_000), Some(65_536),)
            .is_none(),
        "smaller consistent declared size must not bind to a.vhdx"
    );
    // Observed non-conflicting range extending past `spec.length` MUST also be refused even when
    // `consistent_declared_size` is `None`.
    assert!(
        sv.try_bind_by_digest_16k_with_size_hint("obf_over", digest, None, Some(a_len as u64 + 1),)
            .is_none(),
        "non-conflicting observed end exceeding spec.length must not bind"
    );
    assert!(sv.file_spec("obf_b").is_none());
    assert!(sv.file_spec("obf_c").is_none());
    assert!(sv.file_spec("obf_over").is_none());

    // Exact canonical filename is never blocked by mismatched size hints.
    let canon = sv
        .try_bind_by_digest_16k_with_size_hint("a.vhdx", digest, Some(999_999), Some(999_999))
        .expect("exact canonical filename must resolve regardless of size hint");
    assert_eq!(canon.length, a_len as u64);

    // Matching consistent declared size binds cleanly and keeps streaming verification intact.
    let bound_a = sv
        .try_bind_by_digest_16k_with_size_hint("obf_a", digest, Some(a_len as u64), Some(65_536))
        .expect("matching consistent declared size must bind");
    assert_eq!(bound_a.length, a_len as u64);
    assert_eq!(sv.file_spec("obf_a").unwrap().file_id, bound_a.file_id);

    // Conflicting/bogus yEnc stream (`consistent_declared_size = None, non_conflicting_max_end = None`)
    // still binds when no other file owns the fid.
    let mut sv_conflicted = StreamingPar2Verifier::default();
    sv_conflicted.register_set(&set);
    let bound_conflicted = sv_conflicted
        .try_bind_by_digest_16k_with_size_hint("data_blob.bin", digest, None, None)
        .expect("conflicting yEnc headers with None size hint must still bind");
    assert_eq!(bound_conflicted.length, a_len as u64);
}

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
