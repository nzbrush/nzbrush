mod binding;
mod phase2_cache;

use super::packets::*;
use super::repair::*;
use super::streaming::*;
use super::verify::*;
use super::{gen_par2_bytes, Par2TestFixture};
use crate::error::NzbError;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use tempfile::tempdir;

#[test]
fn test_repair_and_verify_cancellable_abort_immediately() {
    let data = gen_par2_bytes(16_384, 13);
    let fx = Par2TestFixture::new(&[("cancel.bin", &data)], "cancel_test", 2048, &[(0, 2)]);

    // Corrupt slice 0 on disk
    let mut corrupt = data.clone();
    corrupt[0..64].fill(0xAA);
    fx.write("cancel.bin", &corrupt);

    let cancel = AtomicBool::new(true);
    assert!(matches!(
        verify_par2_set_cancellable(fx.set(), fx.dir(), None, false, Some(&cancel)),
        Err(NzbError::Cancelled)
    ));

    let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(matches!(
        repair_par2_set_cancellable(fx.set(), fx.dir(), &vrep, true, 0, 64, Some(&cancel)),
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
    // > 16 KiB with partial tail slice, plus a small file < 16 KiB
    let data1 = gen_par2_bytes(25_123, 53);
    let data2 = gen_par2_bytes(1_777, 19);
    let fx = Par2TestFixture::new(
        &[("release_movie.mkv", &data1), ("release_notes.nfo", &data2)],
        "obf_zero",
        2048,
        &[],
    );
    assert_eq!(fx.set().recovery_slice_count(), 0);

    let obf1 = fx.rename("release_movie.mkv", "a9f4c2e1b8074d61.bin");
    let obf2 = fx.rename("release_notes.nfo", "7c11e2a0098410ff.dat");

    let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert_eq!(vrep.valid_slices, vrep.total_slices);
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert!(vrep.files.iter().all(|f| f.needs_reconstruction));
    assert!(vrep.files.iter().all(|f| f.matched_source_path.is_some()));

    let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 0);
    assert!(rrep.verified_after_repair);
    assert_eq!(fx.read("release_movie.mkv"), data1);
    assert_eq!(fx.read("release_notes.nfo"), data2);
    assert!(!obf1.exists(), "obfuscated source file should be removed");
    assert!(!obf2.exists(), "obfuscated source file should be removed");

    // Subsequent verify should be clean with 0 repair needed
    let vrep_after = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(!vrep_after.needs_repair);
    assert_eq!(vrep_after.missing_or_damaged_slices, 0);
}

#[test]
fn test_par2_recovers_renamed_and_damaged_file_with_rs_repair() {
    let slice_size = 2048u64;
    let data1 = gen_par2_bytes(12 * slice_size as usize + 733, 0x7137_1953);
    let data2 = gen_par2_bytes(4 * slice_size as usize, 0x2953_1711);
    let fx = Par2TestFixture::new(
        &[("archive.r00", &data1), ("archive.r01", &data2)],
        "renamed_dmg",
        slice_size,
        &[(0, 2)],
    );

    // Case A: Rename archive.r00 AND corrupt 2 slices beyond 16 KiB (slices 9 and 11)
    let mut damaged1 = data1.clone();
    damaged1[9 * slice_size as usize + 100] ^= 0xFF;
    damaged1[11 * slice_size as usize + 50] ^= 0xAA;
    fx.remove("archive.r00");
    let obf1 = fx.write("deadbeef00112233", &damaged1);

    let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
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

    let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 2);
    assert!(rrep.verified_after_repair);
    assert_eq!(fx.read("archive.r00"), data1);
    assert_eq!(fx.read("archive.r01"), data2);
    assert!(!obf1.exists(), "consumed obfuscated file should be removed");

    // Case B: Rename archive.r00 AND corrupt slice 0 (breaks `hash_16k`!) + slice 10
    let mut damaged_hdr = data1.clone();
    damaged_hdr[42] ^= 0xFF;
    damaged_hdr[10 * slice_size as usize + 99] ^= 0x55;
    fx.remove("archive.r00");
    let obf2 = fx.write("cafebabe44556677", &damaged_hdr);

    let vrep2 = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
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

    let rrep2 = repair_par2_set(fx.set(), fx.dir(), &vrep2, true).unwrap();
    assert_eq!(rrep2.repaired_slices, 2);
    assert!(rrep2.verified_after_repair);
    assert_eq!(fx.read("archive.r00"), data1);
    assert!(!obf2.exists(), "consumed obfuscated file should be removed");
}

#[test]
fn test_par2_sliding_window_recovers_byte_inserted_and_deleted_shifted_files() {
    let slice_size = 1024u64;
    let data_ins = gen_par2_bytes(8 * slice_size as usize + 317, 0x6731_5A11);
    let data_del = gen_par2_bytes(8 * slice_size as usize + 511, 0x4319_A522);
    let fx = Par2TestFixture::new(
        &[("inserted.bin", &data_ins), ("deleted.bin", &data_del)],
        "shifted",
        slice_size,
        &[(0, 2)],
    );

    // Insert 37 bytes in the middle of slice 2 of `inserted.bin` (shifting slices 3..=8 right by +37)
    let mut shifted_ins = Vec::with_capacity(data_ins.len() + 37);
    let ins_pos = 2 * slice_size as usize + 213;
    shifted_ins.extend_from_slice(&data_ins[..ins_pos]);
    shifted_ins.extend_from_slice(&[0xEEu8; 37]);
    shifted_ins.extend_from_slice(&data_ins[ins_pos..]);
    fx.write("inserted.bin", &shifted_ins);

    // Delete 29 bytes in the middle of slice 3 of `deleted.bin` (shifting slices 4..=8 left by -29)
    let mut shifted_del = Vec::with_capacity(data_del.len() - 29);
    let del_pos = 3 * slice_size as usize + 400;
    shifted_del.extend_from_slice(&data_del[..del_pos]);
    shifted_del.extend_from_slice(&data_del[del_pos + 29..]);
    fx.write("deleted.bin", &shifted_del);

    let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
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

    let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 2);
    assert!(rrep.verified_after_repair);
    assert_eq!(fx.read("inserted.bin"), data_ins);
    assert_eq!(fx.read("deleted.bin"), data_del);

    let vrep_after = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(!vrep_after.needs_repair);
    assert_eq!(vrep_after.missing_or_damaged_slices, 0);
}

#[test]
fn test_par2_sliding_window_respects_cancellation() {
    let slice_size = 4096u64;
    let data = gen_par2_bytes(16 * slice_size as usize, 37);
    let fx = Par2TestFixture::new(
        &[("cancel_shift.bin", &data)],
        "cancel_slide",
        slice_size,
        &[],
    );

    // Direct sliding-window scanner cancellation check
    let junk: Vec<u8> = vec![0x42u8; 512 * 1024];
    let extra = fx.write("large_extra.dat", &junk);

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
    let obf = fx.rename("cancel_shift.bin", "obf_cancel.dat");
    let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(vrep.needs_repair);
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    let rep_res =
        repair_par2_set_cancellable(fx.set(), fx.dir(), &vrep, true, 0, 64, Some(&cancel));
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
    let slice_size = 4096u64;
    let data = gen_par2_bytes(16 * slice_size as usize + 517, 0x6123_3C11);

    for full_md5 in [false, true] {
        let fx = Par2TestFixture::new(&[("movie_release.mkv", &data)], "zerocopy", slice_size, &[]);
        let target = fx.path("movie_release.mkv");
        let obf = fx.rename("movie_release.mkv", "9f8e7d6c5b4a3210.bin");

        #[cfg(unix)]
        let orig_ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&obf).unwrap().ino()
        };

        let vrep = verify_par2_set_cancellable(fx.set(), fx.dir(), None, full_md5, None).unwrap();
        assert!(vrep.needs_repair);
        assert!(vrep.repairable);
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert_eq!(vrep.files[0].matched_source_path.as_ref(), Some(&obf));
        assert!(
            vrep.disk_reread_bytes <= (data.len() as u64) + 16_384,
            "Phase 2a should read renamed file in a single pass (got {} bytes for {} byte file)",
            vrep.disk_reread_bytes,
            data.len()
        );

        let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(
            rrep.disk_read_bytes, 0,
            "pure rename must be zero-copy (disk_read_bytes == 0, full_md5={full_md5})"
        );
        assert_eq!(rrep.repaired_files, vec!["movie_release.mkv".to_string()]);
        assert!(target.is_file());
        assert!(!obf.exists());
        assert_eq!(fx.read("movie_release.mkv"), data);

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
    let data_a = gen_par2_bytes(6 * slice_size as usize, 0x3117_0011);
    let data_b = gen_par2_bytes(128 * slice_size as usize, 0x7341_0099);

    let set_a = Par2TestFixture::build_in_dir(
        dir.path(),
        &[("set_a.bin", &data_a)],
        "set_a",
        slice_size,
        &[(0, 2)],
    );
    let set_b = Par2TestFixture::build_in_dir(
        dir.path(),
        &[("set_b_large.bin", &data_b)],
        "set_b",
        slice_size,
        &[(0, 1)],
    );
    let file_a = dir.path().join("set_a.bin");
    let file_b = dir.path().join("set_b_large.bin");

    // Corrupt 1 slice in Set A so Phase 2b would scan all non-excluded extra files
    let mut dmg_a = data_a.clone();
    dmg_a[2 * slice_size as usize + 123] ^= 0xFF;
    std::fs::write(&file_a, &dmg_a).unwrap();

    // Run Phase 1 on both sets
    let mut vrep_a =
        verify_par2_set_phase1_cancellable(&set_a, dir.path(), None, false, None).unwrap();
    let vrep_b = verify_par2_set_phase1_cancellable(&set_b, dir.path(), None, false, None).unwrap();
    assert!(vrep_a.needs_repair);
    assert_eq!(vrep_a.missing_or_damaged_slices, 1);
    assert!(!vrep_b.needs_repair);

    let owned_by_b = par2_report_owned_paths(dir.path(), &vrep_b);
    assert_eq!(owned_by_b, vec![file_b]);
    let exclude: HashSet<PathBuf> = owned_by_b.into_iter().collect();

    // Run Phase 2 on Set A WITH Set B's owned files excluded: Set B must NOT be read!
    let reread_before_p2 = vrep_a.disk_reread_bytes;
    verify_par2_set_phase2_cancellable(&set_a, dir.path(), &mut vrep_a, &exclude, None).unwrap();
    assert_eq!(
        vrep_a.disk_reread_bytes, reread_before_p2,
        "Phase 2 with exclusions must not read excluded set B file"
    );

    // Also test combined `verify_par2_set_with_exclusions_cancellable` vs unexcluded verify
    let vrep_with_excl = verify_par2_set_with_exclusions_cancellable(
        &set_a,
        dir.path(),
        None,
        false,
        &exclude,
        None,
    )
    .unwrap();
    let vrep_no_excl = verify_par2_set_cancellable(&set_a, dir.path(), None, false, None).unwrap();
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
    let slice_size = 1_572_864u64; // 1.5 MiB
    let total_len = (6 * slice_size as usize) + 65_536;
    let data = gen_par2_bytes(total_len, 0x1311_7009);
    let fx = Par2TestFixture::new(
        &[("large_slices.bin", &data)],
        "large_multilane",
        slice_size,
        &[(0, 2)],
    );

    let v1 =
        verify_par2_set_with_threads_cancellable(fx.set(), fx.dir(), None, true, 1, None).unwrap();
    let v4 =
        verify_par2_set_with_threads_cancellable(fx.set(), fx.dir(), None, true, 4, None).unwrap();
    assert!(!v1.needs_repair);
    assert!(!v4.needs_repair);
    assert_eq!(v1.valid_slices, 7);
    assert_eq!(v4.valid_slices, 7);
    assert_eq!(v1.disk_reread_bytes, total_len as u64);
    assert_eq!(v4.disk_reread_bytes, total_len as u64);

    // Corrupt slice 3 inside the 6-slice chunked multi-lane group and verify detection + repair
    let mut damaged = data.clone();
    damaged[3 * (slice_size as usize) + 900_123] ^= 0x80;
    fx.write("large_slices.bin", &damaged);

    let vd1 =
        verify_par2_set_phase1_with_threads_cancellable(fx.set(), fx.dir(), None, true, 1, None)
            .unwrap();
    let vd4 =
        verify_par2_set_phase1_with_threads_cancellable(fx.set(), fx.dir(), None, true, 4, None)
            .unwrap();
    assert_eq!(vd1.files[0].damaged_slices, vec![3]);
    assert_eq!(vd4.files[0].damaged_slices, vec![3]);
    assert_eq!(vd1.disk_reread_bytes, vd4.disk_reread_bytes);

    let rrep = repair_par2_set_cancellable(fx.set(), fx.dir(), &vd4, true, 2, 64, None).unwrap();
    assert_eq!(rrep.repaired_slices, 1);
    assert!(rrep.verified_after_repair);
    assert_eq!(fx.read("large_slices.bin"), data);
}
