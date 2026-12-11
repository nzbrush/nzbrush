mod disambiguate;
mod quick_check;

use super::gf16::*;
use super::packets::*;
use super::repair::*;
use super::streaming::*;
use super::verify::*;
use md5::{Digest, Md5};
use tempfile::tempdir;

#[test]
fn gf16_planar_and_slice_kernels_match_scalar_at_every_simd_level() {
    let coeffs = [1u16, 2, 0x100B, 0x8001, 0xBEEF];
    // Word counts straddling every kernel width (16 / 32 / 64) and their tails.
    for words in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 200, 1000,
    ] {
        let src: Vec<u16> = (0..words)
            .map(|i| (i as u16).wrapping_mul(0x9E37) ^ 0x5AC3)
            .collect();
        let planes: [Vec<u8>; 4] =
            std::array::from_fn(|k| src.iter().map(|w| ((w >> (4 * k)) & 0xF) as u8).collect());
        let init: Vec<u16> = (0..words)
            .map(|i| (i as u16).wrapping_mul(0x3141))
            .collect();
        let expect = |c: u16| -> Vec<u16> {
            init.iter()
                .zip(&src)
                .map(|(d, s)| d ^ gf_mul(c, *s))
                .collect()
        };
        let split = |v: &[u16]| -> (Vec<u8>, Vec<u8>) {
            (
                v.iter().map(|w| *w as u8).collect(),
                v.iter().map(|w| (w >> 8) as u8).collect(),
            )
        };
        let join = |lo: &[u8], hi: &[u8]| -> Vec<u16> {
            lo.iter()
                .zip(hi)
                .map(|(l, h)| u16::from_le_bytes([*l, *h]))
                .collect()
        };
        let src_bytes: Vec<u8> = src.iter().flat_map(|w| w.to_le_bytes()).collect();
        for caps in crate::simd::all_supported() {
            crate::simd::with_caps(caps, || {
                for (ci, &c0) in coeffs.iter().enumerate() {
                    let c1 = coeffs[(ci + 1) % coeffs.len()];
                    let (t0, t1) = (build_nibble_table(c0), build_nibble_table(c1));
                    let [n0, n1, n2, n3] = &planes;

                    let (mut lo, mut hi) = split(&init);
                    gf_mul_add_planar_1out(&mut lo, &mut hi, n0, n1, n2, n3, &t0);
                    assert_eq!(
                        join(&lo, &hi),
                        expect(c0),
                        "1out {caps:?} words={words} c={c0:#x}"
                    );

                    let (mut l0, mut h0) = split(&init);
                    let (mut l1, mut h1) = split(&init);
                    gf_mul_add_planar_2out(
                        &mut l0, &mut h0, &mut l1, &mut h1, n0, n1, n2, n3, &t0, &t1,
                    );
                    assert_eq!(join(&l0, &h0), expect(c0), "2out[0] {caps:?} words={words}");
                    assert_eq!(join(&l1, &h1), expect(c1), "2out[1] {caps:?} words={words}");

                    let mut dst: Vec<u8> = init.iter().flat_map(|w| w.to_le_bytes()).collect();
                    gf_mul_add_slice(&mut dst, &src_bytes, c0);
                    assert_eq!(
                        join(
                            &dst.iter().step_by(2).copied().collect::<Vec<_>>(),
                            &dst.iter().skip(1).step_by(2).copied().collect::<Vec<_>>()
                        ),
                        expect(c0),
                        "slice {caps:?} words={words} c={c0:#x}"
                    );
                }
            });
        }
    }
}

#[test]
fn strict_range_verify_preserves_slice_indices_and_checks_both_hashes() {
    let size = 68;
    let data: Vec<u8> = (0..size * 9 + 17).map(|i| (i * 43) as u8).collect();
    let mut spec = Par2FileSpec {
        set_id: [0; 16],
        file_id: [0; 16],
        length: data.len() as u64,
        slice_size: size as u64,
        checksums: data
            .chunks(size)
            .map(|s| compute_slice_checksum(s, size))
            .collect(),
    };
    for lane in 1..=8 {
        if lane % 2 == 0 {
            spec.checksums[lane].crc32 ^= 1;
        } else {
            spec.checksums[lane].md5[0] ^= 1;
        }
        let got = verify_par2_range_fast(&spec, 3, &data[3..], spec.length, None, true);
        assert_eq!(got, (1..=9).map(|i| (i, i != lane)).collect::<Vec<_>>());
        spec.checksums[lane] = compute_slice_checksum(&data[lane * size..(lane + 1) * size], size);
    }
}

#[test]
fn test_pure_rust_par2_create_verify_and_inplace_repair() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("alpha.bin");
    let f2 = dir.path().join("unicode_测试.bin");
    let data1: Vec<u8> = (0..2500).map(|i| (i * 31 % 256) as u8).collect();
    let data2: Vec<u8> = (0..1800).map(|i| (i * 17 % 256) as u8).collect();
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "test",
        512,
        &[(0, 2), (2, 2)],
    )
    .unwrap();

    let sets = load_par2_files(&par2_paths).unwrap();
    assert_eq!(sets.len(), 1);
    let set = sets.values().next().unwrap();

    // Streaming verification test (0 disk re-reads)
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    sv.feed_contiguous_range("alpha.bin", 0, &data1, data1.len() as u64);
    sv.feed_contiguous_range("unicode_测试.bin", 0, &data2, data2.len() as u64);

    let v_stream = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(!v_stream.needs_repair);
    assert_eq!(v_stream.disk_reread_bytes, 0);

    // Corrupt 2 slices across both files and verify inode is preserved on in-place repair
    let mut bad1 = data1.clone();
    bad1[100] ^= 0xFF;
    bad1[600] ^= 0xAA;
    std::fs::write(&f1, &bad1).unwrap();

    #[cfg(unix)]
    let orig_ino = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&f1).unwrap().ino()
    };

    let v_bad = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(v_bad.needs_repair);
    assert_eq!(v_bad.missing_or_damaged_slices, 2);
    assert!(v_bad.repairable);

    let rep = repair_par2_set(set, dir.path(), &v_bad, true).unwrap();
    assert_eq!(rep.repaired_slices, 2);
    assert!(rep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&f1).unwrap().ino(), orig_ino);
    }
}

#[test]
fn test_gf_mul_add_slice_fast_matches_reference() {
    let coeffs = [0u16, 1, 2, 3, 0x00FF, 0xFF00, 0x1234, 0xABCD, 0xFFFF];
    let lengths = [0usize, 2, 4, 6, 8, 14, 30, 32, 34, 62, 64, 66, 1024, 4098];

    for &len in &lengths {
        let src: Vec<u8> = (0..len).map(|i| ((i * 53 + 11) % 256) as u8).collect();
        let init_dst: Vec<u8> = (0..len).map(|i| ((i * 97 + 23) % 256) as u8).collect();

        for &coeff in &coeffs {
            let mut ref_dst = init_dst.clone();
            for i in 0..(len / 2) {
                let s = u16::from_le_bytes([src[2 * i], src[2 * i + 1]]);
                let d = u16::from_le_bytes([ref_dst[2 * i], ref_dst[2 * i + 1]]);
                let out = d ^ gf_mul(s, coeff);
                ref_dst[2 * i..2 * i + 2].copy_from_slice(&out.to_le_bytes());
            }

            let mut fast_dst = init_dst.clone();
            gf_mul_add_slice(&mut fast_dst, &src, coeff);
            assert_eq!(
                fast_dst, ref_dst,
                "fast mismatch len={len} coeff={coeff:#x}"
            );

            let mut tbl_dst = init_dst.clone();
            if coeff == 0 {
                // unchanged
            } else if coeff == 1 {
                gf_xor_slice(&mut tbl_dst, &src);
            } else {
                gf_mul_add_slice_table(&mut tbl_dst, &src, coeff);
            }
            assert_eq!(
                tbl_dst, ref_dst,
                "table mismatch len={len} coeff={coeff:#x}"
            );
        }
    }
}

#[test]
fn test_per_slice_streaming_reuse_and_incremental_recovery_refresh() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("big.bin");
    let f2 = dir.path().join("clean.bin");

    let slice_size = 1024u64;
    // 16 slices in big.bin (16 KiB), 8 slices in clean.bin (8 KiB)
    let data1: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 37 + 5) % 256) as u8)
        .collect();
    let data2: Vec<u8> = (0..(8 * 1024))
        .map(|i| ((i * 19 + 9) % 256) as u8)
        .collect();
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "set1",
        slice_size,
        &[(0, 2), (2, 2)],
    )
    .unwrap();

    // Initially load ONLY the base index .par2 (0 recovery slices), move recovery vols aside
    let index_path = par2_paths[0].clone();
    let vol_paths = par2_paths[1..].to_vec();
    let stash_dir = tempdir().unwrap();
    let mut stashed_vols = Vec::new();
    for vp in &vol_paths {
        let dst = stash_dir.path().join(vp.file_name().unwrap());
        std::fs::rename(vp, &dst).unwrap();
        stashed_vols.push((dst, vp.clone()));
    }

    let mut sets = load_par2_files(&[index_path]).unwrap();
    let mut set = sets.drain().next().unwrap().1;
    assert_eq!(set.recovery_slice_count(), 0);

    // Simulate streaming download where slices 4 and 5 of big.bin were missing (zeroed on disk)
    let mut damaged1 = data1.clone();
    damaged1[4096..6144].fill(0);
    std::fs::write(&f1, &damaged1).unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(&set);
    // Feed clean.bin completely and big.bin except slices 4..6
    sv.feed_contiguous_range("clean.bin", 0, &data2, data2.len() as u64);
    sv.feed_contiguous_range("big.bin", 0, &data1[0..4096], data1.len() as u64);
    sv.feed_contiguous_range("big.bin", 6144, &data1[6144..], data1.len() as u64);

    // Verify should ONLY re-read the 2 unverified slices (2048 bytes), NOT all 16 KiB + 8 KiB!
    let mut vrep = verify_par2_set(&set, dir.path(), Some(&sv)).unwrap();
    assert!(vrep.needs_repair);
    assert!(!vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 2);
    assert_eq!(vrep.disk_reread_bytes, 2 * slice_size);

    // Now "download" the recovery volume and refresh without re-reading data files
    std::fs::rename(&stashed_vols[0].0, &stashed_vols[0].1).unwrap();
    let added = refresh_recovery_slices(&mut set, &mut vrep, dir.path()).unwrap();
    assert_eq!(added, 2);
    assert_eq!(vrep.available_recovery_slices, 2);
    assert!(vrep.repairable);
    // Refreshing again adds 0 duplicate slices
    assert_eq!(
        refresh_recovery_slices(&mut set, &mut vrep, dir.path()).unwrap(),
        0
    );

    // Repair with multiple threads & small stripe bound (forces multi-stripe + in-memory slice MD5)
    let rrep = repair_par2_set_with_limits(&set, dir.path(), &vrep, true, 4, 1).unwrap();
    assert_eq!(rrep.repaired_slices, 2);
    assert!(rrep.verified_after_repair);
    assert_eq!(rrep.repaired_files, vec!["big.bin".to_string()]);
    // Only the 22 valid slices (22 KiB) were read during repair; 0 bytes re-read for post-repair MD5
    assert_eq!(rrep.disk_read_bytes, 22 * slice_size);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert_eq!(std::fs::read(&f2).unwrap(), data2);
}

#[test]
fn test_single_missing_slice_parallel_repair() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("single.bin");
    let slice_size = 8192u64;
    let data: Vec<u8> = (0..(4 * 8192))
        .map(|i| ((i * 29 + 3) % 256) as u8)
        .collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "single",
        slice_size,
        &[(0, 1)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut bad = data.clone();
    bad[8192..16384].fill(0x55);
    std::fs::write(&f1, &bad).unwrap();

    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert_eq!(vrep.missing_or_damaged_slices, 1);

    // Exercises the m == 1 && threads > 1 && stripe_len >= 4096 parallel chunk path
    let rrep = repair_par2_set_with_limits(set, dir.path(), &vrep, true, 4, 64).unwrap();
    assert_eq!(rrep.repaired_slices, 1);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), data);
}

#[test]
fn test_compute_slice_crc32_zero_pad_matches_padded_hash() {
    let slice_sizes = [512usize, 4096, 10_000, 16_384];
    let data_lens = [
        0usize, 1, 3, 17, 255, 511, 512, 4095, 4096, 4097, 8193, 9999, 16_384,
    ];
    for &slice_size in &slice_sizes {
        for &len in &data_lens {
            if len > slice_size {
                continue;
            }
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) % 256) as u8).collect();
            let mut padded = vec![0u8; slice_size];
            padded[..len].copy_from_slice(&data);
            let expected_crc = crc32fast::hash(&padded);
            let actual_crc = compute_slice_crc32(&data, slice_size);
            assert_eq!(
                actual_crc, expected_crc,
                "CRC32 zero-pad mismatch for len={len}, slice_size={slice_size}"
            );
        }
    }
}

#[test]
fn test_compute_slice_checksum_zero_pad_matches_heap_padded() {
    let slice_size = 16_384usize;
    for &len in &[
        0usize, 1, 13, 4095, 4096, 4097, 8192, 12_289, 16_383, 16_384,
    ] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 41 + 7) % 256) as u8).collect();
        let mut padded = vec![0u8; slice_size];
        padded[..len].copy_from_slice(&data);
        let expected_md5: [u8; 16] = Md5::digest(&padded).into();
        let expected_crc = crc32fast::hash(&padded);

        let actual = compute_slice_checksum(&data, slice_size);
        assert_eq!(
            actual.md5, expected_md5,
            "MD5 zero-pad mismatch for len={len}, slice_size={slice_size}"
        );
        assert_eq!(
            actual.crc32, expected_crc,
            "CRC32 zero-pad mismatch for len={len}, slice_size={slice_size}"
        );
    }
}

#[test]
fn test_verify_par2_range_fast_matches_verify_par2_range() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("sample.bin");
    let slice_size = 1024u64;
    // 3 full slices (3072) + 1 short final slice (333) = 3405 bytes
    let data: Vec<u8> = (0..3405).map(|i| ((i * 23 + 11) % 256) as u8).collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "range_fast",
        slice_size,
        &[(0, 1)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("sample.bin").unwrap();
    let total = data.len() as u64;

    // 1. Exact-aligned full slice (slice 1)
    let s1 = &data[1024..2048];
    let s1_crc = crc32fast::hash(s1);
    assert_eq!(
        verify_par2_range_fast(&spec, 1024, s1, total, Some(s1_crc), false),
        vec![(1, true)]
    );
    assert_eq!(
        verify_par2_range_fast(&spec, 1024, s1, total, Some(s1_crc), true),
        verify_par2_range(&spec, 1024, s1, total)
    );

    // 2. Exact-aligned short final slice (slice 3: 333 bytes < 1024)
    let s3 = &data[3072..3405];
    let s3_crc = crc32fast::hash(s3);
    assert_eq!(
        verify_par2_range_fast(&spec, 3072, s3, total, Some(s3_crc), false),
        vec![(3, true)]
    );
    assert_eq!(
        verify_par2_range_fast(&spec, 3072, s3, total, Some(s3_crc), true),
        verify_par2_range(&spec, 3072, s3, total)
    );

    // 3. Multi-slice unaligned segment covering slice 1 and slice 2 completely (with leading/trailing partial bytes)
    let unaligned = &data[500..3200];
    let unaligned_crc = crc32fast::hash(unaligned);
    let fast_multi =
        verify_par2_range_fast(&spec, 500, unaligned, total, Some(unaligned_crc), false);
    let full_multi =
        verify_par2_range_fast(&spec, 500, unaligned, total, Some(unaligned_crc), true);
    let base_multi = verify_par2_range(&spec, 500, unaligned, total);
    assert_eq!(fast_multi, vec![(1, true), (2, true)]);
    assert_eq!(fast_multi, full_multi);
    assert_eq!(fast_multi, base_multi);

    // 4. Partial sub-slice segment covering no complete slice
    let partial = &data[100..900];
    assert!(verify_par2_range_fast(
        &spec,
        100,
        partial,
        total,
        Some(crc32fast::hash(partial)),
        false
    )
    .is_empty());
}

#[test]
fn test_verify_par2_range_fast_catches_corrupted_slice_with_valid_yenc_crc_and_repairs() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("payload.bin");
    let slice_size = 1024u64;
    // 4 slices (3 full + 1 short final slice)
    let orig_data: Vec<u8> = (0..3500).map(|i| ((i * 59 + 13) % 256) as u8).collect();
    std::fs::write(&f1, &orig_data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "corrupt_yenc",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Corrupt 1 byte inside slice 2 and write the corrupted file to disk
    let mut bad_data = orig_data.clone();
    bad_data[2048 + 77] ^= 0x01;
    std::fs::write(&f1, &bad_data).unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("payload.bin").unwrap();
    let total = bad_data.len() as u64;

    // Pass the corrupted slice's own valid yEnc segment CRC32 (simulating a valid yEnc
    // transfer whose payload disagrees with PAR2).
    let bad_slice = &bad_data[2048..3072];
    let valid_yenc_crc = crc32fast::hash(bad_slice);

    let quick_res =
        verify_par2_range_fast(&spec, 2048, bad_slice, total, Some(valid_yenc_crc), false);
    assert_eq!(quick_res, vec![(2, false)]);

    let full_res =
        verify_par2_range_fast(&spec, 2048, bad_slice, total, Some(valid_yenc_crc), true);
    assert_eq!(full_res, vec![(2, false)]);

    // Feed all slices (good slices + the 1 corrupted slice) into StreamingPar2Verifier
    for (sidx, (start, end)) in [
        (0usize, 1024usize),
        (1024, 2048),
        (2048, 3072),
        (3072, 3500),
    ]
    .into_iter()
    .enumerate()
    {
        let seg = &bad_data[start..end];
        let seg_crc = crc32fast::hash(seg);
        let res = verify_par2_range_fast(&spec, start as u64, seg, total, Some(seg_crc), false);
        assert_eq!(res, vec![(sidx, sidx != 2)]);
        sv.record_verified_slices("payload.bin", &res);
    }

    // Streaming verification catches the damaged slice with 0 disk re-reads
    let v_stream = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(v_stream.needs_repair);
    assert!(v_stream.repairable);
    assert_eq!(v_stream.missing_or_damaged_slices, 1);
    assert_eq!(v_stream.disk_reread_bytes, 0);

    // Disk verification catches it in both CRC32-first and full-MD5 modes
    let v_quick = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(v_quick.needs_repair);
    assert_eq!(v_quick.missing_or_damaged_slices, 1);

    let v_full = verify_par2_set_with_mode(set, dir.path(), None, true).unwrap();
    assert!(v_full.needs_repair);
    assert_eq!(v_full.missing_or_damaged_slices, 1);

    // Full PAR2 repair restores the exact original file and passes post-repair MD5 verification
    let rrep = repair_par2_set(set, dir.path(), &v_full, true).unwrap();
    assert_eq!(rrep.repaired_slices, 1);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), orig_data);
}

#[test]
fn test_crc32_combine_arbitrary_splits_and_orders() {
    let data: Vec<u8> = (0..13_579).map(|i| ((i * 131 + 17) % 256) as u8).collect();
    let expected = crc32fast::hash(&data);

    // 2-part split
    for &cut in &[1usize, 7, 513, 4096, 13_578] {
        let c1 = crc32fast::hash(&data[..cut]);
        let c2 = crc32fast::hash(&data[cut..]);
        assert_eq!(
            crate::checksum::crc32_combine(c1, c2, (data.len() - cut) as u64),
            expected,
            "2-part crc32_combine mismatch at cut={cut}"
        );
    }

    // 3-part split: left-associative and right-associative
    let p0 = &data[0..3_111];
    let p1 = &data[3_111..9_005];
    let p2 = &data[9_005..];
    let c0 = crc32fast::hash(p0);
    let c1 = crc32fast::hash(p1);
    let c2 = crc32fast::hash(p2);
    let left_assoc = crate::checksum::crc32_combine(
        crate::checksum::crc32_combine(c0, c1, p1.len() as u64),
        c2,
        p2.len() as u64,
    );
    let right_assoc = crate::checksum::crc32_combine(
        c0,
        crate::checksum::crc32_combine(c1, c2, p2.len() as u64),
        (p1.len() + p2.len()) as u64,
    );
    assert_eq!(left_assoc, expected);
    assert_eq!(right_assoc, expected);

    // 5-part split combined in arbitrary merge orders (forward, reversed, middle-out)
    let bounds = [0usize, 1_111, 4_203, 7_777, 11_002, data.len()];
    let parts: Vec<(usize, usize, u32)> = bounds
        .windows(2)
        .map(|w| (w[0], w[1] - w[0], crc32fast::hash(&data[w[0]..w[1]])))
        .collect();

    for order in [
        [0usize, 1, 2, 3, 4],
        [4, 3, 2, 1, 0],
        [2, 0, 4, 1, 3],
        [1, 3, 2, 4, 0],
    ] {
        let mut runs: Vec<(usize, usize, u32)> = Vec::new();
        for idx in order {
            let (rs, rl, rc) = parts[idx];
            let pos = runs.partition_point(|&(s, _, _)| s < rs);
            runs.insert(pos, (rs, rl, rc));
            if pos + 1 < runs.len() {
                let (s1, l1, c1) = runs[pos];
                let (s2, l2, c2) = runs[pos + 1];
                if s1 + l1 == s2 {
                    runs[pos] = (
                        s1,
                        l1 + l2,
                        crate::checksum::crc32_combine(c1, c2, l2 as u64),
                    );
                    runs.remove(pos + 1);
                }
            }
            if pos > 0 {
                let (s1, l1, c1) = runs[pos - 1];
                let (s2, l2, c2) = runs[pos];
                if s1 + l1 == s2 {
                    runs[pos - 1] = (
                        s1,
                        l1 + l2,
                        crate::checksum::crc32_combine(c1, c2, l2 as u64),
                    );
                    runs.remove(pos);
                }
            }
        }
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0], (0, data.len(), expected));
    }
}

#[test]
fn test_streaming_crc_fragments_k4_out_of_order_zero_reread() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("k4_payload.bin");
    let article_size = 4_096usize;
    let slice_size = (article_size * 4) as u64; // 4 articles per slice (16 KiB)
                                                // 3 full slices + 1 short final slice (2.5 articles) = 59,392 bytes
    let total_len = (slice_size as usize) * 3 + article_size * 2 + 2_048;
    let data: Vec<u8> = (0..total_len).map(|i| ((i * 73 + 5) % 256) as u8).collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "k4_test",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("k4_payload.bin").unwrap();

    // Build all article segments and deliver in deterministic out-of-order permutation
    let mut segs: Vec<(u64, &[u8])> = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + article_size).min(data.len());
        segs.push((off as u64, &data[off..end]));
        off = end;
    }
    // Reverse odds first, then evens, plus duplicate one segment before & after completion
    let mut delivery: Vec<usize> = (0..segs.len()).filter(|i| i % 2 == 1).rev().collect();
    delivery.push(1); // duplicate before completion
    delivery.extend((0..segs.len()).filter(|i| i % 2 == 0));
    delivery.push(0); // duplicate after completion

    for idx in delivery {
        let (seg_off, seg_bytes) = segs[idx];
        let seg_crc = crc32fast::hash(seg_bytes);
        let frags = compute_par2_range_crc_fragments(
            &spec,
            seg_off,
            seg_bytes,
            data.len() as u64,
            Some(seg_crc),
        );
        assert_eq!(frags.len(), 1);
        sv.record_slice_crc_fragments("k4_payload.bin", &frags);
    }

    let report = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(!report.needs_repair);
    assert_eq!(report.valid_slices, report.total_slices);
    assert_eq!(report.missing_or_damaged_slices, 0);
    assert_eq!(report.disk_reread_bytes, 0);
    assert!(report.files[0].verified_without_reread);
    assert!(sv.has_no_partial_crcs());
}

#[test]
fn test_streaming_crc_fragments_unaligned_large_slices_out_of_order_zero_reread() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("unaligned_payload.bin");
    let slice_size = 1_000_000u64;
    let article_size = 768_000usize;
    // 3 full slices (3,000,000) + short final slice (412,345) = 3,412,345 bytes
    let total_len = 3_412_345usize;
    let data: Vec<u8> = (0..total_len)
        .map(|i| ((i * 37 + 19) % 256) as u8)
        .collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "un_test",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("unaligned_payload.bin").unwrap();

    let mut segs: Vec<(u64, &[u8])> = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + article_size).min(data.len());
        segs.push((off as u64, &data[off..end]));
        off = end;
    }
    assert_eq!(segs.len(), 5);

    // Deliver in scrambled order with duplicate arrival of a boundary-spanning segment
    for &idx in &[3usize, 1, 4, 1, 0, 2, 4] {
        let (seg_off, seg_bytes) = segs[idx];
        let seg_crc = crc32fast::hash(seg_bytes);
        let frags = compute_par2_range_crc_fragments(
            &spec,
            seg_off,
            seg_bytes,
            data.len() as u64,
            Some(seg_crc),
        );
        assert!(!frags.is_empty());
        sv.record_slice_crc_fragments("unaligned_payload.bin", &frags);
    }

    let report = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(!report.needs_repair);
    assert_eq!(report.total_slices, 4);
    assert_eq!(report.valid_slices, 4);
    assert_eq!(report.missing_or_damaged_slices, 0);
    assert_eq!(report.disk_reread_bytes, 0);
    assert!(report.files[0].verified_without_reread);
    assert!(sv.has_no_partial_crcs());
}

#[test]
fn test_streaming_crc_fragments_catches_unaligned_corruption_and_repairs() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("corrupt_unaligned.bin");
    let slice_size = 1_000_000u64;
    let article_size = 768_000usize;
    let total_len = 3_412_345usize;
    let orig_data: Vec<u8> = (0..total_len)
        .map(|i| ((i * 53 + 29) % 256) as u8)
        .collect();
    std::fs::write(&f1, &orig_data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "un_corrupt",
        slice_size,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Flip 1 byte inside slice 1 (byte 1_535_900 lies inside article 1 which spans slice 0..1)
    let mut bad_data = orig_data.clone();
    bad_data[1_535_900] ^= 0x80;
    std::fs::write(&f1, &bad_data).unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("corrupt_unaligned.bin").unwrap();

    let mut segs: Vec<(u64, &[u8])> = Vec::new();
    let mut off = 0usize;
    while off < bad_data.len() {
        let end = (off + article_size).min(bad_data.len());
        segs.push((off as u64, &bad_data[off..end]));
        off = end;
    }
    // Every article supplies its own valid yEnc CRC32 matching `bad_data`
    for &idx in &[2usize, 4, 0, 3, 1] {
        let (seg_off, seg_bytes) = segs[idx];
        let seg_crc = crc32fast::hash(seg_bytes);
        let frags = compute_par2_range_crc_fragments(
            &spec,
            seg_off,
            seg_bytes,
            bad_data.len() as u64,
            Some(seg_crc),
        );
        sv.record_slice_crc_fragments("corrupt_unaligned.bin", &frags);
    }

    // Only slice 1 must be marked damaged, with zero disk re-reads during verification
    let vrep = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.total_slices, 4);
    assert_eq!(vrep.valid_slices, 3);
    assert_eq!(vrep.missing_or_damaged_slices, 1);
    assert_eq!(vrep.disk_reread_bytes, 0);
    assert_eq!(vrep.files[0].damaged_slices, vec![1]);

    // Repair restores bit-exact original file
    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 1);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), orig_data);
}

#[test]
fn test_streaming_crc_fragments_partial_overlap_falls_back_to_single_slice_reread() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("overlap.bin");
    let slice_size = 1024u64;
    let data: Vec<u8> = (0..3072).map(|i| ((i * 19 + 3) % 256) as u8).collect();
    std::fs::write(&f1, &data).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "overlap_test",
        slice_size,
        &[(0, 1)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    let spec = sv.file_spec("overlap.bin").unwrap();
    let total = data.len() as u64;

    // Slice 0 and slice 2 arrive cleanly
    for &(s, e) in &[(0usize, 1024usize), (2048, 3072)] {
        let frags = compute_par2_range_crc_fragments(
            &spec,
            s as u64,
            &data[s..e],
            total,
            Some(crc32fast::hash(&data[s..e])),
        );
        sv.record_slice_crc_fragments("overlap.bin", &frags);
    }
    // Slice 1 receives two partially overlapping fragments -> marked uncombinable
    for &(s, e) in &[(1024usize, 1600usize), (1400, 2048)] {
        let frags = compute_par2_range_crc_fragments(
            &spec,
            s as u64,
            &data[s..e],
            total,
            Some(crc32fast::hash(&data[s..e])),
        );
        sv.record_slice_crc_fragments("overlap.bin", &frags);
    }

    // Only slice 1 is re-read from disk (1024 bytes), while slices 0 and 2 stay cached
    let vrep = verify_par2_set(set, dir.path(), Some(&sv)).unwrap();
    assert!(!vrep.needs_repair);
    assert_eq!(vrep.valid_slices, 3);
    assert_eq!(vrep.disk_reread_bytes, 1024);
}

#[test]
fn test_streaming_par2_snapshot_roundtrip_and_clear_file_state() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("alpha.bin");
    let f2 = dir.path().join("beta.bin");
    let slice_size = 3000u64;
    let data1: Vec<u8> = (0..7500).map(|i| ((i * 31 + 7) % 256) as u8).collect();
    let data2: Vec<u8> = (0..4500).map(|i| ((i * 17 + 13) % 256) as u8).collect();
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "snap_test",
        slice_size,
        &[(0, 1)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv1 = StreamingPar2Verifier::default();
    sv1.register_set(set);
    let spec1 = sv1.file_spec("alpha.bin").unwrap();
    let spec2 = sv1.file_spec("beta.bin").unwrap();

    // Feed full alpha.bin (all 3 slices verified) and first 2000 bytes of beta.bin (partial slice 0)
    for &(s, e) in &[(0usize, 1400usize), (1400, 4000), (4000, 7500)] {
        let frags = compute_par2_range_crc_fragments(
            &spec1,
            s as u64,
            &data1[s..e],
            data1.len() as u64,
            Some(crc32fast::hash(&data1[s..e])),
        );
        sv1.record_slice_crc_fragments("alpha.bin", &frags);
    }
    let beta_first = compute_par2_range_crc_fragments(
        &spec2,
        0,
        &data2[..2000],
        data2.len() as u64,
        Some(crc32fast::hash(&data2[..2000])),
    );
    sv1.record_slice_crc_fragments("beta.bin", &beta_first);

    let snap = sv1.export_snapshot(false);
    assert!(!snap.is_empty());
    let json = serde_json::to_string(&snap).unwrap();
    let decoded: StreamingPar2Snapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, snap);

    // Restore into a fresh verifier and feed the remaining bytes of beta.bin
    let mut sv2 = StreamingPar2Verifier::default();
    sv2.register_set(set);
    sv2.restore_snapshot(&decoded);
    let beta_rest = compute_par2_range_crc_fragments(
        &spec2,
        2000,
        &data2[2000..],
        data2.len() as u64,
        Some(crc32fast::hash(&data2[2000..])),
    );
    sv2.record_slice_crc_fragments("beta.bin", &beta_rest);

    let vrep = verify_par2_set(set, dir.path(), Some(&sv2)).unwrap();
    assert!(!vrep.needs_repair);
    assert_eq!(vrep.valid_slices, 5);
    assert_eq!(vrep.disk_reread_bytes, 0);

    // Clearing only beta.bin preserves alpha.bin's cached slices (only beta.bin is re-read)
    sv2.clear_file_state("beta.bin");
    let vrep2 = verify_par2_set(set, dir.path(), Some(&sv2)).unwrap();
    assert!(!vrep2.needs_repair);
    assert_eq!(vrep2.valid_slices, 5);
    assert_eq!(vrep2.disk_reread_bytes, data2.len() as u64);
}

#[test]
fn test_split_planar_neon_kernels_match_reference() {
    for &byte_len in &[2usize, 14, 30, 32, 34, 128, 4126] {
        let words = byte_len / 2;
        let src: Vec<u8> = (0..byte_len)
            .map(|i| ((i * 71 + 19) & 0xFF) as u8)
            .collect();
        let init0: Vec<u8> = (0..byte_len).map(|i| ((i * 43 + 7) & 0xFF) as u8).collect();
        let init1: Vec<u8> = (0..byte_len)
            .map(|i| ((i * 29 + 53) & 0xFF) as u8)
            .collect();

        for &(c0, c1) in &[
            (0u16, 1u16),
            (1, 0xFFFF),
            (0x1234, 0xABCD),
            (0x8001, 0x0002),
        ] {
            let mut ref0 = init0.clone();
            let mut ref1 = init1.clone();
            if c0 != 0 {
                gf_mul_add_slice_table(&mut ref0, &src, c0);
            }
            if c1 != 0 {
                gf_mul_add_slice_table(&mut ref1, &src, c1);
            }

            let mut d0_lo = vec![0u8; words];
            let mut d0_hi = vec![0u8; words];
            let mut d1_lo = vec![0u8; words];
            let mut d1_hi = vec![0u8; words];
            deinterleave_slice(&init0, &mut d0_lo, &mut d0_hi);
            deinterleave_slice(&init1, &mut d1_lo, &mut d1_hi);

            let mut n0 = vec![0u8; words];
            let mut n1 = vec![0u8; words];
            let mut n2 = vec![0u8; words];
            let mut n3 = vec![0u8; words];
            split_interleaved_to_nibbles(&src, &mut n0, &mut n1, &mut n2, &mut n3);

            let t0 = build_nibble_table(c0);
            let t1 = build_nibble_table(c1);
            gf_mul_add_planar_2out(
                &mut d0_lo, &mut d0_hi, &mut d1_lo, &mut d1_hi, &n0, &n1, &n2, &n3, &t0, &t1,
            );

            let mut out0 = vec![0u8; byte_len];
            let mut out1 = vec![0u8; byte_len];
            interleave_slice(&d0_lo, &d0_hi, &mut out0);
            interleave_slice(&d1_lo, &d1_hi, &mut out1);
            assert_eq!(
                out0, ref0,
                "2out lane 0 mismatch for len={byte_len} c0={c0:#x}"
            );
            assert_eq!(
                out1, ref1,
                "2out lane 1 mismatch for len={byte_len} c1={c1:#x}"
            );

            // Also verify 1out path directly
            let mut s0_lo = vec![0u8; words];
            let mut s0_hi = vec![0u8; words];
            deinterleave_slice(&init0, &mut s0_lo, &mut s0_hi);
            gf_mul_add_planar_1out(&mut s0_lo, &mut s0_hi, &n0, &n1, &n2, &n3, &t0);
            let mut single0 = vec![0u8; byte_len];
            interleave_slice(&s0_lo, &s0_hi, &mut single0);
            assert_eq!(single0, ref0, "1out mismatch for len={byte_len} c0={c0:#x}");
        }
    }
}

#[test]
fn test_missing_ifsc_verification_and_vol_metadata_refresh() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("f1.bin");
    let f2 = dir.path().join("f2.bin");
    let d1: Vec<u8> = (0..8192).map(|i| ((i * 23 + 7) & 0xFF) as u8).collect();
    let d2: Vec<u8> = (0..8192).map(|i| ((i * 41 + 3) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();
    std::fs::write(&f2, &d2).unwrap();

    let par2_paths = create_par2_set(&[f1.clone(), f2.clone()], dir.path(), "ifsc_test", 2048, &[(0, 2)])
        .unwrap();
    let idx_path = par2_paths
        .iter()
        .find(|p| !p.to_string_lossy().contains(".vol"))
        .unwrap()
        .clone();
    let vol_path = par2_paths
        .iter()
        .find(|p| p.to_string_lossy().contains(".vol"))
        .unwrap()
        .clone();
    let stashed_vol = dir.path().join("stashed.vol_hidden");
    std::fs::rename(&vol_path, &stashed_vol).unwrap();

    let mut sets = load_par2_files(std::slice::from_ref(&idx_path)).unwrap();
    let mut set = sets.drain().next().unwrap().1;
    let fid1 = set
        .recovery_file_ids
        .iter()
        .copied()
        .find(|fid| set.files.get(fid).is_some_and(|d| d.filename == "f1.bin"))
        .unwrap();
    // Simulate index `.par2` missing the IFSC packet for `f1.bin`.
    set.checksums.remove(&fid1);

    // 1. Intact file without IFSC verifies via `desc.hash_full` -> all 4 slices valid.
    let v_ok = verify_par2_set(&set, dir.path(), None).unwrap();
    assert!(!v_ok.needs_repair);
    assert_eq!(v_ok.valid_slices, 8);
    assert_eq!(v_ok.missing_or_damaged_slices, 0);

    // 2. Corrupt 1 byte in slice 1 of `f1.bin`: without IFSC, ALL 4 slices of `f1.bin` must be
    //    marked damaged (never trusting individual slices without IFSC).
    let mut corrupt_d1 = d1.clone();
    corrupt_d1[2500] ^= 0xFF;
    std::fs::write(&f1, &corrupt_d1).unwrap();
    let mut v_dmg = verify_par2_set(&set, dir.path(), None).unwrap();
    assert!(v_dmg.needs_repair);
    assert_eq!(v_dmg.missing_or_damaged_slices, 4);
    let st1 = v_dmg.files.iter().find(|f| f.filename == "f1.bin").unwrap();
    assert_eq!(st1.valid_slices, 0);
    assert_eq!(st1.damaged_slices, vec![0, 1, 2, 3]);

    // 3. Bring in `.vol00+02.par2` (which carries both recovery blocks AND the IFSC metadata):
    //    `refresh_recovery_slices` merges missing IFSC into `set` and narrows damage to slice 1!
    std::fs::rename(&stashed_vol, &vol_path).unwrap();
    let added = refresh_recovery_slices(&mut set, &mut v_dmg, dir.path()).unwrap();
    assert_eq!(added, 2);
    assert!(set.checksums.contains_key(&fid1));
    assert_eq!(v_dmg.missing_or_damaged_slices, 1);
    assert!(v_dmg.repairable);

    let rrep = repair_par2_set(&set, dir.path(), &v_dmg, true).unwrap();
    assert_eq!(rrep.repaired_slices, 1);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), d1);
}

#[test]
fn test_oversized_canonical_files_and_missing_0byte_targets_repaired() {
    let dir = tempdir().unwrap();
    let f_main = dir.path().join("main.bin");
    let f_other = dir.path().join("other.bin");
    let f_empty_over = dir.path().join("empty_over.txt");
    let f_empty_miss = dir.path().join("empty_miss.txt");

    let main_data: Vec<u8> = (0..4096).map(|i| ((i * 17 + 9) & 0xFF) as u8).collect();
    let other_data: Vec<u8> = (0..4096).map(|i| ((i * 31 + 5) & 0xFF) as u8).collect();
    std::fs::write(&f_main, &main_data).unwrap();
    std::fs::write(&f_other, &other_data).unwrap();
    std::fs::write(&f_empty_over, b"").unwrap();
    std::fs::write(&f_empty_miss, b"").unwrap();

    let par2_paths = create_par2_set(
        &[
            f_main.clone(),
            f_other.clone(),
            f_empty_over.clone(),
            f_empty_miss.clone(),
        ],
        dir.path(),
        "oversize_0byte",
        2048,
        &[(0, 2)],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // 1. `m == 0`: oversized `main.bin` (+300 B), oversized 0-byte `empty_over.txt` (+32 B),
    //    and missing 0-byte `empty_miss.txt`.
    let mut main_over = main_data.clone();
    main_over.extend_from_slice(&[0xEEu8; 300]);
    std::fs::write(&f_main, &main_over).unwrap();
    std::fs::write(&f_empty_over, [0xAAu8; 32]).unwrap();
    std::fs::remove_file(&f_empty_miss).unwrap();

    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert!(
        vrep.files
            .iter()
            .find(|f| f.filename == "main.bin")
            .unwrap()
            .needs_reconstruction
    );
    assert!(
        vrep.files
            .iter()
            .find(|f| f.filename == "empty_over.txt")
            .unwrap()
            .needs_reconstruction
    );

    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f_main).unwrap(), main_data);
    assert_eq!(std::fs::metadata(&f_empty_over).unwrap().len(), 0);
    assert!(f_empty_miss.is_file());
    assert_eq!(std::fs::metadata(&f_empty_miss).unwrap().len(), 0);

    let v_after = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(!v_after.needs_repair);

    // 2. Missing 0-byte file alone triggers `needs_repair = true` and creates the 0-byte target.
    std::fs::remove_file(&f_empty_miss).unwrap();
    let v_only_0b = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(v_only_0b.needs_repair);
    assert!(v_only_0b.repairable);
    repair_par2_set(set, dir.path(), &v_only_0b, false).unwrap();
    assert!(f_empty_miss.is_file());
    assert_eq!(std::fs::metadata(&f_empty_miss).unwrap().len(), 0);

    // 3. `m > 0` with oversized `main.bin` (even if `needs_reconstruction` was cleared on report)
    //    truncates `main.bin` cleanly before post-repair verification.
    std::fs::write(&f_main, &main_over).unwrap();
    let mut bad_other = other_data.clone();
    bad_other[100] ^= 0x55;
    std::fs::write(&f_other, &bad_other).unwrap();
    let mut v_m1 = verify_par2_set(set, dir.path(), None).unwrap();
    assert_eq!(v_m1.missing_or_damaged_slices, 1);
    v_m1.files
        .iter_mut()
        .find(|f| f.filename == "main.bin")
        .unwrap()
        .needs_reconstruction = false;
    let r_m1 = repair_par2_set(set, dir.path(), &v_m1, false).unwrap();
    assert_eq!(r_m1.repaired_slices, 1);
    assert!(r_m1.verified_after_repair);
    assert_eq!(std::fs::read(&f_main).unwrap(), main_data);
    assert_eq!(std::fs::read(&f_other).unwrap(), other_data);
}

#[test]
fn test_step2a_shared_hash_16k_selects_best_candidate_without_premature_claim() {
    let dir = tempdir().unwrap();
    let f_a = dir.path().join("alpha.bin");
    let f_b = dir.path().join("beta.bin");

    let shared_hdr: Vec<u8> = (0..16_384)
        .map(|i| ((i * 19 + (i >> 8) * 73 + 3) & 0xFF) as u8)
        .collect();
    let mut data_a = shared_hdr.clone();
    data_a.extend((0..(48 * 1024)).map(|i| ((i * 29 + (i >> 8) * 131 + 11) & 0xFF) as u8));
    let mut data_b = shared_hdr;
    data_b.extend((0..(48 * 1024)).map(|i| ((i * 53 + (i >> 8) * 97 + 7) & 0xFF) as u8));

    std::fs::write(&f_a, &data_a).unwrap();
    std::fs::write(&f_b, &data_b).unwrap();

    // `slice_size = 8192` -> slices 0 and 1 are identical across `alpha.bin` and `beta.bin`!
    let par2_paths =
        create_par2_set(&[f_a.clone(), f_b.clone()], dir.path(), "shared16k", 8192, &[(0, 2)])
            .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Remove canonical files and place `beta`'s bytes at alphabetically FIRST extra path `aaa_obf1`
    // and `alpha`'s bytes at alphabetically SECOND extra path `zzz_obf2`.
    std::fs::remove_file(&f_a).unwrap();
    std::fs::remove_file(&f_b).unwrap();
    let obf_first = dir.path().join("aaa_obf1.dat");
    let obf_second = dir.path().join("zzz_obf2.dat");
    std::fs::write(&obf_first, &data_b).unwrap();
    std::fs::write(&obf_second, &data_a).unwrap();

    let vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert!(vrep.needs_repair);
    let st_a = vrep.files.iter().find(|f| f.filename == "alpha.bin").unwrap();
    let st_b = vrep.files.iter().find(|f| f.filename == "beta.bin").unwrap();
    assert_eq!(st_a.matched_source_path.as_deref(), Some(obf_second.as_path()));
    assert_eq!(st_b.matched_source_path.as_deref(), Some(obf_first.as_path()));

    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert!(rrep.all_zero_copy_renames);
    assert_eq!(std::fs::read(&f_a).unwrap(), data_a);
    assert_eq!(std::fs::read(&f_b).unwrap(), data_b);

    // Partial match case: `zzz_obf2.dat` has 1 damaged slice (7/8 valid slices of `alpha.bin`)
    // vs `aaa_obf1.dat`'s 2/8 shared-header slices -> `alpha.bin` still claims `zzz_obf2.dat`!
    std::fs::remove_file(&f_a).unwrap();
    std::fs::remove_file(&f_b).unwrap();
    let mut partial_a = data_a.clone();
    partial_a[5 * 8192 + 42] ^= 0xFF;
    std::fs::write(&obf_first, &data_b).unwrap();
    std::fs::write(&obf_second, &partial_a).unwrap();

    let vrep_partial = verify_par2_set(set, dir.path(), None).unwrap();
    assert_eq!(vrep_partial.missing_or_damaged_slices, 1);
    let st_a2 = vrep_partial
        .files
        .iter()
        .find(|f| f.filename == "alpha.bin")
        .unwrap();
    let st_b2 = vrep_partial
        .files
        .iter()
        .find(|f| f.filename == "beta.bin")
        .unwrap();
    assert_eq!(
        st_a2.matched_source_path.as_deref(),
        Some(obf_second.as_path())
    );
    assert_eq!(
        st_b2.matched_source_path.as_deref(),
        Some(obf_first.as_path())
    );
    let rrep2 = repair_par2_set(set, dir.path(), &vrep_partial, true).unwrap();
    assert_eq!(rrep2.repaired_slices, 1);
    assert_eq!(std::fs::read(&f_a).unwrap(), data_a);
    assert_eq!(std::fs::read(&f_b).unwrap(), data_b);
}

#[test]
fn test_streaming_par2_verifier_full_md5_mode_ignores_crc_only_cache() {
    let dir = tempdir().unwrap();
    let fpath = dir.path().join("stream_mode.bin");
    let data: Vec<u8> = (0..16_384).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    std::fs::write(&fpath, &data).unwrap();

    let par2_paths =
        create_par2_set(std::slice::from_ref(&fpath), dir.path(), "smode", 4096, &[(0, 1)])
            .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // 1. CRC32-only streaming cache (`feed_contiguous_range`) must NOT skip disk MD5 verification
    //    when `verify_par2_set_with_mode(..., true)` (`full_md5_verify = true`) is requested.
    let mut sv_crc = StreamingPar2Verifier::default();
    sv_crc.register_set(set);
    sv_crc.feed_contiguous_range("stream_mode.bin", 0, &data, data.len() as u64);
    assert!(!sv_crc.verified_with_full_md5());

    // Tamper slice 2 on disk (without recorded disk signature, simulating CRC32 collision / unguarded cache).
    let mut tampered = data.clone();
    tampered[2 * 4096 + 19] ^= 0xAA;
    std::fs::write(&fpath, &tampered).unwrap();

    let v_full = verify_par2_set_with_mode(set, dir.path(), Some(&sv_crc), true).unwrap();
    assert!(v_full.needs_repair);
    assert_eq!(v_full.missing_or_damaged_slices, 1);
    assert_eq!(v_full.disk_reread_bytes, data.len() as u64);
    assert!(!v_full.files[0].verified_without_reread);

    // 2. Full-MD5 streaming cache (`feed_contiguous_range_with_mode(..., true)`) sets
    //    `verified_with_full_md5() == true` and skips redundant disk reread on clean file.
    std::fs::write(&fpath, &data).unwrap();
    let mut sv_md5 = StreamingPar2Verifier::default();
    sv_md5.register_set(set);
    sv_md5.feed_contiguous_range_with_mode(
        "stream_mode.bin",
        0,
        &data,
        data.len() as u64,
        None,
        true,
    );
    sv_md5.record_file_disk_signature("stream_mode.bin", &fpath);
    assert!(sv_md5.verified_with_full_md5());

    let v_md5_cached = verify_par2_set_with_mode(set, dir.path(), Some(&sv_md5), true).unwrap();
    assert!(!v_md5_cached.needs_repair);
    assert_eq!(v_md5_cached.disk_reread_bytes, 0);
    assert!(v_md5_cached.files[0].verified_without_reread);
}
