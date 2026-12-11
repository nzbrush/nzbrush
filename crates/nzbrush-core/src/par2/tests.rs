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
fn quick_check_ext_ignore_skips_missing_nfo_and_preserves_guards() {
    let dir = tempfile::tempdir().unwrap();
    let f1 = dir.path().join("release.part01.rar");
    let f2 = dir.path().join("release.part02.rar");
    let nfo = dir.path().join("release.nfo");
    std::fs::write(&f1, vec![0xA5u8; 4096]).unwrap();
    std::fs::write(&f2, vec![0x5Au8; 4096]).unwrap();
    std::fs::write(&nfo, vec![b'x'; 479]).unwrap();

    // Generate index-only PAR2 set (no recovery volumes)
    let par2_files = create_par2_set(
        &[f1.clone(), f2.clone(), nfo.clone()],
        dir.path(),
        "rel",
        1024,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_files).unwrap();
    let set = sets.values().next().unwrap();

    // 1. Delete 479-byte .nfo while both RAR volumes remain 100% intact.
    std::fs::remove_file(&nfo).unwrap();
    let mut vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(!vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 1);

    // Empty ignore list -> does NOT skip.
    assert_eq!(apply_quick_check_ext_ignore(&mut vrep, &[]), None);
    assert!(vrep.needs_repair);

    // Leading dot and uppercase matching (".NFO") -> skips cleanly.
    let res = apply_quick_check_ext_ignore(&mut vrep, &[".NFO".into(), "sfv".into()])
        .expect("missing .nfo should be ignored when all non-ignored files are intact");
    assert_eq!(res.skipped_files, vec!["release.nfo".to_string()]);
    assert!(!res.non_ignored_needs_reconstruction);
    assert!(!vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert!(
        vrep.files
            .iter()
            .find(|f| f.filename == "release.nfo")
            .unwrap()
            .ignored
    );

    // 2. If a non-ignored data file IS damaged, quick_check_ext_ignore must NOT bypass repair.
    let mut damaged_data = std::fs::read(&f1).unwrap();
    damaged_data[123] ^= 0xFF;
    std::fs::write(&f1, &damaged_data).unwrap();
    let mut vrep_dmg = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep_dmg.needs_repair);
    assert_eq!(
        apply_quick_check_ext_ignore(&mut vrep_dmg, &["nfo".into()]),
        None
    );
    assert!(vrep_dmg.needs_repair);
    assert!(!vrep_dmg.repairable);

    // 3. A PAR2 set containing ONLY ignored files must NOT vacuously pass when missing.
    let nfo_only_dir = tempfile::tempdir().unwrap();
    let only_nfo = nfo_only_dir.path().join("only.nfo");
    std::fs::write(&only_nfo, b"only-nfo-body").unwrap();
    let nfo_par2 = create_par2_set(
        std::slice::from_ref(&only_nfo),
        nfo_only_dir.path(),
        "only",
        512,
        &[],
    )
    .unwrap();
    let nfo_sets = load_par2_files(&nfo_par2).unwrap();
    let nfo_set = nfo_sets.values().next().unwrap();
    std::fs::remove_file(&only_nfo).unwrap();
    let mut nfo_vrep = verify_par2_set(nfo_set, nfo_only_dir.path(), None).unwrap();
    assert_eq!(
        apply_quick_check_ext_ignore(&mut nfo_vrep, &["nfo".into()]),
        None
    );
    assert!(nfo_vrep.needs_repair);
}

#[test]
fn quick_check_ext_ignore_allows_zero_block_rename_of_obfuscated_intact_files() {
    let dir = tempfile::tempdir().unwrap();
    let f1 = dir.path().join("movie.part01.rar");
    let f2 = dir.path().join("movie.part02.rar");
    let nfo = dir.path().join("movie.nfo");
    let b1: Vec<u8> = (0..4096).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    let b2: Vec<u8> = (0..4096).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
    std::fs::write(&f1, &b1).unwrap();
    std::fs::write(&f2, &b2).unwrap();
    std::fs::write(&nfo, vec![b'n'; 479]).unwrap();

    let par2_files = create_par2_set(
        &[f1.clone(), f2.clone(), nfo.clone()],
        dir.path(),
        "mov",
        1024,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_files).unwrap();
    let set = sets.values().next().unwrap();

    // Obfuscate both intact RAR volumes and delete the .nfo (0 recovery blocks available).
    std::fs::rename(&f1, dir.path().join("obf_001.bin")).unwrap();
    std::fs::rename(&f2, dir.path().join("obf_002.bin")).unwrap();
    std::fs::remove_file(&nfo).unwrap();

    let mut vrep = verify_par2_set(set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(!vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 1);

    let res = apply_quick_check_ext_ignore(&mut vrep, &["nfo".into()]).unwrap();
    assert_eq!(res.skipped_files, vec!["movie.nfo".to_string()]);
    assert!(res.non_ignored_needs_reconstruction);
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 0);

    // Pure rename path succeeds with 0 recovery slices and restores both canonical RAR filenames.
    let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 0);
    assert!(rrep.verified_after_repair);
    assert_eq!(std::fs::read(&f1).unwrap(), b1);
    assert_eq!(std::fs::read(&f2).unwrap(), b2);
    assert!(!nfo.exists(), "ignored missing .nfo should remain absent");
}

#[test]
fn count_verified_recovery_slices_rejects_truncated_and_sparse_holed_partial_volumes() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("payload.bin");
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let body: Vec<u8> = (0..16_384)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    std::fs::write(&data, &body).unwrap();

    let par2_files = create_par2_set(&[data], dir.path(), "part", 2048, &[(0, 2)]).unwrap();
    let sets = load_par2_files(&par2_files).unwrap();
    let set_id = *sets.keys().next().unwrap();
    let vol_path = par2_files
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap()
        .clone();
    let full_bytes = std::fs::read(&vol_path).unwrap();

    // Complete volume reports 2 verified recovery slices.
    assert_eq!(
        count_verified_recovery_slices_for_set(std::slice::from_ref(&vol_path), set_id),
        2
    );

    // Truncated volume (first-segment only, smaller than a single recovery packet) -> 0 usable slices.
    let trunc_path = dir.path().join("truncated.vol00+02.par2");
    std::fs::write(&trunc_path, &full_bytes[..1024]).unwrap();
    assert_eq!(
        count_verified_recovery_slices_for_set(std::slice::from_ref(&trunc_path), set_id),
        0
    );

    // Full-length sparse-holed partial volume where every recovery packet payload is zeroed
    // (simulating missing middle segments with a later segment extending file length):
    // header-only scan would see pkt_len <= file_len, but MD5 verification rejects all packets -> 0!
    let mut holed = full_bytes.clone();
    let hole_start = 100.min(holed.len());
    let hole_end = holed.len().saturating_sub(100);
    holed[hole_start..hole_end].fill(0);
    let holed_path = dir.path().join("holed.vol00+02.par2");
    std::fs::write(&holed_path, &holed).unwrap();
    assert_eq!(
        count_verified_recovery_slices_for_set(std::slice::from_ref(&holed_path), set_id),
        0
    );
}

#[test]
fn zero_slice_donor_not_claimed_as_matched_source_or_deleted_on_repair() {
    let slice_size = 4096usize;
    let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
    let mut a_sparse: Vec<u8> = (0..(4 * slice_size))
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    a_sparse[slice_size..2 * slice_size].fill(0);

    let mut donor_bytes = vec![0u8; 8192];
    donor_bytes.extend((0..16_384usize).map(|_| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as u8
    }));

    // Subcase A: Canonical target is present on disk with its all-zero slice corrupted.
    // Phase 2 borrows the zero slice from `aa_donor`, which must NOT be claimed as
    // `matched_source_path` and must NOT be deleted by `repair_par2_set`.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a_sparse.bin");
        std::fs::write(&target, &a_sparse).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "set_a",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        let mut damaged = a_sparse.clone();
        damaged[slice_size..2 * slice_size].fill(0xA5);
        std::fs::write(&target, &damaged).unwrap();
        let donor = dir.path().join("aa_donor");
        std::fs::write(&donor, &donor_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert!(vrep.needs_repair);
        let st = &vrep.files[0];
        assert!(st.present);
        assert_eq!(
            st.relocated_slices.get(&1).map(|l| &l.source_path),
            Some(&donor)
        );
        assert_eq!(
            st.matched_source_path, None,
            "present canonical file must not claim read-only zero-slice donor as matched_source_path"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&target).unwrap(), a_sparse);
        assert_eq!(
            std::fs::read(&donor).unwrap(),
            donor_bytes,
            "read-only zero-slice donor must remain intact on disk after repair"
        );
    }

    // Subcase B: Obfuscated target (`zz_obf_a`, sorting AFTER `aa_donor`) missing slice 0
    // (breaking `hash_16k`) + corrupted slice 1 (all-zero). Step 2b hits `aa_donor` first for
    // slice 1 and `zz_obf_a` for slices 2 & 3 -> `matched_source_path` must be `zz_obf_a`, NOT
    // `aa_donor`; repair deletes `zz_obf_a` and preserves `aa_donor`.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a_sparse.bin");
        std::fs::write(&target, &a_sparse).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "set_b",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        std::fs::remove_file(&target).unwrap();
        let mut damaged = a_sparse.clone();
        damaged[0..slice_size].fill(0x11);
        damaged[slice_size..2 * slice_size].fill(0x22);
        let obf = dir.path().join("zz_obf_a");
        std::fs::write(&obf, &damaged).unwrap();
        let donor = dir.path().join("aa_donor");
        std::fs::write(&donor, &donor_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 1);
        let st = &vrep.files[0];
        assert!(!st.present);
        assert_eq!(
            st.relocated_slices.get(&1).map(|l| &l.source_path),
            Some(&donor)
        );
        assert_eq!(
            st.matched_source_path.as_ref(),
            Some(&obf),
            "Step 2b must prefer non-zero obfuscated source over earlier all-zero donor"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 1);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&target).unwrap(), a_sparse);
        assert!(!obf.exists(), "consumed obfuscated source must be removed");
        assert_eq!(
            std::fs::read(&donor).unwrap(),
            donor_bytes,
            "read-only zero-slice donor must remain intact on disk after RS repair"
        );
    }

    // Subcase C: Canonical target completely absent from disk; `aa_donor` donates slice 1
    // (all-zero) while RS repairs slices 0, 2, 3. `aa_donor` must NOT be claimed or deleted.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("a_sparse.bin");
        std::fs::write(&target, &a_sparse).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "set_c",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        std::fs::remove_file(&target).unwrap();
        let donor = dir.path().join("aa_donor");
        std::fs::write(&donor, &donor_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 3);
        let st = &vrep.files[0];
        assert!(!st.present);
        assert_eq!(
            st.relocated_slices.get(&1).map(|l| &l.source_path),
            Some(&donor)
        );
        assert_eq!(
            st.matched_source_path, None,
            "absent target must not claim incidental all-zero donor as matched_source_path"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 3);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&target).unwrap(), a_sparse);
        assert_eq!(
            std::fs::read(&donor).unwrap(),
            donor_bytes,
            "read-only zero-slice donor must remain intact when repairing absent target"
        );
    }
}

#[test]
fn step2a_hash16k_zero_prefix_does_not_claim_or_delete_unrelated_donor() {
    let mut seed: u64 = 0x517C_C1B7_2722_0A95;
    let mut next_bytes = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                ((seed >> 33) as u8) | 1
            })
            .collect()
    };

    // 8 KiB slices -> 2 zero slices = 16 KiB, matching `hash_16k == MD5([0u8; 16384])`.
    let slice_size = 8192usize;
    let mut target_bytes = vec![0u8; 2 * slice_size];
    target_bytes.extend(next_bytes(2 * slice_size));

    let mut u_same_len = vec![0u8; 2 * slice_size];
    u_same_len.extend(next_bytes(2 * slice_size));
    assert_ne!(
        &u_same_len[2 * slice_size..],
        &target_bytes[2 * slice_size..]
    );

    let mut u_larger = vec![0u8; 2 * slice_size];
    u_larger.extend(next_bytes(4 * slice_size));

    // Case 1: Target `t.img` (2 zero slices + 2 non-zero slices) is absent; unrelated `u.img`
    // (same zero prefix + different non-zero tail) exists in both same-length and larger-length
    // subcases -> Step 2a must NOT claim `u.img` as `matched_source_path`, and `u.img` must
    // survive `repair_par2_set` untouched.
    for (label, u_bytes) in [("same_len", &u_same_len), ("larger_len", &u_larger)] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t.img");
        std::fs::write(&target, &target_bytes).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "case1",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        std::fs::remove_file(&target).unwrap();
        let unrelated = dir.path().join("u.img");
        std::fs::write(&unrelated, u_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 2, "case1/{label}");
        let st = &vrep.files[0];
        assert!(!st.present, "case1/{label}");
        assert_eq!(
            st.relocated_slices.get(&0).map(|l| &l.source_path),
            Some(&unrelated),
            "case1/{label}: zero slice 0 may be borrowed read-only"
        );
        assert_eq!(
            st.relocated_slices.get(&1).map(|l| &l.source_path),
            Some(&unrelated),
            "case1/{label}: zero slice 1 may be borrowed read-only"
        );
        assert_eq!(
            st.matched_source_path, None,
            "case1/{label}: unrelated zero-prefix donor must never be claimed as matched_source_path"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 2, "case1/{label}");
        assert!(rrep.verified_after_repair, "case1/{label}");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            target_bytes,
            "case1/{label}"
        );
        assert_eq!(
            std::fs::read(&unrelated).unwrap(),
            *u_bytes,
            "case1/{label}: unrelated zero-prefix donor must survive repair untouched"
        );
    }

    // Case 2a: Target `t.img` is obfuscated intact as `zz_real_t` while unrelated same-length
    // `aa_fake_u` (sorting alphabetically before `zz_real_t`, same 16 KiB zero prefix) also exists.
    // Step 2a must skip claiming `aa_fake_u`, inspect and claim `zz_real_t`, zero-copy rename
    // `zz_real_t -> t.img`, and leave `aa_fake_u` intact.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t.img");
        std::fs::write(&target, &target_bytes).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "case2a",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        let real_obf = dir.path().join("zz_real_t");
        std::fs::rename(&target, &real_obf).unwrap();
        let fake_u = dir.path().join("aa_fake_u");
        std::fs::write(&fake_u, &u_same_len).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        let st = &vrep.files[0];
        assert!(!st.present);
        assert_eq!(
            st.matched_source_path.as_ref(),
            Some(&real_obf),
            "Step 2a must continue past zero-only donor aa_fake_u and claim zz_real_t"
        );
        for sidx in 0..4 {
            assert_eq!(
                st.relocated_slices.get(&sidx).map(|l| &l.source_path),
                Some(&real_obf),
                "claimed source zz_real_t should consolidate slice {sidx} for zero-copy rename"
            );
        }

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert_eq!(
            rrep.disk_read_bytes, 0,
            "intact obfuscated target should use zero-copy rename"
        );
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&target).unwrap(), target_bytes);
        assert!(!real_obf.exists(), "zz_real_t should be renamed to t.img");
        assert_eq!(
            std::fs::read(&fake_u).unwrap(),
            u_same_len,
            "unrelated aa_fake_u must remain intact on disk"
        );
    }

    // Case 2b: Obfuscated `zz_real_t` has slice 3 damaged (1 non-zero slice intact) while
    // `aa_fake_u` sorts before it -> Step 2a still claims `zz_real_t`, RS repairs slice 3,
    // removes `zz_real_t`, and preserves `aa_fake_u`.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t.img");
        std::fs::write(&target, &target_bytes).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "case2b",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        std::fs::remove_file(&target).unwrap();
        let mut damaged_t = target_bytes.clone();
        damaged_t[3 * slice_size..4 * slice_size].fill(0xEE);
        let real_obf = dir.path().join("zz_real_t");
        std::fs::write(&real_obf, &damaged_t).unwrap();
        let fake_u = dir.path().join("aa_fake_u");
        std::fs::write(&fake_u, &u_same_len).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 1);
        let st = &vrep.files[0];
        assert_eq!(st.matched_source_path.as_ref(), Some(&real_obf));

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 1);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&target).unwrap(), target_bytes);
        assert!(
            !real_obf.exists(),
            "consumed damaged zz_real_t should be removed"
        );
        assert_eq!(
            std::fs::read(&fake_u).unwrap(),
            u_same_len,
            "unrelated aa_fake_u must remain intact after RS repair"
        );
    }

    // Case 3: Target `z.bin` is 100% all-zero (1 MiB, 4 x 256 KiB slices); unrelated 3 MiB
    // `aa_notes0.img` starts with 1 MiB of zeros.
    let z_slice_size = 256 * 1024usize;
    let z_bytes = vec![0u8; 4 * z_slice_size];
    let mut notes0_bytes = vec![0u8; 4 * z_slice_size];
    notes0_bytes.extend(next_bytes(8 * z_slice_size));

    // Case 3a: Only `aa_notes0.img` (3 MiB) exists (`zz_obf_z` absent) -> `aa_notes0.img` must
    // NEVER be claimed or deleted; `z.bin` is reconstructed cleanly.
    {
        let dir = tempfile::tempdir().unwrap();
        let z_path = dir.path().join("z.bin");
        std::fs::write(&z_path, &z_bytes).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&z_path),
            dir.path(),
            "case3a",
            z_slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        std::fs::remove_file(&z_path).unwrap();
        let notes0 = dir.path().join("aa_notes0.img");
        std::fs::write(&notes0, &notes0_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert!(vrep.needs_repair);
        let st = &vrep.files[0];
        assert!(!st.present);
        assert_eq!(
            st.matched_source_path, None,
            "larger 3 MiB unrelated donor must never be claimed for 1 MiB all-zero z.bin"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&z_path).unwrap(), z_bytes);
        assert_eq!(
            std::fs::read(&notes0).unwrap(),
            notes0_bytes,
            "aa_notes0.img must remain intact on disk"
        );
    }

    // Case 3b: Both `aa_notes0.img` (3 MiB) and exact-length all-zero `zz_obf_z` (1 MiB) exist ->
    // exact-length candidates run first, claiming and zero-copy renaming `zz_obf_z -> z.bin` while
    // preserving `aa_notes0.img`.
    {
        let dir = tempfile::tempdir().unwrap();
        let z_path = dir.path().join("z.bin");
        std::fs::write(&z_path, &z_bytes).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&z_path),
            dir.path(),
            "case3b",
            z_slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        let obf_z = dir.path().join("zz_obf_z");
        std::fs::rename(&z_path, &obf_z).unwrap();
        let notes0 = dir.path().join("aa_notes0.img");
        std::fs::write(&notes0, &notes0_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert!(vrep.needs_repair);
        let st = &vrep.files[0];
        assert!(!st.present);
        assert_eq!(
            st.matched_source_path.as_ref(),
            Some(&obf_z),
            "exact-length all-zero obfuscated zz_obf_z must be claimed over 3 MiB aa_notes0.img"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert_eq!(
            rrep.disk_read_bytes, 0,
            "zz_obf_z should use zero-copy rename"
        );
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&z_path).unwrap(), z_bytes);
        assert!(!obf_z.exists(), "zz_obf_z should be renamed to z.bin");
        assert_eq!(
            std::fs::read(&notes0).unwrap(),
            notes0_bytes,
            "aa_notes0.img must remain intact on disk"
        );
    }

    // Case 3c: Same-length partial-zero `aa_half_zero.img` (1 MiB: 512 KiB zeros + 512 KiB
    // non-zero) sorts before `zz_obf_z` (1 MiB all-zero), alongside 3 MiB `aa_notes0.img` ->
    // Step 2a must still claim `zz_obf_z` and preserve both unrelated files.
    {
        let dir = tempfile::tempdir().unwrap();
        let z_path = dir.path().join("z.bin");
        std::fs::write(&z_path, &z_bytes).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&z_path),
            dir.path(),
            "case3c",
            z_slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let sets = load_par2_files(&par2_files).unwrap();
        let set = sets.values().next().unwrap();

        let obf_z = dir.path().join("zz_obf_z");
        std::fs::rename(&z_path, &obf_z).unwrap();
        let mut half_zero_bytes = vec![0u8; 2 * z_slice_size];
        half_zero_bytes.extend(next_bytes(2 * z_slice_size));
        let half_zero = dir.path().join("aa_half_zero.img");
        std::fs::write(&half_zero, &half_zero_bytes).unwrap();
        let notes0 = dir.path().join("aa_notes0.img");
        std::fs::write(&notes0, &notes0_bytes).unwrap();

        let vrep = verify_par2_set(set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        let st = &vrep.files[0];
        assert_eq!(
            st.matched_source_path.as_ref(),
            Some(&obf_z),
            "partial-zero same-length donor must not block claiming full all-zero zz_obf_z"
        );

        let rrep = repair_par2_set(set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert_eq!(rrep.disk_read_bytes, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&z_path).unwrap(), z_bytes);
        assert!(!obf_z.exists());
        assert_eq!(std::fs::read(&half_zero).unwrap(), half_zero_bytes);
        assert_eq!(std::fs::read(&notes0).unwrap(), notes0_bytes);
    }
}

fn make_deterministic_bytes(seed_init: u64, len: usize) -> Vec<u8> {
    let mut seed = seed_init;
    (0..len)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 33) as u8) | 1
        })
        .collect()
}

/// Build two distinct PAR2 sets (`set1`, `set2`) in `work_dir` that BOTH declare target filename
/// `same.bin`, protecting distinct byte payloads `c1` and `c2`.
fn build_two_colliding_par2_sets(
    work_dir: &std::path::Path,
    c1: &[u8],
    c2: &[u8],
    slice_size: usize,
) -> (Par2Set, Par2Set) {
    let stage1 = tempfile::tempdir().unwrap();
    let p1 = stage1.path().join("same.bin");
    std::fs::write(&p1, c1).unwrap();
    let par1 = create_par2_set(
        std::slice::from_ref(&p1),
        work_dir,
        "set1",
        slice_size as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set1 = load_par2_files(&par1)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    let stage2 = tempfile::tempdir().unwrap();
    let p2 = stage2.path().join("same.bin");
    std::fs::write(&p2, c2).unwrap();
    let par2 = create_par2_set(
        std::slice::from_ref(&p2),
        work_dir,
        "set2",
        slice_size as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set2 = load_par2_files(&par2)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    (set1, set2)
}

fn record_set_claimed_paths(
    work_dir: &std::path::Path,
    vrep: &Par2VerifyReport,
    rrep: Option<&Par2RepairReport>,
    claimed: &mut std::collections::HashSet<std::path::PathBuf>,
) {
    for f in &vrep.files {
        if let Some(ref src) = f.matched_source_path {
            claimed.insert(src.clone());
        }
        if let Ok(target) = safe_par2_target_path(work_dir, &f.filename) {
            if f.present
                || f.valid_slices > 0
                || f.matched_source_path.is_some()
                || target.is_file()
            {
                claimed.insert(target);
            }
        }
    }
    if let Some(rep) = rrep {
        for name in &rep.repaired_files {
            if let Ok(target) = safe_par2_target_path(work_dir, name) {
                claimed.insert(target);
            }
        }
    }
}

fn run_two_set_verify_disambiguate_repair(
    work_dir: &std::path::Path,
    mut first_set: Par2Set,
    mut second_set: Par2Set,
    in_place: bool,
) -> (Par2VerifyReport, Par2VerifyReport) {
    use std::collections::{HashMap, HashSet};

    let colliding: HashSet<String> = ["same.bin".to_string()].into_iter().collect();

    // Multi-set Phase 1 first (mirroring postproc multi-set flow).
    let mut vrep_a =
        verify_par2_set_phase1_cancellable(&first_set, work_dir, None, false, None).unwrap();
    let mut vrep_b =
        verify_par2_set_phase1_cancellable(&second_set, work_dir, None, false, None).unwrap();

    let mut owned_by_set: HashMap<[u8; 16], Vec<std::path::PathBuf>> = HashMap::new();
    let owned_a = par2_report_owned_paths(work_dir, &vrep_a);
    if !owned_a.is_empty() {
        owned_by_set.insert(first_set.set_id, owned_a);
    }
    let owned_b = par2_report_owned_paths(work_dir, &vrep_b);
    if !owned_b.is_empty() {
        owned_by_set.insert(second_set.set_id, owned_b);
    }

    let mut claimed: HashSet<std::path::PathBuf> = HashSet::new();

    // Process first set (Phase 2 -> disambiguate -> repair -> claim).
    if vrep_a.needs_repair {
        let mut excl = claimed.clone();
        if let Some(other) = owned_by_set.get(&second_set.set_id) {
            excl.extend(other.iter().cloned());
        }
        verify_par2_set_phase2_cancellable(&first_set, work_dir, &mut vrep_a, &excl, None).unwrap();
    }
    disambiguate_par2_target_filenames(&mut first_set, &mut vrep_a, work_dir, &colliding, &claimed);
    let rrep_a = if vrep_a.needs_repair {
        Some(repair_par2_set(&first_set, work_dir, &vrep_a, in_place).unwrap())
    } else {
        None
    };
    record_set_claimed_paths(work_dir, &vrep_a, rrep_a.as_ref(), &mut claimed);

    // Process second set (Phase 2 -> disambiguate -> repair -> claim).
    if vrep_b.needs_repair {
        let mut excl = claimed.clone();
        if let Some(other) = owned_by_set.get(&first_set.set_id) {
            excl.extend(other.iter().cloned());
        }
        verify_par2_set_phase2_cancellable(&second_set, work_dir, &mut vrep_b, &excl, None)
            .unwrap();
    }
    disambiguate_par2_target_filenames(
        &mut second_set,
        &mut vrep_b,
        work_dir,
        &colliding,
        &claimed,
    );
    let rrep_b = if vrep_b.needs_repair {
        Some(repair_par2_set(&second_set, work_dir, &vrep_b, in_place).unwrap())
    } else {
        None
    };
    record_set_claimed_paths(work_dir, &vrep_b, rrep_b.as_ref(), &mut claimed);

    (vrep_a, vrep_b)
}

#[test]
fn disambiguate_par2_two_sets_same_filename_intact_both_orders() {
    let slice_size = 4096usize;
    let c1 = make_deterministic_bytes(0x1111_2222_3333_4444, 4 * slice_size);
    let c2 = make_deterministic_bytes(0x9999_8888_7777_6666, 4 * slice_size);

    for set2_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2).unwrap();

        let (v_first, v_second) = if set2_first {
            run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true)
        } else {
            run_two_set_verify_disambiguate_repair(dir.path(), set1, set2, true)
        };

        assert!(
            !v_first.needs_repair && !v_second.needs_repair,
            "intact deduplicated files should need zero repair (set2_first={set2_first})"
        );
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }
}

#[test]
fn disambiguate_par2_two_sets_same_filename_damaged_and_reverse_order() {
    let slice_size = 4096usize;
    let c1 = make_deterministic_bytes(0xAAAA_1111_BBBB_2222, 4 * slice_size);
    let c2 = make_deterministic_bytes(0xCCCC_3333_DDDD_4444, 4 * slice_size);

    let mut c1_dmg = c1.clone();
    c1_dmg[0..slice_size].fill(0xEE);
    let mut c2_dmg = c2.clone();
    c2_dmg[slice_size..2 * slice_size].fill(0xDD);

    // Subcase A: Set 1 damaged, Set 2 intact, Set 2 runs BEFORE Set 1.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_dmg).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert!(!v2.needs_repair);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert!(v1.needs_repair);
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }

    // Subcase B: Set 1 intact, Set 2 damaged, Set 2 runs BEFORE Set 1.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert!(v2.needs_repair);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert!(!v1.needs_repair);
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }

    // Subcase C: BOTH damaged, Set 2 runs BEFORE Set 1, tested for both `in_place` modes.
    for in_place in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_dmg).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, in_place);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }

    // Subcase D: Set 2's file completely missing while Set 1's `same.bin` is damaged,
    // Set 2 runs BEFORE Set 1 -> Set 2 must reconstruct into `same.1.bin` without clobbering
    // Set 1's damaged `same.bin`.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }
}

#[test]
fn disambiguate_par2_two_sets_same_filename_obfuscated_sources() {
    let slice_size = 4096usize;
    let c1 = make_deterministic_bytes(0x1357_2468_AAAA_0001, 4 * slice_size);
    let c2 = make_deterministic_bytes(0x2468_1357_BBBB_0002, 4 * slice_size);

    // Subcase A: Two intact obfuscated files (`k1a2s3d4` and `k5f6g7h8`), no `same.bin` on disk.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        let obf1 = dir.path().join("k1a2s3d4");
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf1, &c1).unwrap();
        std::fs::write(&obf2, &c2).unwrap();

        let (v1, v2) = run_two_set_verify_disambiguate_repair(dir.path(), set1, set2, true);
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
        assert!(!obf1.exists());
        assert!(!obf2.exists());
    }

    // Subcase B: Two damaged obfuscated files, Set 2 runs BEFORE Set 1.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        let mut c1_dmg = c1.clone();
        c1_dmg[0..slice_size].fill(0x5A);
        let mut c2_dmg = c2.clone();
        c2_dmg[2 * slice_size..3 * slice_size].fill(0xA5);
        let obf1 = dir.path().join("one.bin");
        let obf2 = dir.path().join("two.bin");
        std::fs::write(&obf1, &c1_dmg).unwrap();
        std::fs::write(&obf2, &c2_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.bin");
        assert_eq!(v1.files[0].filename, "same.1.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c2);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c1);
        assert!(!obf1.exists());
        assert!(!obf2.exists());
    }

    // Subcase C: `same.bin` (`c1`) already on disk alongside obfuscated `k5f6g7h8` (`c2`),
    // Set 2 runs BEFORE Set 1 -> Set 2 must not overwrite `same.bin` and must cleanly rename
    // `k5f6g7h8` to `same.1.bin`.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1).unwrap();
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf2, &c2).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
        assert!(
            !obf2.exists(),
            "obfuscated source should be renamed cleanly"
        );
    }

    // Subcase D: `c1` and `c2` share an identical all-zero slice (slice 3) while `same.bin` (`c1`)
    // and obfuscated `k5f6g7h8` (`c2`) sit on disk and Set 2 runs BEFORE Set 1. Phase 1 for Set 2
    // sees 1 incidental zero-slice hit on `same.bin`, which must NOT fool Set 2 into claiming or
    // overwriting `same.bin` and must re-anchor slice 3 cleanly without ENOENT.
    {
        let mut c1_zero = make_deterministic_bytes(0x3141_5926_5358_9793, 4 * slice_size);
        let mut c2_zero = make_deterministic_bytes(0x2718_2818_2845_9045, 4 * slice_size);
        c1_zero[3 * slice_size..4 * slice_size].fill(0);
        c2_zero[3 * slice_size..4 * slice_size].fill(0);

        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) =
            build_two_colliding_par2_sets(dir.path(), &c1_zero, &c2_zero, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_zero).unwrap();
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf2, &c2_zero).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1_zero);
        assert_eq!(
            std::fs::read(dir.path().join("same.1.bin")).unwrap(),
            c2_zero
        );
        assert!(!obf2.exists());
    }

    // Subcase E: Case-insensitive collision across two sets (`same.bin` vs `SAME.BIN`) when
    // Set 1 has already claimed `same.bin` -> Set 2 must disambiguate `SAME.BIN` to `SAME.1.BIN`.
    {
        let dir = tempfile::tempdir().unwrap();
        let stage2 = tempfile::tempdir().unwrap();
        let p2 = stage2.path().join("SAME.BIN");
        std::fs::write(&p2, &c2).unwrap();
        let par2 = create_par2_set(
            std::slice::from_ref(&p2),
            dir.path(),
            "set2_upper",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let mut set2 = load_par2_files(&par2)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let same_lower = dir.path().join("same.bin");
        std::fs::write(&same_lower, &c1).unwrap();
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf2, &c2).unwrap();

        let mut claimed = std::collections::HashSet::new();
        claimed.insert(same_lower.clone());
        let colliding: std::collections::HashSet<String> =
            ["same.bin".to_string()].into_iter().collect();

        let mut v2 = verify_par2_set_with_exclusions_cancellable(
            &set2,
            dir.path(),
            None,
            false,
            &claimed,
            None,
        )
        .unwrap();
        let renames = disambiguate_par2_target_filenames(
            &mut set2,
            &mut v2,
            dir.path(),
            &colliding,
            &claimed,
        );
        assert_eq!(
            renames,
            vec![("SAME.BIN".to_string(), "SAME.1.BIN".to_string())]
        );
        let rrep = repair_par2_set(&set2, dir.path(), &v2, true).unwrap();
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&same_lower).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("SAME.1.BIN")).unwrap(), c2);
        assert!(!obf2.exists());
    }
}

#[test]
fn repair_par2_set_self_source_never_deletes_target_on_reconstruct_or_rs_repair() {
    let slice_size = 4096usize;
    let payload = make_deterministic_bytes(0x7777_6666_5555_4444, 4 * slice_size);

    // Case 1: Pure byte-shift reconstruction (`m == 0`) with `matched_source_path == Some(target)`.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("same.1.bin");
        std::fs::write(&target, &payload).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "self_shift",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let mut shifted = vec![0x99u8; 73];
        shifted.extend_from_slice(&payload);
        std::fs::write(&target, &shifted).unwrap();

        let mut vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert!(vrep.needs_repair);
        vrep.files[0].matched_source_path = Some(target.clone());

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            payload,
            "target must survive m==0 reconstruction when matched_source_path == target"
        );
    }

    // Case 2: RS repair (`m > 0`) with `matched_source_path == Some(target)` and reconstruction.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("same.1.bin");
        std::fs::write(&target, &payload).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "self_rs",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let mut damaged = payload.clone();
        damaged[slice_size..2 * slice_size].fill(0xCC);
        std::fs::write(&target, &damaged).unwrap();

        let mut vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 1);
        vrep.files[0].matched_source_path = Some(target.clone());
        vrep.files[0].needs_reconstruction = true;

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 1);
        assert!(rrep.verified_after_repair);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            payload,
            "target must survive RS repair when matched_source_path == target"
        );
    }
}

#[test]
fn par2_repair_report_zero_copy_rename_metadata() {
    let slice_size = 4096usize;
    let data1 = make_deterministic_bytes(0x1111_2222_3333_4444, 4 * slice_size);
    let data2 = make_deterministic_bytes(0x5555_6666_7777_8888, 3 * slice_size + 777);

    // Case 1: Pure zero-copy rename (m == 0, intact obfuscated files).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("release.part1.rar");
        let f2 = dir.path().join("release.part2.rar");
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_files = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "zc_pure",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf1 = dir.path().join("deadbeef01");
        let obf2 = dir.path().join("deadbeef02");
        std::fs::rename(&f1, &obf1).unwrap();
        std::fs::rename(&f2, &obf2).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 0);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(rrep.all_zero_copy_renames);
        assert_eq!(rrep.disk_read_bytes, 0);
        assert_eq!(rrep.zero_copy_renames.len(), 2);
        let rename_set: std::collections::HashSet<(std::path::PathBuf, std::path::PathBuf)> =
            rrep.zero_copy_renames.iter().cloned().collect();
        assert!(rename_set.contains(&(obf1.clone(), f1.clone())));
        assert!(rename_set.contains(&(obf2.clone(), f2.clone())));
        assert!(!obf1.exists());
        assert!(!obf2.exists());
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    // Case 2a: Byte-shift / copy reconstruction (m == 0, shifted slices requiring temp-file copy).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("shifted.part1.rar");
        std::fs::write(&f1, &data1).unwrap();

        let par2_files = create_par2_set(
            std::slice::from_ref(&f1),
            dir.path(),
            "zc_shift",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        std::fs::remove_file(&f1).unwrap();
        let obf1 = dir.path().join("shifted_obf");
        let mut shifted = vec![0xABu8; 91];
        shifted.extend_from_slice(&data1);
        std::fs::write(&obf1, &shifted).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 0);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(!rrep.all_zero_copy_renames);
        assert!(rrep.disk_read_bytes > 0);
        assert!(rrep.zero_copy_renames.is_empty());
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
    }

    // Case 2b: Mixed m == 0 (one intact obfuscated file + one byte-shifted obfuscated file).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("mixed.part1.rar");
        let f2 = dir.path().join("mixed.part2.rar");
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_files = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "zc_mixed_m0",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf1 = dir.path().join("obf_intact");
        let obf2 = dir.path().join("obf_shifted");
        std::fs::rename(&f1, &obf1).unwrap();
        std::fs::remove_file(&f2).unwrap();
        let mut shifted2 = vec![0xCDu8; 37];
        shifted2.extend_from_slice(&data2);
        std::fs::write(&obf2, &shifted2).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 0);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(
            !rrep.all_zero_copy_renames,
            "byte-copy reconstruction on sibling must set all_zero_copy_renames=false"
        );
        assert!(rrep.disk_read_bytes > 0);
        assert_eq!(rrep.stripes, 0);
        assert_eq!(rrep.stripe_size, 0);
        assert_eq!(rrep.gf_ms, 0);
        assert_eq!(rrep.zero_copy_renames, vec![(obf1, f1.clone())]);
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    // Case 3: Reed-Solomon slice repair (m > 0).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("rs.part1.rar");
        let f2 = dir.path().join("rs.part2.rar");
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_files = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "zc_rs",
            slice_size as u64,
            &[(0, 3)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf1 = dir.path().join("rs_obf1");
        let obf2 = dir.path().join("rs_obf2");
        let mut damaged1 = data1.clone();
        damaged1[slice_size..2 * slice_size].fill(0xEE);
        std::fs::remove_file(&f1).unwrap();
        std::fs::write(&obf1, &damaged1).unwrap();
        std::fs::rename(&f2, &obf2).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 1);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert!(rrep.repaired_slices > 0);
        assert!(rrep.verified_after_repair);
        assert!(!rrep.all_zero_copy_renames);
        assert_eq!(rrep.zero_copy_renames, vec![(obf2, f2.clone())]);
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    // Case 4: No-op repair (!verify.needs_repair).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("intact.part1.rar");
        std::fs::write(&f1, &data1).unwrap();

        let par2_files = create_par2_set(
            std::slice::from_ref(&f1),
            dir.path(),
            "zc_noop",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(!vrep.needs_repair);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(rrep.all_zero_copy_renames);
        assert_eq!(rrep.disk_read_bytes, 0);
        assert_eq!(rrep.stripes, 0);
        assert_eq!(rrep.stripe_size, 0);
        assert_eq!(rrep.read_ms, 0);
        assert_eq!(rrep.gf_ms, 0);
        assert_eq!(rrep.write_ms, 0);
        assert_eq!(rrep.sync_ms, 0);
        assert!(rrep.zero_copy_renames.is_empty());
        assert!(rrep.repaired_files.is_empty());
    }
}

#[test]
fn test_multi_mib_slice_single_pass_repair_and_telemetry() {
    let dir = tempdir().unwrap();
    let slice_size = 3 * 1024 * 1024usize; // 3 MiB slices (typical large Usenet PAR2)
    let f1 = dir.path().join("movie.part01.rar");
    let f2 = dir.path().join("movie.part02.rar");

    // File 1: 4 full 3 MiB slices (12 MiB); File 2: 2 full slices + partial tail slice (~7.2 MiB)
    let data1 = make_deterministic_bytes(0xA1B2_C3D4_E5F6_0718, 4 * slice_size);
    let tail_len = 1_234_567usize;
    let data2 = make_deterministic_bytes(0x5D4E_3F2A_1B0C_9D8E, 2 * slice_size + tail_len);
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "single_pass_3mib",
        slice_size as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set = load_par2_files(&par2_paths)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    // Corrupt m = 4 slices across both files, including the trailing partial slice of f2.
    let mut bad1 = data1.clone();
    bad1[1024..2048].fill(0xFE); // f1 slice 0
    bad1[2 * slice_size + 512..2 * slice_size + 1024].fill(0xED); // f1 slice 2
    std::fs::write(&f1, &bad1).unwrap();

    let mut bad2 = data2.clone();
    bad2[slice_size + 64..slice_size + 320].fill(0xDC); // f2 slice 1
    bad2[2 * slice_size + 128..2 * slice_size + 640].fill(0xCB); // f2 partial tail slice 2
    std::fs::write(&f2, &bad2).unwrap();

    let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 4);

    let rrep = repair_par2_set_with_limits(&set, dir.path(), &vrep, true, 0, 256).unwrap();
    assert_eq!(rrep.repaired_slices, 4);
    assert!(rrep.verified_after_repair);
    assert_eq!(
        rrep.stripes, 1,
        "3 MiB slices with m=4 and 256 MiB budget must execute in 1 single sequential pass"
    );
    assert_eq!(rrep.stripe_size, slice_size);
    // Single-pass reads only the 3 intact slices once (2 in f1 + 1 in f2), zero strided reread!
    assert_eq!(rrep.disk_read_bytes, (3 * slice_size) as u64);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert_eq!(std::fs::read(&f2).unwrap(), data2);

    // Verify serde roundtrip + backwards-compatible deserialization when telemetry fields are omitted.
    let json = serde_json::to_string(&rrep).unwrap();
    let decoded: Par2RepairReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.stripes, 1);
    assert_eq!(decoded.stripe_size, slice_size);
    assert_eq!(decoded.read_ms, rrep.read_ms);
    assert_eq!(decoded.gf_ms, rrep.gf_ms);
    assert_eq!(decoded.write_ms, rrep.write_ms);
    assert_eq!(decoded.sync_ms, rrep.sync_ms);

    let legacy_json = r#"{
        "set_id": "deadbeef",
        "repaired_slices": 2,
        "repaired_files": ["a.bin"],
        "in_place": true,
        "verified_after_repair": true
    }"#;
    let legacy: Par2RepairReport = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.stripes, 0);
    assert_eq!(legacy.stripe_size, 0);
    assert_eq!(legacy.read_ms, 0);
    assert_eq!(legacy.gf_ms, 0);
    assert_eq!(legacy.write_ms, 0);
    assert_eq!(legacy.sync_ms, 0);
}
