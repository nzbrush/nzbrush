//! x86-64 kernel tests. They live under `gf16` so they reach its private tables and
//! SIMD module; they compile only for x86-64 targets.

use super::*;

#[test]
fn gf16_affine_matrices_reproduce_field_multiplication() {
    use crate::simd::gf2p8_affine_model as aff;
    for coeff in [0u16, 1, 2, 3, 0x100, 0x8000, 0x1234, 0xABCD, 0xFFFF] {
        let m = build_nibble_table(coeff).affine;
        for x in [0u16, 1, 0x80, 0x100, 0x8000, 0x00FF, 0xFF00, 0x5A3C, 0xFFFF] {
            let (lo, hi) = (x as u8, (x >> 8) as u8);
            let want = gf_mul(coeff, x);
            let got_lo = aff(lo, m[0]) ^ aff(hi, m[1]);
            let got_hi = aff(lo, m[2]) ^ aff(hi, m[3]);
            assert_eq!(
                u16::from_le_bytes([got_lo, got_hi]),
                want,
                "coeff={coeff:#x} x={x:#x}"
            );
        }
    }
}

#[test]
fn baseline_sse2_gf_matches_field_multiplication() {
    const N: usize = 47;
    let src: Vec<u8> = (0..N * 2).map(|k| (k * 53 + 71) as u8).collect();
    let initial: Vec<u8> = (0..N * 2).map(|k| (k * 41 + 3) as u8).collect();
    for coeff in [0, 1, 2, 0x1020, 0x8001, 0xffff] {
        let [mut lo, mut hi] = [[0; N]; 2];
        let [mut a, mut b, mut c, mut d] = [[0; N]; 4];
        let mut out = [0; N * 2];
        let tbl = build_nibble_table(coeff);
        // SAFETY: x86-64 guarantees SSE2 and every plane contains N words.
        let n = unsafe {
            x86_simd::deinterleave_sse2(&initial, &mut lo, &mut hi, N);
            x86_simd::split_interleaved_sse2(&src, [&mut a, &mut b, &mut c, &mut d], N);
            x86_simd::gf_add_sse2(&mut lo, &mut hi, [&a, &b, &c, &d], &tbl, N);
            x86_simd::interleave_sse2(&lo, &hi, &mut out, N)
        };
        assert_eq!(n, N / 16 * 16);
        for i in 0..n {
            let word = |src: &[u8]| u16::from_le_bytes([src[2 * i], src[2 * i + 1]]);
            assert_eq!(word(&out), word(&initial) ^ gf_mul(word(&src), coeff));
        }
        assert!(out[2 * n..].iter().all(|v| *v == 0));
    }
}

#[test]
fn test_x86_ssse3_and_avx2_planar_kernels_match_reference() {
    for &words in &[16usize, 31, 32, 33, 64, 129, 1024, 1025] {
        let byte_len = words * 2;
        let src: Vec<u8> = (0..byte_len)
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        let init: Vec<u8> = (0..byte_len).map(|i| ((i * 41 + 7) & 0xFF) as u8).collect();
        let coeff = 0x9E37u16;
        let tbl = build_nibble_table(coeff);

        let mut expected = init.clone();
        gf_mul_add_slice_table(&mut expected, &src, coeff);

        if std::arch::is_x86_feature_detected!("ssse3") {
            let mut d_lo = vec![0u8; words];
            let mut d_hi = vec![0u8; words];
            let mut n0 = vec![0u8; words];
            let mut n1 = vec![0u8; words];
            let mut n2 = vec![0u8; words];
            let mut n3 = vec![0u8; words];
            let mut out = vec![0u8; byte_len];
            // SAFETY: SSSE3 feature checked above; buffers have `words` elements.
            unsafe {
                let k = x86_simd::deinterleave_ssse3(&init, &mut d_lo, &mut d_hi, words);
                for i in k..words {
                    d_lo[i] = init[i * 2];
                    d_hi[i] = init[i * 2 + 1];
                }
                let k2 = x86_simd::split_interleaved_ssse3(
                    &src, &mut n0, &mut n1, &mut n2, &mut n3, words,
                );
                for i in k2..words {
                    n0[i] = src[i * 2] & 0x0F;
                    n1[i] = src[i * 2] >> 4;
                    n2[i] = src[i * 2 + 1] & 0x0F;
                    n3[i] = src[i * 2 + 1] >> 4;
                }
                let k3 = x86_simd::gf_mul_add_planar_1out_ssse3(
                    &mut d_lo, &mut d_hi, &n0, &n1, &n2, &n3, &tbl, words,
                );
                for i in k3..words {
                    let (a, b, c, d) = (
                        n0[i] as usize,
                        n1[i] as usize,
                        n2[i] as usize,
                        n3[i] as usize,
                    );
                    d_lo[i] ^= tbl.lo[0][a] ^ tbl.lo[1][b] ^ tbl.lo[2][c] ^ tbl.lo[3][d];
                    d_hi[i] ^= tbl.hi[0][a] ^ tbl.hi[1][b] ^ tbl.hi[2][c] ^ tbl.hi[3][d];
                }
                let k4 = x86_simd::interleave_sse2(&d_lo, &d_hi, &mut out, words);
                for i in k4..words {
                    out[i * 2] = d_lo[i];
                    out[i * 2 + 1] = d_hi[i];
                }
            }
            assert_eq!(out, expected, "SSSE3 mismatch for words={words}");
        }

        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            let mut d_lo = vec![0u8; words];
            let mut d_hi = vec![0u8; words];
            let mut n0 = vec![0u8; words];
            let mut n1 = vec![0u8; words];
            let mut n2 = vec![0u8; words];
            let mut n3 = vec![0u8; words];
            let mut out = vec![0u8; byte_len];
            // SAFETY: AVX2 feature checked above; buffers have `words` elements.
            unsafe {
                let k = x86_simd::deinterleave_avx2(&init, &mut d_lo, &mut d_hi, words);
                for i in k..words {
                    d_lo[i] = init[i * 2];
                    d_hi[i] = init[i * 2 + 1];
                }
                let k2 = x86_simd::split_interleaved_avx2(
                    &src, &mut n0, &mut n1, &mut n2, &mut n3, words,
                );
                for i in k2..words {
                    n0[i] = src[i * 2] & 0x0F;
                    n1[i] = src[i * 2] >> 4;
                    n2[i] = src[i * 2 + 1] & 0x0F;
                    n3[i] = src[i * 2 + 1] >> 4;
                }
                let k3 = x86_simd::gf_mul_add_planar_1out_avx2(
                    &mut d_lo, &mut d_hi, &n0, &n1, &n2, &n3, &tbl, words,
                );
                for i in k3..words {
                    let (a, b, c, d) = (
                        n0[i] as usize,
                        n1[i] as usize,
                        n2[i] as usize,
                        n3[i] as usize,
                    );
                    d_lo[i] ^= tbl.lo[0][a] ^ tbl.lo[1][b] ^ tbl.lo[2][c] ^ tbl.lo[3][d];
                    d_hi[i] ^= tbl.hi[0][a] ^ tbl.hi[1][b] ^ tbl.hi[2][c] ^ tbl.hi[3][d];
                }
                let k4 = x86_simd::interleave_avx2(&d_lo, &d_hi, &mut out, words);
                for i in k4..words {
                    out[i * 2] = d_lo[i];
                    out[i * 2 + 1] = d_hi[i];
                }
            }
            assert_eq!(out, expected, "AVX2 mismatch for words={words}");
        }
    }
}

#[test]
fn test_x86_gfni_direct_byte_plane_1_2_4out_match_reference() {
    let coeffs = [0x9E37u16, 0x1234, 0xABCD, 0xFFFF];
    let tbls = coeffs.map(build_nibble_table);
    for &words in &[1usize, 31, 32, 33, 63, 64, 65, 96, 97, 193] {
        let byte_len = words * 2;
        let src: Vec<u8> = (0..byte_len)
            .map(|i| ((i * 67 + 11) & 0xFF) as u8)
            .collect();
        let inits: [Vec<u8>; 4] = std::array::from_fn(|k| {
            (0..byte_len)
                .map(|i| ((i * (29 + k * 6) + k * 17 + 3) & 0xFF) as u8)
                .collect()
        });
        let expected: [Vec<u8>; 4] = std::array::from_fn(|k| {
            let mut e = inits[k].clone();
            gf_mul_add_slice_table(&mut e, &src, coeffs[k]);
            e
        });

        let mut s_lo = vec![0u8; words];
        let mut s_hi = vec![0u8; words];
        deinterleave_slice(&src, &mut s_lo, &mut s_hi);

        // Verify 1-out, 2-out, and 4-out direct byte-plane entry points at every supported SIMD cap.
        for caps in crate::simd::all_supported() {
            crate::simd::with_caps(caps, || {
                // 1-out
                let (mut d_lo, mut d_hi) = (vec![0u8; words], vec![0u8; words]);
                deinterleave_slice(&inits[0], &mut d_lo, &mut d_hi);
                gf_mul_add_bytes_1out(&mut d_lo, &mut d_hi, &s_lo, &s_hi, &tbls[0]);
                let mut out = vec![0u8; byte_len];
                interleave_slice(&d_lo, &d_hi, &mut out);
                assert_eq!(
                    out, expected[0],
                    "1out mismatch words={words} caps={caps:?}"
                );

                // 2-out
                let mut lo2 = [vec![0u8; words], vec![0u8; words]];
                let mut hi2 = [vec![0u8; words], vec![0u8; words]];
                for k in 0..2 {
                    deinterleave_slice(&inits[k], &mut lo2[k], &mut hi2[k]);
                }
                let [l0, l1] = &mut lo2;
                let [h0, h1] = &mut hi2;
                gf_mul_add_bytes_2out([l0, h0, l1, h1], &s_lo, &s_hi, [&tbls[0], &tbls[1]]);
                for k in 0..2 {
                    let mut o = vec![0u8; byte_len];
                    interleave_slice(&lo2[k], &hi2[k], &mut o);
                    assert_eq!(
                        o, expected[k],
                        "2out[{k}] mismatch words={words} caps={caps:?}"
                    );
                }

                // 4-out
                let mut lo4: [Vec<u8>; 4] = std::array::from_fn(|_| vec![0u8; words]);
                let mut hi4: [Vec<u8>; 4] = std::array::from_fn(|_| vec![0u8; words]);
                for k in 0..4 {
                    deinterleave_slice(&inits[k], &mut lo4[k], &mut hi4[k]);
                }
                let [l0, l1, l2, l3] = &mut lo4;
                let [h0, h1, h2, h3] = &mut hi4;
                gf_mul_add_bytes_4out(
                    [l0, h0, l1, h1, l2, h2, l3, h3],
                    &s_lo,
                    &s_hi,
                    [&tbls[0], &tbls[1], &tbls[2], &tbls[3]],
                );
                for k in 0..4 {
                    let mut o = vec![0u8; byte_len];
                    interleave_slice(&lo4[k], &hi4[k], &mut o);
                    assert_eq!(
                        o, expected[k],
                        "4out[{k}] mismatch words={words} caps={caps:?}"
                    );
                }
            });
        }
    }
}

#[test]
fn test_x86_gfni_byte_plane_mismatched_slice_lengths_use_minimum() {
    let coeffs = [0x9E37u16, 0x1234, 0xABCD, 0xFFFF];
    let tbls = coeffs.map(build_nibble_table);
    let sentinel = 0xEEu8;

    // Cover AVX2-only (33, 40), AVX-512 main (64), AVX-512 + AVX2 tail (96), and + scalar tail (97).
    for &min_len in &[33usize, 40, 64, 96, 97] {
        let full = min_len + 37;
        let src: Vec<u8> = (0..full * 2)
            .map(|i| ((i * 53 + 17) & 0xFF) as u8)
            .collect();
        let mut s_lo_full = vec![0u8; full];
        let mut s_hi_full = vec![0u8; full];
        deinterleave_slice(&src, &mut s_lo_full, &mut s_hi_full);

        let expected: [Vec<u8>; 4] = std::array::from_fn(|k| {
            let mut e = vec![sentinel; min_len * 2];
            gf_mul_add_slice_table(&mut e, &src[..min_len * 2], coeffs[k]);
            e
        });

        for caps in crate::simd::all_supported() {
            crate::simd::with_caps(caps, || {
                // 1-out: `src_hi` is shortest (`min_len`)
                let mut d0_lo = vec![sentinel; full];
                let mut d0_hi = vec![sentinel; min_len + 13];
                gf_mul_add_bytes_1out(
                    &mut d0_lo,
                    &mut d0_hi,
                    &s_lo_full,
                    &s_hi_full[..min_len],
                    &tbls[0],
                );
                let mut out0 = vec![0u8; min_len * 2];
                interleave_slice(&d0_lo[..min_len], &d0_hi[..min_len], &mut out0);
                assert_eq!(
                    out0, expected[0],
                    "1out prefix min_len={min_len} caps={caps:?}"
                );
                assert!(d0_lo[min_len..].iter().all(|&b| b == sentinel));
                assert!(d0_hi[min_len..].iter().all(|&b| b == sentinel));

                // 2-out: `d1_lo` is shortest (`min_len`)
                let mut lo2 = [vec![sentinel; full], vec![sentinel; min_len]];
                let mut hi2 = [vec![sentinel; full], vec![sentinel; full]];
                let [l0, l1] = &mut lo2;
                let [h0, h1] = &mut hi2;
                gf_mul_add_bytes_2out(
                    [l0, h0, l1, h1],
                    &s_lo_full,
                    &s_hi_full,
                    [&tbls[0], &tbls[1]],
                );
                for k in 0..2 {
                    let mut out = vec![0u8; min_len * 2];
                    interleave_slice(&lo2[k][..min_len], &hi2[k][..min_len], &mut out);
                    assert_eq!(
                        out, expected[k],
                        "2out[{k}] prefix min_len={min_len} caps={caps:?}"
                    );
                    assert!(lo2[k][min_len..].iter().all(|&b| b == sentinel));
                    assert!(hi2[k][min_len..].iter().all(|&b| b == sentinel));
                }

                // 4-out: `d3_lo` is shortest (`min_len`)
                let mut lo4: [Vec<u8>; 4] =
                    std::array::from_fn(|k| vec![sentinel; if k == 3 { min_len } else { full }]);
                let mut hi4: [Vec<u8>; 4] = std::array::from_fn(|_| vec![sentinel; full]);
                let [l0, l1, l2, l3] = &mut lo4;
                let [h0, h1, h2, h3] = &mut hi4;
                gf_mul_add_bytes_4out(
                    [l0, h0, l1, h1, l2, h2, l3, h3],
                    &s_lo_full,
                    &s_hi_full,
                    [&tbls[0], &tbls[1], &tbls[2], &tbls[3]],
                );
                for k in 0..4 {
                    let mut out = vec![0u8; min_len * 2];
                    interleave_slice(&lo4[k][..min_len], &hi4[k][..min_len], &mut out);
                    assert_eq!(
                        out, expected[k],
                        "4out[{k}] prefix min_len={min_len} caps={caps:?}"
                    );
                    assert!(lo4[k][min_len..].iter().all(|&b| b == sentinel));
                    assert!(hi4[k][min_len..].iter().all(|&b| b == sentinel));
                }
            });
        }
    }
}
