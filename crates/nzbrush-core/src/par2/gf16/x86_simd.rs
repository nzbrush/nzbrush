use super::Gf16NibbleTable;
use std::arch::x86_64::*;

// The caller supplies 32 readable input bytes; each result holds 16 words in planar order.
#[inline]
unsafe fn load_planes_sse2(src: *const u8) -> (__m128i, __m128i) {
    let a = _mm_loadu_si128(src.cast());
    let b = _mm_loadu_si128(src.add(16).cast());
    let mask = _mm_set1_epi16(255);
    let lo = _mm_packus_epi16(_mm_and_si128(a, mask), _mm_and_si128(b, mask));
    let hi = _mm_packus_epi16(_mm_srli_epi16::<8>(a), _mm_srli_epi16::<8>(b));
    (lo, hi)
}

pub(super) unsafe fn deinterleave_sse2(
    src: &[u8],
    lo: &mut [u8],
    hi: &mut [u8],
    words: usize,
) -> usize {
    let end = words & !15;
    for i in (0..end).step_by(16) {
        let (l, h) = load_planes_sse2(src.as_ptr().add(2 * i));
        _mm_storeu_si128(lo.as_mut_ptr().add(i).cast(), l);
        _mm_storeu_si128(hi.as_mut_ptr().add(i).cast(), h);
    }
    end
}

pub(super) unsafe fn split_interleaved_sse2(
    src: &[u8],
    planes: [&mut [u8]; 4],
    words: usize,
) -> usize {
    let end = words & !15;
    let [n0, n1, n2, n3] = planes;
    let mask = _mm_set1_epi8(15);
    for i in (0..end).step_by(16) {
        let (lo, hi) = load_planes_sse2(src.as_ptr().add(2 * i));
        _mm_storeu_si128(n0.as_mut_ptr().add(i).cast(), _mm_and_si128(lo, mask));
        _mm_storeu_si128(
            n1.as_mut_ptr().add(i).cast(),
            _mm_and_si128(_mm_srli_epi16::<4>(lo), mask),
        );
        _mm_storeu_si128(n2.as_mut_ptr().add(i).cast(), _mm_and_si128(hi, mask));
        _mm_storeu_si128(
            n3.as_mut_ptr().add(i).cast(),
            _mm_and_si128(_mm_srli_epi16::<4>(hi), mask),
        );
    }
    end
}

// A GF product is linear in its input bits. Machines without PSHUFB can
// multiply 16 words at once by selecting the four basis values per nibble.
pub(super) fn gf_add_sse2(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    planes: [&[u8]; 4],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    use wide::u8x16;
    let end = words & !15;
    for i in (0..end).step_by(16) {
        let range = i..i + 16;
        let mut lo = u8x16::new(dst_lo[range.clone()].try_into().unwrap());
        let mut hi = u8x16::new(dst_hi[range.clone()].try_into().unwrap());
        for (n, plane) in planes.iter().enumerate() {
            let input = u8x16::new(plane[range.clone()].try_into().unwrap());
            for bit in [1, 2, 4, 8] {
                let value = u8x16::splat(bit);
                let mask = (input & value).cmp_eq(value);
                lo ^= mask & u8x16::splat(tbl.lo[n][bit as usize]);
                hi ^= mask & u8x16::splat(tbl.hi[n][bit as usize]);
            }
        }
        dst_lo[range.clone()].copy_from_slice(&lo.to_array());
        dst_hi[range].copy_from_slice(&hi.to_array());
    }
    end
}

#[target_feature(enable = "ssse3")]
pub(super) unsafe fn deinterleave_ssse3(
    src: &[u8],
    lo: &mut [u8],
    hi: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let shuf = _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
    let mut sp = src.as_ptr();
    let mut lp = lo.as_mut_ptr();
    let mut hp = hi.as_mut_ptr();
    let end = lp.add(simd_words);
    while lp < end {
        let s0 = _mm_loadu_si128(sp as *const __m128i);
        let s1 = _mm_loadu_si128(sp.add(16) as *const __m128i);
        let p0 = _mm_shuffle_epi8(s0, shuf);
        let p1 = _mm_shuffle_epi8(s1, shuf);
        _mm_storeu_si128(lp as *mut __m128i, _mm_unpacklo_epi64(p0, p1));
        _mm_storeu_si128(hp as *mut __m128i, _mm_unpackhi_epi64(p0, p1));
        sp = sp.add(32);
        lp = lp.add(16);
        hp = hp.add(16);
    }
    simd_words
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn deinterleave_avx2(
    src: &[u8],
    lo: &mut [u8],
    hi: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !31usize;
    let shuf128 = _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
    let shuf = _mm256_broadcastsi128_si256(shuf128);
    let mut sp = src.as_ptr();
    let mut lp = lo.as_mut_ptr();
    let mut hp = hi.as_mut_ptr();
    let end = lp.add(simd_words);
    while lp < end {
        let s0 = _mm256_loadu_si256(sp as *const __m256i);
        let s1 = _mm256_loadu_si256(sp.add(32) as *const __m256i);
        let p0 = _mm256_shuffle_epi8(s0, shuf);
        let p1 = _mm256_shuffle_epi8(s1, shuf);
        let lo_v = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(p0, p1), 0xD8);
        let hi_v = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(p0, p1), 0xD8);
        _mm256_storeu_si256(lp as *mut __m256i, lo_v);
        _mm256_storeu_si256(hp as *mut __m256i, hi_v);
        sp = sp.add(64);
        lp = lp.add(32);
        hp = hp.add(32);
    }
    simd_words
}

#[target_feature(enable = "sse2")]
pub(super) unsafe fn interleave_sse2(lo: &[u8], hi: &[u8], dst: &mut [u8], words: usize) -> usize {
    let simd_words = words & !15usize;
    let mut lp = lo.as_ptr();
    let mut hp = hi.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let end = lp.add(simd_words);
    while lp < end {
        let vl = _mm_loadu_si128(lp as *const __m128i);
        let vh = _mm_loadu_si128(hp as *const __m128i);
        _mm_storeu_si128(dp as *mut __m128i, _mm_unpacklo_epi8(vl, vh));
        _mm_storeu_si128(dp.add(16) as *mut __m128i, _mm_unpackhi_epi8(vl, vh));
        lp = lp.add(16);
        hp = hp.add(16);
        dp = dp.add(32);
    }
    simd_words
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn interleave_avx2(lo: &[u8], hi: &[u8], dst: &mut [u8], words: usize) -> usize {
    let simd_words = words & !31usize;
    let mut lp = lo.as_ptr();
    let mut hp = hi.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let end = lp.add(simd_words);
    while lp < end {
        let vl = _mm256_permute4x64_epi64(_mm256_loadu_si256(lp as *const __m256i), 0xD8);
        let vh = _mm256_permute4x64_epi64(_mm256_loadu_si256(hp as *const __m256i), 0xD8);
        _mm256_storeu_si256(dp as *mut __m256i, _mm256_unpacklo_epi8(vl, vh));
        _mm256_storeu_si256(dp.add(32) as *mut __m256i, _mm256_unpackhi_epi8(vl, vh));
        lp = lp.add(32);
        hp = hp.add(32);
        dp = dp.add(64);
    }
    simd_words
}

#[target_feature(enable = "ssse3")]
pub(super) unsafe fn split_interleaved_ssse3(
    src: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let shuf = _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
    let mask_0f = _mm_set1_epi8(0x0F);
    let mut sp = src.as_ptr();
    let mut p0 = n0.as_mut_ptr();
    let mut p1 = n1.as_mut_ptr();
    let mut p2 = n2.as_mut_ptr();
    let mut p3 = n3.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let s0 = _mm_loadu_si128(sp as *const __m128i);
        let s1 = _mm_loadu_si128(sp.add(16) as *const __m128i);
        let d0 = _mm_shuffle_epi8(s0, shuf);
        let d1 = _mm_shuffle_epi8(s1, shuf);
        let vl = _mm_unpacklo_epi64(d0, d1);
        let vh = _mm_unpackhi_epi64(d0, d1);
        _mm_storeu_si128(p0 as *mut __m128i, _mm_and_si128(vl, mask_0f));
        _mm_storeu_si128(
            p1 as *mut __m128i,
            _mm_and_si128(_mm_srli_epi16(vl, 4), mask_0f),
        );
        _mm_storeu_si128(p2 as *mut __m128i, _mm_and_si128(vh, mask_0f));
        _mm_storeu_si128(
            p3 as *mut __m128i,
            _mm_and_si128(_mm_srli_epi16(vh, 4), mask_0f),
        );
        sp = sp.add(32);
        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
    }
    simd_words
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn split_interleaved_avx2(
    src: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !31usize;
    let shuf128 = _mm_setr_epi8(0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15);
    let shuf = _mm256_broadcastsi128_si256(shuf128);
    let mask_0f = _mm256_set1_epi8(0x0F);
    let mut sp = src.as_ptr();
    let mut p0 = n0.as_mut_ptr();
    let mut p1 = n1.as_mut_ptr();
    let mut p2 = n2.as_mut_ptr();
    let mut p3 = n3.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let s0 = _mm256_loadu_si256(sp as *const __m256i);
        let s1 = _mm256_loadu_si256(sp.add(32) as *const __m256i);
        let d0 = _mm256_shuffle_epi8(s0, shuf);
        let d1 = _mm256_shuffle_epi8(s1, shuf);
        let vl = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(d0, d1), 0xD8);
        let vh = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(d0, d1), 0xD8);
        _mm256_storeu_si256(p0 as *mut __m256i, _mm256_and_si256(vl, mask_0f));
        _mm256_storeu_si256(
            p1 as *mut __m256i,
            _mm256_and_si256(_mm256_srli_epi16(vl, 4), mask_0f),
        );
        _mm256_storeu_si256(p2 as *mut __m256i, _mm256_and_si256(vh, mask_0f));
        _mm256_storeu_si256(
            p3 as *mut __m256i,
            _mm256_and_si256(_mm256_srli_epi16(vh, 4), mask_0f),
        );
        sp = sp.add(64);
        p0 = p0.add(32);
        p1 = p1.add(32);
        p2 = p2.add(32);
        p3 = p3.add(32);
    }
    simd_words
}

#[target_feature(enable = "sse2")]
pub(super) unsafe fn split_planar_sse2(
    lo: &[u8],
    hi: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let mask_0f = _mm_set1_epi8(0x0F);
    let mut lp = lo.as_ptr();
    let mut hp = hi.as_ptr();
    let mut p0 = n0.as_mut_ptr();
    let mut p1 = n1.as_mut_ptr();
    let mut p2 = n2.as_mut_ptr();
    let mut p3 = n3.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let vl = _mm_loadu_si128(lp as *const __m128i);
        let vh = _mm_loadu_si128(hp as *const __m128i);
        _mm_storeu_si128(p0 as *mut __m128i, _mm_and_si128(vl, mask_0f));
        _mm_storeu_si128(
            p1 as *mut __m128i,
            _mm_and_si128(_mm_srli_epi16(vl, 4), mask_0f),
        );
        _mm_storeu_si128(p2 as *mut __m128i, _mm_and_si128(vh, mask_0f));
        _mm_storeu_si128(
            p3 as *mut __m128i,
            _mm_and_si128(_mm_srli_epi16(vh, 4), mask_0f),
        );
        lp = lp.add(16);
        hp = hp.add(16);
        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
    }
    simd_words
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn split_planar_avx2(
    lo: &[u8],
    hi: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !31usize;
    let mask_0f = _mm256_set1_epi8(0x0F);
    let mut lp = lo.as_ptr();
    let mut hp = hi.as_ptr();
    let mut p0 = n0.as_mut_ptr();
    let mut p1 = n1.as_mut_ptr();
    let mut p2 = n2.as_mut_ptr();
    let mut p3 = n3.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let vl = _mm256_loadu_si256(lp as *const __m256i);
        let vh = _mm256_loadu_si256(hp as *const __m256i);
        _mm256_storeu_si256(p0 as *mut __m256i, _mm256_and_si256(vl, mask_0f));
        _mm256_storeu_si256(
            p1 as *mut __m256i,
            _mm256_and_si256(_mm256_srli_epi16(vl, 4), mask_0f),
        );
        _mm256_storeu_si256(p2 as *mut __m256i, _mm256_and_si256(vh, mask_0f));
        _mm256_storeu_si256(
            p3 as *mut __m256i,
            _mm256_and_si256(_mm256_srli_epi16(vh, 4), mask_0f),
        );
        lp = lp.add(32);
        hp = hp.add(32);
        p0 = p0.add(32);
        p1 = p1.add(32);
        p2 = p2.add(32);
        p3 = p3.add(32);
    }
    simd_words
}

#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "ssse3")]
pub(super) unsafe fn gf_mul_add_planar_1out_ssse3(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let t0_lo = _mm_loadu_si128(tbl.lo[0].as_ptr() as *const __m128i);
    let t1_lo = _mm_loadu_si128(tbl.lo[1].as_ptr() as *const __m128i);
    let t2_lo = _mm_loadu_si128(tbl.lo[2].as_ptr() as *const __m128i);
    let t3_lo = _mm_loadu_si128(tbl.lo[3].as_ptr() as *const __m128i);
    let t0_hi = _mm_loadu_si128(tbl.hi[0].as_ptr() as *const __m128i);
    let t1_hi = _mm_loadu_si128(tbl.hi[1].as_ptr() as *const __m128i);
    let t2_hi = _mm_loadu_si128(tbl.hi[2].as_ptr() as *const __m128i);
    let t3_hi = _mm_loadu_si128(tbl.hi[3].as_ptr() as *const __m128i);

    let mut p0 = n0.as_ptr();
    let mut p1 = n1.as_ptr();
    let mut p2 = n2.as_ptr();
    let mut p3 = n3.as_ptr();
    let mut dl = dst_lo.as_mut_ptr();
    let mut dh = dst_hi.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let v0 = _mm_loadu_si128(p0 as *const __m128i);
        let mut acc_lo = _mm_xor_si128(
            _mm_loadu_si128(dl as *const __m128i),
            _mm_shuffle_epi8(t0_lo, v0),
        );
        let mut acc_hi = _mm_xor_si128(
            _mm_loadu_si128(dh as *const __m128i),
            _mm_shuffle_epi8(t0_hi, v0),
        );

        let v1 = _mm_loadu_si128(p1 as *const __m128i);
        acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(t1_lo, v1));
        acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(t1_hi, v1));

        let v2 = _mm_loadu_si128(p2 as *const __m128i);
        acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(t2_lo, v2));
        acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(t2_hi, v2));

        let v3 = _mm_loadu_si128(p3 as *const __m128i);
        acc_lo = _mm_xor_si128(acc_lo, _mm_shuffle_epi8(t3_lo, v3));
        acc_hi = _mm_xor_si128(acc_hi, _mm_shuffle_epi8(t3_hi, v3));

        _mm_storeu_si128(dl as *mut __m128i, acc_lo);
        _mm_storeu_si128(dh as *mut __m128i, acc_hi);

        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
        dl = dl.add(16);
        dh = dh.add(16);
    }
    simd_words
}

#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn gf_mul_add_planar_1out_avx2(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !31usize;
    let t0_lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.lo[0].as_ptr() as *const __m128i));
    let t1_lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.lo[1].as_ptr() as *const __m128i));
    let t2_lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.lo[2].as_ptr() as *const __m128i));
    let t3_lo = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.lo[3].as_ptr() as *const __m128i));
    let t0_hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.hi[0].as_ptr() as *const __m128i));
    let t1_hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.hi[1].as_ptr() as *const __m128i));
    let t2_hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.hi[2].as_ptr() as *const __m128i));
    let t3_hi = _mm256_broadcastsi128_si256(_mm_loadu_si128(tbl.hi[3].as_ptr() as *const __m128i));

    let mut p0 = n0.as_ptr();
    let mut p1 = n1.as_ptr();
    let mut p2 = n2.as_ptr();
    let mut p3 = n3.as_ptr();
    let mut dl = dst_lo.as_mut_ptr();
    let mut dh = dst_hi.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let v0 = _mm256_loadu_si256(p0 as *const __m256i);
        let mut acc_lo = _mm256_xor_si256(
            _mm256_loadu_si256(dl as *const __m256i),
            _mm256_shuffle_epi8(t0_lo, v0),
        );
        let mut acc_hi = _mm256_xor_si256(
            _mm256_loadu_si256(dh as *const __m256i),
            _mm256_shuffle_epi8(t0_hi, v0),
        );

        let v1 = _mm256_loadu_si256(p1 as *const __m256i);
        acc_lo = _mm256_xor_si256(acc_lo, _mm256_shuffle_epi8(t1_lo, v1));
        acc_hi = _mm256_xor_si256(acc_hi, _mm256_shuffle_epi8(t1_hi, v1));

        let v2 = _mm256_loadu_si256(p2 as *const __m256i);
        acc_lo = _mm256_xor_si256(acc_lo, _mm256_shuffle_epi8(t2_lo, v2));
        acc_hi = _mm256_xor_si256(acc_hi, _mm256_shuffle_epi8(t2_hi, v2));

        let v3 = _mm256_loadu_si256(p3 as *const __m256i);
        acc_lo = _mm256_xor_si256(acc_lo, _mm256_shuffle_epi8(t3_lo, v3));
        acc_hi = _mm256_xor_si256(acc_hi, _mm256_shuffle_epi8(t3_hi, v3));

        _mm256_storeu_si256(dl as *mut __m256i, acc_lo);
        _mm256_storeu_si256(dh as *mut __m256i, acc_hi);

        p0 = p0.add(32);
        p1 = p1.add(32);
        p2 = p2.add(32);
        p3 = p3.add(32);
        dl = dl.add(32);
        dh = dh.add(32);
    }
    simd_words
}

// ---- AVX-512BW nibble-shuffle kernels (64 words per step) -------------------------

#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
unsafe fn bcast512(t: &[u8; 16]) -> __m512i {
    _mm512_broadcast_i32x4(_mm_loadu_si128(t.as_ptr().cast()))
}

#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
pub(super) unsafe fn gf_mul_add_planar_1out_avx512(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !63usize;
    let tl: [__m512i; 4] = std::array::from_fn(|k| bcast512(&tbl.lo[k]));
    let th: [__m512i; 4] = std::array::from_fn(|k| bcast512(&tbl.hi[k]));
    let p = [n0.as_ptr(), n1.as_ptr(), n2.as_ptr(), n3.as_ptr()];
    let (dl, dh) = (dst_lo.as_mut_ptr(), dst_hi.as_mut_ptr());
    let mut i = 0;
    while i < simd_words {
        let v: [__m512i; 4] = std::array::from_fn(|k| _mm512_loadu_si512(p[k].add(i).cast()));
        // 0x96 = a ^ b ^ c.
        let lo = _mm512_ternarylogic_epi32::<0x96>(
            _mm512_loadu_si512(dl.add(i).cast()),
            _mm512_shuffle_epi8(tl[0], v[0]),
            _mm512_shuffle_epi8(tl[1], v[1]),
        );
        let lo = _mm512_ternarylogic_epi32::<0x96>(
            lo,
            _mm512_shuffle_epi8(tl[2], v[2]),
            _mm512_shuffle_epi8(tl[3], v[3]),
        );
        let hi = _mm512_ternarylogic_epi32::<0x96>(
            _mm512_loadu_si512(dh.add(i).cast()),
            _mm512_shuffle_epi8(th[0], v[0]),
            _mm512_shuffle_epi8(th[1], v[1]),
        );
        let hi = _mm512_ternarylogic_epi32::<0x96>(
            hi,
            _mm512_shuffle_epi8(th[2], v[2]),
            _mm512_shuffle_epi8(th[3], v[3]),
        );
        _mm512_storeu_si512(dl.add(i).cast(), lo);
        _mm512_storeu_si512(dh.add(i).cast(), hi);
        i += 64;
    }
    simd_words
}

/// `dsts = [d0_lo, d0_hi, d1_lo, d1_hi]`, one pass over the nibble planes for both tables.
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
pub(super) unsafe fn gf_mul_add_planar_2out_avx512(
    dsts: [&mut [u8]; 4],
    planes: [&[u8]; 4],
    tbls: [&Gf16NibbleTable; 2],
    words: usize,
) -> usize {
    let simd_words = words & !63usize;
    // t[o][half][k]: output o, half 0 = lo / 1 = hi, nibble plane k.
    let t: [[[__m512i; 4]; 2]; 2] = std::array::from_fn(|o| {
        [
            std::array::from_fn(|k| bcast512(&tbls[o].lo[k])),
            std::array::from_fn(|k| bcast512(&tbls[o].hi[k])),
        ]
    });
    let d: [*mut u8; 4] = dsts.map(|x| x.as_mut_ptr());
    let p: [*const u8; 4] = planes.map(|x| x.as_ptr());
    let mut i = 0;
    while i < simd_words {
        let v: [__m512i; 4] = std::array::from_fn(|k| _mm512_loadu_si512(p[k].add(i).cast()));
        for o in 0..2 {
            for h in 0..2 {
                let dp = d[2 * o + h].add(i);
                let tt = &t[o][h];
                let acc = _mm512_ternarylogic_epi32::<0x96>(
                    _mm512_loadu_si512(dp.cast()),
                    _mm512_shuffle_epi8(tt[0], v[0]),
                    _mm512_shuffle_epi8(tt[1], v[1]),
                );
                let acc = _mm512_ternarylogic_epi32::<0x96>(
                    acc,
                    _mm512_shuffle_epi8(tt[2], v[2]),
                    _mm512_shuffle_epi8(tt[3], v[3]),
                );
                _mm512_storeu_si512(dp.cast(), acc);
            }
        }
        i += 64;
    }
    simd_words
}

// ---- GFNI affine kernels ------------------------------------------------------------
//
// Multiplication by a constant is a 16x16 GF(2) matrix; on split byte planes it is four
// 8x8 blocks, each one `gf2p8affineqb`: lo' = Ll*lo ^ Lh*hi, hi' = Hl*lo ^ Hh*hi.
// Source bytes are rebuilt from the nibble planes (`n0 | n1 << 4`, `n2 | n3 << 4`);
// the planes hold values < 16, so the 16-bit shift never carries across bytes.

macro_rules! gfni_kernels {
    (
        $one:ident, $two:ident, $feat:literal, $w:literal, $vec:ty,
        $load:ident, $store:ident, $set1:ident, $slli:ident, $or:ident, $xor:ident, $affine:ident
    ) => {
        #[allow(clippy::too_many_arguments)]
        #[target_feature(enable = $feat)]
        pub(super) unsafe fn $one(
            dst_lo: &mut [u8],
            dst_hi: &mut [u8],
            n0: &[u8],
            n1: &[u8],
            n2: &[u8],
            n3: &[u8],
            tbl: &Gf16NibbleTable,
            words: usize,
        ) -> usize {
            let simd_words = words & !($w - 1usize);
            let m: [$vec; 4] = tbl.affine.map(|x| $set1(x as i64));
            let p = [n0.as_ptr(), n1.as_ptr(), n2.as_ptr(), n3.as_ptr()];
            let (dl, dh) = (dst_lo.as_mut_ptr(), dst_hi.as_mut_ptr());
            let mut i = 0;
            while i < simd_words {
                let lo = $or(
                    $load(p[0].add(i).cast()),
                    $slli::<4>($load(p[1].add(i).cast())),
                );
                let hi = $or(
                    $load(p[2].add(i).cast()),
                    $slli::<4>($load(p[3].add(i).cast())),
                );
                let pl = $xor($affine::<0>(lo, m[0]), $affine::<0>(hi, m[1]));
                let ph = $xor($affine::<0>(lo, m[2]), $affine::<0>(hi, m[3]));
                $store(dl.add(i).cast(), $xor($load(dl.add(i).cast()), pl));
                $store(dh.add(i).cast(), $xor($load(dh.add(i).cast()), ph));
                i += $w;
            }
            simd_words
        }

        /// `dsts = [d0_lo, d0_hi, d1_lo, d1_hi]`, one pass over the planes for both tables.
        #[target_feature(enable = $feat)]
        pub(super) unsafe fn $two(
            dsts: [&mut [u8]; 4],
            planes: [&[u8]; 4],
            tbls: [&Gf16NibbleTable; 2],
            words: usize,
        ) -> usize {
            let simd_words = words & !($w - 1usize);
            let m: [[$vec; 4]; 2] = tbls.map(|t| t.affine.map(|x| $set1(x as i64)));
            let d: [*mut u8; 4] = dsts.map(|x| x.as_mut_ptr());
            let p: [*const u8; 4] = planes.map(|x| x.as_ptr());
            let mut i = 0;
            while i < simd_words {
                let lo = $or(
                    $load(p[0].add(i).cast()),
                    $slli::<4>($load(p[1].add(i).cast())),
                );
                let hi = $or(
                    $load(p[2].add(i).cast()),
                    $slli::<4>($load(p[3].add(i).cast())),
                );
                for o in 0..2 {
                    for h in 0..2 {
                        let dp = d[2 * o + h].add(i);
                        let prod = $xor(
                            $affine::<0>(lo, m[o][2 * h]),
                            $affine::<0>(hi, m[o][2 * h + 1]),
                        );
                        $store(dp.cast(), $xor($load(dp.cast()), prod));
                    }
                }
                i += $w;
            }
            simd_words
        }
    };
}

gfni_kernels!(
    gf_mul_add_planar_1out_gfni256,
    gf_mul_add_planar_2out_gfni256,
    "gfni,avx2",
    32,
    __m256i,
    _mm256_loadu_si256,
    _mm256_storeu_si256,
    _mm256_set1_epi64x,
    _mm256_slli_epi16,
    _mm256_or_si256,
    _mm256_xor_si256,
    _mm256_gf2p8affine_epi64_epi8
);
gfni_kernels!(
    gf_mul_add_planar_1out_gfni512,
    gf_mul_add_planar_2out_gfni512,
    "gfni,avx512f,avx512bw,avx512vl,avx2",
    64,
    __m512i,
    _mm512_loadu_si512,
    _mm512_storeu_si512,
    _mm512_set1_epi64,
    _mm512_slli_epi16,
    _mm512_or_si512,
    _mm512_xor_si512,
    _mm512_gf2p8affine_epi64_epi8
);

// Direct byte-plane GFNI kernels: skip nibble splitting and shift/OR reassembly completely.

#[target_feature(enable = "gfni,avx2")]
pub(super) unsafe fn gf_mul_add_bytes_1out_gfni256(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    src_lo: &[u8],
    src_hi: &[u8],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !31usize;
    let m = tbl.affine.map(|x| _mm256_set1_epi64x(x as i64));
    let (sl, sh) = (src_lo.as_ptr(), src_hi.as_ptr());
    let (dl, dh) = (dst_lo.as_mut_ptr(), dst_hi.as_mut_ptr());
    let mut i = 0;
    while i < simd_words {
        let lo = _mm256_loadu_si256(sl.add(i).cast());
        let hi = _mm256_loadu_si256(sh.add(i).cast());
        let pl = _mm256_xor_si256(
            _mm256_gf2p8affine_epi64_epi8::<0>(lo, m[0]),
            _mm256_gf2p8affine_epi64_epi8::<0>(hi, m[1]),
        );
        let ph = _mm256_xor_si256(
            _mm256_gf2p8affine_epi64_epi8::<0>(lo, m[2]),
            _mm256_gf2p8affine_epi64_epi8::<0>(hi, m[3]),
        );
        _mm256_storeu_si256(
            dl.add(i).cast(),
            _mm256_xor_si256(_mm256_loadu_si256(dl.add(i).cast()), pl),
        );
        _mm256_storeu_si256(
            dh.add(i).cast(),
            _mm256_xor_si256(_mm256_loadu_si256(dh.add(i).cast()), ph),
        );
        i += 32;
    }
    simd_words
}

#[target_feature(enable = "gfni,avx2")]
pub(super) unsafe fn gf_mul_add_bytes_2out_gfni256(
    dsts: [&mut [u8]; 4],
    src_lo: &[u8],
    src_hi: &[u8],
    tbls: [&Gf16NibbleTable; 2],
    words: usize,
) -> usize {
    let simd_words = words & !31usize;
    let m = tbls.map(|t| t.affine.map(|x| _mm256_set1_epi64x(x as i64)));
    let d = dsts.map(|x| x.as_mut_ptr());
    let (sl, sh) = (src_lo.as_ptr(), src_hi.as_ptr());
    let mut i = 0;
    while i < simd_words {
        let lo = _mm256_loadu_si256(sl.add(i).cast());
        let hi = _mm256_loadu_si256(sh.add(i).cast());
        for o in 0..2 {
            for h in 0..2 {
                let dp = d[2 * o + h].add(i);
                let prod = _mm256_xor_si256(
                    _mm256_gf2p8affine_epi64_epi8::<0>(lo, m[o][2 * h]),
                    _mm256_gf2p8affine_epi64_epi8::<0>(hi, m[o][2 * h + 1]),
                );
                _mm256_storeu_si256(
                    dp.cast(),
                    _mm256_xor_si256(_mm256_loadu_si256(dp.cast()), prod),
                );
            }
        }
        i += 32;
    }
    simd_words
}

#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx2")]
pub(super) unsafe fn gf_mul_add_bytes_1out_gfni512(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    src_lo: &[u8],
    src_hi: &[u8],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !63usize;
    let m = tbl.affine.map(|x| _mm512_set1_epi64(x as i64));
    let (sl, sh) = (src_lo.as_ptr(), src_hi.as_ptr());
    let (dl, dh) = (dst_lo.as_mut_ptr(), dst_hi.as_mut_ptr());
    let mut i = 0;
    while i < simd_words {
        let lo = _mm512_loadu_si512(sl.add(i).cast());
        let hi = _mm512_loadu_si512(sh.add(i).cast());
        let acc_lo = _mm512_ternarylogic_epi32::<0x96>(
            _mm512_loadu_si512(dl.add(i).cast()),
            _mm512_gf2p8affine_epi64_epi8::<0>(lo, m[0]),
            _mm512_gf2p8affine_epi64_epi8::<0>(hi, m[1]),
        );
        let acc_hi = _mm512_ternarylogic_epi32::<0x96>(
            _mm512_loadu_si512(dh.add(i).cast()),
            _mm512_gf2p8affine_epi64_epi8::<0>(lo, m[2]),
            _mm512_gf2p8affine_epi64_epi8::<0>(hi, m[3]),
        );
        _mm512_storeu_si512(dl.add(i).cast(), acc_lo);
        _mm512_storeu_si512(dh.add(i).cast(), acc_hi);
        i += 64;
    }
    simd_words
}

#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx2")]
pub(super) unsafe fn gf_mul_add_bytes_2out_gfni512(
    dsts: [&mut [u8]; 4],
    src_lo: &[u8],
    src_hi: &[u8],
    tbls: [&Gf16NibbleTable; 2],
    words: usize,
) -> usize {
    let simd_words = words & !63usize;
    let m = tbls.map(|t| t.affine.map(|x| _mm512_set1_epi64(x as i64)));
    let d = dsts.map(|x| x.as_mut_ptr());
    let (sl, sh) = (src_lo.as_ptr(), src_hi.as_ptr());
    let mut i = 0;
    while i < simd_words {
        let lo = _mm512_loadu_si512(sl.add(i).cast());
        let hi = _mm512_loadu_si512(sh.add(i).cast());
        for o in 0..2 {
            for h in 0..2 {
                let dp = d[2 * o + h].add(i);
                let acc = _mm512_ternarylogic_epi32::<0x96>(
                    _mm512_loadu_si512(dp.cast()),
                    _mm512_gf2p8affine_epi64_epi8::<0>(lo, m[o][2 * h]),
                    _mm512_gf2p8affine_epi64_epi8::<0>(hi, m[o][2 * h + 1]),
                );
                _mm512_storeu_si512(dp.cast(), acc);
            }
        }
        i += 64;
    }
    simd_words
}

/// 4-output AVX-512 + GFNI kernel: 16 matrix ZMMs + 2 source ZMMs fit in 32 ZMM registers.
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx2")]
pub(super) unsafe fn gf_mul_add_bytes_4out_gfni512(
    dsts: [&mut [u8]; 8],
    src_lo: &[u8],
    src_hi: &[u8],
    tbls: [&Gf16NibbleTable; 4],
    words: usize,
) -> usize {
    let simd_words = words & !63usize;
    let m = tbls.map(|t| t.affine.map(|x| _mm512_set1_epi64(x as i64)));
    let d = dsts.map(|x| x.as_mut_ptr());
    let (sl, sh) = (src_lo.as_ptr(), src_hi.as_ptr());
    let mut i = 0;
    while i < simd_words {
        let lo = _mm512_loadu_si512(sl.add(i).cast());
        let hi = _mm512_loadu_si512(sh.add(i).cast());
        for o in 0..4 {
            for h in 0..2 {
                let dp = d[2 * o + h].add(i);
                let acc = _mm512_ternarylogic_epi32::<0x96>(
                    _mm512_loadu_si512(dp.cast()),
                    _mm512_gf2p8affine_epi64_epi8::<0>(lo, m[o][2 * h]),
                    _mm512_gf2p8affine_epi64_epi8::<0>(hi, m[o][2 * h + 1]),
                );
                _mm512_storeu_si512(dp.cast(), acc);
            }
        }
        i += 64;
    }
    simd_words
}
