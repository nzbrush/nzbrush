use std::sync::OnceLock;

/// GF(2^16) arithmetic tables for PAR 2.0 (primitive polynomial 0x1100B).
struct Gf16Tables {
    log: Vec<u16>,
    antilog: Vec<u16>,
}

fn gf16_tables() -> &'static Gf16Tables {
    static TABLES: OnceLock<Gf16Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut log = vec![0u16; 65536];
        let mut antilog = vec![0u16; 65536];
        let mut b: u32 = 1;
        for i in 0..65535u32 {
            log[b as usize] = i as u16;
            antilog[i as usize] = b as u16;
            b <<= 1;
            if (b & 0x10000) != 0 {
                b ^= 0x1100B;
            }
        }
        antilog[65535] = antilog[0];
        Gf16Tables { log, antilog }
    })
}

#[inline]
pub(super) fn gf_mul(a: u16, b: u16) -> u16 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf16_tables();
    let sum = (t.log[a as usize] as u32) + (t.log[b as usize] as u32);
    let idx = if sum >= 65535 { sum - 65535 } else { sum };
    t.antilog[idx as usize]
}

#[inline]
pub(super) fn gf_div(a: u16, b: u16) -> u16 {
    assert!(b != 0, "GF(2^16) division by zero");
    if a == 0 {
        return 0;
    }
    let t = gf16_tables();
    let diff = (t.log[a as usize] as i32) - (t.log[b as usize] as i32);
    let idx = if diff < 0 { diff + 65535 } else { diff };
    t.antilog[idx as usize]
}

#[inline]
pub(super) fn gf_pow(base: u16, exp: u32) -> u16 {
    if exp == 0 {
        return 1;
    }
    if base == 0 {
        return 0;
    }
    let t = gf16_tables();
    let prod = ((t.log[base as usize] as u64) * (exp as u64)) % 65535;
    t.antilog[prod as usize]
}

/// Generate the PAR 2.0 input slice constant for global slice index `k` (0-based).
/// Per PAR 2.0 spec: `2^n` where `n` runs through integers with `gcd(n, 65535) == 1`.
pub(super) fn input_slice_constants(count: usize) -> Vec<u16> {
    let t = gf16_tables();
    let mut out = Vec::with_capacity(count);
    let mut n: u32 = 1;
    while out.len() < count {
        if !n.is_multiple_of(3)
            && !n.is_multiple_of(5)
            && !n.is_multiple_of(17)
            && !n.is_multiple_of(257)
        {
            out.push(t.antilog[(n % 65535) as usize]);
        }
        n += 1;
    }
    out
}

/// 16-byte aligned 4-nibble GF(2^16) lookup table (128 bytes total -> 8 NEON registers).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub(super) struct Gf16NibbleTable {
    lo: [[u8; 16]; 4],
    hi: [[u8; 16]; 4],
    /// `gf2p8affineqb` matrices of the same product on split `(lo, hi)` byte planes:
    /// `[lo<-lo, lo<-hi, hi<-lo, hi<-hi]` (GFNI kernels).
    #[cfg(target_arch = "x86_64")]
    affine: [u64; 4],
}

impl Gf16NibbleTable {
    fn new(lo: [[u8; 16]; 4], hi: [[u8; 16]; 4]) -> Self {
        // Column j of the 16x16 bit matrix is coeff * 2^j: nibble j / 4, value 1 << (j % 4).
        #[cfg(target_arch = "x86_64")]
        let affine = {
            let col_lo = |j: usize| lo[j / 4][1 << (j % 4)];
            let col_hi = |j: usize| hi[j / 4][1 << (j % 4)];
            let m = |f: &dyn Fn(usize) -> u8, base: usize| {
                crate::simd::gf2p8_affine_from_cols(std::array::from_fn(|j| f(base + j)))
            };
            [m(&col_lo, 0), m(&col_lo, 8), m(&col_hi, 0), m(&col_hi, 8)]
        };
        Self {
            lo,
            hi,
            #[cfg(target_arch = "x86_64")]
            affine,
        }
    }
}

/// Build a 4-nibble GF(2^16) lookup table using only 4 `gf_mul` calls per nibble + XORs.
#[inline]
pub(super) fn build_nibble_table(coeff: u16) -> Gf16NibbleTable {
    let mut lo = [[0u8; 16]; 4];
    let mut hi = [[0u8; 16]; 4];
    if coeff == 0 {
        return Gf16NibbleTable::new(lo, hi);
    }
    for nib in 0..4usize {
        let shift = nib * 4;
        let p1 = gf_mul(coeff, 1u16 << shift);
        let p2 = gf_mul(coeff, 2u16 << shift);
        let p4 = gf_mul(coeff, 4u16 << shift);
        let p8 = gf_mul(coeff, 8u16 << shift);
        let p3 = p1 ^ p2;
        let p5 = p1 ^ p4;
        let p6 = p2 ^ p4;
        let p7 = p3 ^ p4;
        let p9 = p1 ^ p8;
        let p10 = p2 ^ p8;
        let p11 = p3 ^ p8;
        let p12 = p4 ^ p8;
        let p13 = p5 ^ p8;
        let p14 = p6 ^ p8;
        let p15 = p7 ^ p8;
        let vals = [
            0u16, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15,
        ];
        for (i, &v) in vals.iter().enumerate() {
            lo[nib][i] = v as u8;
            hi[nib][i] = (v >> 8) as u8;
        }
    }
    Gf16NibbleTable::new(lo, hi)
}

/// Deinterleave little-endian 16-bit words in `src` into separate `lo` and `hi` byte planes.
#[inline]
pub(super) fn deinterleave_slice(src: &[u8], lo: &mut [u8], hi: &mut [u8]) {
    let words = (src.len() / 2).min(lo.len()).min(hi.len());
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let mut i = if words >= 16 && crate::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch; slice lengths bounded by `words`.
        unsafe { neon_simd::deinterleave(src, lo, hi, words) }
    } else {
        0
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && crate::simd::x86_avx2() {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::deinterleave_avx2(src, lo, hi, words) }
        } else if words >= 16 && crate::simd::x86_ssse3() {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::deinterleave_ssse3(src, lo, hi, words) }
        } else {
            unsafe { x86_simd::deinterleave_sse2(src, lo, hi, words) }
        }
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    let mut i = 0usize;
    while i < words {
        lo[i] = src[i * 2];
        hi[i] = src[i * 2 + 1];
        i += 1;
    }
}

/// Interleave separate `lo` and `hi` byte planes back into little-endian 16-bit words in `dst`.
#[inline]
pub(super) fn interleave_slice(lo: &[u8], hi: &[u8], dst: &mut [u8]) {
    let words = (dst.len() / 2).min(lo.len()).min(hi.len());
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let mut i = if words >= 16 && crate::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch; slice lengths bounded by `words`.
        unsafe { neon_simd::interleave(lo, hi, dst, words) }
    } else {
        0
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && crate::simd::x86_avx2() {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::interleave_avx2(lo, hi, dst, words) }
        } else if words >= 16 {
            // SAFETY: SSE2 is baseline on x86-64. All planes contain at least `words` entries.
            unsafe { x86_simd::interleave_sse2(lo, hi, dst, words) }
        } else {
            0
        }
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    let mut i = 0usize;
    while i < words {
        dst[i * 2] = lo[i];
        dst[i * 2 + 1] = hi[i];
        i += 1;
    }
}

/// Extract 4 nibble planes `(n0, n1, n2, n3)` from interleaved little-endian 16-bit words in `src`.
#[inline]
pub(super) fn split_interleaved_to_nibbles(
    src: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
) {
    let words = (src.len() / 2)
        .min(n0.len())
        .min(n1.len())
        .min(n2.len())
        .min(n3.len());
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let mut i = if words >= 16 && crate::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch; all buffers hold >= `words` bytes.
        unsafe { neon_simd::split_interleaved(src, n0, n1, n2, n3, words) }
    } else {
        0
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && crate::simd::x86_avx2() {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::split_interleaved_avx2(src, n0, n1, n2, n3, words) }
        } else if words >= 16 && crate::simd::x86_ssse3() {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::split_interleaved_ssse3(src, n0, n1, n2, n3, words) }
        } else {
            unsafe { x86_simd::split_interleaved_sse2(src, [n0, n1, n2, n3], words) }
        }
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    let mut i = 0usize;
    while i < words {
        let lo = src[i * 2];
        let hi = src[i * 2 + 1];
        n0[i] = lo & 0x0F;
        n1[i] = lo >> 4;
        n2[i] = hi & 0x0F;
        n3[i] = hi >> 4;
        i += 1;
    }
}

/// Extract 4 nibble planes `(n0, n1, n2, n3)` from already split-planar `(lo, hi)` byte slices.
#[inline]
pub(super) fn split_planar_to_nibbles(
    lo: &[u8],
    hi: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
) {
    let words = lo
        .len()
        .min(hi.len())
        .min(n0.len())
        .min(n1.len())
        .min(n2.len())
        .min(n3.len());
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let mut i = if words >= 16 && crate::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch; all buffers hold >= `words` bytes.
        unsafe { neon_simd::split_planar(lo, hi, n0, n1, n2, n3, words) }
    } else {
        0
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && crate::simd::x86_avx2() {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::split_planar_avx2(lo, hi, n0, n1, n2, n3, words) }
        } else if words >= 16 {
            // SAFETY: SSE2 is baseline on x86-64. All planes contain at least `words` entries.
            unsafe { x86_simd::split_planar_sse2(lo, hi, n0, n1, n2, n3, words) }
        } else {
            0
        }
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    let mut i = 0usize;
    while i < words {
        let l = lo[i];
        let h = hi[i];
        n0[i] = l & 0x0F;
        n1[i] = l >> 4;
        n2[i] = h & 0x0F;
        n3[i] = h >> 4;
        i += 1;
    }
}

/// Accumulate `dst += src * coeff` on split-planar `(dst_lo, dst_hi)` from pre-extracted nibble
/// planes `(n0, n1, n2, n3)` and prebuilt `Gf16NibbleTable`.
#[inline]
pub(super) fn gf_mul_add_planar_1out(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl: &Gf16NibbleTable,
) {
    let words = dst_lo
        .len()
        .min(dst_hi.len())
        .min(n0.len())
        .min(n1.len())
        .min(n2.len())
        .min(n3.len());
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let mut i = if words >= 16 && crate::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch; slice lengths bounded by `words`.
        unsafe { neon_simd::gf_mul_add_planar_1out(dst_lo, dst_hi, n0, n1, n2, n3, tbl, words) }
    } else {
        0
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        let caps = crate::simd::caps();
        if words >= 64 && caps.avx512() {
            // SAFETY: AVX-512 F/BW/VL (+GFNI) verified via the shared SIMD dispatch; slice
            // lengths bounded by `words`.
            unsafe {
                if caps.gfni() {
                    x86_simd::gf_mul_add_planar_1out_gfni512(
                        dst_lo, dst_hi, n0, n1, n2, n3, tbl, words,
                    )
                } else {
                    x86_simd::gf_mul_add_planar_1out_avx512(
                        dst_lo, dst_hi, n0, n1, n2, n3, tbl, words,
                    )
                }
            }
        } else if words >= 32 && caps.gfni() {
            // SAFETY: AVX2 + GFNI verified via the shared SIMD dispatch; lengths bounded by `words`.
            unsafe {
                x86_simd::gf_mul_add_planar_1out_gfni256(dst_lo, dst_hi, n0, n1, n2, n3, tbl, words)
            }
        } else if words >= 32 && caps.avx2() {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe {
                x86_simd::gf_mul_add_planar_1out_avx2(dst_lo, dst_hi, n0, n1, n2, n3, tbl, words)
            }
        } else if words >= 16 && caps.ssse3() {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe {
                x86_simd::gf_mul_add_planar_1out_ssse3(dst_lo, dst_hi, n0, n1, n2, n3, tbl, words)
            }
        } else {
            x86_simd::gf_add_sse2(dst_lo, dst_hi, [n0, n1, n2, n3], tbl, words)
        }
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    let mut i = 0usize;
    while i < words {
        let a = n0[i] as usize;
        let b = n1[i] as usize;
        let c = n2[i] as usize;
        let d = n3[i] as usize;
        dst_lo[i] ^= tbl.lo[0][a] ^ tbl.lo[1][b] ^ tbl.lo[2][c] ^ tbl.lo[3][d];
        dst_hi[i] ^= tbl.hi[0][a] ^ tbl.hi[1][b] ^ tbl.hi[2][c] ^ tbl.hi[3][d];
        i += 1;
    }
}

/// Fused 2-output split-planar GF(2^16) multiply-add: shares a single load of `(n0, n1, n2, n3)`
/// across two independent output rows (`dst0`, `dst1`) on 32-register NEON, and dispatches to
/// zero-spill AVX2/SSSE3 1-output kernels on 16-register x86_64.
#[allow(clippy::too_many_arguments)]
#[inline]
pub(super) fn gf_mul_add_planar_2out(
    dst0_lo: &mut [u8],
    dst0_hi: &mut [u8],
    dst1_lo: &mut [u8],
    dst1_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl0: &Gf16NibbleTable,
    tbl1: &Gf16NibbleTable,
) {
    let words = dst0_lo
        .len()
        .min(dst0_hi.len())
        .min(dst1_lo.len())
        .min(dst1_hi.len())
        .min(n0.len())
        .min(n1.len())
        .min(n2.len())
        .min(n3.len());
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    let mut i = if words >= 16 && crate::simd::neon() {
        // SAFETY: NEON support verified via the shared SIMD dispatch; slice lengths bounded by `words`.
        unsafe {
            neon_simd::gf_mul_add_planar_2out(
                dst0_lo, dst0_hi, dst1_lo, dst1_hi, n0, n1, n2, n3, tbl0, tbl1, words,
            )
        }
    } else {
        0
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        // AVX-512 (32 zmm) and GFNI (8 matrices) keep both outputs in registers and fuse them.
        // The 16-register AVX2/SSSE3 paths instead run two zero-spill 1-output passes over
        // L1-resident nibble planes rather than spilling half of the 16 lookup tables.
        let caps = crate::simd::caps();
        if words >= 64 && caps.avx512() {
            // SAFETY: AVX-512 F/BW/VL (+GFNI) verified via the shared SIMD dispatch; 32 zmm
            // registers hold both tables, so the two outputs share one pass over the planes.
            unsafe {
                if caps.gfni() {
                    x86_simd::gf_mul_add_planar_2out_gfni512(
                        [dst0_lo, dst0_hi, dst1_lo, dst1_hi],
                        [n0, n1, n2, n3],
                        [tbl0, tbl1],
                        words,
                    )
                } else {
                    x86_simd::gf_mul_add_planar_2out_avx512(
                        [dst0_lo, dst0_hi, dst1_lo, dst1_hi],
                        [n0, n1, n2, n3],
                        [tbl0, tbl1],
                        words,
                    )
                }
            }
        } else if words >= 32 && caps.gfni() {
            // SAFETY: AVX2 + GFNI verified via the shared SIMD dispatch; the 8 matrices fit in
            // registers, so both outputs share one pass.
            unsafe {
                x86_simd::gf_mul_add_planar_2out_gfni256(
                    [dst0_lo, dst0_hi, dst1_lo, dst1_hi],
                    [n0, n1, n2, n3],
                    [tbl0, tbl1],
                    words,
                )
            }
        } else if words >= 32 && caps.avx2() {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe {
                let n = x86_simd::gf_mul_add_planar_1out_avx2(
                    dst0_lo, dst0_hi, n0, n1, n2, n3, tbl0, words,
                );
                x86_simd::gf_mul_add_planar_1out_avx2(
                    dst1_lo, dst1_hi, n0, n1, n2, n3, tbl1, words,
                );
                n
            }
        } else if words >= 16 && caps.ssse3() {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe {
                let n = x86_simd::gf_mul_add_planar_1out_ssse3(
                    dst0_lo, dst0_hi, n0, n1, n2, n3, tbl0, words,
                );
                x86_simd::gf_mul_add_planar_1out_ssse3(
                    dst1_lo, dst1_hi, n0, n1, n2, n3, tbl1, words,
                );
                n
            }
        } else {
            let planes = [n0, n1, n2, n3];
            x86_simd::gf_add_sse2(dst0_lo, dst0_hi, planes, tbl0, words);
            x86_simd::gf_add_sse2(dst1_lo, dst1_hi, planes, tbl1, words)
        }
    };
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    let mut i = 0usize;
    while i < words {
        let a = n0[i] as usize;
        let b = n1[i] as usize;
        let c = n2[i] as usize;
        let d = n3[i] as usize;
        dst0_lo[i] ^= tbl0.lo[0][a] ^ tbl0.lo[1][b] ^ tbl0.lo[2][c] ^ tbl0.lo[3][d];
        dst0_hi[i] ^= tbl0.hi[0][a] ^ tbl0.hi[1][b] ^ tbl0.hi[2][c] ^ tbl0.hi[3][d];
        dst1_lo[i] ^= tbl1.lo[0][a] ^ tbl1.lo[1][b] ^ tbl1.lo[2][c] ^ tbl1.lo[3][d];
        dst1_hi[i] ^= tbl1.hi[0][a] ^ tbl1.hi[1][b] ^ tbl1.hi[2][c] ^ tbl1.hi[3][d];
        i += 1;
    }
}

/// Direct byte-plane GF(2^16) multiply-accumulate (`dst ^= coeff * src`) without intermediate
/// nibble planes. On x86_64 with GFNI this feeds `(src_lo, src_hi)` straight into `gf2p8affineqb`.
#[inline]
pub(super) fn gf_mul_add_bytes_1out(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    src_lo: &[u8],
    src_hi: &[u8],
    tbl: &Gf16NibbleTable,
) {
    let words = dst_lo
        .len()
        .min(dst_hi.len())
        .min(src_lo.len())
        .min(src_hi.len());
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        let caps = crate::simd::caps();
        let mut done = 0usize;
        if words >= 64 && caps.avx512() && caps.gfni() {
            // SAFETY: AVX-512 + GFNI verified via the shared SIMD dispatch; all slices have >= `words` bytes.
            done = unsafe {
                x86_simd::gf_mul_add_bytes_1out_gfni512(dst_lo, dst_hi, src_lo, src_hi, tbl, words)
            };
        }
        if words - done >= 32 && caps.gfni() {
            // SAFETY: AVX2 + GFNI verified via the shared SIMD dispatch; remaining slices have >= `words - done` bytes.
            done += unsafe {
                x86_simd::gf_mul_add_bytes_1out_gfni256(
                    &mut dst_lo[done..],
                    &mut dst_hi[done..],
                    &src_lo[done..],
                    &src_hi[done..],
                    tbl,
                    words - done,
                )
            };
        }
        done
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0usize;
    while i < words {
        let lo = src_lo[i];
        let hi = src_hi[i];
        let (a, b, c, d) = (
            (lo & 0x0F) as usize,
            (lo >> 4) as usize,
            (hi & 0x0F) as usize,
            (hi >> 4) as usize,
        );
        dst_lo[i] ^= tbl.lo[0][a] ^ tbl.lo[1][b] ^ tbl.lo[2][c] ^ tbl.lo[3][d];
        dst_hi[i] ^= tbl.hi[0][a] ^ tbl.hi[1][b] ^ tbl.hi[2][c] ^ tbl.hi[3][d];
        i += 1;
    }
}

/// Direct byte-plane 2-output GF(2^16) multiply-accumulate (`dsts = [d0_lo, d0_hi, d1_lo, d1_hi]`).
#[inline]
pub(super) fn gf_mul_add_bytes_2out(
    dsts: [&mut [u8]; 4],
    src_lo: &[u8],
    src_hi: &[u8],
    tbls: [&Gf16NibbleTable; 2],
) {
    let [d0_lo, d0_hi, d1_lo, d1_hi] = dsts;
    let words = d0_lo
        .len()
        .min(d0_hi.len())
        .min(d1_lo.len())
        .min(d1_hi.len())
        .min(src_lo.len())
        .min(src_hi.len());
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        let caps = crate::simd::caps();
        let mut done = 0usize;
        if words >= 64 && caps.avx512() && caps.gfni() {
            // SAFETY: AVX-512 + GFNI verified via the shared SIMD dispatch; all slices have >= `words` bytes.
            done = unsafe {
                x86_simd::gf_mul_add_bytes_2out_gfni512(
                    [d0_lo, d0_hi, d1_lo, d1_hi],
                    src_lo,
                    src_hi,
                    tbls,
                    words,
                )
            };
        }
        if words - done >= 32 && caps.gfni() {
            // SAFETY: AVX2 + GFNI verified via the shared SIMD dispatch; remaining slices have >= `words - done` bytes.
            done += unsafe {
                x86_simd::gf_mul_add_bytes_2out_gfni256(
                    [
                        &mut d0_lo[done..],
                        &mut d0_hi[done..],
                        &mut d1_lo[done..],
                        &mut d1_hi[done..],
                    ],
                    &src_lo[done..],
                    &src_hi[done..],
                    tbls,
                    words - done,
                )
            };
        }
        done
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0usize;
    while i < words {
        let lo = src_lo[i];
        let hi = src_hi[i];
        let (a, b, c, d) = (
            (lo & 0x0F) as usize,
            (lo >> 4) as usize,
            (hi & 0x0F) as usize,
            (hi >> 4) as usize,
        );
        d0_lo[i] ^= tbls[0].lo[0][a] ^ tbls[0].lo[1][b] ^ tbls[0].lo[2][c] ^ tbls[0].lo[3][d];
        d0_hi[i] ^= tbls[0].hi[0][a] ^ tbls[0].hi[1][b] ^ tbls[0].hi[2][c] ^ tbls[0].hi[3][d];
        d1_lo[i] ^= tbls[1].lo[0][a] ^ tbls[1].lo[1][b] ^ tbls[1].lo[2][c] ^ tbls[1].lo[3][d];
        d1_hi[i] ^= tbls[1].hi[0][a] ^ tbls[1].hi[1][b] ^ tbls[1].hi[2][c] ^ tbls[1].hi[3][d];
        i += 1;
    }
}

/// Direct byte-plane 4-output GF(2^16) multiply-accumulate (`dsts = [d0_lo..d3_hi]`).
/// On AVX-512 + GFNI all 16 affine matrices and both source byte planes stay in ZMM registers
/// without spilling, halving source loads relative to 2-output accumulation.
#[inline]
pub(super) fn gf_mul_add_bytes_4out(
    dsts: [&mut [u8]; 8],
    src_lo: &[u8],
    src_hi: &[u8],
    tbls: [&Gf16NibbleTable; 4],
) {
    let [d0_lo, d0_hi, d1_lo, d1_hi, d2_lo, d2_hi, d3_lo, d3_hi] = dsts;
    let words = d0_lo
        .len()
        .min(d0_hi.len())
        .min(d1_lo.len())
        .min(d1_hi.len())
        .min(d2_lo.len())
        .min(d2_hi.len())
        .min(d3_lo.len())
        .min(d3_hi.len())
        .min(src_lo.len())
        .min(src_hi.len());
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        let caps = crate::simd::caps();
        let mut done = 0usize;
        if words >= 64 && caps.avx512() && caps.gfni() {
            // SAFETY: AVX-512 + GFNI verified via the shared SIMD dispatch; all slices have >= `words` bytes.
            done = unsafe {
                x86_simd::gf_mul_add_bytes_4out_gfni512(
                    [d0_lo, d0_hi, d1_lo, d1_hi, d2_lo, d2_hi, d3_lo, d3_hi],
                    src_lo,
                    src_hi,
                    tbls,
                    words,
                )
            };
        }
        if words - done >= 32 && caps.gfni() {
            // SAFETY: AVX2 + GFNI verified via the shared SIMD dispatch; remaining slices have >= `words - done` bytes.
            done += unsafe {
                let n = x86_simd::gf_mul_add_bytes_2out_gfni256(
                    [
                        &mut d0_lo[done..],
                        &mut d0_hi[done..],
                        &mut d1_lo[done..],
                        &mut d1_hi[done..],
                    ],
                    &src_lo[done..],
                    &src_hi[done..],
                    [tbls[0], tbls[1]],
                    words - done,
                );
                x86_simd::gf_mul_add_bytes_2out_gfni256(
                    [
                        &mut d2_lo[done..],
                        &mut d2_hi[done..],
                        &mut d3_lo[done..],
                        &mut d3_hi[done..],
                    ],
                    &src_lo[done..],
                    &src_hi[done..],
                    [tbls[2], tbls[3]],
                    words - done,
                );
                n
            };
        }
        done
    };
    #[cfg(not(target_arch = "x86_64"))]
    let mut i = 0usize;
    while i < words {
        let lo = src_lo[i];
        let hi = src_hi[i];
        let (a, b, c, d) = (
            (lo & 0x0F) as usize,
            (lo >> 4) as usize,
            (hi & 0x0F) as usize,
            (hi >> 4) as usize,
        );
        d0_lo[i] ^= tbls[0].lo[0][a] ^ tbls[0].lo[1][b] ^ tbls[0].lo[2][c] ^ tbls[0].lo[3][d];
        d0_hi[i] ^= tbls[0].hi[0][a] ^ tbls[0].hi[1][b] ^ tbls[0].hi[2][c] ^ tbls[0].hi[3][d];
        d1_lo[i] ^= tbls[1].lo[0][a] ^ tbls[1].lo[1][b] ^ tbls[1].lo[2][c] ^ tbls[1].lo[3][d];
        d1_hi[i] ^= tbls[1].hi[0][a] ^ tbls[1].hi[1][b] ^ tbls[1].hi[2][c] ^ tbls[1].hi[3][d];
        d2_lo[i] ^= tbls[2].lo[0][a] ^ tbls[2].lo[1][b] ^ tbls[2].lo[2][c] ^ tbls[2].lo[3][d];
        d2_hi[i] ^= tbls[2].hi[0][a] ^ tbls[2].hi[1][b] ^ tbls[2].hi[2][c] ^ tbls[2].hi[3][d];
        d3_lo[i] ^= tbls[3].lo[0][a] ^ tbls[3].lo[1][b] ^ tbls[3].lo[2][c] ^ tbls[3].lo[3][d];
        d3_hi[i] ^= tbls[3].hi[0][a] ^ tbls[3].hi[1][b] ^ tbls[3].hi[2][c] ^ tbls[3].hi[3][d];
        i += 1;
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod neon_simd;

#[cfg(target_arch = "x86_64")]
mod x86_simd;

/// Multiply-accumulate slice `src` by GF(2^16) factor `coeff` into `dst` (little-endian u16 words).
/// Also used by RAR5 `RecVol5`, which shares the 0x1100B field and word order.
#[inline]
pub(crate) fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u16) {
    if coeff == 0 {
        return;
    }
    let len = dst.len().min(src.len()) & !1usize;
    if len == 0 {
        return;
    }
    if coeff == 1 {
        gf_xor_slice(&mut dst[..len], &src[..len]);
        return;
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::simd::neon() {
        // SAFETY: NEON availability checked via the shared SIMD dispatch.
        unsafe { gf_mul_add_slice_neon(&mut dst[..len], &src[..len], coeff) }
    } else {
        gf_mul_add_slice_table(&mut dst[..len], &src[..len], coeff);
    }
    #[cfg(target_arch = "x86_64")]
    {
        // Use the repair kernels for recovery volume creation as well. The small
        // scratch planes stay on the stack and the table is built once per slice.
        const WORDS: usize = 256;
        let tbl = build_nibble_table(coeff);
        let [mut lo, mut hi] = [[0u8; WORDS]; 2];
        if crate::simd::caps().gfni() {
            let [mut s_lo, mut s_hi] = [[0u8; WORDS]; 2];
            for (d, s) in dst[..len]
                .chunks_mut(2 * WORDS)
                .zip(src[..len].chunks(2 * WORDS))
            {
                let n = d.len() / 2;
                let (lo, hi) = (&mut lo[..n], &mut hi[..n]);
                let (s_lo, s_hi) = (&mut s_lo[..n], &mut s_hi[..n]);
                deinterleave_slice(s, s_lo, s_hi);
                deinterleave_slice(d, lo, hi);
                gf_mul_add_bytes_1out(lo, hi, s_lo, s_hi, &tbl);
                interleave_slice(lo, hi, d);
            }
        } else {
            let [mut n0, mut n1, mut n2, mut n3] = [[0u8; WORDS]; 4];
            for (d, s) in dst[..len]
                .chunks_mut(2 * WORDS)
                .zip(src[..len].chunks(2 * WORDS))
            {
                let n = d.len() / 2;
                let (lo, hi) = (&mut lo[..n], &mut hi[..n]);
                split_interleaved_to_nibbles(s, &mut n0, &mut n1, &mut n2, &mut n3);
                deinterleave_slice(d, lo, hi);
                gf_mul_add_planar_1out(lo, hi, &n0, &n1, &n2, &n3, &tbl);
                interleave_slice(lo, hi, d);
            }
        }
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    gf_mul_add_slice_table(&mut dst[..len], &src[..len], coeff);
}

#[inline]
pub(super) fn gf_xor_slice(dst: &mut [u8], src: &[u8]) {
    let mut i = 0usize;
    let len = dst.len().min(src.len());
    while i + 8 <= len {
        let d = u64::from_ne_bytes(dst[i..i + 8].try_into().unwrap());
        let s = u64::from_ne_bytes(src[i..i + 8].try_into().unwrap());
        dst[i..i + 8].copy_from_slice(&(d ^ s).to_ne_bytes());
        i += 8;
    }
    while i < len {
        dst[i] ^= src[i];
        i += 1;
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn gf_mul_add_slice_neon(dst: &mut [u8], src: &[u8], coeff: u16) {
    use std::arch::aarch64::*;

    // 4 pairs of 16-byte nibble lookup tables (128 bytes total -> resident in 8 NEON registers)
    let mut lo_tbls = [[0u8; 16]; 4];
    let mut hi_tbls = [[0u8; 16]; 4];
    for nib in 0..4usize {
        let shift = nib * 4;
        for val in 1..16usize {
            let prod = gf_mul(coeff, (val as u16) << shift);
            lo_tbls[nib][val] = prod as u8;
            hi_tbls[nib][val] = (prod >> 8) as u8;
        }
    }

    let total_bytes = dst.len().min(src.len()) & !1usize;
    let simd_bytes = total_bytes & !31usize;

    if simd_bytes > 0 {
        // SAFETY: `simd_bytes <= dst.len()` and `simd_bytes <= src.len()`, stepped by 32 bytes.
        unsafe {
            let t0_lo = vld1q_u8(lo_tbls[0].as_ptr());
            let t1_lo = vld1q_u8(lo_tbls[1].as_ptr());
            let t2_lo = vld1q_u8(lo_tbls[2].as_ptr());
            let t3_lo = vld1q_u8(lo_tbls[3].as_ptr());

            let t0_hi = vld1q_u8(hi_tbls[0].as_ptr());
            let t1_hi = vld1q_u8(hi_tbls[1].as_ptr());
            let t2_hi = vld1q_u8(hi_tbls[2].as_ptr());
            let t3_hi = vld1q_u8(hi_tbls[3].as_ptr());

            let mask_0f = vdupq_n_u8(0x0F);
            let mut src_ptr = src.as_ptr();
            let mut dst_ptr = dst.as_mut_ptr();
            let end_ptr = src_ptr.add(simd_bytes);

            while src_ptr < end_ptr {
                let s = vld2q_u8(src_ptr);
                let d = vld2q_u8(dst_ptr);

                let n0 = vandq_u8(s.0, mask_0f);
                let n1 = vshrq_n_u8(s.0, 4);
                let n2 = vandq_u8(s.1, mask_0f);
                let n3 = vshrq_n_u8(s.1, 4);

                let p_lo = veorq_u8(
                    veorq_u8(vqtbl1q_u8(t0_lo, n0), vqtbl1q_u8(t1_lo, n1)),
                    veorq_u8(vqtbl1q_u8(t2_lo, n2), vqtbl1q_u8(t3_lo, n3)),
                );
                let p_hi = veorq_u8(
                    veorq_u8(vqtbl1q_u8(t0_hi, n0), vqtbl1q_u8(t1_hi, n1)),
                    veorq_u8(vqtbl1q_u8(t2_hi, n2), vqtbl1q_u8(t3_hi, n3)),
                );

                let out = uint8x16x2_t(veorq_u8(d.0, p_lo), veorq_u8(d.1, p_hi));
                vst2q_u8(dst_ptr, out);

                src_ptr = src_ptr.add(32);
                dst_ptr = dst_ptr.add(32);
            }
        }
    }

    if simd_bytes < total_bytes {
        gf_mul_add_slice_table(
            &mut dst[simd_bytes..total_bytes],
            &src[simd_bytes..total_bytes],
            coeff,
        );
    }
}

/// 2-table split-byte GF(2^16) multiply-add (1 KiB L1-resident table, zero inner branches).
#[cfg(any(test, not(target_arch = "x86_64")))]
pub(super) fn gf_mul_add_slice_table(dst: &mut [u8], src: &[u8], coeff: u16) {
    let t = gf16_tables();
    let log_c = t.log[coeff as usize] as u32;
    let mut lo = [0u16; 256];
    let mut hi = [0u16; 256];
    for b in 1..256usize {
        let s_lo = (t.log[b] as u32) + log_c;
        lo[b] = t.antilog[(if s_lo >= 65535 { s_lo - 65535 } else { s_lo }) as usize];
        let s_hi = (t.log[b << 8] as u32) + log_c;
        hi[b] = t.antilog[(if s_hi >= 65535 { s_hi - 65535 } else { s_hi }) as usize];
    }

    let len = dst.len().min(src.len()) & !1usize;
    let dst = &mut dst[..len];
    let src = &src[..len];

    let mut i = 0usize;
    while i + 8 <= len {
        let p0 = lo[src[i] as usize] ^ hi[src[i + 1] as usize];
        let p1 = lo[src[i + 2] as usize] ^ hi[src[i + 3] as usize];
        let p2 = lo[src[i + 4] as usize] ^ hi[src[i + 5] as usize];
        let p3 = lo[src[i + 6] as usize] ^ hi[src[i + 7] as usize];

        let d0 = u16::from_le_bytes([dst[i], dst[i + 1]]) ^ p0;
        let d1 = u16::from_le_bytes([dst[i + 2], dst[i + 3]]) ^ p1;
        let d2 = u16::from_le_bytes([dst[i + 4], dst[i + 5]]) ^ p2;
        let d3 = u16::from_le_bytes([dst[i + 6], dst[i + 7]]) ^ p3;

        dst[i..i + 2].copy_from_slice(&d0.to_le_bytes());
        dst[i + 2..i + 4].copy_from_slice(&d1.to_le_bytes());
        dst[i + 4..i + 6].copy_from_slice(&d2.to_le_bytes());
        dst[i + 6..i + 8].copy_from_slice(&d3.to_le_bytes());
        i += 8;
    }
    while i + 2 <= len {
        let p = lo[src[i] as usize] ^ hi[src[i + 1] as usize];
        let d = u16::from_le_bytes([dst[i], dst[i + 1]]) ^ p;
        dst[i..i + 2].copy_from_slice(&d.to_le_bytes());
        i += 2;
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "../tests_gf16_x86.rs"]
mod tests_x86;
