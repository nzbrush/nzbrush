mod md5_lanes;
use crate::error::{NzbError, Result};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

const PAR2_MAGIC: &[u8; 8] = b"PAR2\0PKT";
const TYPE_MAIN: &[u8; 16] = b"PAR 2.0\0Main\0\0\0\0";
const TYPE_FILEDESC: &[u8; 16] = b"PAR 2.0\0FileDesc";
const TYPE_IFSC: &[u8; 16] = b"PAR 2.0\0IFSC\0\0\0\0";
const TYPE_RECV_SLIC: &[u8; 16] = b"PAR 2.0\0RecvSlic";
const TYPE_CREATOR: &[u8; 16] = b"PAR 2.0\0Creator\0";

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
fn gf_mul(a: u16, b: u16) -> u16 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf16_tables();
    let sum = (t.log[a as usize] as u32) + (t.log[b as usize] as u32);
    let idx = if sum >= 65535 { sum - 65535 } else { sum };
    t.antilog[idx as usize]
}

#[inline]
fn gf_div(a: u16, b: u16) -> u16 {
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
fn gf_pow(base: u16, exp: u32) -> u16 {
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
fn input_slice_constants(count: usize) -> Vec<u16> {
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
struct Gf16NibbleTable {
    lo: [[u8; 16]; 4],
    hi: [[u8; 16]; 4],
}

/// Build a 4-nibble GF(2^16) lookup table using only 4 `gf_mul` calls per nibble + XORs.
#[inline]
fn build_nibble_table(coeff: u16) -> Gf16NibbleTable {
    let mut lo = [[0u8; 16]; 4];
    let mut hi = [[0u8; 16]; 4];
    if coeff == 0 {
        return Gf16NibbleTable { lo, hi };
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
    Gf16NibbleTable { lo, hi }
}

/// Deinterleave little-endian 16-bit words in `src` into separate `lo` and `hi` byte planes.
#[inline]
fn deinterleave_slice(src: &[u8], lo: &mut [u8], hi: &mut [u8]) {
    let words = (src.len() / 2).min(lo.len()).min(hi.len());
    #[cfg(target_arch = "aarch64")]
    let mut i = {
        use std::arch::aarch64::*;
        let simd_words = words & !15usize;
        if simd_words > 0 {
            // SAFETY: NEON is mandatory on aarch64 and `simd_words * 2 <= src.len()`, `simd_words <= lo/hi.len()`.
            unsafe {
                let mut sp = src.as_ptr();
                let mut lp = lo.as_mut_ptr();
                let mut hp = hi.as_mut_ptr();
                let end = lp.add(simd_words);
                while lp < end {
                    let s = vld2q_u8(sp);
                    vst1q_u8(lp, s.0);
                    vst1q_u8(hp, s.1);
                    sp = sp.add(32);
                    lp = lp.add(16);
                    hp = hp.add(16);
                }
            }
        }
        simd_words
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::deinterleave_avx2(src, lo, hi, words) }
        } else if words >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::deinterleave_ssse3(src, lo, hi, words) }
        } else {
            unsafe { x86_simd::deinterleave_sse2(src, lo, hi, words) }
        }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let mut i = 0usize;
    while i < words {
        lo[i] = src[i * 2];
        hi[i] = src[i * 2 + 1];
        i += 1;
    }
}

/// Interleave separate `lo` and `hi` byte planes back into little-endian 16-bit words in `dst`.
#[inline]
fn interleave_slice(lo: &[u8], hi: &[u8], dst: &mut [u8]) {
    let words = (dst.len() / 2).min(lo.len()).min(hi.len());
    #[cfg(target_arch = "aarch64")]
    let mut i = {
        use std::arch::aarch64::*;
        let simd_words = words & !15usize;
        if simd_words > 0 {
            // SAFETY: NEON is mandatory on aarch64 and `simd_words * 2 <= dst.len()`, `simd_words <= lo/hi.len()`.
            unsafe {
                let mut lp = lo.as_ptr();
                let mut hp = hi.as_ptr();
                let mut dp = dst.as_mut_ptr();
                let end = lp.add(simd_words);
                while lp < end {
                    let pair = uint8x16x2_t(vld1q_u8(lp), vld1q_u8(hp));
                    vst2q_u8(dp, pair);
                    lp = lp.add(16);
                    hp = hp.add(16);
                    dp = dp.add(32);
                }
            }
        }
        simd_words
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::interleave_avx2(lo, hi, dst, words) }
        } else if words >= 16 {
            // SAFETY: SSE2 is baseline on x86-64. All planes contain at least `words` entries.
            unsafe { x86_simd::interleave_sse2(lo, hi, dst, words) }
        } else {
            0
        }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let mut i = 0usize;
    while i < words {
        dst[i * 2] = lo[i];
        dst[i * 2 + 1] = hi[i];
        i += 1;
    }
}

/// Extract 4 nibble planes `(n0, n1, n2, n3)` from interleaved little-endian 16-bit words in `src`.
#[inline]
fn split_interleaved_to_nibbles(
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
    #[cfg(target_arch = "aarch64")]
    let mut i = {
        use std::arch::aarch64::*;
        let simd_words = words & !15usize;
        if simd_words > 0 {
            // SAFETY: NEON is mandatory on aarch64 and all buffers hold at least `simd_words` bytes.
            unsafe {
                let mask_0f = vdupq_n_u8(0x0F);
                let mut sp = src.as_ptr();
                let mut p0 = n0.as_mut_ptr();
                let mut p1 = n1.as_mut_ptr();
                let mut p2 = n2.as_mut_ptr();
                let mut p3 = n3.as_mut_ptr();
                let end = p0.add(simd_words);
                while p0 < end {
                    let s = vld2q_u8(sp);
                    vst1q_u8(p0, vandq_u8(s.0, mask_0f));
                    vst1q_u8(p1, vshrq_n_u8(s.0, 4));
                    vst1q_u8(p2, vandq_u8(s.1, mask_0f));
                    vst1q_u8(p3, vshrq_n_u8(s.1, 4));
                    sp = sp.add(32);
                    p0 = p0.add(16);
                    p1 = p1.add(16);
                    p2 = p2.add(16);
                    p3 = p3.add(16);
                }
            }
        }
        simd_words
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::split_interleaved_avx2(src, n0, n1, n2, n3, words) }
        } else if words >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::split_interleaved_ssse3(src, n0, n1, n2, n3, words) }
        } else {
            unsafe { x86_simd::split_interleaved_sse2(src, [n0, n1, n2, n3], words) }
        }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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
fn split_planar_to_nibbles(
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
    #[cfg(target_arch = "aarch64")]
    let mut i = {
        use std::arch::aarch64::*;
        let simd_words = words & !15usize;
        if simd_words > 0 {
            // SAFETY: NEON is mandatory on aarch64 and all buffers hold at least `simd_words` bytes.
            unsafe {
                let mask_0f = vdupq_n_u8(0x0F);
                let mut lp = lo.as_ptr();
                let mut hp = hi.as_ptr();
                let mut p0 = n0.as_mut_ptr();
                let mut p1 = n1.as_mut_ptr();
                let mut p2 = n2.as_mut_ptr();
                let mut p3 = n3.as_mut_ptr();
                let end = p0.add(simd_words);
                while p0 < end {
                    let vl = vld1q_u8(lp);
                    let vh = vld1q_u8(hp);
                    vst1q_u8(p0, vandq_u8(vl, mask_0f));
                    vst1q_u8(p1, vshrq_n_u8(vl, 4));
                    vst1q_u8(p2, vandq_u8(vh, mask_0f));
                    vst1q_u8(p3, vshrq_n_u8(vh, 4));
                    lp = lp.add(16);
                    hp = hp.add(16);
                    p0 = p0.add(16);
                    p1 = p1.add(16);
                    p2 = p2.add(16);
                    p3 = p3.add(16);
                }
            }
        }
        simd_words
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::split_planar_avx2(lo, hi, n0, n1, n2, n3, words) }
        } else if words >= 16 {
            // SAFETY: SSE2 is baseline on x86-64. All planes contain at least `words` entries.
            unsafe { x86_simd::split_planar_sse2(lo, hi, n0, n1, n2, n3, words) }
        } else {
            0
        }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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
fn gf_mul_add_planar_1out(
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
    #[cfg(target_arch = "aarch64")]
    let mut i = {
        use std::arch::aarch64::*;
        let simd_words = words & !15usize;
        if simd_words > 0 {
            // SAFETY: NEON is mandatory on aarch64 and pointers advance by 16 up to `simd_words`.
            unsafe {
                let t0_lo = vld1q_u8(tbl.lo[0].as_ptr());
                let t1_lo = vld1q_u8(tbl.lo[1].as_ptr());
                let t2_lo = vld1q_u8(tbl.lo[2].as_ptr());
                let t3_lo = vld1q_u8(tbl.lo[3].as_ptr());
                let t0_hi = vld1q_u8(tbl.hi[0].as_ptr());
                let t1_hi = vld1q_u8(tbl.hi[1].as_ptr());
                let t2_hi = vld1q_u8(tbl.hi[2].as_ptr());
                let t3_hi = vld1q_u8(tbl.hi[3].as_ptr());

                let mut p0 = n0.as_ptr();
                let mut p1 = n1.as_ptr();
                let mut p2 = n2.as_ptr();
                let mut p3 = n3.as_ptr();
                let mut dl = dst_lo.as_mut_ptr();
                let mut dh = dst_hi.as_mut_ptr();
                let end = p0.add(simd_words);
                while p0 < end {
                    let v0 = vld1q_u8(p0);
                    let v1 = vld1q_u8(p1);
                    let v2 = vld1q_u8(p2);
                    let v3 = vld1q_u8(p3);
                    let cur_lo = vld1q_u8(dl);
                    let cur_hi = vld1q_u8(dh);
                    let acc_lo = veorq_u8(
                        veorq_u8(vqtbl1q_u8(t0_lo, v0), vqtbl1q_u8(t1_lo, v1)),
                        veorq_u8(vqtbl1q_u8(t2_lo, v2), vqtbl1q_u8(t3_lo, v3)),
                    );
                    let acc_hi = veorq_u8(
                        veorq_u8(vqtbl1q_u8(t0_hi, v0), vqtbl1q_u8(t1_hi, v1)),
                        veorq_u8(vqtbl1q_u8(t2_hi, v2), vqtbl1q_u8(t3_hi, v3)),
                    );
                    vst1q_u8(dl, veorq_u8(cur_lo, acc_lo));
                    vst1q_u8(dh, veorq_u8(cur_hi, acc_hi));
                    p0 = p0.add(16);
                    p1 = p1.add(16);
                    p2 = p2.add(16);
                    p3 = p3.add(16);
                    dl = dl.add(16);
                    dh = dh.add(16);
                }
            }
        }
        simd_words
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::gf_mul_add_planar_1out_avx2(dst_lo, dst_hi, n0, n1, n2, n3, tbl, words) }
        } else if words >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 support verified via runtime feature detection; slice lengths bounded by `words`.
            unsafe { x86_simd::gf_mul_add_planar_1out_ssse3(dst_lo, dst_hi, n0, n1, n2, n3, tbl, words) }
        } else {
            x86_simd::gf_add_sse2(dst_lo, dst_hi, [n0, n1, n2, n3], tbl, words)
        }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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
fn gf_mul_add_planar_2out(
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
    #[cfg(target_arch = "aarch64")]
    let mut i = {
        use std::arch::aarch64::*;
        let simd_words = words & !15usize;
        if simd_words > 0 {
            // SAFETY: NEON is mandatory on aarch64 and all slices have at least `simd_words` bytes.
            unsafe {
                let a0_lo = vld1q_u8(tbl0.lo[0].as_ptr());
                let a1_lo = vld1q_u8(tbl0.lo[1].as_ptr());
                let a2_lo = vld1q_u8(tbl0.lo[2].as_ptr());
                let a3_lo = vld1q_u8(tbl0.lo[3].as_ptr());
                let a0_hi = vld1q_u8(tbl0.hi[0].as_ptr());
                let a1_hi = vld1q_u8(tbl0.hi[1].as_ptr());
                let a2_hi = vld1q_u8(tbl0.hi[2].as_ptr());
                let a3_hi = vld1q_u8(tbl0.hi[3].as_ptr());

                let b0_lo = vld1q_u8(tbl1.lo[0].as_ptr());
                let b1_lo = vld1q_u8(tbl1.lo[1].as_ptr());
                let b2_lo = vld1q_u8(tbl1.lo[2].as_ptr());
                let b3_lo = vld1q_u8(tbl1.lo[3].as_ptr());
                let b0_hi = vld1q_u8(tbl1.hi[0].as_ptr());
                let b1_hi = vld1q_u8(tbl1.hi[1].as_ptr());
                let b2_hi = vld1q_u8(tbl1.hi[2].as_ptr());
                let b3_hi = vld1q_u8(tbl1.hi[3].as_ptr());

                let mut p0 = n0.as_ptr();
                let mut p1 = n1.as_ptr();
                let mut p2 = n2.as_ptr();
                let mut p3 = n3.as_ptr();
                let mut d0l = dst0_lo.as_mut_ptr();
                let mut d0h = dst0_hi.as_mut_ptr();
                let mut d1l = dst1_lo.as_mut_ptr();
                let mut d1h = dst1_hi.as_mut_ptr();
                let end = p0.add(simd_words);
                while p0 < end {
                    let v0 = vld1q_u8(p0);
                    let v1 = vld1q_u8(p1);
                    let v2 = vld1q_u8(p2);
                    let v3 = vld1q_u8(p3);

                    let c0l = vld1q_u8(d0l);
                    let c0h = vld1q_u8(d0h);
                    let c1l = vld1q_u8(d1l);
                    let c1h = vld1q_u8(d1h);

                    let p0_lo = veorq_u8(
                        veorq_u8(vqtbl1q_u8(a0_lo, v0), vqtbl1q_u8(a1_lo, v1)),
                        veorq_u8(vqtbl1q_u8(a2_lo, v2), vqtbl1q_u8(a3_lo, v3)),
                    );
                    let p0_hi = veorq_u8(
                        veorq_u8(vqtbl1q_u8(a0_hi, v0), vqtbl1q_u8(a1_hi, v1)),
                        veorq_u8(vqtbl1q_u8(a2_hi, v2), vqtbl1q_u8(a3_hi, v3)),
                    );
                    let p1_lo = veorq_u8(
                        veorq_u8(vqtbl1q_u8(b0_lo, v0), vqtbl1q_u8(b1_lo, v1)),
                        veorq_u8(vqtbl1q_u8(b2_lo, v2), vqtbl1q_u8(b3_lo, v3)),
                    );
                    let p1_hi = veorq_u8(
                        veorq_u8(vqtbl1q_u8(b0_hi, v0), vqtbl1q_u8(b1_hi, v1)),
                        veorq_u8(vqtbl1q_u8(b2_hi, v2), vqtbl1q_u8(b3_hi, v3)),
                    );

                    vst1q_u8(d0l, veorq_u8(c0l, p0_lo));
                    vst1q_u8(d0h, veorq_u8(c0h, p0_hi));
                    vst1q_u8(d1l, veorq_u8(c1l, p1_lo));
                    vst1q_u8(d1h, veorq_u8(c1h, p1_hi));

                    p0 = p0.add(16);
                    p1 = p1.add(16);
                    p2 = p2.add(16);
                    p3 = p3.add(16);
                    d0l = d0l.add(16);
                    d0h = d0h.add(16);
                    d1l = d1l.add(16);
                    d1h = d1h.add(16);
                }
            }
        }
        simd_words
    };
    #[cfg(target_arch = "x86_64")]
    let mut i = {
        // On 16-register x86_64, executing two zero-spill 1-output passes over L1-resident
        // nibble planes avoids spilling half of the 16 lookup table registers to the stack.
        if words >= 32 && std::arch::is_x86_feature_detected!("avx2") {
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
        } else if words >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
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
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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

#[cfg(target_arch = "x86_64")]
mod x86_simd {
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
    pub(super) unsafe fn interleave_sse2(
        lo: &[u8],
        hi: &[u8],
        dst: &mut [u8],
        words: usize,
    ) -> usize {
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
    pub(super) unsafe fn interleave_avx2(
        lo: &[u8],
        hi: &[u8],
        dst: &mut [u8],
        words: usize,
    ) -> usize {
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
}

/// Multiply-accumulate slice `src` by GF(2^16) factor `coeff` into `dst` (little-endian u16 words).
#[inline]
#[allow(dead_code)]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u16) {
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
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64.
        unsafe { gf_mul_add_slice_neon(&mut dst[..len], &src[..len], coeff) }
    }
    #[cfg(target_arch = "x86_64")]
    {
        // Use the repair kernels for recovery volume creation as well. The small
        // scratch planes stay on the stack and the table is built once per slice.
        const WORDS: usize = 256;
        let tbl = build_nibble_table(coeff);
        let [mut n0, mut n1, mut n2, mut n3] = [[0u8; WORDS]; 4];
        let [mut lo, mut hi] = [[0u8; WORDS]; 2];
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
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    gf_mul_add_slice_table(&mut dst[..len], &src[..len], coeff);
}

#[inline]
fn gf_xor_slice(dst: &mut [u8], src: &[u8]) {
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

#[cfg(target_arch = "aarch64")]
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
fn gf_mul_add_slice_table(dst: &mut [u8], src: &[u8], coeff: u16) {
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

#[derive(Debug, Clone)]
pub struct Par2FileDesc {
    pub file_id: [u8; 16],
    pub hash_full: [u8; 16],
    pub hash_16k: [u8; 16],
    pub length: u64,
    pub filename: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Par2SliceChecksum {
    pub md5: [u8; 16],
    pub crc32: u32,
}

#[derive(Debug, Clone)]
pub struct Par2RecoverySlice {
    pub exponent: u32,
    pub data: Vec<u8>,
}

/// Complete parsed PAR2 Recovery Set.
#[derive(Debug, Clone)]
pub struct Par2Set {
    pub set_id: [u8; 16],
    pub slice_size: u64,
    pub recovery_file_ids: Vec<[u8; 16]>,
    pub non_recovery_file_ids: Vec<[u8; 16]>,
    pub files: HashMap<[u8; 16], Par2FileDesc>,
    pub checksums: HashMap<[u8; 16], Vec<Par2SliceChecksum>>,
    pub recovery_slices: BTreeMap<u32, Vec<u8>>,
    pub creator: Option<String>,
}

impl Par2Set {
    pub fn set_id_hex(&self) -> String {
        hex::encode(self.set_id)
    }

    pub fn total_input_slices(&self) -> usize {
        if self.slice_size == 0 {
            return 0;
        }
        self.recovery_file_ids
            .iter()
            .filter_map(|fid| self.files.get(fid))
            .map(|f| f.length.div_ceil(self.slice_size) as usize)
            .sum()
    }

    pub fn recovery_slice_count(&self) -> usize {
        self.recovery_slices.len()
    }
}

/// Parse all PAR2 packets from a buffer and merge into sets keyed by `set_id`.
pub fn parse_par2_bytes(data: &[u8], sets: &mut HashMap<[u8; 16], Par2Set>) -> Result<usize> {
    let mut pos = 0usize;
    let mut parsed_packets = 0usize;

    while pos + 64 <= data.len() {
        // Scan for PAR2 magic
        if &data[pos..pos + 8] != PAR2_MAGIC {
            if let Some(rel) = find_magic(&data[pos + 1..]) {
                pos += 1 + rel;
                continue;
            } else {
                break;
            }
        }

        let pkt_len = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
        if pkt_len < 64 || pos + pkt_len > data.len() {
            pos += 8;
            continue;
        }

        let expected_hash: [u8; 16] = data[pos + 16..pos + 32].try_into().unwrap();
        let actual_hash: [u8; 16] = Md5::digest(&data[pos + 32..pos + pkt_len]).into();
        if actual_hash != expected_hash {
            // Corrupted packet, skip ahead
            pos += 8;
            continue;
        }

        let set_id: [u8; 16] = data[pos + 32..pos + 48].try_into().unwrap();
        let pkt_type: [u8; 16] = data[pos + 48..pos + 64].try_into().unwrap();
        let body = &data[pos + 64..pos + pkt_len];

        let entry = sets.entry(set_id).or_insert_with(|| Par2Set {
            set_id,
            slice_size: 0,
            recovery_file_ids: Vec::new(),
            non_recovery_file_ids: Vec::new(),
            files: HashMap::new(),
            checksums: HashMap::new(),
            recovery_slices: BTreeMap::new(),
            creator: None,
        });

        if &pkt_type == TYPE_MAIN && body.len() >= 12 {
            let slice_size = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let rec_count = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
            let mut off = 12;
            let mut rec_ids = Vec::with_capacity(rec_count);
            for _ in 0..rec_count {
                if off + 16 <= body.len() {
                    rec_ids.push(body[off..off + 16].try_into().unwrap());
                    off += 16;
                }
            }
            let mut non_rec_ids = Vec::new();
            while off + 16 <= body.len() {
                non_rec_ids.push(body[off..off + 16].try_into().unwrap());
                off += 16;
            }
            entry.slice_size = slice_size;
            entry.recovery_file_ids = rec_ids;
            entry.non_recovery_file_ids = non_rec_ids;
            parsed_packets += 1;
        } else if &pkt_type == TYPE_FILEDESC && body.len() >= 56 {
            let file_id: [u8; 16] = body[0..16].try_into().unwrap();
            let hash_full: [u8; 16] = body[16..32].try_into().unwrap();
            let hash_16k: [u8; 16] = body[32..48].try_into().unwrap();
            let length = u64::from_le_bytes(body[48..56].try_into().unwrap());
            let raw_name = &body[56..];
            let trimmed = raw_name
                .iter()
                .position(|&b| b == 0)
                .map(|i| &raw_name[..i])
                .unwrap_or(raw_name);
            let filename = String::from_utf8_lossy(trimmed).into_owned();
            entry.files.insert(
                file_id,
                Par2FileDesc {
                    file_id,
                    hash_full,
                    hash_16k,
                    length,
                    filename,
                },
            );
            parsed_packets += 1;
        } else if &pkt_type == TYPE_IFSC && body.len() >= 16 {
            let file_id: [u8; 16] = body[0..16].try_into().unwrap();
            let mut slices = Vec::new();
            let mut off = 16;
            while off + 20 <= body.len() {
                let md5: [u8; 16] = body[off..off + 16].try_into().unwrap();
                let crc32 = u32::from_le_bytes(body[off + 16..off + 20].try_into().unwrap());
                slices.push(Par2SliceChecksum { md5, crc32 });
                off += 20;
            }
            entry.checksums.insert(file_id, slices);
            parsed_packets += 1;
        } else if &pkt_type == TYPE_RECV_SLIC && body.len() >= 4 {
            let exponent = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let slice_data = body[4..].to_vec();
            entry.recovery_slices.entry(exponent).or_insert(slice_data);
            parsed_packets += 1;
        } else if &pkt_type == TYPE_CREATOR {
            let trimmed = body
                .iter()
                .position(|&b| b == 0)
                .map(|i| &body[..i])
                .unwrap_or(body);
            entry.creator = Some(String::from_utf8_lossy(trimmed).into_owned());
            parsed_packets += 1;
        }

        pos += pkt_len;
    }

    Ok(parsed_packets)
}

pub fn load_par2_files(paths: &[PathBuf]) -> Result<HashMap<[u8; 16], Par2Set>> {
    let mut sets = HashMap::new();
    for p in paths {
        if let Ok(bytes) = std::fs::read(p) {
            parse_par2_bytes(&bytes, &mut sets)?;
        }
    }
    Ok(sets)
}

/// Update `report.available_recovery_slices` and `report.repairable` from `set` without
/// re-reading any data files.
pub fn update_report_recovery_slices(set: &Par2Set, report: &mut Par2VerifyReport) {
    report.available_recovery_slices = set.recovery_slices.len();
    report.repairable =
        !report.needs_repair || report.available_recovery_slices >= report.missing_or_damaged_slices;
}

/// Fast header-only count of distinct PAR2 recovery slice packets matching `target_set_id`
/// across `paths` without reading or hashing slice payloads (seeks past packet bodies).
/// Falls back to scanning bytes if a file contains non-aligned packet boundaries.
pub fn count_recovery_slices_for_set(paths: &[PathBuf], target_set_id: [u8; 16]) -> usize {
    let mut exponents = std::collections::HashSet::new();
    for p in paths {
        let Ok(mut f) = File::open(p) else {
            continue;
        };
        let Ok(meta) = f.metadata() else {
            continue;
        };
        let file_len = meta.len();
        let mut pos = 0u64;
        let mut hdr = [0u8; 68];
        let mut needs_fallback = false;
        while pos + 64 <= file_len {
            if f.seek(SeekFrom::Start(pos)).is_err() {
                needs_fallback = true;
                break;
            }
            let want = if pos + 68 <= file_len { 68 } else { 64 };
            if f.read_exact(&mut hdr[..want]).is_err() {
                needs_fallback = true;
                break;
            }
            if &hdr[0..8] != PAR2_MAGIC {
                needs_fallback = true;
                break;
            }
            let pkt_len = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
            if pkt_len < 64 || pos.saturating_add(pkt_len) > file_len {
                needs_fallback = true;
                break;
            }
            if hdr[32..48] == target_set_id && &hdr[48..64] == TYPE_RECV_SLIC && pkt_len >= 68 {
                let exp = u32::from_le_bytes(hdr[64..68].try_into().unwrap());
                exponents.insert(exp);
            }
            pos = pos.saturating_add(pkt_len);
        }
        if needs_fallback {
            if let Ok(sets) = load_par2_files(std::slice::from_ref(p)) {
                if let Some(s) = sets.get(&target_set_id) {
                    exponents.extend(s.recovery_slices.keys().copied());
                }
            }
        }
    }
    exponents.len()
}

/// Parse PAR2 recovery packets for `set.set_id` from `paths` and merge any newly discovered
/// recovery slices into `set`, skipping already-loaded recovery exponents.
/// Verifies packet MD5 checksums in parallel when multiple new recovery packets are present.
/// Returns the number of newly added recovery slices.
pub fn load_recovery_slices_from_files(set: &mut Par2Set, paths: &[PathBuf]) -> Result<usize> {
    let before = set.recovery_slices.len();
    for p in paths {
        let Ok(data) = std::fs::read(p) else {
            continue;
        };
        let mut candidates: Vec<(usize, usize, u32, [u8; 16])> = Vec::new();
        let mut seen_in_file = std::collections::HashSet::new();
        let mut pos = 0usize;
        while pos + 64 <= data.len() {
            if &data[pos..pos + 8] != PAR2_MAGIC {
                if let Some(rel) = find_magic(&data[pos + 1..]) {
                    pos += 1 + rel;
                    continue;
                } else {
                    break;
                }
            }
            let pkt_len =
                u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap()) as usize;
            if pkt_len < 64 || pos + pkt_len > data.len() {
                pos += 8;
                continue;
            }
            let set_id: [u8; 16] = data[pos + 32..pos + 48].try_into().unwrap();
            if set_id != set.set_id {
                pos += pkt_len;
                continue;
            }
            let pkt_type: [u8; 16] = data[pos + 48..pos + 64].try_into().unwrap();
            let body = &data[pos + 64..pos + pkt_len];
            if &pkt_type == TYPE_RECV_SLIC && body.len() >= 4 {
                let exponent = u32::from_le_bytes(body[0..4].try_into().unwrap());
                if !set.recovery_slices.contains_key(&exponent) && seen_in_file.insert(exponent) {
                    let expected_hash: [u8; 16] = data[pos + 16..pos + 32].try_into().unwrap();
                    candidates.push((pos, pkt_len, exponent, expected_hash));
                }
            }
            pos += pkt_len;
        }

        if candidates.is_empty() {
            continue;
        }

        if candidates.len() < 4 {
            for (cpos, clen, exponent, expected_hash) in candidates {
                let actual_hash: [u8; 16] = Md5::digest(&data[cpos + 32..cpos + clen]).into();
                if actual_hash == expected_hash {
                    set.recovery_slices
                        .insert(exponent, data[cpos + 68..cpos + clen].to_vec());
                }
            }
        } else {
            let n_threads = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(candidates.len().div_ceil(4))
                .clamp(1, 16);
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let data_ref = data.as_slice();
            let cand_ref = candidates.as_slice();
            let next_ref = &next_idx;
            let verified_parts: Vec<Vec<(u32, Vec<u8>)>> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(n_threads);
                for _ in 0..n_threads {
                    handles.push(s.spawn(move || {
                        let mut out = Vec::new();
                        loop {
                            let i = next_ref.fetch_add(4, Ordering::Relaxed);
                            if i >= cand_ref.len() {
                                break;
                            }
                            let group = &cand_ref[i..(i + 4).min(cand_ref.len())];
                            let packet = |&(pos, len, _, _): &(usize, usize, u32, [u8; 16])| {
                                &data_ref[pos + 32..pos + len]
                            };
                            let hashes =
                                if group.len() == 4 && group.iter().all(|p| p.1 == group[0].1) {
                                    Some(md5_lanes::digest4(std::array::from_fn(|j| {
                                        packet(&group[j])
                                    })))
                                } else {
                                    None
                                };
                            for (j, p) in group.iter().enumerate() {
                                let hash = hashes
                                    .as_ref()
                                    .map(|h| h[j])
                                    .unwrap_or_else(|| Md5::digest(packet(p)).into());
                                let (pos, len, exponent, expected) = *p;
                                if hash == expected {
                                    out.push((exponent, data_ref[pos + 68..pos + len].to_vec()));
                                }
                            }
                        }
                        out
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("PAR2 recovery MD5 worker panicked"))
                    .collect()
            });
            for part in verified_parts {
                for (exponent, slice_data) in part {
                    set.recovery_slices.entry(exponent).or_insert(slice_data);
                }
            }
        }
    }
    Ok(set.recovery_slices.len().saturating_sub(before))
}

/// Scan `work_dir` for `.par2` files, merge any newly downloaded recovery slices for `set`,
/// and update `report` without re-reading a single byte of the data files!
/// Returns the number of newly added recovery slices.
pub fn refresh_recovery_slices(
    set: &mut Par2Set,
    report: &mut Par2VerifyReport,
    work_dir: &Path,
) -> Result<usize> {
    let mut par2_paths = Vec::new();
    if let Ok(entries) = std::fs::read_dir(work_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let is_par2 = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("par2"))
                    .unwrap_or(false);
                if is_par2 {
                    par2_paths.push(path);
                }
            }
        }
    }
    par2_paths.sort();
    let added = load_recovery_slices_from_files(set, &par2_paths)?;
    update_report_recovery_slices(set, report);
    Ok(added)
}

fn find_magic(haystack: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, PAR2_MAGIC)
}

const ZERO_PAD: [u8; 4096] = [0u8; 4096];

/// Extend an IEEE 802.3 CRC32 over `pad_len` trailing zero bytes in O(log(pad_len)) with zero heap allocation.
#[inline]
fn crc32_pad_zeros(crc: u32, pad_len: u64) -> u32 {
    if pad_len == 0 {
        return crc;
    }
    // IEEE 802.3 CRC32 uses init = !0 and xorout = !0, so appending `pad_len` zero bytes
    // advances the un-finalized state `!crc` by `pad_len` zero bytes and re-finalizes with `^ !0`.
    crate::storage::crc32_combine(!crc, !0u32, pad_len)
}

/// Compute padded PAR2 slice CRC32 (zero-padded to `slice_size` for the final partial slice)
/// with zero heap allocation.
pub fn compute_slice_crc32(data: &[u8], slice_size: usize) -> u32 {
    let crc = crc32fast::hash(data);
    if data.len() < slice_size {
        crc32_pad_zeros(crc, (slice_size - data.len()) as u64)
    } else {
        crc
    }
}

/// Compute padded PAR2 slice checksum (zero-padded to `slice_size` for the final partial slice)
/// with zero heap allocation.
fn compute_slice_checksum(data: &[u8], slice_size: usize) -> Par2SliceChecksum {
    let crc32 = compute_slice_crc32(data, slice_size);
    let mut md5_hasher = Md5::new();
    md5_hasher.update(data);
    if data.len() < slice_size {
        let mut rem = slice_size - data.len();
        while rem > 0 {
            let n = rem.min(ZERO_PAD.len());
            md5_hasher.update(&ZERO_PAD[..n]);
            rem -= n;
        }
    }
    Par2SliceChecksum {
        md5: md5_hasher.finalize().into(),
        crc32,
    }
}

// Repair streams always provide equally long stripes for all missing slices, including
// the zero padding of the final slice. Keep those streams in the same lanes until EOF.
enum RepairMd5 {
    Four(Box<md5_lanes::FourMd5>),
    Tail(Vec<Md5>),
}

impl RepairMd5 {
    fn new(count: usize) -> Self {
        if count == 4 {
            Self::Four(Box::new(md5_lanes::FourMd5::new()))
        } else {
            Self::Tail((0..count).map(|_| Md5::new()).collect())
        }
    }

    fn update(&mut self, stripes: &[Vec<u8>]) {
        match self {
            Self::Four(h) => h.update(std::array::from_fn(|i| stripes[i].as_slice())),
            Self::Tail(h) => {
                for (state, data) in h.iter_mut().zip(stripes) {
                    state.update(data);
                }
            }
        }
    }

    fn finish(self) -> Vec<[u8; 16]> {
        match self {
            Self::Four(h) => h.finish().into(),
            Self::Tail(hashers) => hashers.into_iter().map(|h| h.finalize().into()).collect(),
        }
    }
}

/// Verify four full, adjacent equal-sized slices without altering the last-slice zero padding rules.
fn verify_four_slices(data: &[u8], size: usize, expected: &[Par2SliceChecksum]) -> [bool; 4] {
    let slices = std::array::from_fn(|i| &data[i * size..(i + 1) * size]);
    let md5 = md5_lanes::digest4(slices);
    std::array::from_fn(|i| {
        md5[i] == expected[i].md5 && crc32fast::hash(slices[i]) == expected[i].crc32
    })
}

use std::sync::Arc;

/// Immutable per-file PAR2 slice specification suitable for lock-free parallel verification.
#[derive(Debug, Clone)]
pub struct Par2FileSpec {
    pub set_id: [u8; 16],
    pub file_id: [u8; 16],
    pub length: u64,
    pub slice_size: u64,
    pub checksums: Vec<Par2SliceChecksum>,
}

/// Partial or complete CRC32 contribution of a downloaded segment to a single PAR2 slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Par2SliceCrcFragment {
    pub slice_idx: usize,
    /// Byte offset within the slice (`0..slice_data_len`).
    pub rel_start: usize,
    /// Number of bytes covered within the slice (`> 0`).
    pub rel_len: usize,
    /// Finalized IEEE CRC32 of `slice_bytes[rel_start .. rel_start + rel_len]`.
    pub crc32: u32,
}

/// Compute per-slice partial or complete IEEE CRC32 fragments for `[offset, offset + data.len())`.
///
/// When a fragment covers the entire segment and `segment_crc32` is provided, the precomputed
/// CRC32 is reused directly with zero extra hashing; only boundary pieces spanning a slice
/// boundary are hashed individually.
pub fn compute_par2_range_crc_fragments(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    total_size: u64,
    segment_crc32: Option<u32>,
) -> Vec<Par2SliceCrcFragment> {
    let slice_sz = spec.slice_size;
    if slice_sz == 0 || data.is_empty() || total_size != spec.length || spec.checksums.is_empty() {
        return Vec::new();
    }
    let raw_seg_end = offset.saturating_add(data.len() as u64);
    let seg_end = raw_seg_end.min(spec.length);
    if seg_end <= offset {
        return Vec::new();
    }
    let first = (offset / slice_sz) as usize;
    let last = (((seg_end - 1) / slice_sz) as usize).min(spec.checksums.len() - 1);
    if first > last {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(last - first + 1);
    for s_idx in first..=last {
        let s_start = (s_idx as u64) * slice_sz;
        let s_end = s_start.saturating_add(slice_sz).min(spec.length);
        let ov_start = offset.max(s_start);
        let ov_end = seg_end.min(s_end);
        if ov_end <= ov_start {
            continue;
        }
        let rel_start = (ov_start - s_start) as usize;
        let rel_len = (ov_end - ov_start) as usize;
        let crc32 = if ov_start == offset && ov_end == raw_seg_end {
            segment_crc32.unwrap_or_else(|| crc32fast::hash(data))
        } else {
            let d0 = (ov_start - offset) as usize;
            crc32fast::hash(&data[d0..d0 + rel_len])
        };
        out.push(Par2SliceCrcFragment {
            slice_idx: s_idx,
            rel_start,
            rel_len,
            crc32,
        });
    }
    out
}

/// Lock-free verification of every complete PAR2 slice contained in `[offset, offset + data.len())`.
///
/// When `full_md5_verify` is `false` (CRC32-first quick mode):
/// - If a covered slice spans the entire `data` segment and `segment_crc32` is provided, its
///   precomputed CRC32 is reused directly (zero extra hashing, zero heap allocation), zero-padded
///   via GF(2) CRC32-combine for short final slices.
/// - Otherwise, only the slice CRC32 is computed with zero heap allocation.
/// - Slices matching `expected.crc32` are accepted without computing MD5; mismatches fail immediately.
///
/// When `full_md5_verify` is `true`, both MD5 and CRC32 are computed and must match.
pub fn verify_par2_range_fast(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    total_size: u64,
    segment_crc32: Option<u32>,
    full_md5_verify: bool,
) -> Vec<(usize, bool)> {
    let slice_size = spec.slice_size;
    if slice_size == 0 || data.is_empty() {
        return Vec::new();
    }
    let end = offset.saturating_add(data.len() as u64);
    let first_slice = (offset / slice_size) as usize;
    let last_slice = if end == 0 {
        0
    } else {
        ((end - 1) / slice_size) as usize
    };
    let slice_size_usize = slice_size as usize;
    let mut out = Vec::new();
    let mut next = first_slice;
    while next <= last_slice {
        let sidx = next;
        next += 1;
        if sidx >= spec.checksums.len() {
            break;
        }
        let s_start = (sidx as u64) * slice_size;
        let s_end = ((sidx as u64 + 1) * slice_size).min(total_size);
        if s_start >= s_end {
            break;
        }
        if s_start >= offset && s_end <= end {
            let rel_start = (s_start - offset) as usize;
            let rel_end = (s_end - offset) as usize;
            let slice_data = &data[rel_start..rel_end];
            if full_md5_verify
                && spec.checksums.len() - sidx >= 4
                && (total_size - s_start) / slice_size >= 4
                && (data.len() - rel_start) / slice_size_usize >= 4
            {
                let group = verify_four_slices(
                    &data[rel_start..],
                    slice_size_usize,
                    &spec.checksums[sidx..],
                );
                out.extend(group.into_iter().enumerate().map(|(i, ok)| (sidx + i, ok)));
                next += 3;
                continue;
            }
            let expected = spec.checksums[sidx];
            let ok = if !full_md5_verify {
                let actual_crc = if slice_data.len() == data.len() {
                    if let Some(pre_crc) = segment_crc32 {
                        if slice_data.len() < slice_size_usize {
                            crc32_pad_zeros(pre_crc, (slice_size_usize - slice_data.len()) as u64)
                        } else {
                            pre_crc
                        }
                    } else {
                        compute_slice_crc32(slice_data, slice_size_usize)
                    }
                } else {
                    compute_slice_crc32(slice_data, slice_size_usize)
                };
                actual_crc == expected.crc32
            } else {
                compute_slice_checksum(slice_data, slice_size_usize) == expected
            };
            out.push((sidx, ok));
        }
    }
    out
}

/// Lock-free computation of PAR2 slice checksums for every complete slice contained in `[offset, offset + data.len())`.
/// Uses CRC32-first quick verification by default; see [`verify_par2_range_fast`] for full options.
pub fn verify_par2_range(
    spec: &Par2FileSpec,
    offset: u64,
    data: &[u8],
    file_len: u64,
) -> Vec<(usize, bool)> {
    verify_par2_range_fast(spec, offset, data, file_len, None, false)
}

/// Persisted partial CRC32 runs for a single PAR2 slice: `(slice_idx, [(rel_start, rel_len, crc32)])`.
pub type SlicePartialCrcRuns = (usize, Vec<(usize, usize, u32)>);

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamingPar2Snapshot {
    /// Whether verified slice decisions in this snapshot used full MD5 + CRC32 verification.
    pub full_md5_verified: bool,
    /// Per-file verified slice outcomes: `(slice_idx, is_valid)`.
    pub verified: HashMap<String, Vec<(usize, bool)>>,
    /// Per-file in-progress partial slice CRC32 runs.
    pub partial_runs: HashMap<String, Vec<SlicePartialCrcRuns>>,
    /// Per-file slices marked uncombinable (must fall back to disk verification).
    pub uncombinable: HashMap<String, Vec<usize>>,
}

impl StreamingPar2Snapshot {
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty() && self.partial_runs.is_empty() && self.uncombinable.is_empty()
    }
}

#[derive(Debug)]
enum PartialSliceCrc {
    /// Sorted, strictly disjoint, non-adjacent `(rel_start, rel_len, crc32)` runs.
    Runs(Vec<(usize, usize, u32)>),
    /// Overlapping or conflicting fragments arrived; leave slice unverified for safe disk fallback.
    Uncombinable,
}

/// Streaming PAR2 verifier used during download to avoid post-download whole-file re-reads.
#[derive(Debug, Default)]
pub struct StreamingPar2Verifier {
    /// Map filename -> immutable per-file slice spec
    file_specs: HashMap<String, Arc<Par2FileSpec>>,
    /// Verified slices per filename: slice_index -> valid (bool)
    verified: HashMap<String, BTreeMap<usize, bool>>,
    /// Per-file partial slice CRC32 accumulators for multi-article / unaligned slices.
    partial_crcs: HashMap<String, HashMap<usize, PartialSliceCrc>>,
    /// Count of slices verified directly from in-memory download stream (0 disk rereads).
    pub streaming_verified_slices: usize,
}

impl StreamingPar2Verifier {
    pub fn register_set(&mut self, set: &Par2Set) {
        if set.slice_size == 0 {
            return;
        }
        for fid in &set.recovery_file_ids {
            if let (Some(desc), Some(csums)) = (set.files.get(fid), set.checksums.get(fid)) {
                self.file_specs.insert(
                    desc.filename.clone(),
                    Arc::new(Par2FileSpec {
                        set_id: set.set_id,
                        file_id: *fid,
                        length: desc.length,
                        slice_size: set.slice_size,
                        checksums: csums.clone(),
                    }),
                );
            }
        }
    }

    pub fn has_file(&self, filename: &str) -> bool {
        self.file_specs.contains_key(filename)
    }

    /// Return a cheap `Arc` handle to the immutable slice spec for lock-free worker-thread verification.
    pub fn file_spec(&self, filename: &str) -> Option<Arc<Par2FileSpec>> {
        self.file_specs.get(filename).cloned()
    }

    /// Drop cached verified and partial slice state for a single file without discarding
    /// registered PAR2 sets or verification state for other files in the job.
    pub fn clear_file_state(&mut self, filename: &str) {
        if let Some(removed) = self.verified.remove(filename) {
            self.streaming_verified_slices = self
                .streaming_verified_slices
                .saturating_sub(removed.len());
        }
        self.partial_crcs.remove(filename);
    }

    /// Export all verified slice conclusions and in-progress partial CRC32 runs for clean-shutdown
    /// persistence across restarts.
    pub fn export_snapshot(&self, full_md5_verified: bool) -> StreamingPar2Snapshot {
        let mut verified = HashMap::new();
        for (fname, slices) in &self.verified {
            if !slices.is_empty() {
                verified.insert(
                    fname.clone(),
                    slices.iter().map(|(&idx, &ok)| (idx, ok)).collect(),
                );
            }
        }
        let mut partial_runs = HashMap::new();
        let mut uncombinable = HashMap::new();
        for (fname, partials) in &self.partial_crcs {
            let mut runs_vec = Vec::new();
            let mut uncomb_vec = Vec::new();
            for (&sidx, st) in partials {
                match st {
                    PartialSliceCrc::Runs(runs) if !runs.is_empty() => {
                        runs_vec.push((sidx, runs.clone()));
                    }
                    PartialSliceCrc::Runs(_) => {}
                    PartialSliceCrc::Uncombinable => uncomb_vec.push(sidx),
                }
            }
            if !runs_vec.is_empty() {
                partial_runs.insert(fname.clone(), runs_vec);
            }
            if !uncomb_vec.is_empty() {
                uncombinable.insert(fname.clone(), uncomb_vec);
            }
        }
        StreamingPar2Snapshot {
            full_md5_verified,
            verified,
            partial_runs,
            uncombinable,
        }
    }

    /// Restore verified slice conclusions and in-progress partial CRC32 runs from a clean-shutdown
    /// snapshot. Registered PAR2 file specs are preserved.
    pub fn restore_snapshot(&mut self, snap: &StreamingPar2Snapshot) {
        for (fname, slices) in &snap.verified {
            let entry = self.verified.entry(fname.clone()).or_default();
            for &(sidx, ok) in slices {
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(sidx) {
                    v.insert(ok);
                    self.streaming_verified_slices += 1;
                }
            }
        }
        for (fname, partials) in &snap.partial_runs {
            let file_partials = self.partial_crcs.entry(fname.clone()).or_default();
            for (sidx, runs) in partials {
                if !runs.is_empty()
                    && !self
                        .verified
                        .get(fname)
                        .is_some_and(|m| m.contains_key(sidx))
                {
                    file_partials
                        .entry(*sidx)
                        .or_insert_with(|| PartialSliceCrc::Runs(runs.clone()));
                }
            }
        }
        for (fname, uncomb) in &snap.uncombinable {
            let file_partials = self.partial_crcs.entry(fname.clone()).or_default();
            for &sidx in uncomb {
                file_partials.insert(sidx, PartialSliceCrc::Uncombinable);
            }
        }
    }

    /// Record pre-computed slice verification results produced off-thread by [`verify_par2_range`].
    pub fn record_verified_slices(&mut self, filename: &str, results: &[(usize, bool)]) {
        if results.is_empty() {
            return;
        }
        let entry = self.verified.entry(filename.to_string()).or_default();
        for &(sidx, ok) in results {
            if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(sidx) {
                v.insert(ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    /// Accumulate partial or complete per-slice CRC32 fragments produced by
    /// [`compute_par2_range_crc_fragments`], combining adjacent runs via GF(2) CRC32-combine
    /// as segments arrive in any order. Once a slice's full byte range is covered, its final
    /// (zero-padded if trailing) CRC32 is verified against the PAR2 slice checksum immediately.
    pub fn record_slice_crc_fragments(
        &mut self,
        filename: &str,
        fragments: &[Par2SliceCrcFragment],
    ) {
        if fragments.is_empty() {
            return;
        }
        let Some(spec) = self.file_specs.get(filename) else {
            return;
        };
        let slice_size = spec.slice_size;
        if slice_size == 0 || spec.length == 0 {
            return;
        }
        let slice_size_usize = slice_size as usize;

        for frag in fragments {
            if frag.rel_len == 0 || frag.slice_idx >= spec.checksums.len() {
                continue;
            }
            let s_start = (frag.slice_idx as u64).saturating_mul(slice_size);
            if s_start >= spec.length {
                continue;
            }
            let expected_data_len = ((spec.length - s_start) as usize).min(slice_size_usize);
            let Some(frag_end) = frag.rel_start.checked_add(frag.rel_len) else {
                continue;
            };
            if frag_end > expected_data_len {
                continue;
            }
            if self
                .verified
                .get(filename)
                .is_some_and(|m| m.contains_key(&frag.slice_idx))
            {
                continue;
            }

            // Fast path: single fragment covers the entire slice and no partial state exists.
            let has_partial = self
                .partial_crcs
                .get(filename)
                .is_some_and(|m| m.contains_key(&frag.slice_idx));
            if frag.rel_start == 0 && frag.rel_len == expected_data_len && !has_partial {
                let final_crc = if expected_data_len < slice_size_usize {
                    crc32_pad_zeros(frag.crc32, (slice_size_usize - expected_data_len) as u64)
                } else {
                    frag.crc32
                };
                let is_valid = final_crc == spec.checksums[frag.slice_idx].crc32;
                let entry = self.verified.entry(filename.to_string()).or_default();
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(frag.slice_idx) {
                    v.insert(is_valid);
                    self.streaming_verified_slices += 1;
                }
                continue;
            }

            // General path: accumulate and merge disjoint runs via GF(2) CRC32-combine.
            let file_partials = self.partial_crcs.entry(filename.to_string()).or_default();
            let state = file_partials
                .entry(frag.slice_idx)
                .or_insert_with(|| PartialSliceCrc::Runs(Vec::new()));

            let mut mark_uncombinable = false;
            let mut completed_crc: Option<u32> = None;

            if let PartialSliceCrc::Runs(runs) = state {
                let pos = runs.partition_point(|&(s, _, _)| s < frag.rel_start);
                let mut duplicate_subset = false;

                if pos > 0 {
                    let (ps, pl, pc) = runs[pos - 1];
                    let pe = ps + pl;
                    if pe > frag.rel_start {
                        if ps <= frag.rel_start && frag_end <= pe {
                            if ps == frag.rel_start && pl == frag.rel_len && pc != frag.crc32 {
                                mark_uncombinable = true;
                            } else {
                                duplicate_subset = true;
                            }
                        } else {
                            mark_uncombinable = true;
                        }
                    }
                }
                if !mark_uncombinable && !duplicate_subset && pos < runs.len() {
                    let (ns, nl, nc) = runs[pos];
                    let ne = ns + nl;
                    if frag_end > ns {
                        if ns <= frag.rel_start && frag_end <= ne {
                            if ns == frag.rel_start && nl == frag.rel_len && nc != frag.crc32 {
                                mark_uncombinable = true;
                            } else {
                                duplicate_subset = true;
                            }
                        } else {
                            mark_uncombinable = true;
                        }
                    }
                }

                if !mark_uncombinable && !duplicate_subset {
                    runs.insert(pos, (frag.rel_start, frag.rel_len, frag.crc32));

                    if pos + 1 < runs.len() {
                        let (s1, l1, c1) = runs[pos];
                        let (s2, l2, c2) = runs[pos + 1];
                        if s1 + l1 == s2 {
                            runs[pos] =
                                (s1, l1 + l2, crate::storage::crc32_combine(c1, c2, l2 as u64));
                            runs.remove(pos + 1);
                        }
                    }
                    if pos > 0 {
                        let (s1, l1, c1) = runs[pos - 1];
                        let (s2, l2, c2) = runs[pos];
                        if s1 + l1 == s2 {
                            runs[pos - 1] =
                                (s1, l1 + l2, crate::storage::crc32_combine(c1, c2, l2 as u64));
                            runs.remove(pos);
                        }
                    }

                    if runs.len() == 1 && runs[0].0 == 0 && runs[0].1 == expected_data_len {
                        completed_crc = Some(runs[0].2);
                    }
                }
            }

            if mark_uncombinable {
                *state = PartialSliceCrc::Uncombinable;
            } else if let Some(combined_crc) = completed_crc {
                file_partials.remove(&frag.slice_idx);
                if file_partials.is_empty() {
                    self.partial_crcs.remove(filename);
                }
                let final_crc = if expected_data_len < slice_size_usize {
                    crc32_pad_zeros(combined_crc, (slice_size_usize - expected_data_len) as u64)
                } else {
                    combined_crc
                };
                let is_valid = final_crc == spec.checksums[frag.slice_idx].crc32;
                let entry = self.verified.entry(filename.to_string()).or_default();
                if let std::collections::btree_map::Entry::Vacant(v) = entry.entry(frag.slice_idx) {
                    v.insert(is_valid);
                    self.streaming_verified_slices += 1;
                }
            }
        }
    }

    /// Feed a full contiguous file buffer or aligned slices from download memory.
    /// Any complete PAR2 slice within `[offset, offset + data.len())` is verified immediately!
    pub fn feed_contiguous_range(&mut self, filename: &str, offset: u64, data: &[u8], file_len: u64) {
        self.feed_contiguous_range_with_mode(filename, offset, data, file_len, None, false);
    }

    /// Feed a contiguous range from download memory with explicit optional precomputed segment
    /// CRC32 and full-MD5 toggle.
    pub fn feed_contiguous_range_with_mode(
        &mut self,
        filename: &str,
        offset: u64,
        data: &[u8],
        file_len: u64,
        segment_crc32: Option<u32>,
        full_md5_verify: bool,
    ) {
        let Some(spec) = self.file_specs.get(filename) else {
            return;
        };
        let slice_size = spec.slice_size;
        if slice_size == 0 || data.is_empty() {
            return;
        }
        let end = offset.saturating_add(data.len() as u64);
        let first_slice = (offset / slice_size) as usize;
        let last_slice = if end == 0 {
            0
        } else {
            ((end - 1) / slice_size) as usize
        };
        let slice_size_usize = slice_size as usize;

        let entry = self.verified.entry(filename.to_string()).or_default();
        for sidx in first_slice..=last_slice {
            if sidx >= spec.checksums.len() || entry.contains_key(&sidx) {
                continue;
            }
            let s_start = (sidx as u64) * slice_size;
            let s_end = ((sidx as u64 + 1) * slice_size).min(file_len);
            if s_start >= s_end {
                break;
            }
            if s_start >= offset && s_end <= end {
                let rel_start = (s_start - offset) as usize;
                let rel_end = (s_end - offset) as usize;
                let slice_data = &data[rel_start..rel_end];
                let expected = spec.checksums[sidx];
                let ok = if !full_md5_verify {
                    let actual_crc = if slice_data.len() == data.len() {
                        if let Some(pre_crc) = segment_crc32 {
                            if slice_data.len() < slice_size_usize {
                                crc32_pad_zeros(
                                    pre_crc,
                                    (slice_size_usize - slice_data.len()) as u64,
                                )
                            } else {
                                pre_crc
                            }
                        } else {
                            compute_slice_crc32(slice_data, slice_size_usize)
                        }
                    } else {
                        compute_slice_crc32(slice_data, slice_size_usize)
                    };
                    actual_crc == expected.crc32
                } else {
                    compute_slice_checksum(slice_data, slice_size_usize) == expected
                };
                entry.insert(sidx, ok);
                self.streaming_verified_slices += 1;
            }
        }
    }

    pub fn get_cached_slice_status(&self, filename: &str) -> Option<&BTreeMap<usize, bool>> {
        self.verified.get(filename)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2FileVerifyStatus {
    pub filename: String,
    pub present: bool,
    pub total_slices: usize,
    pub valid_slices: usize,
    pub damaged_slices: Vec<usize>,
    pub verified_without_reread: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2VerifyReport {
    pub set_id: String,
    pub total_slices: usize,
    pub valid_slices: usize,
    pub missing_or_damaged_slices: usize,
    pub available_recovery_slices: usize,
    pub repairable: bool,
    pub needs_repair: bool,
    pub disk_reread_bytes: u64,
    pub files: Vec<Par2FileVerifyStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Par2RepairReport {
    pub set_id: String,
    pub repaired_slices: usize,
    pub repaired_files: Vec<String>,
    pub in_place: bool,
    pub verified_after_repair: bool,
    /// Total bytes read from disk during repair (and any fallback post-repair verification).
    #[serde(default)]
    pub disk_read_bytes: u64,
}

/// Verify a file's length and full MD5 using a bounded streaming 256 KiB buffer (never loads whole file).
fn verify_file_md5_streaming(
    path: &Path,
    expected_len: u64,
    expected_md5: &[u8; 16],
) -> Result<(bool, u64)> {
    let mut file = File::open(path)?;
    let actual_len = file.metadata()?.len();
    if actual_len != expected_len {
        return Ok((false, 0));
    }
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut read_bytes = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        read_bytes += n as u64;
    }
    let actual_md5: [u8; 16] = hasher.finalize().into();
    Ok((actual_md5 == *expected_md5 && read_bytes == expected_len, read_bytes))
}

/// Verify all recovery files in a PAR2 set, reusing per-slice streaming verification results
/// even for partially damaged files.
/// Defaults to CRC32-first quick verification for intact expected-size files; see
/// [`verify_par2_set_with_mode`] to force full MD5+CRC32 verification.
pub fn verify_par2_set(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
) -> Result<Par2VerifyReport> {
    verify_par2_set_with_mode(set, work_dir, streaming, false)
}

/// Verify all recovery files in a PAR2 set with explicit full-MD5 mode control.
///
/// When `full_md5_verify` is `false`, intact slices at the expected offset of an expected-size
/// file are verified via CRC32 first (skipping MD5 on match). Unexpected-size files and files
/// with detected damage always verify full MD5+CRC32 on unread slices.
pub fn verify_par2_set_with_mode(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5_verify: bool,
) -> Result<Par2VerifyReport> {
    verify_par2_set_cancellable(set, work_dir, streaming, full_md5_verify, None)
}

/// Verify all recovery files in a PAR2 set with optional cooperative cancellation.
pub fn verify_par2_set_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    streaming: Option<&StreamingPar2Verifier>,
    full_md5_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Par2VerifyReport> {
    if set.slice_size == 0 {
        return Err(NzbError::Par2("PAR2 set missing Main packet / slice_size".into()));
    }
    let slice_size = set.slice_size as usize;
    let mut total_slices = 0usize;
    let mut valid_slices = 0usize;
    let mut missing_or_damaged = 0usize;
    let mut disk_reread_bytes = 0u64;
    let mut file_statuses = Vec::new();

    for fid in &set.recovery_file_ids {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        let expected = set.checksums.get(fid);
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        total_slices += num_slices;

        let fpath = work_dir.join(&desc.filename);
        if !fpath.exists() {
            missing_or_damaged += num_slices;
            file_statuses.push(Par2FileVerifyStatus {
                filename: desc.filename.clone(),
                present: false,
                total_slices: num_slices,
                valid_slices: 0,
                damaged_slices: (0..num_slices).collect(),
                verified_without_reread: false,
            });
            continue;
        }

        let cached_map = streaming.and_then(|sv| sv.get_cached_slice_status(&desc.filename));

        // Fast path: if streaming verifier already checked every slice and on-disk length matches
        if let Some(cached) = cached_map {
            if cached.len() == num_slices {
                let meta_len = std::fs::metadata(&fpath)?.len();
                if meta_len == desc.length {
                    let mut damaged = Vec::new();
                    let mut ok_cnt = 0usize;
                    for sidx in 0..num_slices {
                        if cached.get(&sidx).copied().unwrap_or(false) {
                            ok_cnt += 1;
                        } else {
                            damaged.push(sidx);
                        }
                    }
                    valid_slices += ok_cnt;
                    missing_or_damaged += damaged.len();
                    file_statuses.push(Par2FileVerifyStatus {
                        filename: desc.filename.clone(),
                        present: true,
                        total_slices: num_slices,
                        valid_slices: ok_cnt,
                        damaged_slices: damaged,
                        verified_without_reread: true,
                    });
                    continue;
                }
            }
        }

        // Per-slice check: reuse any streaming-verified valid slice that lies within `file_len`
        // and only seek/read slices that were not verified in memory.
        let mut f = File::open(&fpath)?;
        let file_len = f.metadata()?.len();
        let mut damaged = Vec::new();
        let mut ok_cnt = 0usize;
        let mut file_reread_bytes = 0u64;
        let mut buf: Vec<u8> = Vec::new();

        let mut next_slice = 0;
        while next_slice < num_slices {
            let sidx = next_slice;
            next_slice += 1;
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NzbError::Cancelled);
            }
            let offset = (sidx as u64) * set.slice_size;
            let want_len = ((desc.length - offset).min(set.slice_size)) as usize;
            if offset >= file_len || (file_len - offset) < (want_len as u64) {
                damaged.push(sidx);
                continue;
            }
            if cached_map.and_then(|m| m.get(&sidx)) == Some(&true) {
                ok_cnt += 1;
                continue;
            }

            // Bound scratch to 4 MiB and retain sparse-cache and cancellation behavior.
            if (full_md5_verify || !damaged.is_empty() || file_len != desc.length)
                && slice_size <= 1024 * 1024
                && (desc.length - offset) / set.slice_size >= 4
                && (file_len - offset) / set.slice_size >= 4
                && (sidx..sidx + 4).all(|i| cached_map.and_then(|m| m.get(&i)) != Some(&true))
            {
                if let Some(group) = expected.and_then(|e| e.get(sidx..sidx + 4)) {
                    let n = 4 * slice_size;
                    buf.resize(n, 0);
                    f.seek(SeekFrom::Start(offset))?;
                    f.read_exact(&mut buf[..n])?;
                    file_reread_bytes += n as u64;
                    for (i, ok) in verify_four_slices(&buf, slice_size, group)
                        .into_iter()
                        .enumerate()
                    {
                        if ok {
                            ok_cnt += 1;
                        } else {
                            damaged.push(sidx + i);
                        }
                    }
                    next_slice += 3;
                    continue;
                }
            }

            if buf.len() < slice_size {
                buf.resize(slice_size, 0);
            }
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf[..want_len])?;
            file_reread_bytes += want_len as u64;

            if let Some(csums) = expected {
                if sidx < csums.len() {
                    let use_crc_only =
                        !full_md5_verify && file_len == desc.length && damaged.is_empty();
                    let ok = if use_crc_only {
                        compute_slice_crc32(&buf[..want_len], slice_size) == csums[sidx].crc32
                    } else {
                        compute_slice_checksum(&buf[..want_len], slice_size) == csums[sidx]
                    };
                    if ok {
                        ok_cnt += 1;
                    } else {
                        damaged.push(sidx);
                    }
                } else {
                    damaged.push(sidx);
                }
            } else {
                ok_cnt += 1;
            }
        }

        // Also check trailing junk bytes beyond desc.length
        if file_len > desc.length && damaged.is_empty() {
            let mut md5 = Md5::new();
            let mut stream_buf = vec![0u8; 256 * 1024];
            f.seek(SeekFrom::Start(0))?;
            let mut left = desc.length;
            while left > 0 {
                let n = (left as usize).min(stream_buf.len());
                f.read_exact(&mut stream_buf[..n])?;
                file_reread_bytes += n as u64;
                md5.update(&stream_buf[..n]);
                left -= n as u64;
            }
            let actual_full: [u8; 16] = md5.finalize().into();
            if actual_full != desc.hash_full && num_slices > 0 {
                damaged.push(num_slices - 1);
                ok_cnt = ok_cnt.saturating_sub(1);
            }
        }

        disk_reread_bytes += file_reread_bytes;
        valid_slices += ok_cnt;
        missing_or_damaged += damaged.len();
        file_statuses.push(Par2FileVerifyStatus {
            filename: desc.filename.clone(),
            present: true,
            total_slices: num_slices,
            valid_slices: ok_cnt,
            damaged_slices: damaged,
            verified_without_reread: file_reread_bytes == 0,
        });
    }

    let available_recovery_slices = set.recovery_slices.len();
    let needs_repair = missing_or_damaged > 0;
    let repairable = !needs_repair || available_recovery_slices >= missing_or_damaged;

    Ok(Par2VerifyReport {
        set_id: set.set_id_hex(),
        total_slices,
        valid_slices,
        missing_or_damaged_slices: missing_or_damaged,
        available_recovery_slices,
        repairable,
        needs_repair,
        disk_reread_bytes,
        files: file_statuses,
    })
}

/// Repair damaged or missing slices in a PAR2 set using GF(2^16) Reed-Solomon,
/// writing repaired slices **in-place** to existing target files.
pub fn repair_par2_set(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
) -> Result<Par2RepairReport> {
    repair_par2_set_cancellable(set, work_dir, verify, in_place, 0, 256, None)
}

/// Repair damaged or missing slices in a PAR2 set honoring configured `max_threads`
/// (`0` = auto-detect available CPU cores) and `max_memory_mb` stripe bounds.
pub fn repair_par2_set_with_limits(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
    max_threads: usize,
    max_memory_mb: usize,
) -> Result<Par2RepairReport> {
    repair_par2_set_cancellable(
        set,
        work_dir,
        verify,
        in_place,
        max_threads,
        max_memory_mb,
        None,
    )
}

/// Repair damaged or missing slices in a PAR2 set with L1-tiled split-planar SIMD GF(2^16)
/// multiply-accumulate, double-buffered disk I/O overlapped with persistent scoped workers,
/// and cooperative cancellation support.
pub fn repair_par2_set_cancellable(
    set: &Par2Set,
    work_dir: &Path,
    verify: &Par2VerifyReport,
    in_place: bool,
    max_threads: usize,
    max_memory_mb: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Par2RepairReport> {
    if !verify.needs_repair {
        return Ok(Par2RepairReport {
            set_id: set.set_id_hex(),
            repaired_slices: 0,
            repaired_files: Vec::new(),
            in_place,
            verified_after_repair: true,
            disk_read_bytes: 0,
        });
    }
    if !verify.repairable {
        return Err(NzbError::Par2(format!(
            "Not enough recovery slices: need {}, have {}",
            verify.missing_or_damaged_slices, verify.available_recovery_slices
        )));
    }
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(NzbError::Cancelled);
    }

    let slice_size = set.slice_size as usize;
    let threads = if max_threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 16)
    } else {
        max_threads
    };
    let mem_budget = (max_memory_mb.max(1)) * 1024 * 1024;

    struct GlobalSlice {
        file_id: [u8; 16],
        filename: String,
        file_len: u64,
        local_idx: usize,
        valid: bool,
    }
    let mut global_slices = Vec::new();
    let status_map: HashMap<&str, &Par2FileVerifyStatus> = verify
        .files
        .iter()
        .map(|f| (f.filename.as_str(), f))
        .collect();

    for fid in &set.recovery_file_ids {
        let Some(desc) = set.files.get(fid) else {
            continue;
        };
        let num_slices = desc.length.div_ceil(set.slice_size) as usize;
        let damaged_set: std::collections::HashSet<usize> = status_map
            .get(desc.filename.as_str())
            .map(|st| st.damaged_slices.iter().copied().collect())
            .unwrap_or_default();
        for lidx in 0..num_slices {
            global_slices.push(GlobalSlice {
                file_id: *fid,
                filename: desc.filename.clone(),
                file_len: desc.length,
                local_idx: lidx,
                valid: !damaged_set.contains(&lidx),
            });
        }
    }

    let total_input = global_slices.len();
    let constants = input_slice_constants(total_input);

    let missing_indices: Vec<usize> = global_slices
        .iter()
        .enumerate()
        .filter(|(_, gs)| !gs.valid)
        .map(|(i, _)| i)
        .collect();
    let m = missing_indices.len();

    let chosen_recovery: Vec<(u32, &Vec<u8>)> = set
        .recovery_slices
        .iter()
        .take(m)
        .map(|(&exp, data)| (exp, data))
        .collect();

    if chosen_recovery.len() < m {
        return Err(NzbError::Par2(format!(
            "Insufficient recovery blocks ({} < {})",
            chosen_recovery.len(),
            m
        )));
    }

    // Build & invert m x m Vandermonde matrix over GF(2^16)
    let mut mat = vec![vec![0u16; 2 * m]; m];
    for r in 0..m {
        let exp = chosen_recovery[r].0;
        for c in 0..m {
            mat[r][c] = gf_pow(constants[missing_indices[c]], exp);
        }
        mat[r][m + r] = 1;
    }

    for col in 0..m {
        let pivot_row = (col..m)
            .find(|&r| mat[r][col] != 0)
            .ok_or_else(|| NzbError::Par2("Singular Reed-Solomon recovery matrix".into()))?;
        if pivot_row != col {
            mat.swap(col, pivot_row);
        }
        let inv_pivot = gf_div(1, mat[col][col]);
        for cell in mat[col].iter_mut().take(2 * m) {
            *cell = gf_mul(*cell, inv_pivot);
        }
        for r in 0..m {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for j in 0..2 * m {
                    let sub = gf_mul(factor, mat[col][j]);
                    mat[r][j] ^= sub;
                }
            }
        }
    }

    // Bound stripe size so each buffer stays <= 1 MiB (avoids large-zone heap retention) and
    // respects `max_memory_mb`. Always keep stripe_bytes even for 16-bit GF(2^16) words.
    let max_stripe = (mem_budget / (m.max(1) * 2 + 1)).clamp(4096, 1024 * 1024) & !1usize;
    let stripe_size = slice_size.min(max_stripe).max(2);

    // Double-buffer input slice batches so disk I/O runs concurrently with persistent SIMD workers.
    // Keep `batch_cap <= 8` with `TILE_WORDS = 1024` so each worker's nibble scratch (`8 * 4 * 1 KiB
    // = 32 KiB`) stays 100% L1D-resident across both P-cores (128 KiB) and E-cores (64 KiB).
    let batch_mem_budget = (mem_budget / 12).clamp(2 * 1024 * 1024, 8 * 1024 * 1024);
    let batch_cap = (batch_mem_budget / stripe_size.max(1)).clamp(1, 8);

    let valid_slice_indices: Vec<usize> = global_slices
        .iter()
        .enumerate()
        .filter(|(_, gs)| gs.valid)
        .map(|(i, _)| i)
        .collect();

    // Precompute inverse matrix nibble tables once for all stripes (m x m).
    let inv_tables: Vec<Vec<Gf16NibbleTable>> = (0..m)
        .map(|c| {
            (0..m)
                .map(|r| build_nibble_table(mat[c][m + r]))
                .collect()
        })
        .collect();
    let inv_coeffs: Vec<Vec<u16>> = (0..m)
        .map(|c| (0..m).map(|r| mat[c][m + r]).collect())
        .collect();

    let mut repaired_files_set = std::collections::BTreeSet::new();
    let mut rw_files: HashMap<String, File> = HashMap::new();
    let mut open_ro_files: HashMap<String, File> = HashMap::new();
    let mut disk_read_bytes = 0u64;

    // Accumulate exact PAR2 slice checksums (MD5 + CRC32) for every reconstructed slice in memory
    // across stripes so post-repair verification requires ZERO extra disk reads when IFSC is present.
    let mut md5_groups: Vec<_> = (0..m)
        .step_by(4)
        .map(|i| RepairMd5::new((m - i).min(4)))
        .collect();
    let mut crc_hashers: Vec<_> = (0..m).map(|_| crc32fast::Hasher::new()).collect();

    struct BatchSlot {
        bufs: Vec<Vec<u8>>,
        n_in_batch: usize,
        /// Flat `(slot * m + r)` precomputed nibble tables and raw coeffs for this batch.
        tables: Vec<Gf16NibbleTable>,
        coeffs: Vec<u16>,
    }
    impl BatchSlot {
        fn new(batch_cap: usize, stripe_size: usize, m: usize) -> Self {
            Self {
                bufs: (0..batch_cap).map(|_| vec![0u8; stripe_size]).collect(),
                n_in_batch: 0,
                tables: Vec::with_capacity(batch_cap * m),
                coeffs: Vec::with_capacity(batch_cap * m),
            }
        }
    }

    let slot_pair = [
        std::sync::RwLock::new(BatchSlot::new(batch_cap, stripe_size, m)),
        std::sync::RwLock::new(BatchSlot::new(batch_cap, stripe_size, m)),
    ];

    const TILE_WORDS: usize = 1024;

    let mut stripe_off = 0usize;
    while stripe_off < slice_size {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(NzbError::Cancelled);
        }
        let stripe_len = (slice_size - stripe_off).min(stripe_size);
        let half_len = stripe_len / 2;

        let active_workers = if half_len < 64 {
            1
        } else {
            threads.min(half_len.div_ceil(64)).max(1)
        };

        // Partition `[0, half_len)` into fine-grained 16-word-aligned work-stealing chunks so
        // fast P-cores and slower E-cores dynamically balance every batch without barrier stalls.
        let target_chunks = if half_len < TILE_WORDS {
            active_workers
        } else {
            (active_workers * 6)
                .min(half_len / TILE_WORDS)
                .max(active_workers)
        };
        let chunk_step = ((half_len.div_ceil(target_chunks) + 15) & !15usize).max(16);
        let mut chunk_ranges: Vec<(usize, usize)> = Vec::with_capacity(target_chunks);
        let mut w_cur = 0usize;
        while w_cur < half_len {
            let w_end = (w_cur + chunk_step).min(half_len);
            chunk_ranges.push((w_cur, w_end));
            w_cur = w_end;
        }
        let num_chunks = chunk_ranges.len();

        struct RepairChunk {
            w_start: usize,
            w_end: usize,
            rhs_lo: Vec<Vec<u8>>,
            rhs_hi: Vec<Vec<u8>>,
            out_interleaved: Vec<Vec<u8>>,
        }
        let chunks: Vec<Mutex<RepairChunk>> = chunk_ranges
            .iter()
            .map(|&(w_start, w_end)| {
                Mutex::new(RepairChunk {
                    w_start,
                    w_end,
                    rhs_lo: Vec::new(),
                    rhs_hi: Vec::new(),
                    out_interleaved: Vec::new(),
                })
            })
            .collect();

        #[derive(Default)]
        struct BatchSync {
            gen: usize,
            active_slot: usize,
            done_workers: usize,
            finished: bool,
            cancelled: bool,
        }
        let sync_mu = Mutex::new(BatchSync {
            gen: 0,
            active_slot: 0,
            done_workers: 0,
            finished: false,
            cancelled: false,
        });
        let sync_cv = Condvar::new();
        let next_init_chunk = std::sync::atomic::AtomicUsize::new(0);
        let next_batch_chunk = std::sync::atomic::AtomicUsize::new(0);
        let next_final_chunk = std::sync::atomic::AtomicUsize::new(0);

        let rec_ref = &chosen_recovery;
        let inv_tables_ref = &inv_tables;
        let inv_coeffs_ref = &inv_coeffs;
        let slot_pair_ref = &slot_pair;
        let sync_mu_ref = &sync_mu;
        let sync_cv_ref = &sync_cv;
        let chunks_ref = chunks.as_slice();
        let next_init_ref = &next_init_chunk;
        let next_batch_ref = &next_batch_chunk;
        let next_final_ref = &next_final_chunk;

        let mut recovered_stripes = vec![vec![0u8; stripe_len]; m];
        let mut io_error: Option<NzbError> = None;

        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(active_workers);
            for _ in 0..active_workers {
                handles.push(s.spawn(move || {
                    // Phase 0: Initialize chunk `(rhs_lo, rhs_hi)` buffers in parallel.
                    let mut tmp_in = Vec::new();
                    loop {
                        let cid = next_init_ref.fetch_add(1, Ordering::AcqRel);
                        if cid >= num_chunks {
                            break;
                        }
                        let mut ch = chunks_ref[cid].lock().unwrap();
                        let my_words = ch.w_end - ch.w_start;
                        let mut rhs_lo: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; my_words]).collect();
                        let mut rhs_hi: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; my_words]).collect();
                        let byte_start = stripe_off + ch.w_start * 2;
                        let byte_len = my_words * 2;
                        for (r, (_, data)) in rec_ref.iter().enumerate() {
                            if byte_start < data.len() {
                                let avail = (data.len() - byte_start).min(byte_len);
                                if avail == byte_len {
                                    deinterleave_slice(
                                        &data[byte_start..byte_start + byte_len],
                                        &mut rhs_lo[r],
                                        &mut rhs_hi[r],
                                    );
                                } else {
                                    tmp_in.resize(byte_len, 0);
                                    tmp_in[..avail]
                                        .copy_from_slice(&data[byte_start..byte_start + avail]);
                                    tmp_in[avail..].fill(0);
                                    deinterleave_slice(&tmp_in, &mut rhs_lo[r], &mut rhs_hi[r]);
                                }
                            }
                        }
                        ch.rhs_lo = rhs_lo;
                        ch.rhs_hi = rhs_hi;
                    }

                    // Signal init completion so producer can publish batch 1 immediately.
                    {
                        let mut st = sync_mu_ref.lock().unwrap();
                        st.done_workers += 1;
                        if st.done_workers == active_workers {
                            sync_cv_ref.notify_all();
                        }
                    }

                    // Reusable L1-resident nibble scratch for up to `batch_cap` slices of a tile.
                    let mut nib_n0: Vec<Vec<u8>> =
                        (0..batch_cap).map(|_| vec![0u8; TILE_WORDS]).collect();
                    let mut nib_n1: Vec<Vec<u8>> =
                        (0..batch_cap).map(|_| vec![0u8; TILE_WORDS]).collect();
                    let mut nib_n2: Vec<Vec<u8>> =
                        (0..batch_cap).map(|_| vec![0u8; TILE_WORDS]).collect();
                    let mut nib_n3: Vec<Vec<u8>> =
                        (0..batch_cap).map(|_| vec![0u8; TILE_WORDS]).collect();

                    let mut seen_gen = 0usize;
                    let mut aborted = false;

                    loop {
                        let slot_idx = {
                            let mut st = sync_mu_ref.lock().unwrap();
                            while st.gen == seen_gen && !st.finished {
                                st = sync_cv_ref.wait(st).unwrap();
                            }
                            if st.cancelled {
                                aborted = true;
                                break;
                            }
                            if st.gen == seen_gen && st.finished {
                                break;
                            }
                            seen_gen = st.gen;
                            st.active_slot
                        };

                        {
                            let guard = slot_pair_ref[slot_idx].read().unwrap();
                            let n_in = guard.n_in_batch;
                            let tables = &guard.tables;
                            let coeffs = &guard.coeffs;

                            loop {
                                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                    aborted = true;
                                    break;
                                }
                                let cid = next_batch_ref.fetch_add(1, Ordering::AcqRel);
                                if cid >= num_chunks {
                                    break;
                                }
                                let mut ch = chunks_ref[cid].lock().unwrap();
                                let w_start = ch.w_start;
                                let my_words = ch.w_end - w_start;
                                let RepairChunk {
                                    ref mut rhs_lo,
                                    ref mut rhs_hi,
                                    ..
                                } = *ch;

                                let mut tw0 = 0usize;
                                while tw0 < my_words {
                                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                        aborted = true;
                                        break;
                                    }
                                    let tw_len = (my_words - tw0).min(TILE_WORDS);
                                    let abs_b0 = (w_start + tw0) * 2;
                                    let abs_b1 = abs_b0 + tw_len * 2;

                                    for sl in 0..n_in {
                                        split_interleaved_to_nibbles(
                                            &guard.bufs[sl][abs_b0..abs_b1],
                                            &mut nib_n0[sl][..tw_len],
                                            &mut nib_n1[sl][..tw_len],
                                            &mut nib_n2[sl][..tw_len],
                                            &mut nib_n3[sl][..tw_len],
                                        );
                                    }

                                    let mut r = 0usize;
                                    while r + 1 < m {
                                        let (lo_left, lo_right) = rhs_lo.split_at_mut(r + 1);
                                        let (hi_left, hi_right) = rhs_hi.split_at_mut(r + 1);
                                        let d0_lo = &mut lo_left[r][tw0..tw0 + tw_len];
                                        let d0_hi = &mut hi_left[r][tw0..tw0 + tw_len];
                                        let d1_lo = &mut lo_right[0][tw0..tw0 + tw_len];
                                        let d1_hi = &mut hi_right[0][tw0..tw0 + tw_len];

                                        for sl in 0..n_in {
                                            let base_idx = sl * m + r;
                                            let c0 = coeffs[base_idx];
                                            let c1 = coeffs[base_idx + 1];
                                            let n0 = &nib_n0[sl][..tw_len];
                                            let n1 = &nib_n1[sl][..tw_len];
                                            let n2 = &nib_n2[sl][..tw_len];
                                            let n3 = &nib_n3[sl][..tw_len];
                                            if c0 != 0 && c1 != 0 {
                                                gf_mul_add_planar_2out(
                                                    d0_lo,
                                                    d0_hi,
                                                    d1_lo,
                                                    d1_hi,
                                                    n0,
                                                    n1,
                                                    n2,
                                                    n3,
                                                    &tables[base_idx],
                                                    &tables[base_idx + 1],
                                                );
                                            } else if c0 != 0 {
                                                gf_mul_add_planar_1out(
                                                    d0_lo,
                                                    d0_hi,
                                                    n0,
                                                    n1,
                                                    n2,
                                                    n3,
                                                    &tables[base_idx],
                                                );
                                            } else if c1 != 0 {
                                                gf_mul_add_planar_1out(
                                                    d1_lo,
                                                    d1_hi,
                                                    n0,
                                                    n1,
                                                    n2,
                                                    n3,
                                                    &tables[base_idx + 1],
                                                );
                                            }
                                        }
                                        r += 2;
                                    }
                                    if r < m {
                                        let d0_lo = &mut rhs_lo[r][tw0..tw0 + tw_len];
                                        let d0_hi = &mut rhs_hi[r][tw0..tw0 + tw_len];
                                        for sl in 0..n_in {
                                            let base_idx = sl * m + r;
                                            if coeffs[base_idx] != 0 {
                                                gf_mul_add_planar_1out(
                                                    d0_lo,
                                                    d0_hi,
                                                    &nib_n0[sl][..tw_len],
                                                    &nib_n1[sl][..tw_len],
                                                    &nib_n2[sl][..tw_len],
                                                    &nib_n3[sl][..tw_len],
                                                    &tables[base_idx],
                                                );
                                            }
                                        }
                                    }

                                    tw0 += tw_len;
                                }
                                if aborted {
                                    break;
                                }
                            }
                        }

                        {
                            let mut st = sync_mu_ref.lock().unwrap();
                            st.done_workers += 1;
                            if aborted {
                                st.cancelled = true;
                            }
                            if st.done_workers == active_workers {
                                sync_cv_ref.notify_all();
                            }
                        }
                        if aborted {
                            break;
                        }
                    }

                    if aborted || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return;
                    }

                    // Final m x m multiply `recovered = mat_inv * rhs` dynamically stolen per chunk.
                    let mut rec_lo = vec![vec![0u8; TILE_WORDS]; m];
                    let mut rec_hi = vec![vec![0u8; TILE_WORDS]; m];
                    let mut r_n0 = vec![0u8; TILE_WORDS];
                    let mut r_n1 = vec![0u8; TILE_WORDS];
                    let mut r_n2 = vec![0u8; TILE_WORDS];
                    let mut r_n3 = vec![0u8; TILE_WORDS];

                    loop {
                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            return;
                        }
                        let cid = next_final_ref.fetch_add(1, Ordering::AcqRel);
                        if cid >= num_chunks {
                            break;
                        }
                        let mut ch = chunks_ref[cid].lock().unwrap();
                        let my_words = ch.w_end - ch.w_start;
                        let mut out_interleaved: Vec<Vec<u8>> =
                            (0..m).map(|_| vec![0u8; my_words * 2]).collect();

                        let mut tw0 = 0usize;
                        while tw0 < my_words {
                            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                return;
                            }
                            let tw_len = (my_words - tw0).min(TILE_WORDS);
                            for c in 0..m {
                                rec_lo[c][..tw_len].fill(0);
                                rec_hi[c][..tw_len].fill(0);
                            }
                            for r in 0..m {
                                split_planar_to_nibbles(
                                    &ch.rhs_lo[r][tw0..tw0 + tw_len],
                                    &ch.rhs_hi[r][tw0..tw0 + tw_len],
                                    &mut r_n0[..tw_len],
                                    &mut r_n1[..tw_len],
                                    &mut r_n2[..tw_len],
                                    &mut r_n3[..tw_len],
                                );
                                let mut c = 0usize;
                                while c + 1 < m {
                                    let (lo_left, lo_right) = rec_lo.split_at_mut(c + 1);
                                    let (hi_left, hi_right) = rec_hi.split_at_mut(c + 1);
                                    let d0_lo = &mut lo_left[c][..tw_len];
                                    let d0_hi = &mut hi_left[c][..tw_len];
                                    let d1_lo = &mut lo_right[0][..tw_len];
                                    let d1_hi = &mut hi_right[0][..tw_len];
                                    let k0 = inv_coeffs_ref[c][r];
                                    let k1 = inv_coeffs_ref[c + 1][r];
                                    if k0 != 0 && k1 != 0 {
                                        gf_mul_add_planar_2out(
                                            d0_lo,
                                            d0_hi,
                                            d1_lo,
                                            d1_hi,
                                            &r_n0[..tw_len],
                                            &r_n1[..tw_len],
                                            &r_n2[..tw_len],
                                            &r_n3[..tw_len],
                                            &inv_tables_ref[c][r],
                                            &inv_tables_ref[c + 1][r],
                                        );
                                    } else if k0 != 0 {
                                        gf_mul_add_planar_1out(
                                            d0_lo,
                                            d0_hi,
                                            &r_n0[..tw_len],
                                            &r_n1[..tw_len],
                                            &r_n2[..tw_len],
                                            &r_n3[..tw_len],
                                            &inv_tables_ref[c][r],
                                        );
                                    } else if k1 != 0 {
                                        gf_mul_add_planar_1out(
                                            d1_lo,
                                            d1_hi,
                                            &r_n0[..tw_len],
                                            &r_n1[..tw_len],
                                            &r_n2[..tw_len],
                                            &r_n3[..tw_len],
                                            &inv_tables_ref[c + 1][r],
                                        );
                                    }
                                    c += 2;
                                }
                                if c < m && inv_coeffs_ref[c][r] != 0 {
                                    gf_mul_add_planar_1out(
                                        &mut rec_lo[c][..tw_len],
                                        &mut rec_hi[c][..tw_len],
                                        &r_n0[..tw_len],
                                        &r_n1[..tw_len],
                                        &r_n2[..tw_len],
                                        &r_n3[..tw_len],
                                        &inv_tables_ref[c][r],
                                    );
                                }
                            }
                            let b0 = tw0 * 2;
                            let b1 = b0 + tw_len * 2;
                            for c in 0..m {
                                interleave_slice(
                                    &rec_lo[c][..tw_len],
                                    &rec_hi[c][..tw_len],
                                    &mut out_interleaved[c][b0..b1],
                                );
                            }
                            tw0 += tw_len;
                        }

                        ch.out_interleaved = out_interleaved;
                        ch.rhs_lo.clear();
                        ch.rhs_hi.clear();
                    }
                }));
            }

            // Producer loop on current thread: read next batch into inactive slot concurrently
            // while workers crunch the active slot.
            let mut next_write_slot = 0usize;
            for batch_indices in valid_slice_indices.chunks(batch_cap) {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    let mut st = sync_mu_ref.lock().unwrap();
                    st.cancelled = true;
                    st.finished = true;
                    sync_cv_ref.notify_all();
                    break;
                }

                // Fill `next_write_slot` while workers are busy on `1 - next_write_slot`.
                let mut fill_err: Option<NzbError> = None;
                {
                    let mut guard = slot_pair_ref[next_write_slot].write().unwrap();
                    guard.n_in_batch = 0;
                    guard.tables.clear();
                    guard.coeffs.clear();
                    for (slot, &gidx) in batch_indices.iter().enumerate() {
                        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                            fill_err = Some(NzbError::Cancelled);
                            break;
                        }
                        let gs = &global_slices[gidx];
                        let file = match open_ro_files.get_mut(&gs.filename) {
                            Some(f) => f,
                            None => match File::open(work_dir.join(&gs.filename)) {
                                Ok(f) => {
                                    open_ro_files.insert(gs.filename.clone(), f);
                                    open_ro_files.get_mut(&gs.filename).unwrap()
                                }
                                Err(e) => {
                                    fill_err = Some(e.into());
                                    break;
                                }
                            },
                        };
                        let base_off = (gs.local_idx as u64) * set.slice_size + (stripe_off as u64);
                        let buf = &mut guard.bufs[slot][..stripe_len];
                        if base_off < gs.file_len {
                            let read_len = ((gs.file_len - base_off).min(stripe_len as u64)) as usize;
                            if let Err(e) = file
                                .seek(SeekFrom::Start(base_off))
                                .and_then(|_| file.read_exact(&mut buf[..read_len]))
                            {
                                fill_err = Some(e.into());
                                break;
                            }
                            disk_read_bytes += read_len as u64;
                            if read_len < stripe_len {
                                buf[read_len..].fill(0);
                            }
                        } else {
                            buf.fill(0);
                        }
                        let base = constants[gidx];
                        for &(exp, _) in rec_ref {
                            let coeff = gf_pow(base, exp);
                            guard.coeffs.push(coeff);
                            guard.tables.push(build_nibble_table(coeff));
                        }
                        guard.n_in_batch += 1;
                    }
                }

                if let Some(err) = fill_err {
                    io_error = Some(err);
                    let mut st = sync_mu_ref.lock().unwrap();
                    st.cancelled = true;
                    st.finished = true;
                    sync_cv_ref.notify_all();
                    break;
                }

                // Wait for workers to finish the previous batch (or initial rhs setup) before publishing.
                {
                    let mut st = sync_mu_ref.lock().unwrap();
                    while st.done_workers < active_workers && !st.cancelled {
                        st = sync_cv_ref.wait(st).unwrap();
                    }
                    if st.cancelled {
                        st.finished = true;
                        sync_cv_ref.notify_all();
                        break;
                    }
                    next_batch_ref.store(0, Ordering::Release);
                    st.active_slot = next_write_slot;
                    st.done_workers = 0;
                    st.gen += 1;
                    sync_cv_ref.notify_all();
                }
                next_write_slot ^= 1;
            }

            // Signal completion once final batch finishes.
            {
                let mut st = sync_mu_ref.lock().unwrap();
                while st.done_workers < active_workers && !st.cancelled {
                    st = sync_cv_ref.wait(st).unwrap();
                }
                st.finished = true;
                sync_cv_ref.notify_all();
            }

            for h in handles {
                h.join().expect("PAR2 repair worker panicked");
            }
        });

        if let Some(err) = io_error {
            return Err(err);
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed))
            || sync_mu.lock().unwrap().cancelled
        {
            return Err(NzbError::Cancelled);
        }

        // Gather interleaved chunks and update per-slice MD5 + CRC32 hashers in parallel across `c in 0..m`.
        let chunks_done: Vec<RepairChunk> = chunks
            .into_iter()
            .map(|ch| ch.into_inner().unwrap())
            .collect();
        let groups_per_worker = md5_groups.len().div_ceil(threads.max(1));
        let per_worker = groups_per_worker * 4;
        std::thread::scope(|s| {
            let chunks_ro = &chunks_done;
            for (worker, ((stripes, crcs), hashers)) in recovered_stripes
                .chunks_mut(per_worker)
                .zip(crc_hashers.chunks_mut(per_worker))
                .zip(md5_groups.chunks_mut(groups_per_worker))
                .enumerate()
            {
                s.spawn(move || {
                    for (i, (stripe, crc)) in stripes.iter_mut().zip(crcs).enumerate() {
                        let column = worker * per_worker + i;
                        for ch in chunks_ro {
                            stripe[ch.w_start * 2..ch.w_end * 2]
                                .copy_from_slice(&ch.out_interleaved[column]);
                        }
                        crc.update(stripe);
                    }
                    for (group, stripes) in hashers.iter_mut().zip(stripes.chunks(4)) {
                        group.update(stripes);
                    }
                });
            }
        });

        for (c, &gidx) in missing_indices.iter().enumerate() {
            let gs = &global_slices[gidx];

            let fpath = work_dir.join(&gs.filename);
            let file = match rw_files.get_mut(&gs.filename) {
                Some(f) => f,
                None => {
                    let f = if in_place && fpath.exists() {
                        OpenOptions::new().read(true).write(true).open(&fpath)?
                    } else {
                        OpenOptions::new()
                            .create(true)
                            .truncate(false)
                            .read(true)
                            .write(true)
                            .open(&fpath)?
                    };
                    rw_files.insert(gs.filename.clone(), f);
                    rw_files.get_mut(&gs.filename).unwrap()
                }
            };
            let abs_off = (gs.local_idx as u64) * set.slice_size + (stripe_off as u64);
            if abs_off < gs.file_len {
                let write_len = ((gs.file_len - abs_off).min(stripe_len as u64)) as usize;
                file.seek(SeekFrom::Start(abs_off))?;
                file.write_all(&recovered_stripes[c][..write_len])?;
                repaired_files_set.insert(gs.filename.clone());
            }
        }

        stripe_off += stripe_len;
    }

    drop(open_ro_files);

    // Ensure exact target lengths & flush
    for fid in &set.recovery_file_ids {
        if let Some(desc) = set.files.get(fid) {
            if let Some(f) = rw_files.get_mut(&desc.filename) {
                f.set_len(desc.length)?;
                f.sync_data()?;
            }
        }
    }
    drop(rw_files);

    // Post-repair verification:
    // 1. Verify every reconstructed slice's in-memory MD5 + CRC32 against IFSC checksums (0 extra reads!).
    // 2. For any file lacking complete IFSC checksums, fall back to bounded 256 KiB streaming MD5.
    let mut verified_after = true;
    let md5s = md5_groups.into_iter().flat_map(RepairMd5::finish);
    for (c, (md5, crc_h)) in md5s.zip(crc_hashers).enumerate() {
        let gs = &global_slices[missing_indices[c]];
        if let Some(csums) = set.checksums.get(&gs.file_id) {
            if let Some(expected) = csums.get(gs.local_idx) {
                let actual = Par2SliceChecksum {
                    md5,
                    crc32: crc_h.finalize(),
                };
                if actual != *expected {
                    verified_after = false;
                    break;
                }
            }
        }
    }

    if verified_after {
        for fid in &set.recovery_file_ids {
            if let Some(desc) = set.files.get(fid) {
                let fpath = work_dir.join(&desc.filename);
                if !fpath.exists() {
                    verified_after = false;
                    break;
                }
                let num_slices = desc.length.div_ceil(set.slice_size) as usize;
                let has_full_ifsc = set
                    .checksums
                    .get(fid)
                    .map(|v| v.len() == num_slices)
                    .unwrap_or(false);
                if has_full_ifsc {
                    if std::fs::metadata(&fpath)?.len() != desc.length {
                        verified_after = false;
                        break;
                    }
                } else {
                    let (ok, read_bytes) =
                        verify_file_md5_streaming(&fpath, desc.length, &desc.hash_full)?;
                    disk_read_bytes += read_bytes;
                    if !ok {
                        verified_after = false;
                        break;
                    }
                }
            }
        }
    }

    if !verified_after {
        return Err(NzbError::Par2(
            "Post-repair MD5 verification failed".into(),
        ));
    }

    Ok(Par2RepairReport {
        set_id: set.set_id_hex(),
        repaired_slices: m,
        repaired_files: repaired_files_set.into_iter().collect(),
        in_place,
        verified_after_repair: verified_after,
        disk_read_bytes,
    })
}

/// Pure-Rust PAR2 creator (generates spec-compliant index `.par2` + recovery volumes `.volXX+YY.par2`).
/// Allows 100% self-contained generation of genuine PAR2 sets without external `par2create`!
pub fn create_par2_set(
    files: &[PathBuf],
    output_dir: &Path,
    base_name: &str,
    slice_size: u64,
    recovery_volumes: &[(u32, u32)], // Vec of (start_exponent, slice_count)
) -> Result<Vec<PathBuf>> {
    // PAR2 requires slice_size to be a multiple of 4
    let slice_size = slice_size.max(4).div_ceil(4) * 4;
    std::fs::create_dir_all(output_dir)?;

    struct FileMeta {
        path: PathBuf,
        filename: String,
        length: u64,
        hash_full: [u8; 16],
        hash_16k: [u8; 16],
        file_id: [u8; 16],
        checksums: Vec<Par2SliceChecksum>,
    }

    let mut metas = Vec::new();
    for p in files {
        let filename = p
            .file_name()
            .ok_or_else(|| NzbError::Par2("Invalid file path".into()))?
            .to_string_lossy()
            .into_owned();
        let data = std::fs::read(p)?;
        let length = data.len() as u64;
        let hash_full: [u8; 16] = Md5::digest(&data).into();
        let hash_16k: [u8; 16] = Md5::digest(&data[..data.len().min(16384)]).into();
        let mut id_hasher = Md5::new();
        id_hasher.update(hash_16k);
        id_hasher.update(length.to_le_bytes());
        id_hasher.update(filename.as_bytes());
        let file_id: [u8; 16] = id_hasher.finalize().into();

        let num_slices = length.div_ceil(slice_size) as usize;
        let mut checksums = Vec::with_capacity(num_slices);
        for sidx in 0..num_slices {
            let start = (sidx as u64 * slice_size) as usize;
            let end = ((sidx as u64 + 1) * slice_size).min(length) as usize;
            checksums.push(compute_slice_checksum(&data[start..end], slice_size as usize));
        }

        metas.push(FileMeta {
            path: p.clone(),
            filename,
            length,
            hash_full,
            hash_16k,
            file_id,
            checksums,
        });
    }

    // Sort by file_id per PAR2 spec
    metas.sort_by_key(|m| m.file_id);

    // Build Main packet body & derive set_id = MD5(main_body)
    let mut main_body = Vec::new();
    main_body.extend_from_slice(&slice_size.to_le_bytes());
    main_body.extend_from_slice(&(metas.len() as u32).to_le_bytes());
    for m in &metas {
        main_body.extend_from_slice(&m.file_id);
    }
    let set_id: [u8; 16] = Md5::digest(&main_body).into();

    let make_packet = |pkt_type: &[u8; 16], body: &[u8]| -> Vec<u8> {
        // Pad body to multiple of 4
        let pad_len = (4 - (body.len() % 4)) % 4;
        let total_len = (64 + body.len() + pad_len) as u64;
        let mut content = Vec::with_capacity(32 + body.len() + pad_len);
        content.extend_from_slice(&set_id);
        content.extend_from_slice(pkt_type);
        content.extend_from_slice(body);
        content.resize(content.len() + pad_len, 0);
        let hash: [u8; 16] = Md5::digest(&content).into();

        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.extend_from_slice(PAR2_MAGIC);
        pkt.extend_from_slice(&total_len.to_le_bytes());
        pkt.extend_from_slice(&hash);
        pkt.extend_from_slice(&content);
        pkt
    };

    let main_pkt = make_packet(TYPE_MAIN, &main_body);
    let creator_pkt = make_packet(TYPE_CREATOR, b"NZBrush Pure-Rust PAR2");
    let mut meta_packets = Vec::new();
    meta_packets.extend_from_slice(&main_pkt);
    for m in &metas {
        let mut fd_body = Vec::new();
        fd_body.extend_from_slice(&m.file_id);
        fd_body.extend_from_slice(&m.hash_full);
        fd_body.extend_from_slice(&m.hash_16k);
        fd_body.extend_from_slice(&m.length.to_le_bytes());
        fd_body.extend_from_slice(m.filename.as_bytes());
        meta_packets.extend_from_slice(&make_packet(TYPE_FILEDESC, &fd_body));

        let mut ifsc_body = Vec::new();
        ifsc_body.extend_from_slice(&m.file_id);
        for cs in &m.checksums {
            ifsc_body.extend_from_slice(&cs.md5);
            ifsc_body.extend_from_slice(&cs.crc32.to_le_bytes());
        }
        meta_packets.extend_from_slice(&make_packet(TYPE_IFSC, &ifsc_body));
    }
    meta_packets.extend_from_slice(&creator_pkt);

    let mut created_paths = Vec::new();
    let index_path = output_dir.join(format!("{base_name}.par2"));
    std::fs::write(&index_path, &meta_packets)?;
    created_paths.push(index_path);

    // Load all input slices in order
    let mut all_slices: Vec<Vec<u8>> = Vec::new();
    for m in &metas {
        let data = std::fs::read(&m.path)?;
        let num_slices = m.length.div_ceil(slice_size) as usize;
        for sidx in 0..num_slices {
            let start = (sidx as u64 * slice_size) as usize;
            let end = ((sidx as u64 + 1) * slice_size).min(m.length) as usize;
            let mut s = vec![0u8; slice_size as usize];
            s[..end - start].copy_from_slice(&data[start..end]);
            all_slices.push(s);
        }
    }
    let constants = input_slice_constants(all_slices.len());

    for &(start_exp, count) in recovery_volumes {
        let mut vol_bytes = Vec::new();
        for offset in 0..count {
            let exp = start_exp + offset;
            let mut rec_data = vec![0u8; slice_size as usize];
            for (k, slice) in all_slices.iter().enumerate() {
                let coeff = gf_pow(constants[k], exp);
                gf_mul_add_slice(&mut rec_data, slice, coeff);
            }
            let mut body = Vec::with_capacity(4 + slice_size as usize);
            body.extend_from_slice(&exp.to_le_bytes());
            body.extend_from_slice(&rec_data);
            vol_bytes.extend_from_slice(&make_packet(TYPE_RECV_SLIC, &body));
        }
        // Include metadata copies in recovery volume just like par2cmdline
        vol_bytes.extend_from_slice(&meta_packets);
        let vol_path = output_dir.join(format!(
            "{base_name}.vol{start_exp:02}+{count:02}.par2"
        ));
        std::fs::write(&vol_path, &vol_bytes)?;
        created_paths.push(vol_path);
    }

    Ok(created_paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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
            spec.checksums[lane] =
                compute_slice_checksum(&data[lane * size..(lane + 1) * size], size);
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

        let par2_paths =
            create_par2_set(&[f1.clone(), f2.clone()], dir.path(), "test", 512, &[(0, 2), (2, 2)])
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

    #[cfg(target_arch = "x86_64")]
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
                assert_eq!(fast_dst, ref_dst, "fast mismatch len={len} coeff={coeff:#x}");

                let mut tbl_dst = init_dst.clone();
                if coeff == 0 {
                    // unchanged
                } else if coeff == 1 {
                    gf_xor_slice(&mut tbl_dst, &src);
                } else {
                    gf_mul_add_slice_table(&mut tbl_dst, &src, coeff);
                }
                assert_eq!(tbl_dst, ref_dst, "table mismatch len={len} coeff={coeff:#x}");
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
        let data1: Vec<u8> = (0..(16 * 1024)).map(|i| ((i * 37 + 5) % 256) as u8).collect();
        let data2: Vec<u8> = (0..(8 * 1024)).map(|i| ((i * 19 + 9) % 256) as u8).collect();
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
        assert_eq!(refresh_recovery_slices(&mut set, &mut vrep, dir.path()).unwrap(), 0);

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
        let data: Vec<u8> = (0..(4 * 8192)).map(|i| ((i * 29 + 3) % 256) as u8).collect();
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
        let data_lens = [0usize, 1, 3, 17, 255, 511, 512, 4095, 4096, 4097, 8193, 9999, 16_384];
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
        for &len in &[0usize, 1, 13, 4095, 4096, 4097, 8192, 12_289, 16_383, 16_384] {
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
        for (sidx, (start, end)) in [(0usize, 1024usize), (1024, 2048), (2048, 3072), (3072, 3500)]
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
                crate::storage::crc32_combine(c1, c2, (data.len() - cut) as u64),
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
        let left_assoc = crate::storage::crc32_combine(
            crate::storage::crc32_combine(c0, c1, p1.len() as u64),
            c2,
            p2.len() as u64,
        );
        let right_assoc = crate::storage::crc32_combine(
            c0,
            crate::storage::crc32_combine(c1, c2, p2.len() as u64),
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
                        runs[pos] =
                            (s1, l1 + l2, crate::storage::crc32_combine(c1, c2, l2 as u64));
                        runs.remove(pos + 1);
                    }
                }
                if pos > 0 {
                    let (s1, l1, c1) = runs[pos - 1];
                    let (s2, l2, c2) = runs[pos];
                    if s1 + l1 == s2 {
                        runs[pos - 1] =
                            (s1, l1 + l2, crate::storage::crc32_combine(c1, c2, l2 as u64));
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
        assert!(sv.partial_crcs.is_empty());
    }

    #[test]
    fn test_streaming_crc_fragments_unaligned_large_slices_out_of_order_zero_reread() {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("unaligned_payload.bin");
        let slice_size = 1_000_000u64;
        let article_size = 768_000usize;
        // 3 full slices (3,000,000) + short final slice (412,345) = 3,412,345 bytes
        let total_len = 3_412_345usize;
        let data: Vec<u8> = (0..total_len).map(|i| ((i * 37 + 19) % 256) as u8).collect();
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
        assert!(sv.partial_crcs.is_empty());
    }

    #[test]
    fn test_streaming_crc_fragments_catches_unaligned_corruption_and_repairs() {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("corrupt_unaligned.bin");
        let slice_size = 1_000_000u64;
        let article_size = 768_000usize;
        let total_len = 3_412_345usize;
        let orig_data: Vec<u8> = (0..total_len).map(|i| ((i * 53 + 29) % 256) as u8).collect();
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
            let init0: Vec<u8> = (0..byte_len)
                .map(|i| ((i * 43 + 7) & 0xFF) as u8)
                .collect();
            let init1: Vec<u8> = (0..byte_len)
                .map(|i| ((i * 29 + 53) & 0xFF) as u8)
                .collect();

            for &(c0, c1) in &[(0u16, 1u16), (1, 0xFFFF), (0x1234, 0xABCD), (0x8001, 0x0002)] {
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
                    &mut d0_lo,
                    &mut d0_hi,
                    &mut d1_lo,
                    &mut d1_hi,
                    &n0,
                    &n1,
                    &n2,
                    &n3,
                    &t0,
                    &t1,
                );

                let mut out0 = vec![0u8; byte_len];
                let mut out1 = vec![0u8; byte_len];
                interleave_slice(&d0_lo, &d0_hi, &mut out0);
                interleave_slice(&d1_lo, &d1_hi, &mut out1);
                assert_eq!(out0, ref0, "2out lane 0 mismatch for len={byte_len} c0={c0:#x}");
                assert_eq!(out1, ref1, "2out lane 1 mismatch for len={byte_len} c1={c1:#x}");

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

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_x86_ssse3_and_avx2_planar_kernels_match_reference() {
        for &words in &[16usize, 31, 32, 33, 64, 129, 1024, 1025] {
            let byte_len = words * 2;
            let src: Vec<u8> = (0..byte_len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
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
                        let (a, b, c, d) = (n0[i] as usize, n1[i] as usize, n2[i] as usize, n3[i] as usize);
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
                        let (a, b, c, d) = (n0[i] as usize, n1[i] as usize, n2[i] as usize, n3[i] as usize);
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
}
