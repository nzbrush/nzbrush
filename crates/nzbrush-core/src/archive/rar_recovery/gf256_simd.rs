//! GF(2^8) (polynomial 0x11D) multiply-accumulate `dst ^= coeff * src` for RAR recovery data.
//!
//! Multiplication by a constant is linear over GF(2), so a product splits into the low and
//! high nibble contributions: `c*x = c*(x & 15) ^ c*(x & 0xF0)`. The SIMD kernels look both
//! up with 16-entry byte shuffles (`tbl` / `pshufb`). With GFNI the whole map is one 8x8 bit
//! matrix applied by `gf2p8affineqb`.
//!
//! | dispatch level     | kernel                                   |
//! |--------------------|------------------------------------------|
//! | NEON               | `vqtbl1q_u8`, 32 bytes per step          |
//! | AVX-512BW + GFNI   | `vgf2p8affineqb zmm`, 64 bytes per step  |
//! | AVX2 + GFNI        | `vgf2p8affineqb ymm`, 32 bytes per step  |
//! | AVX-512BW          | `vpshufb zmm`                            |
//! | AVX2               | `vpshufb ymm`                            |
//! | SSSE3              | `pshufb xmm`                             |
//! | SSE2 / scalar      | 256-entry product table                  |

use crate::simd::{SimdCaps, SimdLevel};

/// Plain shift-and-add product in GF(2^8)/0x11D (table setup only).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

/// `lo[x] = c*x`, `hi[x] = c*(x << 4)` for `x < 16`.
fn nibble_tables(coeff: u8) -> ([u8; 16], [u8; 16]) {
    (
        std::array::from_fn(|x| gmul(coeff, x as u8)),
        std::array::from_fn(|x| gmul(coeff, (x as u8) << 4)),
    )
}

/// `gf2p8affineqb` matrix for `x -> coeff * x` (columns are `coeff * 2^j`).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
fn affine_matrix(coeff: u8) -> u64 {
    crate::simd::gf2p8_affine_from_cols(std::array::from_fn(|j| gmul(coeff, 1 << j)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kernel {
    Scalar,
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Neon,
    #[cfg(target_arch = "x86_64")]
    Ssse3,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(target_arch = "x86_64")]
    Avx2Gfni,
    #[cfg(target_arch = "x86_64")]
    Avx512Gfni,
}

impl Kernel {
    fn for_caps(caps: SimdCaps) -> Self {
        #[cfg(target_arch = "x86_64")]
        if caps.gfni() {
            return if caps.avx512() {
                Kernel::Avx512Gfni
            } else {
                Kernel::Avx2Gfni
            };
        }
        match caps.level {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            SimdLevel::Neon => Kernel::Neon,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Avx512 => Kernel::Avx512,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Avx2 => Kernel::Avx2,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Ssse3 => Kernel::Ssse3,
            _ => Kernel::Scalar,
        }
    }
}

/// `dst[i] ^= coeff * src[i]` over GF(2^8)/0x11D for `i < min(len)`.
pub(super) fn mul_acc(dst: &mut [u8], src: &[u8], coeff: u8) {
    mul_acc_with(crate::simd::caps(), dst, src, coeff)
}

fn mul_acc_with(caps: SimdCaps, dst: &mut [u8], src: &[u8], coeff: u8) {
    let len = dst.len().min(src.len());
    let (dst, src) = (&mut dst[..len], &src[..len]);
    if coeff == 0 || len == 0 {
        return;
    }
    if coeff == 1 {
        xor_into(dst, src);
        return;
    }
    let kernel = Kernel::for_caps(caps);
    if kernel == Kernel::Scalar || len < 32 {
        return mul_acc_scalar(dst, src, coeff);
    }
    let (lo, hi) = nibble_tables(coeff);
    // SAFETY: each kernel is only selected after `crate::simd` confirmed its instruction set;
    // kernels process whole vectors of the equally long slices and return the bytes done.
    let done = unsafe {
        match kernel {
            Kernel::Scalar => 0,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Kernel::Neon => neon(dst, src, &lo, &hi),
            #[cfg(target_arch = "x86_64")]
            Kernel::Ssse3 => x86::ssse3(dst, src, &lo, &hi),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2 => x86::avx2(dst, src, &lo, &hi),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512 => x86::avx512(dst, src, &lo, &hi),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2Gfni => x86::avx2_gfni(dst, src, affine_matrix(coeff)),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512Gfni => x86::avx512_gfni(dst, src, affine_matrix(coeff)),
        }
    };
    for (d, &s) in dst[done..].iter_mut().zip(&src[done..]) {
        *d ^= lo[(s & 15) as usize] ^ hi[(s >> 4) as usize];
    }
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    let (d8, dt) = dst.as_chunks_mut::<8>();
    let (s8, st) = src.as_chunks::<8>();
    for (d, s) in d8.iter_mut().zip(s8) {
        *d = (u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s)).to_ne_bytes();
    }
    for (d, &s) in dt.iter_mut().zip(st) {
        *d ^= s;
    }
}

fn mul_acc_scalar(dst: &mut [u8], src: &[u8], coeff: u8) {
    if dst.len() < 256 {
        let (lo, hi) = nibble_tables(coeff);
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= lo[(s & 15) as usize] ^ hi[(s >> 4) as usize];
        }
        return;
    }
    let (lo, hi) = nibble_tables(coeff);
    let tbl: [u8; 256] = std::array::from_fn(|x| lo[x & 15] ^ hi[x >> 4]);
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= tbl[s as usize];
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn neon(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
    use std::arch::aarch64::*;
    let (tl, th) = (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr()));
    let mask = vdupq_n_u8(15);
    let n = dst.len() & !31;
    let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
    let mut i = 0;
    while i < n {
        for k in [0usize, 16] {
            let x = vld1q_u8(s.add(i + k));
            let p = veorq_u8(
                vqtbl1q_u8(tl, vandq_u8(x, mask)),
                vqtbl1q_u8(th, vshrq_n_u8::<4>(x)),
            );
            vst1q_u8(d.add(i + k), veorq_u8(vld1q_u8(d.add(i + k)), p));
        }
        i += 32;
    }
    n
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;

    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn ssse3(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
        let (tl, th) = (
            _mm_loadu_si128(lo.as_ptr().cast()),
            _mm_loadu_si128(hi.as_ptr().cast()),
        );
        let mask = _mm_set1_epi8(15);
        let n = dst.len() & !15;
        let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
        let mut i = 0;
        while i < n {
            let x = _mm_loadu_si128(s.add(i).cast());
            let l = _mm_shuffle_epi8(tl, _mm_and_si128(x, mask));
            let h = _mm_shuffle_epi8(th, _mm_and_si128(_mm_srli_epi16::<4>(x), mask));
            let o = _mm_loadu_si128(d.add(i).cast());
            _mm_storeu_si128(d.add(i).cast(), _mm_xor_si128(o, _mm_xor_si128(l, h)));
            i += 16;
        }
        n
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn avx2(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
        let tl = _mm256_broadcastsi128_si256(_mm_loadu_si128(lo.as_ptr().cast()));
        let th = _mm256_broadcastsi128_si256(_mm_loadu_si128(hi.as_ptr().cast()));
        let mask = _mm256_set1_epi8(15);
        let n = dst.len() & !31;
        let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
        let mut i = 0;
        while i < n {
            let x = _mm256_loadu_si256(s.add(i).cast());
            let l = _mm256_shuffle_epi8(tl, _mm256_and_si256(x, mask));
            let h = _mm256_shuffle_epi8(th, _mm256_and_si256(_mm256_srli_epi16::<4>(x), mask));
            let o = _mm256_loadu_si256(d.add(i).cast());
            _mm256_storeu_si256(d.add(i).cast(), _mm256_xor_si256(o, _mm256_xor_si256(l, h)));
            i += 32;
        }
        n
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
    pub(super) unsafe fn avx512(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) -> usize {
        let tl = _mm512_broadcast_i32x4(_mm_loadu_si128(lo.as_ptr().cast()));
        let th = _mm512_broadcast_i32x4(_mm_loadu_si128(hi.as_ptr().cast()));
        let mask = _mm512_set1_epi8(15);
        let n = dst.len() & !63;
        let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
        let mut i = 0;
        while i < n {
            let x = _mm512_loadu_si512(s.add(i).cast());
            let l = _mm512_shuffle_epi8(tl, _mm512_and_si512(x, mask));
            let h = _mm512_shuffle_epi8(th, _mm512_and_si512(_mm512_srli_epi16::<4>(x), mask));
            let o = _mm512_loadu_si512(d.add(i).cast());
            // 0x96 = three-way XOR.
            _mm512_storeu_si512(d.add(i).cast(), _mm512_ternarylogic_epi32::<0x96>(o, l, h));
            i += 64;
        }
        n
    }

    #[target_feature(enable = "gfni,avx2")]
    pub(super) unsafe fn avx2_gfni(dst: &mut [u8], src: &[u8], matrix: u64) -> usize {
        let m = _mm256_set1_epi64x(matrix as i64);
        let n = dst.len() & !31;
        let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
        let mut i = 0;
        while i < n {
            let p = _mm256_gf2p8affine_epi64_epi8::<0>(_mm256_loadu_si256(s.add(i).cast()), m);
            let o = _mm256_loadu_si256(d.add(i).cast());
            _mm256_storeu_si256(d.add(i).cast(), _mm256_xor_si256(o, p));
            i += 32;
        }
        n
    }

    #[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx2")]
    pub(super) unsafe fn avx512_gfni(dst: &mut [u8], src: &[u8], matrix: u64) -> usize {
        let m = _mm512_set1_epi64(matrix as i64);
        let n = dst.len() & !63;
        let (d, s) = (dst.as_mut_ptr(), src.as_ptr());
        let mut i = 0;
        while i < n {
            let p = _mm512_gf2p8affine_epi64_epi8::<0>(_mm512_loadu_si512(s.add(i).cast()), m);
            let o = _mm512_loadu_si512(d.add(i).cast());
            _mm512_storeu_si512(d.add(i).cast(), _mm512_xor_si512(o, p));
            i += 64;
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn affine_matrix_reproduces_field_multiplication() {
        for c in 0..=255u8 {
            let m = affine_matrix(c);
            for x in 0..=255u8 {
                assert_eq!(
                    crate::simd::gf2p8_affine_model(x, m),
                    gmul(c, x),
                    "c={c} x={x}"
                );
            }
        }
    }

    #[test]
    fn gmul_matches_log_exp_tables() {
        let gf = super::super::galois::gf256();
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(gmul(a, b), gf.mul(a, b));
            }
        }
    }

    #[test]
    fn every_simd_level_matches_scalar() {
        let mut x = 0x9E37_79B9u32;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        };
        let src: Vec<u8> = (0..4099).map(|_| next()).collect();
        let base: Vec<u8> = (0..4099).map(|_| next()).collect();
        for caps in crate::simd::all_supported() {
            for &coeff in &[0u8, 1, 2, 3, 0x1D, 0x80, 0xFF, 0x53] {
                for &(off, len) in &[
                    (0usize, 0usize),
                    (0, 1),
                    (3, 31),
                    (1, 32),
                    (5, 33),
                    (7, 64),
                    (0, 4099),
                    (9, 4000),
                ] {
                    let mut want = base.clone();
                    for i in 0..len {
                        want[off + i] ^= gmul(coeff, src[off + i]);
                    }
                    let mut got = base.clone();
                    mul_acc_with(caps, &mut got[off..off + len], &src[off..off + len], coeff);
                    assert_eq!(
                        got,
                        want,
                        "{} coeff={coeff} off={off} len={len}",
                        caps.describe()
                    );
                }
            }
        }
    }
}
