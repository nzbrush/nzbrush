//! Multi-buffer MD5 (RFC 1321): up to [`MAX_LANES`] independent, equally long streams hashed
//! side by side in SIMD lanes.
//!
//! One MD5 stream is a strict dependency chain, so a single vector of lanes is latency-bound.
//! The kernels therefore run several independent vectors ("chains") interleaved:
//!
//! | dispatch level | kernel                         | lanes per pass |
//! |----------------|--------------------------------|----------------|
//! | NEON           | 4 chains x `uint32x4_t`        | 16             |
//! | AVX-512 F/BW/VL| 1 chain x `__m512i` (vprold, vpternlogd) | 16   |
//! | AVX2           | 2 chains x `__m256i`           | 16             |
//! | SSE2 / SSSE3   | 2 chains x `__m128i`           | 8              |
//! | scalar         | 2 chains x `u32`               | 2              |
//!
//! Unused lanes of a pass alias lane 0's input; their results are discarded.

use crate::simd::{SimdCaps, SimdLevel};

/// Maximum number of streams one [`MultiMd5`] carries.
pub(crate) const MAX_LANES: usize = 16;

const INIT: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

/// One SIMD vector of 32-bit MD5 lanes (or a group of independent vectors).
trait Lane: Copy {
    const N: usize;
    /// Load `N` consecutive state words.
    unsafe fn load(src: *const u32) -> Self;
    unsafe fn store(self, dst: *mut u32);
    /// Message words 0..16 of one 64-byte block per lane, transposed into lanes.
    /// `ptrs` holds `N` pointers, each to >= `off + 64` readable bytes.
    unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16];
    fn splat(k: u32) -> Self;
    fn add(self, o: Self) -> Self;
    fn rotl<const L: i32, const R: i32>(self) -> Self;
    /// `b ? c : d`
    fn f(b: Self, c: Self, d: Self) -> Self;
    /// `d ? b : c`
    fn g(b: Self, c: Self, d: Self) -> Self;
    fn h(b: Self, c: Self, d: Self) -> Self;
    /// `c ^ (b | !d)`
    fn i(b: Self, c: Self, d: Self) -> Self;
}

#[inline(always)]
unsafe fn rd32(p: *const u8) -> u32 {
    u32::from_le_bytes(std::ptr::read_unaligned(p.cast::<[u8; 4]>()))
}

impl Lane for u32 {
    const N: usize = 1;
    #[inline(always)]
    unsafe fn load(src: *const u32) -> Self {
        *src
    }
    #[inline(always)]
    unsafe fn store(self, dst: *mut u32) {
        *dst = self;
    }
    #[inline(always)]
    unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16] {
        let p = (*ptrs).add(off);
        std::array::from_fn(|w| rd32(p.add(4 * w)))
    }
    #[inline(always)]
    fn splat(k: u32) -> Self {
        k
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        self.wrapping_add(o)
    }
    #[inline(always)]
    fn rotl<const L: i32, const R: i32>(self) -> Self {
        self.rotate_left(L as u32)
    }
    #[inline(always)]
    fn f(b: Self, c: Self, d: Self) -> Self {
        d ^ (b & (c ^ d))
    }
    #[inline(always)]
    fn g(b: Self, c: Self, d: Self) -> Self {
        c ^ (d & (b ^ c))
    }
    #[inline(always)]
    fn h(b: Self, c: Self, d: Self) -> Self {
        b ^ c ^ d
    }
    #[inline(always)]
    fn i(b: Self, c: Self, d: Self) -> Self {
        c ^ (b | !d)
    }
}

/// Two independent chains side by side (`2 * V::N` lanes).
#[derive(Clone, Copy)]
struct Pair<V>(V, V);

impl<V: Lane> Lane for Pair<V> {
    const N: usize = 2 * V::N;
    #[inline(always)]
    unsafe fn load(src: *const u32) -> Self {
        Pair(V::load(src), V::load(src.add(V::N)))
    }
    #[inline(always)]
    unsafe fn store(self, dst: *mut u32) {
        self.0.store(dst);
        self.1.store(dst.add(V::N));
    }
    #[inline(always)]
    unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16] {
        let a = V::load_block(ptrs, off);
        let b = V::load_block(ptrs.add(V::N), off);
        std::array::from_fn(|w| Pair(a[w], b[w]))
    }
    #[inline(always)]
    fn splat(k: u32) -> Self {
        Pair(V::splat(k), V::splat(k))
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        Pair(self.0.add(o.0), self.1.add(o.1))
    }
    #[inline(always)]
    fn rotl<const L: i32, const R: i32>(self) -> Self {
        Pair(self.0.rotl::<L, R>(), self.1.rotl::<L, R>())
    }
    #[inline(always)]
    fn f(b: Self, c: Self, d: Self) -> Self {
        Pair(V::f(b.0, c.0, d.0), V::f(b.1, c.1, d.1))
    }
    #[inline(always)]
    fn g(b: Self, c: Self, d: Self) -> Self {
        Pair(V::g(b.0, c.0, d.0), V::g(b.1, c.1, d.1))
    }
    #[inline(always)]
    fn h(b: Self, c: Self, d: Self) -> Self {
        Pair(V::h(b.0, c.0, d.0), V::h(b.1, c.1, d.1))
    }
    #[inline(always)]
    fn i(b: Self, c: Self, d: Self) -> Self {
        Pair(V::i(b.0, c.0, d.0), V::i(b.1, c.1, d.1))
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod neon {
    use super::Lane;
    use std::arch::aarch64::*;

    #[derive(Clone, Copy)]
    pub(super) struct V(uint32x4_t);

    // SAFETY (all methods): only instantiated inside `#[target_feature(enable = "neon")]`
    // kernels selected after NEON was confirmed by `crate::simd`.
    impl Lane for V {
        const N: usize = 4;
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            V(vld1q_u32(src))
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            vst1q_u32(dst, self.0)
        }
        #[inline(always)]
        unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16] {
            crate::simd::neon::load_rows4x16(|j| (*ptrs.add(j)).add(off)).map(V)
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { V(vdupq_n_u32(k)) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            unsafe { V(vaddq_u32(self.0, o.0)) }
        }
        #[inline(always)]
        fn rotl<const L: i32, const R: i32>(self) -> Self {
            unsafe {
                if L == 16 {
                    V(vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(
                        self.0,
                    ))))
                } else {
                    V(vsriq_n_u32::<R>(vshlq_n_u32::<L>(self.0), self.0))
                }
            }
        }
        #[inline(always)]
        fn f(b: Self, c: Self, d: Self) -> Self {
            unsafe { V(vbslq_u32(b.0, c.0, d.0)) }
        }
        #[inline(always)]
        fn g(b: Self, c: Self, d: Self) -> Self {
            unsafe { V(vbslq_u32(d.0, b.0, c.0)) }
        }
        #[inline(always)]
        fn h(b: Self, c: Self, d: Self) -> Self {
            unsafe { V(veorq_u32(veorq_u32(b.0, c.0), d.0)) }
        }
        #[inline(always)]
        fn i(b: Self, c: Self, d: Self) -> Self {
            unsafe { V(veorq_u32(c.0, vornq_u32(b.0, d.0))) }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::Lane;
    use std::arch::x86_64::*;

    // SAFETY (all impls): each type is only instantiated inside a `#[target_feature]` kernel
    // enabling its instruction set, selected after `crate::simd` confirmed CPU support.

    #[derive(Clone, Copy)]
    pub(super) struct Sse2(__m128i);

    impl Lane for Sse2 {
        const N: usize = 4;
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            Sse2(_mm_loadu_si128(src.cast()))
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            _mm_storeu_si128(dst.cast(), self.0)
        }
        #[inline(always)]
        unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16] {
            crate::simd::x86::load_rows4x16(|j| (*ptrs.add(j)).add(off)).map(Sse2)
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { Sse2(_mm_set1_epi32(k as i32)) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            unsafe { Sse2(_mm_add_epi32(self.0, o.0)) }
        }
        #[inline(always)]
        fn rotl<const L: i32, const R: i32>(self) -> Self {
            unsafe {
                Sse2(_mm_or_si128(
                    _mm_slli_epi32::<L>(self.0),
                    _mm_srli_epi32::<R>(self.0),
                ))
            }
        }
        #[inline(always)]
        fn f(b: Self, c: Self, d: Self) -> Self {
            unsafe {
                Sse2(_mm_xor_si128(
                    d.0,
                    _mm_and_si128(b.0, _mm_xor_si128(c.0, d.0)),
                ))
            }
        }
        #[inline(always)]
        fn g(b: Self, c: Self, d: Self) -> Self {
            unsafe {
                Sse2(_mm_xor_si128(
                    c.0,
                    _mm_and_si128(d.0, _mm_xor_si128(b.0, c.0)),
                ))
            }
        }
        #[inline(always)]
        fn h(b: Self, c: Self, d: Self) -> Self {
            unsafe { Sse2(_mm_xor_si128(_mm_xor_si128(b.0, c.0), d.0)) }
        }
        #[inline(always)]
        fn i(b: Self, c: Self, d: Self) -> Self {
            unsafe {
                let nd = _mm_xor_si128(d.0, _mm_set1_epi32(-1));
                Sse2(_mm_xor_si128(c.0, _mm_or_si128(b.0, nd)))
            }
        }
    }

    #[derive(Clone, Copy)]
    pub(super) struct Avx2(__m256i);

    /// Message words of 8 lanes (`ptrs[0..8]`) as 16 `__m256i`.
    #[inline(always)]
    unsafe fn load_block8(ptrs: *const *const u8, off: usize) -> [__m256i; 16] {
        crate::simd::x86::load_rows8x16(|j| (*ptrs.add(j)).add(off))
    }

    impl Lane for Avx2 {
        const N: usize = 8;
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            Avx2(_mm256_loadu_si256(src.cast()))
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            _mm256_storeu_si256(dst.cast(), self.0)
        }
        #[inline(always)]
        unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16] {
            load_block8(ptrs, off).map(Avx2)
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { Avx2(_mm256_set1_epi32(k as i32)) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            unsafe { Avx2(_mm256_add_epi32(self.0, o.0)) }
        }
        #[inline(always)]
        fn rotl<const L: i32, const R: i32>(self) -> Self {
            unsafe {
                Avx2(_mm256_or_si256(
                    _mm256_slli_epi32::<L>(self.0),
                    _mm256_srli_epi32::<R>(self.0),
                ))
            }
        }
        #[inline(always)]
        fn f(b: Self, c: Self, d: Self) -> Self {
            unsafe {
                Avx2(_mm256_xor_si256(
                    d.0,
                    _mm256_and_si256(b.0, _mm256_xor_si256(c.0, d.0)),
                ))
            }
        }
        #[inline(always)]
        fn g(b: Self, c: Self, d: Self) -> Self {
            unsafe {
                Avx2(_mm256_xor_si256(
                    c.0,
                    _mm256_and_si256(d.0, _mm256_xor_si256(b.0, c.0)),
                ))
            }
        }
        #[inline(always)]
        fn h(b: Self, c: Self, d: Self) -> Self {
            unsafe { Avx2(_mm256_xor_si256(_mm256_xor_si256(b.0, c.0), d.0)) }
        }
        #[inline(always)]
        fn i(b: Self, c: Self, d: Self) -> Self {
            unsafe {
                let nd = _mm256_xor_si256(d.0, _mm256_set1_epi32(-1));
                Avx2(_mm256_xor_si256(c.0, _mm256_or_si256(b.0, nd)))
            }
        }
    }

    #[derive(Clone, Copy)]
    pub(super) struct Avx512(__m512i);

    impl Lane for Avx512 {
        const N: usize = 16;
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            Avx512(_mm512_loadu_si512(src.cast()))
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            _mm512_storeu_si512(dst.cast(), self.0)
        }
        #[inline(always)]
        unsafe fn load_block(ptrs: *const *const u8, off: usize) -> [Self; 16] {
            let lo = load_block8(ptrs, off);
            let hi = load_block8(ptrs.add(8), off);
            std::array::from_fn(|w| {
                Avx512(_mm512_inserti64x4::<1>(
                    _mm512_castsi256_si512(lo[w]),
                    hi[w],
                ))
            })
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { Avx512(_mm512_set1_epi32(k as i32)) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            unsafe { Avx512(_mm512_add_epi32(self.0, o.0)) }
        }
        #[inline(always)]
        fn rotl<const L: i32, const R: i32>(self) -> Self {
            unsafe { Avx512(_mm512_rol_epi32::<L>(self.0)) }
        }
        #[inline(always)]
        fn f(b: Self, c: Self, d: Self) -> Self {
            unsafe { Avx512(_mm512_ternarylogic_epi32::<0xCA>(b.0, c.0, d.0)) }
        }
        #[inline(always)]
        fn g(b: Self, c: Self, d: Self) -> Self {
            unsafe { Avx512(_mm512_ternarylogic_epi32::<0xCA>(d.0, b.0, c.0)) }
        }
        #[inline(always)]
        fn h(b: Self, c: Self, d: Self) -> Self {
            unsafe { Avx512(_mm512_ternarylogic_epi32::<0x96>(b.0, c.0, d.0)) }
        }
        #[inline(always)]
        fn i(b: Self, c: Self, d: Self) -> Self {
            unsafe { Avx512(_mm512_ternarylogic_epi32::<0x39>(b.0, c.0, d.0)) }
        }
    }
}

/// Run `nblocks` consecutive 64-byte blocks of lanes `base..base + V::N` through MD5.
#[inline(always)]
unsafe fn compress_blocks<V: Lane>(
    state: &mut [[u32; MAX_LANES]; 4],
    base: usize,
    ptrs: &[*const u8; MAX_LANES],
    nblocks: usize,
) {
    let mut s: [V; 4] = std::array::from_fn(|w| V::load(state[w].as_ptr().add(base)));
    let lane_ptrs = ptrs.as_ptr().add(base);
    for blk in 0..nblocks {
        let x = V::load_block(lane_ptrs, blk * 64);
        let [mut a, mut b, mut c, mut d] = s;
        macro_rules! step {
            ($fn:ident, $a:ident, $b:ident, $c:ident, $d:ident, $w:literal, $s:literal, $k:literal) => {{
                let t = $a.add(V::$fn($b, $c, $d)).add(x[$w]).add(V::splat($k));
                $a = $b.add(t.rotl::<$s, { 32 - $s }>());
            }};
        }

        step!(f, a, b, c, d, 0, 7, 0xd76aa478);
        step!(f, d, a, b, c, 1, 12, 0xe8c7b756);
        step!(f, c, d, a, b, 2, 17, 0x242070db);
        step!(f, b, c, d, a, 3, 22, 0xc1bdceee);
        step!(f, a, b, c, d, 4, 7, 0xf57c0faf);
        step!(f, d, a, b, c, 5, 12, 0x4787c62a);
        step!(f, c, d, a, b, 6, 17, 0xa8304613);
        step!(f, b, c, d, a, 7, 22, 0xfd469501);
        step!(f, a, b, c, d, 8, 7, 0x698098d8);
        step!(f, d, a, b, c, 9, 12, 0x8b44f7af);
        step!(f, c, d, a, b, 10, 17, 0xffff5bb1);
        step!(f, b, c, d, a, 11, 22, 0x895cd7be);
        step!(f, a, b, c, d, 12, 7, 0x6b901122);
        step!(f, d, a, b, c, 13, 12, 0xfd987193);
        step!(f, c, d, a, b, 14, 17, 0xa679438e);
        step!(f, b, c, d, a, 15, 22, 0x49b40821);

        step!(g, a, b, c, d, 1, 5, 0xf61e2562);
        step!(g, d, a, b, c, 6, 9, 0xc040b340);
        step!(g, c, d, a, b, 11, 14, 0x265e5a51);
        step!(g, b, c, d, a, 0, 20, 0xe9b6c7aa);
        step!(g, a, b, c, d, 5, 5, 0xd62f105d);
        step!(g, d, a, b, c, 10, 9, 0x02441453);
        step!(g, c, d, a, b, 15, 14, 0xd8a1e681);
        step!(g, b, c, d, a, 4, 20, 0xe7d3fbc8);
        step!(g, a, b, c, d, 9, 5, 0x21e1cde6);
        step!(g, d, a, b, c, 14, 9, 0xc33707d6);
        step!(g, c, d, a, b, 3, 14, 0xf4d50d87);
        step!(g, b, c, d, a, 8, 20, 0x455a14ed);
        step!(g, a, b, c, d, 13, 5, 0xa9e3e905);
        step!(g, d, a, b, c, 2, 9, 0xfcefa3f8);
        step!(g, c, d, a, b, 7, 14, 0x676f02d9);
        step!(g, b, c, d, a, 12, 20, 0x8d2a4c8a);

        step!(h, a, b, c, d, 5, 4, 0xfffa3942);
        step!(h, d, a, b, c, 8, 11, 0x8771f681);
        step!(h, c, d, a, b, 11, 16, 0x6d9d6122);
        step!(h, b, c, d, a, 14, 23, 0xfde5380c);
        step!(h, a, b, c, d, 1, 4, 0xa4beea44);
        step!(h, d, a, b, c, 4, 11, 0x4bdecfa9);
        step!(h, c, d, a, b, 7, 16, 0xf6bb4b60);
        step!(h, b, c, d, a, 10, 23, 0xbebfbc70);
        step!(h, a, b, c, d, 13, 4, 0x289b7ec6);
        step!(h, d, a, b, c, 0, 11, 0xeaa127fa);
        step!(h, c, d, a, b, 3, 16, 0xd4ef3085);
        step!(h, b, c, d, a, 6, 23, 0x04881d05);
        step!(h, a, b, c, d, 9, 4, 0xd9d4d039);
        step!(h, d, a, b, c, 12, 11, 0xe6db99e5);
        step!(h, c, d, a, b, 15, 16, 0x1fa27cf8);
        step!(h, b, c, d, a, 2, 23, 0xc4ac5665);

        step!(i, a, b, c, d, 0, 6, 0xf4292244);
        step!(i, d, a, b, c, 7, 10, 0x432aff97);
        step!(i, c, d, a, b, 14, 15, 0xab9423a7);
        step!(i, b, c, d, a, 5, 21, 0xfc93a039);
        step!(i, a, b, c, d, 12, 6, 0x655b59c3);
        step!(i, d, a, b, c, 3, 10, 0x8f0ccc92);
        step!(i, c, d, a, b, 10, 15, 0xffeff47d);
        step!(i, b, c, d, a, 1, 21, 0x85845dd1);
        step!(i, a, b, c, d, 8, 6, 0x6fa87e4f);
        step!(i, d, a, b, c, 15, 10, 0xfe2ce6e0);
        step!(i, c, d, a, b, 6, 15, 0xa3014314);
        step!(i, b, c, d, a, 13, 21, 0x4e0811a1);
        step!(i, a, b, c, d, 4, 6, 0xf7537e82);
        step!(i, d, a, b, c, 11, 10, 0xbd3af235);
        step!(i, c, d, a, b, 2, 15, 0x2ad7d2bb);
        step!(i, b, c, d, a, 9, 21, 0xeb86d391);

        s = [s[0].add(a), s[1].add(b), s[2].add(c), s[3].add(d)];
    }
    for (w, v) in s.into_iter().enumerate() {
        v.store(state[w].as_mut_ptr().add(base));
    }
}

/// Kernel bound at construction time from the shared SIMD dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kernel {
    Scalar,
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Neon,
    #[cfg(target_arch = "x86_64")]
    Sse2,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    #[cfg(target_arch = "x86_64")]
    Avx512,
}

impl Kernel {
    fn for_caps(caps: SimdCaps) -> Self {
        match caps.level {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            SimdLevel::Neon => Kernel::Neon,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Avx512 => Kernel::Avx512,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Avx2 => Kernel::Avx2,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Sse2 | SimdLevel::Ssse3 => Kernel::Sse2,
            _ => Kernel::Scalar,
        }
    }

    /// Lanes processed per pass.
    fn width(self) -> usize {
        match self {
            Kernel::Scalar => 2,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Kernel::Neon => 16,
            #[cfg(target_arch = "x86_64")]
            Kernel::Sse2 => 8,
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2 | Kernel::Avx512 => 16,
        }
    }

    /// # Safety
    /// Every `ptrs[j]` for `j < MAX_LANES` must have `nblocks * 64` readable bytes, and the
    /// kernel must have been chosen by [`Kernel::for_caps`] on this machine.
    unsafe fn compress(
        self,
        state: &mut [[u32; MAX_LANES]; 4],
        ptrs: &[*const u8; MAX_LANES],
        lanes: usize,
        nblocks: usize,
    ) {
        match self {
            Kernel::Scalar => {
                for base in (0..lanes).step_by(2) {
                    compress_blocks::<Pair<u32>>(state, base, ptrs, nblocks);
                }
            }
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Kernel::Neon => compress_neon(state, ptrs, nblocks),
            #[cfg(target_arch = "x86_64")]
            Kernel::Sse2 => compress_sse2(state, ptrs, lanes, nblocks),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2 => compress_avx2(state, ptrs, nblocks),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512 => compress_avx512(state, ptrs, nblocks),
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn compress_neon(
    state: &mut [[u32; MAX_LANES]; 4],
    ptrs: &[*const u8; MAX_LANES],
    n: usize,
) {
    compress_blocks::<Pair<Pair<neon::V>>>(state, 0, ptrs, n);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn compress_sse2(
    state: &mut [[u32; MAX_LANES]; 4],
    ptrs: &[*const u8; MAX_LANES],
    lanes: usize,
    n: usize,
) {
    for base in (0..lanes).step_by(8) {
        compress_blocks::<Pair<x86::Sse2>>(state, base, ptrs, n);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn compress_avx2(
    state: &mut [[u32; MAX_LANES]; 4],
    ptrs: &[*const u8; MAX_LANES],
    n: usize,
) {
    compress_blocks::<Pair<x86::Avx2>>(state, 0, ptrs, n);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
unsafe fn compress_avx512(
    state: &mut [[u32; MAX_LANES]; 4],
    ptrs: &[*const u8; MAX_LANES],
    n: usize,
) {
    compress_blocks::<x86::Avx512>(state, 0, ptrs, n);
}

/// Lanes per pass of the kernel the current dispatch level selects: the natural group size
/// for callers (hashing fewer streams costs the same as a full pass).
pub(crate) fn group_width() -> usize {
    Kernel::for_caps(crate::simd::caps()).width().max(4)
}

/// `lanes` independent MD5 streams fed with equally long inputs.
pub(crate) struct MultiMd5 {
    kernel: Kernel,
    lanes: usize,
    state: [[u32; MAX_LANES]; 4],
    pending: Box<[[u8; 64]; MAX_LANES]>,
    len: u64,
}

impl MultiMd5 {
    /// `lanes` must be in `1..=MAX_LANES`.
    pub(crate) fn new(lanes: usize) -> Self {
        Self::with_caps(lanes, crate::simd::caps())
    }

    fn with_caps(lanes: usize, caps: SimdCaps) -> Self {
        assert!((1..=MAX_LANES).contains(&lanes));
        Self {
            kernel: Kernel::for_caps(caps),
            lanes,
            state: INIT.map(|w| [w; MAX_LANES]),
            pending: Box::new([[0; 64]; MAX_LANES]),
            len: 0,
        }
    }

    /// Pointers for every kernel lane; lanes past `self.lanes` alias lane 0.
    fn lane_ptrs(&self, inputs: impl Fn(usize) -> *const u8) -> [*const u8; MAX_LANES] {
        std::array::from_fn(|j| if j < self.lanes { inputs(j) } else { inputs(0) })
    }

    /// Append one equally long chunk to every stream (`inputs.len() == lanes()`).
    pub(crate) fn update(&mut self, inputs: &[&[u8]]) {
        assert_eq!(inputs.len(), self.lanes);
        let len = inputs[0].len();
        assert!(inputs.iter().all(|v| v.len() == len));
        let mut start = 0usize;
        let used = self.len as usize % 64;
        self.len = self.len.wrapping_add(len as u64);
        if used != 0 {
            let take = (64 - used).min(len);
            for (dst, src) in self.pending.iter_mut().zip(inputs) {
                dst[used..used + take].copy_from_slice(&src[..take]);
            }
            if used + take != 64 {
                return;
            }
            let ptrs = self.lane_ptrs(|j| self.pending[j].as_ptr());
            // SAFETY: each pending buffer holds 64 bytes; kernel matches this CPU.
            unsafe { self.kernel.compress(&mut self.state, &ptrs, self.lanes, 1) };
            start = take;
        }
        let nblocks = (len - start) / 64;
        if nblocks > 0 {
            let ptrs = self.lane_ptrs(|j| inputs[j][start..].as_ptr());
            // SAFETY: every input has `len - start >= nblocks * 64` bytes past `start`.
            unsafe {
                self.kernel
                    .compress(&mut self.state, &ptrs, self.lanes, nblocks)
            };
        }
        let done = start + nblocks * 64;
        for (dst, src) in self.pending.iter_mut().zip(inputs) {
            dst[..len - done].copy_from_slice(&src[done..]);
        }
    }

    pub(crate) fn finish(mut self) -> Vec<[u8; 16]> {
        let rem = self.len as usize % 64;
        let final_len = if rem < 56 { 64 } else { 128 };
        let mut tails = vec![[0u8; 128]; self.lanes];
        for (tail, input) in tails.iter_mut().zip(self.pending.iter()) {
            tail[..rem].copy_from_slice(&input[..rem]);
            tail[rem] = 0x80;
            tail[final_len - 8..final_len].copy_from_slice(&self.len.wrapping_mul(8).to_le_bytes());
        }
        let ptrs = self.lane_ptrs(|j| tails[j].as_ptr());
        // SAFETY: each tail holds `final_len` bytes; kernel matches this CPU.
        unsafe {
            self.kernel
                .compress(&mut self.state, &ptrs, self.lanes, final_len / 64)
        };
        (0..self.lanes)
            .map(|j| {
                let mut h = [0u8; 16];
                for w in 0..4 {
                    h[4 * w..4 * w + 4].copy_from_slice(&self.state[w][j].to_le_bytes());
                }
                h
            })
            .collect()
    }
}

/// MD5 of each input (all inputs equally long, at most [`MAX_LANES`]).
pub(crate) fn digest_many(inputs: &[&[u8]]) -> Vec<[u8; 16]> {
    let mut h = MultiMd5::new(inputs.len());
    h.update(inputs);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::{Digest, Md5};

    fn check(caps: SimdCaps, lanes: usize, len: usize) {
        let data: Vec<Vec<u8>> = (0..lanes)
            .map(|i| {
                (0..len)
                    .map(|j| (i * 71 + j * 3 + (j >> 7)) as u8)
                    .collect()
            })
            .collect();
        let inputs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let expected: Vec<[u8; 16]> = inputs.iter().map(|s| Md5::digest(s).into()).collect();
        let mut h = MultiMd5::with_caps(lanes, caps);
        h.update(&inputs);
        assert_eq!(h.finish(), expected, "{caps:?} lanes={lanes} len={len}");
        for step in [1, 9, 63, 64, 137, 4096] {
            let mut h = MultiMd5::with_caps(lanes, caps);
            for pos in (0..len).step_by(step) {
                let chunk: Vec<&[u8]> = inputs
                    .iter()
                    .map(|s| &s[pos..(pos + step).min(len)])
                    .collect();
                h.update(&chunk);
            }
            assert_eq!(
                h.finish(),
                expected,
                "{caps:?} lanes={lanes} len={len} step={step}"
            );
        }
    }

    #[test]
    fn every_kernel_matches_reference_including_padding_boundaries() {
        for caps in crate::simd::all_supported() {
            for lanes in [1, 2, 3, 4, 5, 8, 9, 15, 16] {
                for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1000] {
                    check(caps, lanes, len);
                }
            }
            check(caps, 16, 32777);
        }
    }

    #[test]
    fn digest_many_uses_dispatch_and_group_width_is_sane() {
        let a = vec![7u8; 300];
        let b = vec![9u8; 300];
        let out = digest_many(&[&a, &b]);
        assert_eq!(out[0], <[u8; 16]>::from(Md5::digest(&a)));
        assert_eq!(out[1], <[u8; 16]>::from(Md5::digest(&b)));
        let w = group_width();
        assert!((4..=MAX_LANES).contains(&w));
    }
}
