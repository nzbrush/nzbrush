//! Pure-Rust RFC 7693 BLAKE2sp (8 BLAKE2s leaves + 1 root) for RAR5 `-htb`.
//!
//! BLAKE2sp deals input out in 512-byte stripes: 64-byte block `i` of every stripe belongs
//! to leaf `i`. The eight leaves are independent, so a full stripe is compressed with one
//! SIMD lane per leaf (state kept word-major, `h[word][leaf]`). No in-vector diagonal
//! shuffles are needed because the column/diagonal G steps act on whole vectors.
//!
//! | dispatch level  | kernel                                |
//! |-----------------|---------------------------------------|
//! | NEON            | 2 x `uint32x4_t`                      |
//! | AVX-512 F/BW/VL | 1 x `__m256i`, `vprord` rotations     |
//! | AVX2            | 1 x `__m256i`, `pshufb` for 16/8      |
//! | SSSE3           | 2 x `__m128i`, `pshufb` for 16/8      |
//! | SSE2            | 2 x `__m128i`                         |
//! | scalar          | per-leaf scalar compression           |
//!
//! A leaf's final block must be compressed with the finalization flag, so a stripe is only
//! bulk-compressed once every leaf is known to receive more data (more than 448 bytes follow
//! it). Up to 960 trailing bytes stay buffered and are finished with the scalar code.

use crate::simd::{SimdCaps, SimdLevel};

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const LEAVES: usize = 8;
const STRIPE: usize = LEAVES * 64;
/// A stripe may be compressed in bulk only when more than this many bytes follow it
/// (then even leaf 7 receives at least one more byte).
const TAIL_AFTER_STRIPE: usize = (LEAVES - 1) * 64;
const BUF_CAP: usize = STRIPE + TAIL_AFTER_STRIPE;

/// Parameter-block-derived initial state of one BLAKE2sp node
/// (fanout 8, depth 2, digest 32, inner length 32, leaf length 0).
fn node_init(node_offset: u32, node_depth: u8) -> [u32; 8] {
    let mut h = IV;
    h[0] ^= 0x0208_0020;
    h[2] ^= node_offset;
    h[3] ^= ((node_depth as u32) << 16) | (32u32 << 24);
    h
}

#[inline(always)]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// Scalar BLAKE2s compression of one block (`t` = byte counter including this block).
fn compress_block(h: &mut [u32; 8], block: &[u8; 64], t: u64, last_block: bool, last_node: bool) {
    let mut m = [0u32; 16];
    for (slot, chunk) in m.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_le_bytes(*chunk);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last_block {
        v[14] = !v[14];
        if last_node {
            v[15] = !v[15];
        }
    }
    for s in &SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Streaming BLAKE2s node that holds its newest block back until more data proves it is
/// not the final one.
#[derive(Clone)]
struct Blake2sNode {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buflen: usize,
    last_node: bool,
}

impl Blake2sNode {
    fn new(node_offset: u32, node_depth: u8, last_node: bool) -> Self {
        Self::resume(node_init(node_offset, node_depth), 0, last_node)
    }

    /// Continue a node whose first `t` bytes were already compressed (no block pending).
    fn resume(h: [u32; 8], t: u64, last_node: bool) -> Self {
        Self {
            h,
            t,
            buf: [0u8; 64],
            buflen: 0,
            last_node,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buflen == 64 {
                self.t = self.t.wrapping_add(64);
                compress_block(&mut self.h, &self.buf, self.t, false, self.last_node);
                self.buflen = 0;
            }
            let take = (64 - self.buflen).min(input.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
            self.buflen += take;
            input = &input[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.buflen as u64);
        self.buf[self.buflen..].fill(0);
        compress_block(&mut self.h, &self.buf, self.t, true, self.last_node);
        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            *dst = word.to_le_bytes();
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kernel {
    Scalar,
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Neon,
    #[cfg(target_arch = "x86_64")]
    Sse2,
    #[cfg(target_arch = "x86_64")]
    Ssse3,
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
            SimdLevel::Ssse3 => Kernel::Ssse3,
            #[cfg(target_arch = "x86_64")]
            SimdLevel::Sse2 => Kernel::Sse2,
            _ => Kernel::Scalar,
        }
    }

    /// Compress whole stripes (`data.len() % 512 == 0`), none holding a leaf's final block.
    fn stripes(self, h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
        debug_assert_eq!(data.len() % STRIPE, 0);
        if data.is_empty() {
            return;
        }
        // SAFETY: each SIMD kernel is only selected by `for_caps` after `crate::simd`
        // confirmed the instruction set; `data` holds whole 512-byte stripes.
        unsafe {
            match self {
                Kernel::Scalar => stripes_scalar(h, t, data),
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                Kernel::Neon => stripes_neon(h, t, data),
                #[cfg(target_arch = "x86_64")]
                Kernel::Sse2 => stripes_sse2(h, t, data),
                #[cfg(target_arch = "x86_64")]
                Kernel::Ssse3 => stripes_ssse3(h, t, data),
                #[cfg(target_arch = "x86_64")]
                Kernel::Avx2 => stripes_avx2(h, t, data),
                #[cfg(target_arch = "x86_64")]
                Kernel::Avx512 => stripes_avx512(h, t, data),
            }
        }
    }
}

fn stripes_scalar(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    for stripe in data.as_chunks::<STRIPE>().0 {
        *t = t.wrapping_add(64);
        for (leaf, block) in stripe.as_chunks::<64>().0.iter().enumerate() {
            let mut hl: [u32; 8] = std::array::from_fn(|w| h[w][leaf]);
            compress_block(&mut hl, block, *t, false, false);
            for w in 0..8 {
                h[w][leaf] = hl[w];
            }
        }
    }
}

/// Eight 32-bit lanes (one per leaf).
trait V8: Copy {
    unsafe fn load(src: *const u32) -> Self;
    unsafe fn store(self, dst: *mut u32);
    /// Message words 0..16 of the eight 64-byte blocks of the stripe at `p`, transposed.
    unsafe fn load_msg(p: *const u8) -> [Self; 16];
    fn splat(k: u32) -> Self;
    fn add(self, o: Self) -> Self;
    fn xor(self, o: Self) -> Self;
    fn ror16(self) -> Self;
    fn ror12(self) -> Self;
    fn ror8(self) -> Self;
    fn ror7(self) -> Self;
}

#[inline(always)]
fn g8<V: V8>(v: &mut [V; 16], a: usize, b: usize, c: usize, d: usize, x: V, y: V) {
    v[a] = v[a].add(v[b]).add(x);
    v[d] = v[d].xor(v[a]).ror16();
    v[c] = v[c].add(v[d]);
    v[b] = v[b].xor(v[c]).ror12();
    v[a] = v[a].add(v[b]).add(y);
    v[d] = v[d].xor(v[a]).ror8();
    v[c] = v[c].add(v[d]);
    v[b] = v[b].xor(v[c]).ror7();
}

#[inline(always)]
unsafe fn stripes_simd<V: V8>(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    let mut s: [V; 8] = std::array::from_fn(|w| V::load(h[w].as_ptr()));
    let iv: [V; 8] = IV.map(V::splat);
    for stripe in data.as_chunks::<STRIPE>().0 {
        *t = t.wrapping_add(64);
        let m = V::load_msg(stripe.as_ptr());
        let mut v = [
            s[0],
            s[1],
            s[2],
            s[3],
            s[4],
            s[5],
            s[6],
            s[7],
            iv[0],
            iv[1],
            iv[2],
            iv[3],
            V::splat(IV[4] ^ *t as u32),
            V::splat(IV[5] ^ (*t >> 32) as u32),
            iv[6],
            iv[7],
        ];
        macro_rules! round {
            ($r:literal) => {{
                const S: [usize; 16] = SIGMA[$r];
                g8(&mut v, 0, 4, 8, 12, m[S[0]], m[S[1]]);
                g8(&mut v, 1, 5, 9, 13, m[S[2]], m[S[3]]);
                g8(&mut v, 2, 6, 10, 14, m[S[4]], m[S[5]]);
                g8(&mut v, 3, 7, 11, 15, m[S[6]], m[S[7]]);
                g8(&mut v, 0, 5, 10, 15, m[S[8]], m[S[9]]);
                g8(&mut v, 1, 6, 11, 12, m[S[10]], m[S[11]]);
                g8(&mut v, 2, 7, 8, 13, m[S[12]], m[S[13]]);
                g8(&mut v, 3, 4, 9, 14, m[S[14]], m[S[15]]);
            }};
        }
        round!(0);
        round!(1);
        round!(2);
        round!(3);
        round!(4);
        round!(5);
        round!(6);
        round!(7);
        round!(8);
        round!(9);
        for w in 0..8 {
            s[w] = s[w].xor(v[w]).xor(v[w + 8]);
        }
    }
    for (w, sw) in s.into_iter().enumerate() {
        sw.store(h[w].as_mut_ptr());
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod neon {
    use super::V8;
    use std::arch::aarch64::*;

    #[derive(Clone, Copy)]
    pub(super) struct N([uint32x4_t; 2]);

    #[inline(always)]
    fn map2(a: N, b: N, f: impl Fn(uint32x4_t, uint32x4_t) -> uint32x4_t) -> N {
        N([f(a.0[0], b.0[0]), f(a.0[1], b.0[1])])
    }

    #[inline(always)]
    fn map1(a: N, f: impl Fn(uint32x4_t) -> uint32x4_t) -> N {
        N([f(a.0[0]), f(a.0[1])])
    }

    // SAFETY (all methods): only instantiated inside the `#[target_feature(enable = "neon")]`
    // kernel selected after NEON was confirmed by `crate::simd`.
    impl V8 for N {
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            N([vld1q_u32(src), vld1q_u32(src.add(4))])
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            vst1q_u32(dst, self.0[0]);
            vst1q_u32(dst.add(4), self.0[1]);
        }
        #[inline(always)]
        unsafe fn load_msg(p: *const u8) -> [Self; 16] {
            let lo = crate::simd::neon::load_rows4x16(|j| p.add(64 * j));
            let hi = crate::simd::neon::load_rows4x16(|j| p.add(64 * (j + 4)));
            std::array::from_fn(|w| N([lo[w], hi[w]]))
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { N([vdupq_n_u32(k); 2]) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            map2(self, o, |a, b| unsafe { vaddq_u32(a, b) })
        }
        #[inline(always)]
        fn xor(self, o: Self) -> Self {
            map2(self, o, |a, b| unsafe { veorq_u32(a, b) })
        }
        #[inline(always)]
        fn ror16(self) -> Self {
            map1(self, |a| unsafe {
                vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(a)))
            })
        }
        #[inline(always)]
        fn ror12(self) -> Self {
            map1(self, |a| unsafe {
                vsriq_n_u32::<12>(vshlq_n_u32::<20>(a), a)
            })
        }
        #[inline(always)]
        fn ror8(self) -> Self {
            map1(self, |a| unsafe {
                vsriq_n_u32::<8>(vshlq_n_u32::<24>(a), a)
            })
        }
        #[inline(always)]
        fn ror7(self) -> Self {
            map1(self, |a| unsafe {
                vsriq_n_u32::<7>(vshlq_n_u32::<25>(a), a)
            })
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::V8;
    use std::arch::x86_64::*;

    // SAFETY (all impls): each type is only instantiated inside a `#[target_feature]` kernel
    // enabling its instruction set (SSSE3 / AVX-512 paths only when the const flag is set),
    // selected after `crate::simd` confirmed CPU support.

    /// Two SSE vectors; `SSSE3` selects `pshufb` byte rotations.
    #[derive(Clone, Copy)]
    pub(super) struct X128<const SSSE3: bool>([__m128i; 2]);

    #[inline(always)]
    fn ror128<const R: i32, const L: i32>(a: __m128i) -> __m128i {
        unsafe { _mm_or_si128(_mm_srli_epi32::<R>(a), _mm_slli_epi32::<L>(a)) }
    }

    impl<const SSSE3: bool> X128<SSSE3> {
        #[inline(always)]
        fn map2(self, o: Self, f: impl Fn(__m128i, __m128i) -> __m128i) -> Self {
            X128([f(self.0[0], o.0[0]), f(self.0[1], o.0[1])])
        }
        #[inline(always)]
        fn map1(self, f: impl Fn(__m128i) -> __m128i) -> Self {
            X128([f(self.0[0]), f(self.0[1])])
        }
    }

    impl<const SSSE3: bool> V8 for X128<SSSE3> {
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            X128([
                _mm_loadu_si128(src.cast()),
                _mm_loadu_si128(src.add(4).cast()),
            ])
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            _mm_storeu_si128(dst.cast(), self.0[0]);
            _mm_storeu_si128(dst.add(4).cast(), self.0[1]);
        }
        #[inline(always)]
        unsafe fn load_msg(p: *const u8) -> [Self; 16] {
            let lo = crate::simd::x86::load_rows4x16(|j| p.add(64 * j));
            let hi = crate::simd::x86::load_rows4x16(|j| p.add(64 * (j + 4)));
            std::array::from_fn(|w| X128([lo[w], hi[w]]))
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { X128([_mm_set1_epi32(k as i32); 2]) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            self.map2(o, |a, b| unsafe { _mm_add_epi32(a, b) })
        }
        #[inline(always)]
        fn xor(self, o: Self) -> Self {
            self.map2(o, |a, b| unsafe { _mm_xor_si128(a, b) })
        }
        #[inline(always)]
        fn ror16(self) -> Self {
            if SSSE3 {
                self.map1(|a| unsafe {
                    let k = _mm_setr_epi8(2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13);
                    _mm_shuffle_epi8(a, k)
                })
            } else {
                self.map1(|a| unsafe {
                    _mm_shufflehi_epi16::<0xB1>(_mm_shufflelo_epi16::<0xB1>(a))
                })
            }
        }
        #[inline(always)]
        fn ror12(self) -> Self {
            self.map1(ror128::<12, 20>)
        }
        #[inline(always)]
        fn ror8(self) -> Self {
            if SSSE3 {
                self.map1(|a| unsafe {
                    let k = _mm_setr_epi8(1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12);
                    _mm_shuffle_epi8(a, k)
                })
            } else {
                self.map1(ror128::<8, 24>)
            }
        }
        #[inline(always)]
        fn ror7(self) -> Self {
            self.map1(ror128::<7, 25>)
        }
    }

    /// One AVX2 vector; `AVX512` selects AVX-512VL `vprord` rotations.
    #[derive(Clone, Copy)]
    pub(super) struct X256<const AVX512: bool>(__m256i);

    impl<const AVX512: bool> X256<AVX512> {
        #[inline(always)]
        fn ror<const R: i32, const L: i32>(self) -> Self {
            unsafe {
                if AVX512 {
                    X256(_mm256_ror_epi32::<R>(self.0))
                } else {
                    X256(_mm256_or_si256(
                        _mm256_srli_epi32::<R>(self.0),
                        _mm256_slli_epi32::<L>(self.0),
                    ))
                }
            }
        }
    }

    impl<const AVX512: bool> V8 for X256<AVX512> {
        #[inline(always)]
        unsafe fn load(src: *const u32) -> Self {
            X256(_mm256_loadu_si256(src.cast()))
        }
        #[inline(always)]
        unsafe fn store(self, dst: *mut u32) {
            _mm256_storeu_si256(dst.cast(), self.0)
        }
        #[inline(always)]
        unsafe fn load_msg(p: *const u8) -> [Self; 16] {
            crate::simd::x86::load_rows8x16(|j| p.add(64 * j)).map(X256)
        }
        #[inline(always)]
        fn splat(k: u32) -> Self {
            unsafe { X256(_mm256_set1_epi32(k as i32)) }
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            unsafe { X256(_mm256_add_epi32(self.0, o.0)) }
        }
        #[inline(always)]
        fn xor(self, o: Self) -> Self {
            unsafe { X256(_mm256_xor_si256(self.0, o.0)) }
        }
        #[inline(always)]
        fn ror16(self) -> Self {
            if AVX512 {
                return self.ror::<16, 16>();
            }
            unsafe {
                let k = _mm256_setr_epi8(
                    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, //
                    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                );
                X256(_mm256_shuffle_epi8(self.0, k))
            }
        }
        #[inline(always)]
        fn ror12(self) -> Self {
            self.ror::<12, 20>()
        }
        #[inline(always)]
        fn ror8(self) -> Self {
            if AVX512 {
                return self.ror::<8, 24>();
            }
            unsafe {
                let k = _mm256_setr_epi8(
                    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, //
                    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
                );
                X256(_mm256_shuffle_epi8(self.0, k))
            }
        }
        #[inline(always)]
        fn ror7(self) -> Self {
            self.ror::<7, 25>()
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "neon")]
unsafe fn stripes_neon(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    stripes_simd::<neon::N>(h, t, data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn stripes_sse2(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    stripes_simd::<x86::X128<false>>(h, t, data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn stripes_ssse3(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    stripes_simd::<x86::X128<true>>(h, t, data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn stripes_avx2(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    stripes_simd::<x86::X256<false>>(h, t, data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx2")]
unsafe fn stripes_avx512(h: &mut [[u32; LEAVES]; 8], t: &mut u64, data: &[u8]) {
    stripes_simd::<x86::X256<true>>(h, t, data)
}

/// Streaming pure-Rust BLAKE2sp hasher for RAR5 `-htb` file integrity verification.
#[derive(Clone)]
pub struct Blake2spHasher {
    /// Leaf chaining values, word-major: `h[word][leaf]`.
    h: [[u32; LEAVES]; 8],
    /// Bytes compressed so far by every leaf (identical across leaves for whole stripes).
    t: u64,
    buf: [u8; BUF_CAP],
    buflen: usize,
    kernel: Kernel,
}

impl Default for Blake2spHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2spHasher {
    pub fn new() -> Self {
        Self::with_caps(crate::simd::caps())
    }

    fn with_caps(caps: SimdCaps) -> Self {
        let leaves: [[u32; 8]; LEAVES] = std::array::from_fn(|i| node_init(i as u32, 0));
        Self {
            h: std::array::from_fn(|w| std::array::from_fn(|leaf| leaves[leaf][w])),
            t: 0,
            buf: [0u8; BUF_CAP],
            buflen: 0,
            kernel: Kernel::for_caps(caps),
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        // A buffered stripe becomes compressible once enough bytes follow it.
        if self.buflen >= STRIPE && self.buflen - STRIPE + data.len() > TAIL_AFTER_STRIPE {
            self.kernel
                .stripes(&mut self.h, &mut self.t, &self.buf[..STRIPE]);
            self.buf.copy_within(STRIPE..self.buflen, 0);
            self.buflen -= STRIPE;
        }
        // Complete a partially buffered stripe and compress it if possible.
        if self.buflen > 0 && self.buflen < STRIPE {
            let take = (STRIPE - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == STRIPE && data.len() > TAIL_AFTER_STRIPE {
                self.kernel
                    .stripes(&mut self.h, &mut self.t, &self.buf[..STRIPE]);
                self.buflen = 0;
            }
        }
        // Bulk stripes straight from the input, keeping every leaf's final block back.
        if self.buflen == 0 {
            let n = data.len().saturating_sub(TAIL_AFTER_STRIPE + 1) / STRIPE;
            self.kernel
                .stripes(&mut self.h, &mut self.t, &data[..n * STRIPE]);
            data = &data[n * STRIPE..];
        }
        debug_assert!(self.buflen + data.len() <= BUF_CAP);
        self.buf[self.buflen..self.buflen + data.len()].copy_from_slice(data);
        self.buflen += data.len();
    }

    pub fn finalize(self) -> [u8; 32] {
        let mut leaves: [Blake2sNode; LEAVES] = std::array::from_fn(|leaf| {
            Blake2sNode::resume(
                std::array::from_fn(|w| self.h[w][leaf]),
                self.t,
                leaf == LEAVES - 1,
            )
        });
        for (i, chunk) in self.buf[..self.buflen].chunks(64).enumerate() {
            leaves[i % LEAVES].update(chunk);
        }
        let mut root = Blake2sNode::new(0, 1, true);
        for leaf in leaves {
            root.update(&leaf.finalize());
        }
        root.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Obviously-correct one-shot BLAKE2sp: deal 64-byte blocks round-robin, hash each leaf.
    fn reference(data: &[u8]) -> [u8; 32] {
        let mut leaves: Vec<Blake2sNode> = (0..LEAVES)
            .map(|i| Blake2sNode::new(i as u32, 0, i == LEAVES - 1))
            .collect();
        for (i, chunk) in data.chunks(64).enumerate() {
            leaves[i % LEAVES].update(chunk);
        }
        let mut root = Blake2sNode::new(0, 1, true);
        for leaf in leaves {
            root.update(&leaf.finalize());
        }
        root.finalize()
    }

    fn pattern(len: usize) -> Vec<u8> {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn empty_input_matches_published_blake2sp_digest() {
        let hex: String = Blake2spHasher::new()
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex,
            "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
        );
    }

    #[test]
    fn every_simd_level_matches_reference_across_lengths_and_chunkings() {
        let lens = [
            0usize, 1, 63, 64, 65, 448, 449, 511, 512, 513, 959, 960, 961, 1023, 1024, 1025, 1472,
            1473, 1536, 4096, 4097, 9000, 65_536, 65_537,
        ];
        let chunkings = [
            usize::MAX,
            1,
            7,
            64,
            448,
            449,
            511,
            512,
            513,
            960,
            1000,
            4096,
        ];
        let data = pattern(*lens.iter().max().unwrap());
        for caps in crate::simd::all_supported() {
            for &len in &lens {
                let input = &data[..len];
                let want = reference(input);
                for &chunk in &chunkings {
                    if chunk == 1 && len > 10_000 {
                        continue;
                    }
                    let mut hasher = Blake2spHasher::with_caps(caps);
                    for piece in input.chunks(chunk.min(len.max(1))) {
                        hasher.update(piece);
                    }
                    assert_eq!(
                        hasher.finalize(),
                        want,
                        "{} len={len} chunk={chunk}",
                        caps.describe()
                    );
                }
            }
        }
    }

    #[test]
    fn mixed_update_sizes_match_reference() {
        let data = pattern(200_000);
        let sizes = [3usize, 509, 1, 4096, 0, 777, 512, 449, 70_000, 2, 960, 31];
        for caps in crate::simd::all_supported() {
            let mut hasher = Blake2spHasher::with_caps(caps);
            let mut off = 0;
            for &s in sizes.iter().cycle() {
                if off >= data.len() {
                    break;
                }
                let end = (off + s).min(data.len());
                hasher.update(&data[off..end]);
                off = end;
            }
            assert_eq!(hasher.finalize(), reference(&data), "{}", caps.describe());
        }
    }
}
