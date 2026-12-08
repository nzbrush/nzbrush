//! Runtime SIMD capability selection shared by every CPU-heavy kernel (yEnc, PAR2 GF(2^16),
//! MD5 multi-buffer, BLAKE2sp, RAR recovery GF math).
//!
//! The detected level is computed once and cached. `NZBRUSH_SIMD` can cap it (never raise it):
//!
//! | value                         | effect                                                    |
//! |-------------------------------|-----------------------------------------------------------|
//! | `auto` / unset                | best level the CPU and OS support                         |
//! | `scalar` (`none`, `off`)      | portable code only (x86_64 kernels that have no scalar    |
//! |                               | twin fall back to their SSE2 baseline form)               |
//! | `sse2` `ssse3` `avx2` `avx512`| x86_64 cap                                                |
//! | `neon`                        | aarch64 (same as `auto` there)                            |
//!
//! A trailing `,nogfni` disables the GFNI kernels while keeping the vector level, e.g.
//! `NZBRUSH_SIMD=avx512,nogfni`. Unknown values are ignored (with a single stderr warning).

use std::sync::OnceLock;

/// Vector instruction tier. On x86_64 the tiers are ordered (`Sse2 < Ssse3 < Avx2 < Avx512`);
/// `Neon` is the only non-scalar tier on aarch64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimdLevel {
    Scalar,
    Sse2,
    Ssse3,
    Avx2,
    /// AVX-512 F + BW + VL (the subset the kernels use).
    Avx512,
    Neon,
}

impl SimdLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            SimdLevel::Scalar => "scalar",
            SimdLevel::Sse2 => "sse2",
            SimdLevel::Ssse3 => "ssse3",
            SimdLevel::Avx2 => "avx2",
            SimdLevel::Avx512 => "avx512",
            SimdLevel::Neon => "neon",
        }
    }
}

/// Effective capabilities after applying the `NZBRUSH_SIMD` cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SimdCaps {
    pub level: SimdLevel,
    /// GF2P8AFFINEQB is usable (only reported together with `level >= Avx2`).
    pub gfni: bool,
}

impl SimdCaps {
    pub const SCALAR: SimdCaps = SimdCaps {
        level: SimdLevel::Scalar,
        gfni: false,
    };

    pub fn neon(self) -> bool {
        self.level == SimdLevel::Neon
    }
    pub fn sse2(self) -> bool {
        matches!(
            self.level,
            SimdLevel::Sse2 | SimdLevel::Ssse3 | SimdLevel::Avx2 | SimdLevel::Avx512
        )
    }
    pub fn ssse3(self) -> bool {
        matches!(
            self.level,
            SimdLevel::Ssse3 | SimdLevel::Avx2 | SimdLevel::Avx512
        )
    }
    pub fn avx2(self) -> bool {
        matches!(self.level, SimdLevel::Avx2 | SimdLevel::Avx512)
    }
    pub fn avx512(self) -> bool {
        self.level == SimdLevel::Avx512
    }
    pub fn gfni(self) -> bool {
        self.gfni && self.avx2()
    }

    /// Short human-readable description, e.g. `avx2+gfni`.
    pub fn describe(self) -> String {
        if self.gfni() {
            format!("{}+gfni", self.level.as_str())
        } else {
            self.level.as_str().to_string()
        }
    }
}

/// What the CPU/OS supports, ignoring `NZBRUSH_SIMD`.
pub fn detected() -> SimdCaps {
    static DETECTED: OnceLock<SimdCaps> = OnceLock::new();
    *DETECTED.get_or_init(detect)
}

#[allow(unreachable_code)]
fn detect() -> SimdCaps {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        let level = if has!("avx512f") && has!("avx512bw") && has!("avx512vl") && has!("avx2") {
            SimdLevel::Avx512
        } else if has!("avx2") {
            SimdLevel::Avx2
        } else if has!("ssse3") {
            SimdLevel::Ssse3
        } else {
            SimdLevel::Sse2
        };
        let gfni = has!("gfni") && level >= SimdLevel::Avx2;
        return SimdCaps { level, gfni };
    }
    #[cfg(target_arch = "aarch64")]
    {
        let level = if std::arch::is_aarch64_feature_detected!("neon") {
            SimdLevel::Neon
        } else {
            SimdLevel::Scalar
        };
        return SimdCaps { level, gfni: false };
    }
    SimdCaps::SCALAR
}

/// Parse an `NZBRUSH_SIMD` value and cap `det` with it. `None` = unrecognised value.
pub fn apply_cap(det: SimdCaps, spec: &str) -> Option<SimdCaps> {
    let spec = spec.trim().to_ascii_lowercase();
    let mut parts = spec.split(',').map(str::trim);
    let head = parts.next().unwrap_or("");
    let mut nogfni = false;
    for p in parts {
        match p {
            "nogfni" | "no-gfni" => nogfni = true,
            "" => {}
            _ => return None,
        }
    }
    let req = match head {
        "" | "auto" | "native" | "max" => None,
        "scalar" | "none" | "off" | "0" => Some(SimdLevel::Scalar),
        "sse2" => Some(SimdLevel::Sse2),
        "ssse3" | "sse4" | "sse4.1" | "sse4.2" => Some(SimdLevel::Ssse3),
        "avx2" => Some(SimdLevel::Avx2),
        "avx512" | "avx-512" => Some(SimdLevel::Avx512),
        "neon" => Some(SimdLevel::Neon),
        _ => return None,
    };
    let level = match req {
        None => det.level,
        Some(SimdLevel::Scalar) => SimdLevel::Scalar,
        // `neon` caps nothing on aarch64; on x86_64 it is meaningless, keep the detected level.
        Some(SimdLevel::Neon) => det.level,
        // x86 tier names on aarch64: keep NEON (there is nothing in between).
        Some(_) if det.level == SimdLevel::Neon => det.level,
        Some(r) => r.min(det.level),
    };
    let gfni = det.gfni && !nogfni && level >= SimdLevel::Avx2 && level != SimdLevel::Neon;
    Some(SimdCaps { level, gfni })
}

fn effective() -> SimdCaps {
    static EFFECTIVE: OnceLock<SimdCaps> = OnceLock::new();
    *EFFECTIVE.get_or_init(|| {
        let det = detected();
        match std::env::var("NZBRUSH_SIMD") {
            Ok(v) => apply_cap(det, &v).unwrap_or_else(|| {
                eprintln!("nzbrush: ignoring unrecognised NZBRUSH_SIMD={v:?}");
                det
            }),
            Err(_) => det,
        }
    })
}

/// `gf2p8affineqb` matrix (imm8 = 0) for the GF(2)-linear byte map sending bit `j` of the input
/// to the byte `cols[j]`. The instruction sets output bit `i` to the parity of
/// `input & matrix.byte[7 - i]`, so byte `7 - i` gathers bit `i` of every column.
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn gf2p8_affine_from_cols(cols: [u8; 8]) -> u64 {
    let mut m = 0u64;
    for i in 0..8 {
        let row = (0..8).fold(0u8, |r, j| r | (((cols[j] >> i) & 1) << j));
        m |= (row as u64) << (8 * (7 - i));
    }
    m
}

/// Software model of `gf2p8affineqb` with imm8 = 0 (tests check matrix layouts on any host).
#[cfg(test)]
pub(crate) fn gf2p8_affine_model(x: u8, m: u64) -> u8 {
    (0..8).fold(0u8, |r, i| {
        let row = (m >> (8 * (7 - i))) as u8;
        r | ((((row & x).count_ones() & 1) as u8) << i)
    })
}

/// Shared x86_64 lane-transpose helpers (callers must run inside a `#[target_feature]`
/// context enabling at least the named instruction set).
#[cfg(target_arch = "x86_64")]
pub(crate) mod x86 {
    use std::arch::x86_64::*;

    /// SSE2 4x4 transpose of 32-bit words: `v[j]` = 4 words of row `j` -> `out[w]` = column `w`.
    #[inline(always)]
    pub(crate) unsafe fn transpose4x4_epi32(v: [__m128i; 4]) -> [__m128i; 4] {
        let t0 = _mm_unpacklo_epi32(v[0], v[1]);
        let t1 = _mm_unpacklo_epi32(v[2], v[3]);
        let t2 = _mm_unpackhi_epi32(v[0], v[1]);
        let t3 = _mm_unpackhi_epi32(v[2], v[3]);
        [
            _mm_unpacklo_epi64(t0, t1),
            _mm_unpackhi_epi64(t0, t1),
            _mm_unpacklo_epi64(t2, t3),
            _mm_unpackhi_epi64(t2, t3),
        ]
    }

    /// AVX2 8x8 transpose of 32-bit words: `v[j]` = 8 words of row `j` -> `out[w]` = column `w`.
    #[inline(always)]
    pub(crate) unsafe fn transpose8x8_epi32(v: [__m256i; 8]) -> [__m256i; 8] {
        let t0 = _mm256_unpacklo_epi32(v[0], v[1]);
        let t1 = _mm256_unpackhi_epi32(v[0], v[1]);
        let t2 = _mm256_unpacklo_epi32(v[2], v[3]);
        let t3 = _mm256_unpackhi_epi32(v[2], v[3]);
        let t4 = _mm256_unpacklo_epi32(v[4], v[5]);
        let t5 = _mm256_unpackhi_epi32(v[4], v[5]);
        let t6 = _mm256_unpacklo_epi32(v[6], v[7]);
        let t7 = _mm256_unpackhi_epi32(v[6], v[7]);
        let u0 = _mm256_unpacklo_epi64(t0, t2);
        let u1 = _mm256_unpackhi_epi64(t0, t2);
        let u2 = _mm256_unpacklo_epi64(t1, t3);
        let u3 = _mm256_unpackhi_epi64(t1, t3);
        let u4 = _mm256_unpacklo_epi64(t4, t6);
        let u5 = _mm256_unpackhi_epi64(t4, t6);
        let u6 = _mm256_unpacklo_epi64(t5, t7);
        let u7 = _mm256_unpackhi_epi64(t5, t7);
        [
            _mm256_permute2x128_si256::<0x20>(u0, u4),
            _mm256_permute2x128_si256::<0x20>(u1, u5),
            _mm256_permute2x128_si256::<0x20>(u2, u6),
            _mm256_permute2x128_si256::<0x20>(u3, u7),
            _mm256_permute2x128_si256::<0x31>(u0, u4),
            _mm256_permute2x128_si256::<0x31>(u1, u5),
            _mm256_permute2x128_si256::<0x31>(u2, u6),
            _mm256_permute2x128_si256::<0x31>(u3, u7),
        ]
    }

    /// Words 0..16 of eight 64-byte rows (`row(j)` = start of row `j`), transposed into
    /// sixteen 8-lane vectors.
    #[inline(always)]
    pub(crate) unsafe fn load_rows8x16(row: impl Fn(usize) -> *const u8) -> [__m256i; 16] {
        let mut out = [_mm256_setzero_si256(); 16];
        for half in 0..2 {
            let r = transpose8x8_epi32(std::array::from_fn(|j| {
                _mm256_loadu_si256(row(j).add(32 * half).cast())
            }));
            out[8 * half..8 * half + 8].copy_from_slice(&r);
        }
        out
    }

    /// Words 0..16 of four 64-byte rows transposed into sixteen 4-lane vectors.
    #[inline(always)]
    pub(crate) unsafe fn load_rows4x16(row: impl Fn(usize) -> *const u8) -> [__m128i; 16] {
        let mut out = [_mm_setzero_si128(); 16];
        for q in 0..4 {
            let r = transpose4x4_epi32(std::array::from_fn(|j| {
                _mm_loadu_si128(row(j).add(16 * q).cast())
            }));
            out[4 * q..4 * q + 4].copy_from_slice(&r);
        }
        out
    }
}

/// Shared NEON lane-transpose helpers.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) mod neon {
    use std::arch::aarch64::*;

    /// Words 0..16 of four 64-byte rows (`row(j)` = start of row `j`), transposed into
    /// sixteen 4-lane vectors.
    #[inline(always)]
    pub(crate) unsafe fn load_rows4x16(row: impl Fn(usize) -> *const u8) -> [uint32x4_t; 16] {
        let p: [*const u32; 4] = std::array::from_fn(|j| row(j).cast());
        let mut out = [vdupq_n_u32(0); 16];
        for q in 0..4 {
            let v0 = vld1q_u32(p[0].add(4 * q));
            let v1 = vld1q_u32(p[1].add(4 * q));
            let v2 = vld1q_u32(p[2].add(4 * q));
            let v3 = vld1q_u32(p[3].add(4 * q));
            let t0 = vreinterpretq_u64_u32(vtrn1q_u32(v0, v1));
            let t1 = vreinterpretq_u64_u32(vtrn2q_u32(v0, v1));
            let t2 = vreinterpretq_u64_u32(vtrn1q_u32(v2, v3));
            let t3 = vreinterpretq_u64_u32(vtrn2q_u32(v2, v3));
            out[4 * q] = vreinterpretq_u32_u64(vtrn1q_u64(t0, t2));
            out[4 * q + 1] = vreinterpretq_u32_u64(vtrn1q_u64(t1, t3));
            out[4 * q + 2] = vreinterpretq_u32_u64(vtrn2q_u64(t0, t2));
            out[4 * q + 3] = vreinterpretq_u32_u64(vtrn2q_u64(t1, t3));
        }
        out
    }
}

#[cfg(test)]
thread_local! {
    static TEST_OVERRIDE: std::cell::Cell<Option<SimdCaps>> = const { std::cell::Cell::new(None) };
}

/// Capabilities every kernel dispatches on.
#[inline]
pub fn caps() -> SimdCaps {
    #[cfg(test)]
    if let Some(c) = TEST_OVERRIDE.with(|o| o.get()) {
        return c;
    }
    effective()
}

#[inline]
pub fn neon() -> bool {
    caps().neon()
}
#[inline]
pub fn x86_ssse3() -> bool {
    caps().ssse3()
}
#[inline]
pub fn x86_avx2() -> bool {
    caps().avx2()
}
#[inline]
pub fn x86_avx512() -> bool {
    caps().avx512()
}
#[inline]
pub fn x86_gfni() -> bool {
    caps().gfni()
}
/// AVX-512 tier plus VBMI2 (`vpcompressb`). VBMI2 is not a separate `NZBRUSH_SIMD` tier: it
/// follows the AVX-512 cap and is additionally gated on CPU support.
#[inline]
pub fn x86_avx512_vbmi2() -> bool {
    caps().avx512() && detected_vbmi2()
}

fn detected_vbmi2() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        static VBMI2: OnceLock<bool> = OnceLock::new();
        *VBMI2.get_or_init(|| std::arch::is_x86_feature_detected!("avx512vbmi2"))
    }
    #[cfg(not(target_arch = "x86_64"))]
    false
}

/// ARMv8 AES cryptographic extensions (`vaeseq_u8` / `vaesdq_u8`), runtime-detected via
/// `std::arch::is_aarch64_feature_detected!` across macOS, Linux, Windows, and BSD.
/// Follows the `NZBRUSH_SIMD` cap (`scalar` disables it).
#[inline]
pub fn aarch64_aes() -> bool {
    caps().neon() && detected_aarch64_aes()
}

fn detected_aarch64_aes() -> bool {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        static AES: OnceLock<bool> = OnceLock::new();
        *AES.get_or_init(|| std::arch::is_aarch64_feature_detected!("aes"))
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    false
}

/// Every capability set at or below what this machine supports, for differential tests.
pub fn all_supported() -> Vec<SimdCaps> {
    let det = detected();
    let mut out = vec![SimdCaps::SCALAR];
    let tiers: &[SimdLevel] = match det.level {
        SimdLevel::Neon => &[SimdLevel::Neon],
        SimdLevel::Scalar => &[],
        _ => &[
            SimdLevel::Sse2,
            SimdLevel::Ssse3,
            SimdLevel::Avx2,
            SimdLevel::Avx512,
        ],
    };
    for &t in tiers {
        if t > det.level && det.level != SimdLevel::Neon {
            break;
        }
        out.push(SimdCaps {
            level: t,
            gfni: false,
        });
        if det.gfni && t >= SimdLevel::Avx2 {
            out.push(SimdCaps {
                level: t,
                gfni: true,
            });
        }
    }
    out
}

/// Run `f` with kernels on this thread dispatching as if `caps` were in effect (tests only;
/// worker threads spawned inside `f` still see the process-wide setting).
#[cfg(test)]
pub(crate) fn with_caps<R>(caps: SimdCaps, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<SimdCaps>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_OVERRIDE.with(|o| o.set(self.0));
        }
    }
    let prev = TEST_OVERRIDE.with(|o| o.replace(Some(caps)));
    let _restore = Restore(prev);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    const X86_FULL: SimdCaps = SimdCaps {
        level: SimdLevel::Avx512,
        gfni: true,
    };

    #[test]
    fn cap_never_raises_and_parses_variants() {
        let avx2 = SimdCaps {
            level: SimdLevel::Avx2,
            gfni: false,
        };
        assert_eq!(apply_cap(avx2, "avx512"), Some(avx2));
        assert_eq!(apply_cap(X86_FULL, "auto"), Some(X86_FULL));
        assert_eq!(apply_cap(X86_FULL, "AVX2").unwrap().level, SimdLevel::Avx2);
        assert!(apply_cap(X86_FULL, "avx2").unwrap().gfni());
        assert!(!apply_cap(X86_FULL, "avx512,nogfni").unwrap().gfni());
        assert!(!apply_cap(X86_FULL, "ssse3").unwrap().gfni());
        assert_eq!(apply_cap(X86_FULL, "scalar"), Some(SimdCaps::SCALAR));
        assert_eq!(apply_cap(X86_FULL, "bogus"), None);
        assert_eq!(apply_cap(X86_FULL, "avx2,bogus"), None);
        let neon = SimdCaps {
            level: SimdLevel::Neon,
            gfni: false,
        };
        assert_eq!(apply_cap(neon, "avx2"), Some(neon));
        assert_eq!(apply_cap(neon, "off"), Some(SimdCaps::SCALAR));
    }

    /// `cargo test -p nzbrush-core --lib -- --ignored --nocapture report_detected_caps` prints
    /// which dispatch levels the differential tests on this machine actually cover.
    #[test]
    #[ignore]
    fn report_detected_caps() {
        let tested: Vec<String> = all_supported().iter().map(|c| c.describe()).collect();
        eprintln!(
            "simd: detected={} effective={} vbmi2={} aarch64_aes={} tested=[{}]",
            detected().describe(),
            effective().describe(),
            detected_vbmi2(),
            detected_aarch64_aes(),
            tested.join(", ")
        );
    }

    #[test]
    fn override_is_scoped() {
        let before = caps();
        with_caps(SimdCaps::SCALAR, || {
            assert_eq!(caps(), SimdCaps::SCALAR);
            assert!(!neon() && !x86_ssse3());
        });
        assert_eq!(caps(), before);
        assert!(all_supported().contains(&SimdCaps::SCALAR));
        assert!(all_supported().contains(&detected()));
    }
}
