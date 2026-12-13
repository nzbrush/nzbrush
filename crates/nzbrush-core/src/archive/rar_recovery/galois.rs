use super::gf256_simd;
use crate::error::{NzbError, Result};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

pub(super) const RAR4_HEAD_MAIN: u8 = 0x73;
pub(super) const RAR4_HEAD_FILE: u8 = 0x74;
pub(super) const RAR4_HEAD_PROTECT: u8 = 0x78;
pub(super) const RAR4_HEAD_SUBBLOCK: u8 = 0x7A;
pub(super) const RAR4_HEAD_ENDARC: u8 = 0x7B;
pub(super) const RAR4_MHD_PROTECT: u16 = 0x0040;
pub(super) const RAR4_MHD_PASSWORD: u16 = 0x0080;
pub(super) const RAR4_LHD_LARGE: u16 = 0x0100;
pub(super) const RAR4_LHD_LONG_BLOCK: u16 = 0x8000;
pub(super) const RAR4_EARC_DATACRC: u16 = 0x0002;
pub(super) const RAR4_PROTECT_MARK: &[u8; 8] = b"Protect+";
pub(super) const RAR4_SECTOR_SIZE: usize = 512;

pub(super) const RAR5_HEAD_MAIN: u64 = 1;
pub(super) const RAR5_HEAD_SERVICE: u64 = 3;
pub(super) const RAR5_HEAD_CRYPT: u64 = 4;
pub(super) const RAR5_HEAD_ENDARC: u64 = 5;
pub(super) const RAR5_HFL_EXTRA: u64 = 0x0001;
pub(super) const RAR5_HFL_DATA: u64 = 0x0002;
pub(super) const RAR5_MHFL_PROTECT: u64 = 0x0008;
pub(super) const RAR5_FHFL_UTIME: u64 = 0x0002;
pub(super) const RAR5_FHFL_CRC32: u64 = 0x0004;
pub(super) const RAR5_FHEXTRA_SUBDATA: u64 = 0x07;

pub(super) const RAR5_RR_MAGIC: &[u8; 4] = b"RR5\0";
pub(super) const RAR5_RR_VERSION: u8 = 1;
pub(super) const RAR5_RR_DEFAULT_SECTOR_SIZE: u32 = 4096;
pub(super) const RAR5_RR_MIN_SECTOR_SIZE: u32 = 512;
pub(super) const RAR5_RR_MAX_SECTOR_SIZE: u32 = 1024 * 1024;
pub(super) const RAR5_RR_HEADER_LEN: usize = 28;

pub(super) const RAR5_RB_MAGIC: &[u8; 4] = b"{RB}";
pub(super) const RAR5_RB_FIXED_HEADER_LEN: usize = 64;
pub(super) const RAR5_RB_MAX_SLICE_LEN: usize = 1024 * 1024;

pub(super) const RAR4_REV_FOOTER_LEN: usize = 7;

pub(super) const RAR5_REV_SIGN: &[u8; 8] = b"Rar!\x1aRev";
pub(super) const RAR5_REV_VERSION: u8 = 1;
pub(super) const RAR5_REV_MAX_HEADER_SIZE: u32 = 0x10_0000;

pub(super) const SCAN_CHUNK_SIZE: usize = 64 * 1024;
pub(super) const MAX_OPEN_REV_HANDLES: usize = 64;

/// Summary of RAR recovery operations performed on an archive set.
#[derive(Debug, Clone, Default)]
pub struct RarRecoveryReport {
    pub repaired_volumes: Vec<PathBuf>,
    pub reconstructed_volumes: Vec<PathBuf>,
    pub repaired_sectors: usize,
    pub actions: Vec<String>,
}

impl RarRecoveryReport {
    /// Returns `true` if any volume was repaired in place or reconstructed from `.rev` data.
    pub fn did_repair(&self) -> bool {
        !self.repaired_volumes.is_empty() || !self.reconstructed_volumes.is_empty()
    }
}

/// Returns `true` if `path` has a `.rev` extension (case-insensitive).
pub fn is_rar_rev_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rev"))
}

#[inline]
pub(super) fn check_cancel(cancel: Option<&AtomicBool>) -> Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(NzbError::Cancelled);
    }
    Ok(())
}

/// Computes an even stripe size that keeps total in-flight `.rev` buffers within ~8-16 MiB
/// even when reconstructing or generating large recovery volume sets.
#[inline]
pub(super) fn bounded_rev_stripe_size(buffer_count: usize) -> usize {
    ((8 * 1024 * 1024) / buffer_count.max(1)).clamp(4096, 256 * 1024) & !1
}

/// How many source stripes to read before one (possibly multithreaded) multiply-accumulate
/// pass, keeping the batch buffer around 16 MiB.
#[inline]
pub(super) fn rev_batch_count(stripe_size: usize) -> usize {
    ((16 * 1024 * 1024) / stripe_size.max(1)).clamp(1, 64)
}

pub(super) fn rows_mul_acc<C: Copy + Send + Sync>(
    dsts: &mut [Vec<u8>],
    len: usize,
    srcs: &[&[u8]],
    coeff: &(dyn Fn(usize, usize) -> C + Sync),
    kernel: fn(&mut [u8], &[u8], C),
) {
    const MIN_PARALLEL_WORK: usize = 4 * 1024 * 1024;
    const MIN_BLOCK: usize = 16 * 1024;
    let work = dsts.len().saturating_mul(srcs.len()).saturating_mul(len);
    let threads = if work >= MIN_PARALLEL_WORK {
        std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(8)
            .min(len / MIN_BLOCK)
            .max(1)
    } else {
        1
    };
    let run = |rows: Vec<&mut [u8]>, start: usize| {
        for (i, dst) in rows.into_iter().enumerate() {
            let end = start + dst.len();
            for (k, src) in srcs.iter().enumerate() {
                kernel(dst, &src[start..end], coeff(i, k));
            }
        }
    };
    if threads <= 1 {
        run(dsts.iter_mut().map(|d| &mut d[..len]).collect(), 0);
        return;
    }
    // 64-byte aligned (hence even, as GF(2^16) words require) column blocks.
    let block = len.div_ceil(threads).next_multiple_of(64);
    let mut per_block: Vec<Vec<&mut [u8]>> = (0..len.div_ceil(block)).map(|_| Vec::new()).collect();
    for dst in dsts.iter_mut() {
        for (b, piece) in dst[..len].chunks_mut(block).enumerate() {
            per_block[b].push(piece);
        }
    }
    std::thread::scope(|s| {
        let mut blocks = per_block.into_iter().enumerate();
        let first = blocks.next();
        for (b, rows) in blocks {
            s.spawn(move || run(rows, b * block));
        }
        if let Some((_, rows)) = first {
            run(rows, 0);
        }
    });
}

// ============================================================================
// GF(2^8) (polynomial 0x11D) Reed-Solomon Codec
// ============================================================================

pub(super) struct Gf256 {
    exp: [u8; 510],
    log: [u8; 256],
}

pub(super) fn gf256() -> &'static Gf256 {
    static TABLES: OnceLock<Gf256> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 510];
        let mut log = [0u8; 256];
        let mut v: u16 = 1;
        for i in 0..255usize {
            exp[i] = v as u8;
            exp[i + 255] = v as u8;
            log[v as usize] = i as u8;
            v <<= 1;
            if (v & 0x100) != 0 {
                v ^= 0x11D;
            }
        }
        Gf256 { exp, log }
    })
}

impl Gf256 {
    #[inline]
    pub(super) fn exp_at(&self, idx: usize) -> u8 {
        self.exp[idx % 255]
    }

    #[inline]
    pub(super) fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        self.exp[(self.log[a as usize] as usize) + (self.log[b as usize] as usize)]
    }

    #[inline]
    pub(super) fn div(&self, a: u8, b: u8) -> Result<u8> {
        if b == 0 {
            return Err(NzbError::Archive("GF(2^8) division by zero".into()));
        }
        if a == 0 {
            return Ok(0);
        }
        let idx = (self.log[a as usize] as usize) + 255 - (self.log[b as usize] as usize);
        Ok(self.exp[idx])
    }

    #[inline]
    pub(super) fn inv(&self, a: u8) -> Result<u8> {
        if a == 0 {
            return Err(NzbError::Archive("GF(2^8) inverse of zero".into()));
        }
        Ok(self.exp[255 - (self.log[a as usize] as usize)])
    }
}

/// `dst ^= coeff * src` over GF(2^8)/0x11D (SIMD-dispatched, see [`gf256_simd`]).
#[inline]
pub(super) fn gf256_mul_acc(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert_eq!(dst.len(), src.len());
    gf256_simd::mul_acc(dst, src, coeff);
}

/// Builds the systematic Vandermonde encoding rows `E[row]` (`0..data_count`) for embedded
/// RAR5 RR sector groups over GF(2^8).
pub(super) fn build_rs_rows_gf256(
    data_count: usize,
    rec_indices: &[usize],
) -> Result<Vec<Vec<u8>>> {
    if data_count == 0 || rec_indices.is_empty() {
        return Err(NzbError::Archive("Empty GF(2^8) RS dimensions".into()));
    }
    let max_rec = rec_indices.iter().copied().max().unwrap_or(0);
    let total = data_count
        .checked_add(max_rec)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| NzbError::Archive("GF(2^8) RS dimension overflow".into()))?;
    if total > 255 {
        return Err(NzbError::Archive(format!(
            "GF(2^8) RS total slices {total} exceeds 255"
        )));
    }

    let gf = gf256();
    let xs: Vec<u8> = (0..data_count).map(|i| gf.exp_at(i)).collect();
    let mut denom = vec![1u8; data_count];
    for d in 0..data_count {
        let xd = xs[d];
        let mut prod = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if j != d {
                prod = gf.mul(prod, xd ^ xj);
            }
        }
        denom[d] = prod;
    }

    let mut rows = Vec::with_capacity(rec_indices.len());
    for &r in rec_indices {
        let xr = gf.exp_at(data_count + r);
        let mut numer_all = 1u8;
        for &xj in &xs {
            numer_all = gf.mul(numer_all, xr ^ xj);
        }
        let mut row = Vec::with_capacity(data_count);
        for d in 0..data_count {
            let factor = gf.mul(xr ^ xs[d], denom[d]);
            row.push(gf.div(numer_all, factor)?);
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Computes the GF(2^8) BCH Reed-Solomon generator polynomial
/// `g(x) = prod_{i=1..=rec_count} (x - alpha^i)` matching RAR4 `RecVol3`.
///
/// Returns `gx[0..rec_count]` for the coefficients of `1, x, ..., x^{rec_count-1}`
/// (the leading `x^{rec_count}` coefficient is implicitly `1`).
pub(super) fn build_rar4_bch_gx_gf256(rec_count: usize) -> Vec<u8> {
    let gf = gf256();
    let mut poly = vec![0u8; rec_count + 1];
    poly[0] = 1;
    for i in 1..=rec_count {
        let root = gf.exp_at(i);
        for j in (1..=i).rev() {
            poly[j] = poly[j - 1] ^ gf.mul(poly[j], root);
        }
        poly[0] = gf.mul(poly[0], root);
    }
    poly.truncate(rec_count);
    poly
}

/// Builds the exact systematic BCH Reed-Solomon encoding rows for RAR4 `RecVol3` over GF(2^8).
///
/// Equivalent to LFSR division of `data(x) * x^{rec_count}` by `g(x) = prod_{i=1..=rec_count} (x - alpha^i)`
/// with MSB-first redundancy output `rec[i] = reg[rec_count - 1 - i]`, so every codeword
/// `C = [data_0, ..., data_{D-1}, rec_0, ..., rec_{R-1}]` satisfies `C(alpha^i) == 0` for all
/// `i = 1..=R` and every square submatrix is invertible (MDS property).
pub(super) fn build_rar4_bch_rows_gf256(
    data_count: usize,
    rec_count: usize,
    rec_indices: &[usize],
) -> Result<Vec<Vec<u8>>> {
    if data_count == 0 || rec_count == 0 || rec_indices.is_empty() {
        return Err(NzbError::Archive("Empty RAR4 BCH RS dimensions".into()));
    }
    if data_count.checked_add(rec_count).is_none_or(|t| t > 255) {
        return Err(NzbError::Archive(format!(
            "RAR4 BCH RS total slices ({data_count} + {rec_count}) exceeds 255"
        )));
    }
    if rec_indices.iter().any(|&r| r >= rec_count) {
        return Err(NzbError::Archive(
            "RAR4 BCH RS recovery index out of bounds".into(),
        ));
    }

    let gf = gf256();
    let gx = build_rar4_bch_gx_gf256(rec_count);
    let mut rows = vec![vec![0u8; data_count]; rec_indices.len()];
    let mut reg = vec![0u8; rec_count];

    // Feed unit impulse `[1, 0, ..., 0]` into the LFSR: step `k` yields the remainder of
    // `x^{k + rec_count} mod g(x)`, which is column `d = data_count - 1 - k` of the systematic
    // generator matrix.
    for step in 0..data_count {
        let input = u8::from(step == 0);
        let fb = input ^ reg[rec_count - 1];
        for j in (1..rec_count).rev() {
            reg[j] = reg[j - 1] ^ gf.mul(gx[j], fb);
        }
        reg[0] = gf.mul(gx[0], fb);

        let d = data_count - 1 - step;
        for (row_idx, &r) in rec_indices.iter().enumerate() {
            rows[row_idx][d] = reg[rec_count - 1 - r];
        }
    }

    Ok(rows)
}

trait GaloisField {
    type Elem: Copy + Eq;
    const INVALID_SHAPE_ERR: &'static str;
    const SINGULAR_ERR: &'static str;
    const ZERO: Self::Elem;
    const ONE: Self::Elem;

    fn mul(&self, a: Self::Elem, b: Self::Elem) -> Self::Elem;
    fn inv(&self, a: Self::Elem) -> Result<Self::Elem>;
    fn xor(a: Self::Elem, b: Self::Elem) -> Self::Elem;
}

impl GaloisField for Gf256 {
    type Elem = u8;
    const INVALID_SHAPE_ERR: &'static str = "Invalid GF(2^8) matrix shape";
    const SINGULAR_ERR: &'static str = "Singular GF(2^8) recovery matrix";
    const ZERO: u8 = 0;
    const ONE: u8 = 1;

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        Gf256::mul(self, a, b)
    }

    #[inline]
    fn inv(&self, a: u8) -> Result<u8> {
        Gf256::inv(self, a)
    }

    #[inline]
    fn xor(a: u8, b: u8) -> u8 {
        a ^ b
    }
}

fn invert_matrix<F: GaloisField>(
    gf: &F,
    mut mat: Vec<Vec<F::Elem>>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<F::Elem>>> {
    let n = mat.len();
    if n == 0 || mat.iter().any(|row| row.len() != n) {
        return Err(NzbError::Archive(F::INVALID_SHAPE_ERR.into()));
    }
    let mut inv = vec![vec![F::ZERO; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = F::ONE;
    }

    for col in 0..n {
        check_cancel(cancel)?;
        let pivot_row = (col..n)
            .find(|&r| mat[r][col] != F::ZERO)
            .ok_or_else(|| NzbError::Archive(F::SINGULAR_ERR.into()))?;
        if pivot_row != col {
            mat.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let pivot_inv = gf.inv(mat[col][col])?;
        if pivot_inv != F::ONE {
            for val in &mut mat[col] {
                *val = gf.mul(*val, pivot_inv);
            }
            for val in &mut inv[col] {
                *val = gf.mul(*val, pivot_inv);
            }
        }
        for r in 0..n {
            if (r & 0x3F) == 0 {
                check_cancel(cancel)?;
            }
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == F::ZERO {
                continue;
            }
            for c in 0..n {
                mat[r][c] = F::xor(mat[r][c], gf.mul(factor, mat[col][c]));
                inv[r][c] = F::xor(inv[r][c], gf.mul(factor, inv[col][c]));
            }
        }
    }
    Ok(inv)
}

/// Inverts a square matrix over GF(2^8) using Gauss-Jordan elimination with cancellation checks.
pub(super) fn invert_matrix_gf256(
    mat: Vec<Vec<u8>>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<u8>>> {
    invert_matrix(gf256(), mat, cancel)
}

// ============================================================================
// GF(2^16) (polynomial 0x1100B) Cauchy Reed-Solomon Codec (RAR5 RecVol5)
// ============================================================================

/// Zero-allocation GF(2^16) (`0x1100B`) field implementation: bulk slice multiply-accumulate
/// delegates directly to `crate::par2::gf_mul_add_slice` (sharing PAR2's GF(2^16) tables and
/// SIMD kernels without building a duplicate `OnceLock` log/exp table), while scalar matrix
/// arithmetic uses table-free polynomial multiplication and Fermat inversion (`a^65534`).
pub(super) struct Gf65536;

#[cfg(test)]
#[inline]
pub(super) fn gf65536() -> Gf65536 {
    Gf65536
}

#[cfg(test)]
impl Gf65536 {
    #[inline]
    pub(super) fn mul(&self, a: u16, b: u16) -> u16 {
        gf65536_mul(a, b)
    }
}

#[inline]
fn gf65536_mul(a: u16, b: u16) -> u16 {
    let mut acc: u32 = 0;
    let mut aa: u32 = a as u32;
    let mut bb: u32 = b as u32;
    for _ in 0..16 {
        acc ^= aa & 0u32.wrapping_sub(bb & 1);
        bb >>= 1;
        aa <<= 1;
        aa ^= 0x1100B & 0u32.wrapping_sub((aa >> 16) & 1);
    }
    acc as u16
}

#[inline]
fn gf65536_inv(a: u16) -> Result<u16> {
    if a == 0 {
        return Err(NzbError::Archive("GF(2^16) inverse of zero".into()));
    }
    // In GF(2^16), a^(-1) = a^(2^16 - 2) = a^2 * a^4 * a^8 * ... * a^32768 (15 squarings).
    let mut sq = gf65536_mul(a, a);
    let mut acc = sq;
    for _ in 0..14 {
        sq = gf65536_mul(sq, sq);
        acc = gf65536_mul(acc, sq);
    }
    Ok(acc)
}

impl GaloisField for Gf65536 {
    type Elem = u16;
    const INVALID_SHAPE_ERR: &'static str = "Invalid GF(2^16) matrix shape";
    const SINGULAR_ERR: &'static str = "Singular GF(2^16) recovery matrix";
    const ZERO: u16 = 0;
    const ONE: u16 = 1;

    #[inline]
    fn mul(&self, a: u16, b: u16) -> u16 {
        gf65536_mul(a, b)
    }

    #[inline]
    fn inv(&self, a: u16) -> Result<u16> {
        gf65536_inv(a)
    }

    #[inline]
    fn xor(a: u16, b: u16) -> u16 {
        a ^ b
    }
}

/// `dst ^= coeff * src` over GF(2^16)/0x1100B on little-endian words. RecVol5 shares the
/// PAR2 field and word order, so this reuses the PAR2 SIMD multiply-add kernels.
#[inline]
pub(super) fn gf65536_mul_acc(dst: &mut [u8], src: &[u8], coeff: u16) {
    debug_assert_eq!(dst.len(), src.len());
    debug_assert!(dst.len().is_multiple_of(2));
    crate::par2::gf_mul_add_slice(dst, src, coeff);
}

/// `dst ^= coeff * src` over GF(2^8) (`gf16 == false`; low byte of `coeff`) or GF(2^16)
/// (little-endian words). Exposed for the codec benchmarks only; not a stable API.
#[doc(hidden)]
pub fn bench_gf_mul_acc(gf16: bool, dst: &mut [u8], src: &[u8], coeff: u16) {
    let len = dst.len().min(src.len()) & !1;
    if gf16 {
        gf65536_mul_acc(&mut dst[..len], &src[..len], coeff);
    } else {
        gf256_mul_acc(&mut dst[..len], &src[..len], coeff as u8);
    }
}

/// Builds the RAR5 `RecVol5` Cauchy encoder rows over GF(2^16):
/// `coeff(r, d) = gf65536_inv((data_count + r) ^ d)`.
pub(super) fn build_cauchy_rows_gf65536(
    data_count: usize,
    rec_count: usize,
    rev_indices: &[usize],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<u16>>> {
    if data_count == 0 || rec_count == 0 || rev_indices.is_empty() {
        return Err(NzbError::Archive(
            "Empty GF(2^16) Cauchy RS dimensions".into(),
        ));
    }
    if data_count.checked_add(rec_count).is_none_or(|t| t > 65535) {
        return Err(NzbError::Archive(format!(
            "GF(2^16) RS total slices ({data_count} + {rec_count}) exceeds 65535"
        )));
    }
    if rev_indices.iter().any(|&r| r >= rec_count) {
        return Err(NzbError::Archive(
            "GF(2^16) RS recovery index out of bounds".into(),
        ));
    }

    let mut rows = Vec::with_capacity(rev_indices.len());
    for &r in rev_indices {
        check_cancel(cancel)?;
        let rec_num = data_count + r;
        let mut row = Vec::with_capacity(data_count);
        for d in 0..data_count {
            row.push(gf65536_inv((rec_num ^ d) as u16)?);
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Inverts a square matrix over GF(2^16) using Gauss-Jordan elimination, checking `cancel`
/// on every outer pivot iteration and periodically inside elimination loops.
pub(super) fn invert_matrix_gf65536(
    mat: Vec<Vec<u16>>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<u16>>> {
    invert_matrix(&Gf65536, mat, cancel)
}

// ============================================================================
// ECMA-182 Reflected CRC-64 (RAR5 {RB} Recovery Blocks & Data Sector Hashes)
// ============================================================================

const CRC64_ECMA_POLY_REFLECTED: u64 = 0xC96C_5795_D787_0F42;

const CRC64_ECMA_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC64_ECMA_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Streams bytes into an ECMA-182 reflected CRC-64 state without pre/post inversion.
#[inline]
pub(super) fn crc64_ecma_update(mut crc: u64, data: &[u8]) -> u64 {
    for &b in data {
        crc = CRC64_ECMA_TABLE[((crc ^ b as u64) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Standard ECMA-182 reflected CRC-64 (`init = !0`, `xorout = !0`), used to verify RAR5 `{RB}`
/// recovery block payloads (`raw[12..rec_block_size]`).
#[inline]
pub(super) fn crc64_ecma_std(data: &[u8]) -> u64 {
    !crc64_ecma_update(!0u64, data)
}

/// Uninverted ECMA-182 reflected CRC-64 (`init = 0`, `xorout = 0`), used by RAR5 `{RB}`
/// recovery records to verify unpadded data sector slices.
#[inline]
pub(super) fn crc64_ecma_uninit(data: &[u8]) -> u64 {
    crc64_ecma_update(0u64, data)
}

// ============================================================================
// RAR5 Varint, I/O & Archive Structure Validation Helpers
// ============================================================================

pub(super) fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *pos >= data.len() {
            return Err(NzbError::Archive("Truncated RAR5 vint".into()));
        }
        let b = data[*pos];
        *pos += 1;
        if shift == 63 && (b & 0x7F) > 1 {
            return Err(NzbError::Archive("RAR5 vint overflow".into()));
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(NzbError::Archive("RAR5 vint exceeds 10 bytes".into()))
}

pub(super) fn write_vint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

pub(super) fn wrap_rar5_block(body: &[u8]) -> Vec<u8> {
    let mut size_vint = Vec::with_capacity(10);
    write_vint(body.len() as u64, &mut size_vint);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&size_vint);
    hasher.update(body);
    let crc = hasher.finalize();

    let mut out = Vec::with_capacity(4 + size_vint.len() + body.len());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_vint);
    out.extend_from_slice(body);
    out
}

pub(super) fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

/// Stream-scans `[range_start..range_end)` in 64 KiB windows with `(magic.len() - 1)`-byte overlap,
/// invoking `on_hit(file, match_offset)` at every occurrence of `magic` until `Some(val)` is returned.
pub(super) fn scan_file_range_for_magic_with_buf<T>(
    file: &mut File,
    range_start: u64,
    range_end: u64,
    magic: &[u8],
    scan_buf: &mut Vec<u8>,
    cancel: Option<&AtomicBool>,
    mut on_hit: impl FnMut(&mut File, u64) -> Result<Option<T>>,
) -> Result<Option<T>> {
    if magic.is_empty() || range_end <= range_start || range_end - range_start < magic.len() as u64
    {
        return Ok(None);
    }
    let overlap = magic.len() - 1;
    let needed = SCAN_CHUNK_SIZE + overlap;
    if scan_buf.len() < needed {
        scan_buf.resize(needed, 0);
    }
    let mut pos = range_start;
    let mut valid_prefix = 0usize;

    while pos < range_end {
        check_cancel(cancel)?;
        let to_read = (range_end - pos).min(SCAN_CHUNK_SIZE as u64) as usize;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut scan_buf[valid_prefix..valid_prefix + to_read])?;
        let window_len = valid_prefix + to_read;
        let window_base = pos - valid_prefix as u64;

        let mut search_from = 0usize;
        while search_from + magic.len() <= window_len {
            let Some(rel) = scan_buf[search_from..window_len]
                .windows(magic.len())
                .position(|w| w == magic)
            else {
                break;
            };
            let match_in_window = search_from + rel;
            let match_offset = window_base + match_in_window as u64;
            if let Some(found) = on_hit(file, match_offset)? {
                return Ok(Some(found));
            }
            search_from = match_in_window + 1;
        }

        if window_len >= overlap {
            scan_buf.copy_within(window_len - overlap..window_len, 0);
            valid_prefix = overlap;
        } else {
            valid_prefix = window_len;
        }
        pos += to_read as u64;
    }

    Ok(None)
}

pub(super) fn scan_file_for_magic<T>(
    file: &mut File,
    file_len: u64,
    magic: &[u8],
    cancel: Option<&AtomicBool>,
    on_hit: impl FnMut(&mut File, u64) -> Result<Option<T>>,
) -> Result<Option<T>> {
    let mut buf = Vec::new();
    scan_file_range_for_magic_with_buf(file, 0, file_len, magic, &mut buf, cancel, on_hit)
}

pub(super) fn read_sector_padded(
    file: &mut File,
    sector_idx: u64,
    sector_size: usize,
    protected_end: u64,
    buf: &mut [u8],
) -> Result<usize> {
    debug_assert_eq!(buf.len(), sector_size);
    let off = sector_idx
        .checked_mul(sector_size as u64)
        .ok_or_else(|| NzbError::Archive("Sector offset overflow".into()))?;
    if off >= protected_end {
        return Err(NzbError::Archive(
            "Sector offset past protected range".into(),
        ));
    }
    let avail = (protected_end - off).min(sector_size as u64) as usize;
    file.seek(SeekFrom::Start(off))?;
    file.read_exact(&mut buf[..avail])?;
    if avail < sector_size {
        buf[avail..].fill(0);
    }
    Ok(avail)
}

pub(super) fn stream_crc32_range(
    file: &mut File,
    offset: u64,
    len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<u32> {
    file.seek(SeekFrom::Start(offset))?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buf = vec![0u8; SCAN_CHUNK_SIZE];
    let mut remaining = len;
    while remaining > 0 {
        check_cancel(cancel)?;
        let to_read = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(hasher.finalize())
}

pub(super) fn copy_range_cancellable(
    src: &mut File,
    src_offset: u64,
    len: u64,
    dst: &mut File,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    src.seek(SeekFrom::Start(src_offset))?;
    let mut buf = vec![0u8; SCAN_CHUNK_SIZE];
    let mut remaining = len;
    while remaining > 0 {
        check_cancel(cancel)?;
        let to_read = remaining.min(buf.len() as u64) as usize;
        src.read_exact(&mut buf[..to_read])?;
        dst.write_all(&buf[..to_read])?;
        remaining -= to_read as u64;
    }
    Ok(())
}

pub(super) fn copy_file_cancellable(
    src_path: &Path,
    dst_path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<u64> {
    let mut src = File::open(src_path)?;
    let len = src.metadata()?.len();
    let mut dst = File::create(dst_path)?;
    copy_range_cancellable(&mut src, 0, len, &mut dst, cancel)?;
    dst.flush()?;
    Ok(len)
}

pub(super) fn is_all_zero_range(
    file: &mut File,
    offset: u64,
    len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; SCAN_CHUNK_SIZE];
    let mut remaining = len;
    while remaining > 0 {
        check_cancel(cancel)?;
        let to_read = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..to_read])?;
        if buf[..to_read].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        remaining -= to_read as u64;
    }
    Ok(true)
}

pub(super) fn sibling_temp_path(target: &Path, prefix: &str) -> Result<PathBuf> {
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| NzbError::Archive("Target archive path has invalid filename".into()))?;
    validate_single_filename(fname)?;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!("{prefix}{fname}")))
}

pub(super) fn validate_single_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(NzbError::SecurityBoundary(format!(
            "Refusing unsafe reconstructed volume filename: {name:?}"
        )));
    }
    Ok(())
}

pub(super) struct TempFilesGuard {
    pub(super) paths: Vec<PathBuf>,
}

impl TempFilesGuard {
    pub(super) fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths }
    }

    pub(super) fn disarm(&mut self) {
        self.paths.clear();
    }
}

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = fs::remove_file(p);
        }
    }
}
