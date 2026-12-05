//! Pure-Rust RAR recovery record and `.rev` recovery volume engine.
//!
//! Wire-format compatibility:
//! - Multi-volume `.rev` recovery volumes are 100% wire-compatible with official RAR / UnRAR:
//!   - RAR4 `.rev` (`RecVol3`): GF(2^8) polynomial `0x11D` systematic BCH Reed-Solomon with
//!     generator `g(x) = prod_{i=1..R} (x - alpha^i)`, new-style 7-byte footer
//!     `[data_count - 1, rec_count - 1, rev_idx, crc32_le]` matching `EARC_REVSPACE`, plus
//!     legacy RAR 3.0 `name_D_R_P.rev` support.
//!   - RAR5 `.rev` (`RecVol5`): `Rar!\x1aRev` header (`block_crc`, `header_size`, version 1,
//!     `data_count`, `rec_count`, global `rec_num = data_count + rev_idx`, `rev_crc`, and
//!     interleaved `(file_size, file_crc)` entries) with GF(2^16) polynomial `0x1100B` Cauchy
//!     Reed-Solomon (`coeff = inv((data_count + r) ^ d)`).
//! - Embedded RAR4 `Protect+` (`MHD_PROTECT`, `0x7A` `"RR"` subblock with 20-byte `SubData`
//!   inserted before `HEAD_ENDARC`, plus legacy `0x78` `PROTECT_HEAD`) and RAR5 `RR`
//!   (`MHFL_PROTECT`, `HEAD_SERVICE` `"RR"` with `FHEXTRA_SUBDATA (0x07)` inserted before
//!   `HEAD_ENDARC`) follow official RAR archive header flags and subblock layout; their internal
//!   sector-repair math is a pure-Rust implementation (official `unrar` detects RR headers and
//!   repairs `.rev` recovery volumes).
//!
//! All mutating operations write to sibling temporary files, verify integrity, fsync, and commit
//! via atomic rename so interrupted or unverified repairs never leave corrupt volumes behind.

use crate::error::{NzbError, Result};
use crate::rar::{
    RAR4_SIGNATURE, RAR5_SIGNATURE, parse_rar_volume_headers_from_file_cancellable,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

mod gf256_simd;

const RAR4_HEAD_MAIN: u8 = 0x73;
const RAR4_HEAD_FILE: u8 = 0x74;
const RAR4_HEAD_PROTECT: u8 = 0x78;
const RAR4_HEAD_SUBBLOCK: u8 = 0x7A;
const RAR4_HEAD_ENDARC: u8 = 0x7B;
const RAR4_MHD_PROTECT: u16 = 0x0040;
const RAR4_MHD_PASSWORD: u16 = 0x0080;
const RAR4_LHD_LARGE: u16 = 0x0100;
const RAR4_LHD_LONG_BLOCK: u16 = 0x8000;
const RAR4_EARC_DATACRC: u16 = 0x0002;
const RAR4_PROTECT_MARK: &[u8; 8] = b"Protect+";
const RAR4_SECTOR_SIZE: usize = 512;

const RAR5_HEAD_MAIN: u64 = 1;
const RAR5_HEAD_SERVICE: u64 = 3;
const RAR5_HEAD_CRYPT: u64 = 4;
const RAR5_HEAD_ENDARC: u64 = 5;
const RAR5_HFL_EXTRA: u64 = 0x0001;
const RAR5_HFL_DATA: u64 = 0x0002;
const RAR5_MHFL_PROTECT: u64 = 0x0008;
const RAR5_FHFL_UTIME: u64 = 0x0002;
const RAR5_FHFL_CRC32: u64 = 0x0004;
const RAR5_FHEXTRA_SUBDATA: u64 = 0x07;

const RAR5_RR_MAGIC: &[u8; 4] = b"RR5\0";
const RAR5_RR_VERSION: u8 = 1;
const RAR5_RR_DEFAULT_SECTOR_SIZE: u32 = 4096;
const RAR5_RR_MIN_SECTOR_SIZE: u32 = 512;
const RAR5_RR_MAX_SECTOR_SIZE: u32 = 1024 * 1024;
const RAR5_RR_HEADER_LEN: usize = 28;

const RAR4_REV_FOOTER_LEN: usize = 7;

const RAR5_REV_SIGN: &[u8; 8] = b"Rar!\x1aRev";
const RAR5_REV_VERSION: u8 = 1;
const RAR5_REV_MAX_HEADER_SIZE: u32 = 0x10_0000;

const SCAN_CHUNK_SIZE: usize = 64 * 1024;
const MAX_OPEN_REV_HANDLES: usize = 64;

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
fn check_cancel(cancel: Option<&AtomicBool>) -> Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(NzbError::Cancelled);
    }
    Ok(())
}

/// Computes an even stripe size that keeps total in-flight `.rev` buffers within ~8-16 MiB
/// even when reconstructing or generating large recovery volume sets.
#[inline]
fn bounded_rev_stripe_size(buffer_count: usize) -> usize {
    ((8 * 1024 * 1024) / buffer_count.max(1)).clamp(4096, 256 * 1024) & !1
}

/// How many source stripes to read before one (possibly multithreaded) multiply-accumulate
/// pass, keeping the batch buffer around 16 MiB.
#[inline]
fn rev_batch_count(stripe_size: usize) -> usize {
    ((16 * 1024 * 1024) / stripe_size.max(1)).clamp(1, 64)
}

/// Batched source stripes for [`rows_mul_acc`]: `count` stripes of `stride` bytes each.
struct StripeBatch {
    buf: Vec<u8>,
    stride: usize,
    ids: Vec<usize>,
}

impl StripeBatch {
    fn new(stride: usize, cap: usize) -> Self {
        Self {
            buf: vec![0u8; stride * cap],
            stride,
            ids: Vec::with_capacity(cap),
        }
    }

    fn is_full(&self) -> bool {
        self.ids.len() * self.stride >= self.buf.len()
    }

    /// Next free stripe slot, tagged with source index `id`.
    fn push(&mut self, id: usize) -> &mut [u8] {
        let k = self.ids.len();
        self.ids.push(id);
        &mut self.buf[k * self.stride..(k + 1) * self.stride]
    }

    fn srcs(&self, len: usize) -> Vec<&[u8]> {
        (0..self.ids.len())
            .map(|k| &self.buf[k * self.stride..k * self.stride + len])
            .collect()
    }
}

/// `dsts[i][..len] ^= sum_k coeff(i, k) * srcs[k][..len]` over GF(2^8) or GF(2^16).
///
/// Large passes split the byte range into column blocks handled by scoped worker threads;
/// every block is independent because the field operations are element-wise.
fn rows_mul_acc<C: Copy + Send + Sync>(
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

struct Gf256 {
    exp: [u8; 510],
    log: [u8; 256],
}

fn gf256() -> &'static Gf256 {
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
    fn exp_at(&self, idx: usize) -> u8 {
        self.exp[idx % 255]
    }

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            return 0;
        }
        self.exp[(self.log[a as usize] as usize) + (self.log[b as usize] as usize)]
    }

    #[inline]
    fn div(&self, a: u8, b: u8) -> Result<u8> {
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
    fn inv(&self, a: u8) -> Result<u8> {
        if a == 0 {
            return Err(NzbError::Archive("GF(2^8) inverse of zero".into()));
        }
        Ok(self.exp[255 - (self.log[a as usize] as usize)])
    }
}

/// `dst ^= coeff * src` over GF(2^8)/0x11D (SIMD-dispatched, see [`gf256_simd`]).
#[inline]
fn gf256_mul_acc(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert_eq!(dst.len(), src.len());
    gf256_simd::mul_acc(dst, src, coeff);
}

/// Builds the systematic Vandermonde encoding rows `E[row]` (`0..data_count`) for embedded
/// RAR5 RR sector groups over GF(2^8).
fn build_rs_rows_gf256(data_count: usize, rec_indices: &[usize]) -> Result<Vec<Vec<u8>>> {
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
fn build_rar4_bch_gx_gf256(rec_count: usize) -> Vec<u8> {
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
fn build_rar4_bch_rows_gf256(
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

/// Inverts a square matrix over GF(2^8) using Gauss-Jordan elimination with cancellation checks.
fn invert_matrix_gf256(
    mut mat: Vec<Vec<u8>>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<u8>>> {
    let n = mat.len();
    if n == 0 || mat.iter().any(|row| row.len() != n) {
        return Err(NzbError::Archive("Invalid GF(2^8) matrix shape".into()));
    }
    let gf = gf256();
    let mut inv = vec![vec![0u8; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }

    for col in 0..n {
        check_cancel(cancel)?;
        let pivot_row = (col..n)
            .find(|&r| mat[r][col] != 0)
            .ok_or_else(|| NzbError::Archive("Singular GF(2^8) recovery matrix".into()))?;
        if pivot_row != col {
            mat.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let pivot_inv = gf.inv(mat[col][col])?;
        if pivot_inv != 1 {
            for val in &mut mat[col] {
                *val = gf.mul(*val, pivot_inv);
            }
            for val in &mut inv[col] {
                *val = gf.mul(*val, pivot_inv);
            }
        }
        for r in 0..n {
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == 0 {
                continue;
            }
            for c in 0..n {
                mat[r][c] ^= gf.mul(factor, mat[col][c]);
                inv[r][c] ^= gf.mul(factor, inv[col][c]);
            }
        }
    }
    Ok(inv)
}

// ============================================================================
// GF(2^16) (polynomial 0x1100B) Cauchy Reed-Solomon Codec (RAR5 RecVol5)
// ============================================================================

struct Gf65536 {
    exp: Vec<u16>,
    log: Vec<u16>,
}

fn gf65536() -> &'static Gf65536 {
    static TABLES: OnceLock<Gf65536> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = vec![0u16; 65536];
        let mut log = vec![0u16; 65536];
        let mut v: u32 = 1;
        for (i, slot) in exp.iter_mut().enumerate().take(65535) {
            *slot = v as u16;
            log[v as usize] = i as u16;
            v <<= 1;
            if (v & 0x10000) != 0 {
                v ^= 0x1100B;
            }
        }
        exp[65535] = exp[0];
        Gf65536 { exp, log }
    })
}

impl Gf65536 {
    #[inline]
    fn mul(&self, a: u16, b: u16) -> u16 {
        if a == 0 || b == 0 {
            return 0;
        }
        let sum = (self.log[a as usize] as u32) + (self.log[b as usize] as u32);
        let idx = if sum >= 65535 { sum - 65535 } else { sum };
        self.exp[idx as usize]
    }

    #[inline]
    fn inv(&self, a: u16) -> Result<u16> {
        if a == 0 {
            return Err(NzbError::Archive("GF(2^16) inverse of zero".into()));
        }
        let idx = (65535 - (self.log[a as usize] as usize)) % 65535;
        Ok(self.exp[idx])
    }
}

/// `dst ^= coeff * src` over GF(2^16)/0x1100B on little-endian words. RecVol5 shares the
/// PAR2 field and word order, so this reuses the PAR2 SIMD multiply-add kernels.
#[inline]
fn gf65536_mul_acc(dst: &mut [u8], src: &[u8], coeff: u16) {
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
fn build_cauchy_rows_gf65536(
    data_count: usize,
    rec_count: usize,
    rev_indices: &[usize],
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<u16>>> {
    if data_count == 0 || rec_count == 0 || rev_indices.is_empty() {
        return Err(NzbError::Archive("Empty GF(2^16) Cauchy RS dimensions".into()));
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

    let gf = gf65536();
    let mut rows = Vec::with_capacity(rev_indices.len());
    for &r in rev_indices {
        check_cancel(cancel)?;
        let rec_num = data_count + r;
        let mut row = Vec::with_capacity(data_count);
        for d in 0..data_count {
            row.push(gf.inv((rec_num ^ d) as u16)?);
        }
        rows.push(row);
    }
    Ok(rows)
}

/// Inverts a square matrix over GF(2^16) using Gauss-Jordan elimination, checking `cancel`
/// on every outer pivot iteration and periodically inside elimination loops.
fn invert_matrix_gf65536(
    mut mat: Vec<Vec<u16>>,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Vec<u16>>> {
    let n = mat.len();
    if n == 0 || mat.iter().any(|row| row.len() != n) {
        return Err(NzbError::Archive("Invalid GF(2^16) matrix shape".into()));
    }
    let gf = gf65536();
    let mut inv = vec![vec![0u16; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }

    for col in 0..n {
        check_cancel(cancel)?;
        let pivot_row = (col..n)
            .find(|&r| mat[r][col] != 0)
            .ok_or_else(|| NzbError::Archive("Singular GF(2^16) recovery matrix".into()))?;
        if pivot_row != col {
            mat.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let pivot_inv = gf.inv(mat[col][col])?;
        if pivot_inv != 1 {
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
            if factor == 0 {
                continue;
            }
            for c in 0..n {
                mat[r][c] ^= gf.mul(factor, mat[col][c]);
                inv[r][c] ^= gf.mul(factor, inv[col][c]);
            }
        }
    }
    Ok(inv)
}

// ============================================================================
// RAR5 Varint, I/O & Archive Structure Validation Helpers
// ============================================================================

fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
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

fn write_vint(mut val: u64, out: &mut Vec<u8>) {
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

fn wrap_rar5_block(body: &[u8]) -> Vec<u8> {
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

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

fn read_sector_padded(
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
        return Err(NzbError::Archive("Sector offset past protected range".into()));
    }
    let avail = (protected_end - off).min(sector_size as u64) as usize;
    file.seek(SeekFrom::Start(off))?;
    file.read_exact(&mut buf[..avail])?;
    if avail < sector_size {
        buf[avail..].fill(0);
    }
    Ok(avail)
}

fn stream_crc32_range(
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

fn copy_range_cancellable(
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

fn copy_file_cancellable(src_path: &Path, dst_path: &Path, cancel: Option<&AtomicBool>) -> Result<u64> {
    let mut src = File::open(src_path)?;
    let len = src.metadata()?.len();
    let mut dst = File::create(dst_path)?;
    copy_range_cancellable(&mut src, 0, len, &mut dst, cancel)?;
    dst.flush()?;
    Ok(len)
}

fn is_all_zero_range(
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

fn sibling_temp_path(target: &Path, prefix: &str) -> Result<PathBuf> {
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| NzbError::Archive("Target archive path has invalid filename".into()))?;
    validate_single_filename(fname)?;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    Ok(parent.join(format!("{prefix}{fname}")))
}

#[derive(Debug, Clone)]
struct Rar4ArchiveStructure {
    main_header: Option<(u64, u16)>,
    endarc: Option<(u64, u64)>,
}

/// Validates RAR4 signature, every block header CRC16, payload bounds, and (when requested)
/// `HEAD_ENDARC` `EARC_DATACRC`.
///
/// Returns `Ok(Some(structure))` when the archive headers are structurally intact, or `Ok(None)`
/// if any signature, header CRC16, truncation, or `EARC_DATACRC` check fails.
fn inspect_rar4_archive(
    file: &mut File,
    file_len: u64,
    verify_endarc_crc: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Option<Rar4ArchiveStructure>> {
    if file_len < 7 {
        return Ok(None);
    }
    let mut sig = [0u8; 7];
    read_exact_at(file, 0, &mut sig)?;
    if &sig != RAR4_SIGNATURE {
        return Ok(None);
    }

    let mut pos = 7u64;
    let mut main_header = None;
    let mut endarc = None;
    let mut saw_any_block = false;

    while pos < file_len {
        check_cancel(cancel)?;
        if pos + 7 > file_len {
            return Ok(None);
        }
        let mut base = [0u8; 7];
        read_exact_at(file, pos, &mut base)?;
        let head_crc = u16::from_le_bytes([base[0], base[1]]);
        let head_type = base[2];
        let head_flags = u16::from_le_bytes([base[3], base[4]]);
        let head_size = u16::from_le_bytes([base[5], base[6]]);
        if head_size < 7 {
            return Ok(None);
        }
        let Some(data_start) = pos.checked_add(head_size as u64) else {
            return Ok(None);
        };
        if data_start > file_len {
            return Ok(None);
        }

        let mut hdr = vec![0u8; head_size as usize];
        hdr[..7].copy_from_slice(&base);
        if head_size > 7 {
            read_exact_at(file, pos + 7, &mut hdr[7..])?;
        }
        let calc_crc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            return Ok(None);
        }
        saw_any_block = true;

        if head_type == RAR4_HEAD_MAIN {
            main_header = Some((pos, head_size));
            if (head_flags & RAR4_MHD_PASSWORD) != 0 {
                // Encrypted headers cannot be walked without a password; MAIN_HEAD itself is valid.
                break;
            }
        } else if head_type == RAR4_HEAD_ENDARC {
            if verify_endarc_crc && (head_flags & RAR4_EARC_DATACRC) != 0 {
                if head_size < 11 {
                    return Ok(None);
                }
                let expected_crc = u32::from_le_bytes(hdr[7..11].try_into().unwrap());
                let actual_crc = stream_crc32_range(file, 0, pos, cancel)?;
                if actual_crc != expected_crc {
                    return Ok(None);
                }
            }
            endarc = Some((pos, data_start));
            break;
        }

        let add_size: u64 =
            if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 || head_type == RAR4_HEAD_FILE {
                if head_size < 11 {
                    return Ok(None);
                }
                let lo = u32::from_le_bytes(hdr[7..11].try_into().unwrap()) as u64;
                if (head_type == RAR4_HEAD_FILE || head_type == RAR4_HEAD_SUBBLOCK)
                    && (head_flags & RAR4_LHD_LARGE) != 0
                {
                    if head_size < 36 {
                        return Ok(None);
                    }
                    let hi = u32::from_le_bytes(hdr[32..36].try_into().unwrap()) as u64;
                    (hi << 32) | lo
                } else {
                    lo
                }
            } else {
                0
            };

        let Some(next_pos) = data_start.checked_add(add_size) else {
            return Ok(None);
        };
        if next_pos > file_len {
            return Ok(None);
        }
        pos = next_pos;
    }

    if !saw_any_block {
        return Ok(None);
    }

    Ok(Some(Rar4ArchiveStructure {
        main_header,
        endarc,
    }))
}

/// Validates RAR5 archive headers via the core RAR5 header parser, propagating cancellation.
fn verify_rar5_archive_structure(path: &Path, cancel: Option<&AtomicBool>) -> Result<bool> {
    match parse_rar_volume_headers_from_file_cancellable(path, None, cancel) {
        Ok(info) => Ok(info.is_rar5),
        Err(NzbError::Cancelled) => Err(NzbError::Cancelled),
        Err(_) => Ok(false),
    }
}

// ============================================================================
// RAR4 Embedded Recovery Record (Protect+ / 0x7A "RR" & 0x78 PROTECT_HEAD)
// ============================================================================

#[derive(Debug, Clone)]
struct Rar4ProtectRecord {
    rr_header_offset: u64,
    payload_offset: u64,
    protected_end: u64,
    rec_sectors: u32,
    total_blocks: u64,
}

fn try_parse_rar4_protect_at_mark(
    file: &mut File,
    file_len: u64,
    mark_pos: u64,
) -> Result<Option<Rar4ProtectRecord>> {
    if mark_pos < 18 || mark_pos.checked_add(8).is_none_or(|e| e > file_len) {
        return Ok(None);
    }

    // Candidate 1 & 2: Official RAR4 0x7A "RR" subblock with 20-byte SubData immediately after
    // "RR" (`b"Protect+" || u32(rec_sectors) || u64(data_sectors)`), normal (offset 34) or
    // LHD_LARGE (offset 42).
    for (back, expect_large) in [(34u64, false), (42u64, true)] {
        if mark_pos < back || mark_pos.checked_add(20).is_none_or(|e| e > file_len) {
            continue;
        }
        let hdr_off = mark_pos - back;
        let mut base = [0u8; 7];
        if read_exact_at(file, hdr_off, &mut base).is_err() {
            continue;
        }
        let head_crc = u16::from_le_bytes([base[0], base[1]]);
        let head_type = base[2];
        let head_flags = u16::from_le_bytes([base[3], base[4]]);
        let head_size = u16::from_le_bytes([base[5], base[6]]);

        if head_type != RAR4_HEAD_SUBBLOCK || (head_flags & RAR4_LHD_LONG_BLOCK) == 0 {
            continue;
        }
        if ((head_flags & RAR4_LHD_LARGE) != 0) != expect_large {
            continue;
        }
        let min_head_size = (back + 20) as u16;
        if head_size < min_head_size {
            continue;
        }
        let Some(payload_offset) = hdr_off.checked_add(head_size as u64) else {
            continue;
        };
        if payload_offset > file_len {
            continue;
        }

        let mut hdr = vec![0u8; head_size as usize];
        if read_exact_at(file, hdr_off, &mut hdr).is_err() {
            continue;
        }
        let calc_crc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            continue;
        }

        let name_size = u16::from_le_bytes(hdr[26..28].try_into().unwrap());
        let name_off = if expect_large { 40usize } else { 32usize };
        if name_size != 2 || hdr.get(name_off..name_off + 2) != Some(b"RR") {
            continue;
        }

        let sub_off = back as usize;
        if hdr.get(sub_off..sub_off + 8) != Some(RAR4_PROTECT_MARK) {
            continue;
        }
        let rec_sectors = u32::from_le_bytes(hdr[sub_off + 8..sub_off + 12].try_into().unwrap());
        let total_blocks = u64::from_le_bytes(hdr[sub_off + 12..sub_off + 20].try_into().unwrap());
        if rec_sectors == 0 || total_blocks == 0 {
            continue;
        }

        let pack_lo = u32::from_le_bytes(hdr[7..11].try_into().unwrap()) as u64;
        let data_size = if expect_large {
            let pack_hi = u32::from_le_bytes(hdr[32..36].try_into().unwrap()) as u64;
            (pack_hi << 32) | pack_lo
        } else {
            pack_lo
        };

        if let Some(rec) = validate_rar4_protect_bounds(
            hdr_off,
            payload_offset,
            data_size,
            rec_sectors,
            total_blocks,
            file_len,
        ) {
            return Ok(Some(rec));
        }
    }

    // Candidate 3: Legacy RAR 2.x 0x78 PROTECT_HEAD (`back = 18`).
    let back = 18u64;
    let hdr_off = mark_pos - back;
    let mut base = [0u8; 7];
    if read_exact_at(file, hdr_off, &mut base).is_ok() {
        let head_crc = u16::from_le_bytes([base[0], base[1]]);
        let head_type = base[2];
        let head_flags = u16::from_le_bytes([base[3], base[4]]);
        let head_size = u16::from_le_bytes([base[5], base[6]]);

        if head_type == RAR4_HEAD_PROTECT
            && (head_flags & RAR4_LHD_LONG_BLOCK) != 0
            && head_size >= 26
        {
            if let Some(payload_offset) = hdr_off.checked_add(head_size as u64) {
                if payload_offset <= file_len {
                    let mut hdr = vec![0u8; head_size as usize];
                    if read_exact_at(file, hdr_off, &mut hdr).is_ok() {
                        let calc_crc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
                        if calc_crc == head_crc && hdr.get(18..26) == Some(RAR4_PROTECT_MARK) {
                            let data_size =
                                u32::from_le_bytes(hdr[7..11].try_into().unwrap()) as u64;
                            let rec_sectors =
                                u16::from_le_bytes(hdr[12..14].try_into().unwrap()) as u32;
                            let total_blocks =
                                u32::from_le_bytes(hdr[14..18].try_into().unwrap()) as u64;
                            if let Some(rec) = validate_rar4_protect_bounds(
                                hdr_off,
                                payload_offset,
                                data_size,
                                rec_sectors,
                                total_blocks,
                                file_len,
                            ) {
                                return Ok(Some(rec));
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(None)
}

fn validate_rar4_protect_bounds(
    hdr_off: u64,
    payload_offset: u64,
    data_size: u64,
    rec_sectors: u32,
    total_blocks: u64,
    file_len: u64,
) -> Option<Rar4ProtectRecord> {
    if rec_sectors == 0 || total_blocks == 0 {
        return None;
    }
    let last_sector_start = (total_blocks - 1).checked_mul(RAR4_SECTOR_SIZE as u64)?;
    if last_sector_start >= hdr_off {
        return None;
    }
    let full_protected_len = total_blocks.checked_mul(RAR4_SECTOR_SIZE as u64)?;
    let protected_end = full_protected_len.min(hdr_off);
    if protected_end == 0 || protected_end > hdr_off {
        return None;
    }
    let crc_table_len = total_blocks.checked_mul(2)?;
    let rec_data_len = (rec_sectors as u64).checked_mul(RAR4_SECTOR_SIZE as u64)?;
    let min_payload_len = crc_table_len.checked_add(rec_data_len)?;
    if data_size < min_payload_len {
        return None;
    }
    if payload_offset
        .checked_add(data_size)
        .is_none_or(|end| end > file_len)
    {
        return None;
    }
    Some(Rar4ProtectRecord {
        rr_header_offset: hdr_off,
        payload_offset,
        protected_end,
        rec_sectors,
        total_blocks,
    })
}

fn find_rar4_protect_record(
    file: &mut File,
    file_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Option<Rar4ProtectRecord>> {
    if file_len < 26 {
        return Ok(None);
    }

    // Stream-scan for b"Protect+" in 64 KiB windows with 7-byte overlap.
    let overlap = RAR4_PROTECT_MARK.len() - 1;
    let mut buf = vec![0u8; SCAN_CHUNK_SIZE + overlap];
    let mut pos = 0u64;
    let mut valid_prefix = 0usize;

    while pos < file_len {
        check_cancel(cancel)?;
        let to_read = (file_len - pos).min(SCAN_CHUNK_SIZE as u64) as usize;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut buf[valid_prefix..valid_prefix + to_read])?;
        let window_len = valid_prefix + to_read;
        let window_base = pos - valid_prefix as u64;

        let mut search_from = 0usize;
        while search_from + RAR4_PROTECT_MARK.len() <= window_len {
            let Some(rel) = buf[search_from..window_len]
                .windows(RAR4_PROTECT_MARK.len())
                .position(|w| w == RAR4_PROTECT_MARK)
            else {
                break;
            };
            let match_in_window = search_from + rel;
            let mark_pos = window_base + match_in_window as u64;
            if let Some(rec) = try_parse_rar4_protect_at_mark(file, file_len, mark_pos)? {
                return Ok(Some(rec));
            }
            search_from = match_in_window + 1;
        }

        if window_len >= overlap {
            buf.copy_within(window_len - overlap..window_len, 0);
            valid_prefix = overlap;
        } else {
            valid_prefix = window_len;
        }
        pos += to_read as u64;
    }

    Ok(None)
}

/// Inserts a spec-compliant RAR4 `0x7A` `"RR"` `Protect+` recovery record subblock before
/// `HEAD_ENDARC` (or EOF), sets `MHD_PROTECT` in `HEAD_MAIN`, updates `HEAD_ENDARC` `ArcDataCRC`
/// when present, and commits atomically via a sibling temporary file.
pub fn append_rar4_recovery_record(path: &Path, rec_sectors: u16) -> Result<()> {
    if rec_sectors == 0 {
        return Err(NzbError::Archive(
            "RAR4 recovery record requires rec_sectors >= 1".into(),
        ));
    }

    let mut orig_file = File::open(path)?;
    let orig_len = orig_file.metadata()?.len();
    if orig_len == 0 {
        return Err(NzbError::Archive(
            "Cannot append RAR4 recovery record to empty file".into(),
        ));
    }

    let structure = inspect_rar4_archive(&mut orig_file, orig_len, false, None)?;
    let main_header = structure.as_ref().and_then(|s| s.main_header);
    let endarc = structure.as_ref().and_then(|s| s.endarc);
    let insert_pos = endarc.map_or(orig_len, |(pos, _)| pos);
    if insert_pos == 0 {
        return Err(NzbError::Archive(
            "Cannot append RAR4 recovery record to archive with empty body".into(),
        ));
    }

    let total_blocks = insert_pos.div_ceil(RAR4_SECTOR_SIZE as u64);
    let crc_table_len = total_blocks
        .checked_mul(2)
        .ok_or_else(|| NzbError::Archive("RAR4 CRC table size overflow".into()))?;
    let rec_data_len = (rec_sectors as u64)
        .checked_mul(RAR4_SECTOR_SIZE as u64)
        .ok_or_else(|| NzbError::Archive("RAR4 recovery sector size overflow".into()))?;
    let data_size_u64 = crc_table_len
        .checked_add(rec_data_len)
        .ok_or_else(|| NzbError::Archive("RAR4 recovery payload size overflow".into()))?;
    let data_size = u32::try_from(data_size_u64)
        .map_err(|_| NzbError::Archive("RAR4 recovery payload exceeds 4 GiB".into()))?;

    let tmp_path = sibling_temp_path(path, "._nzbrush_rr4_append_")?;
    let mut guard = TempFilesGuard::new(vec![tmp_path.clone()]);
    let mut tmp_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;

    // Copy protected prefix `0..insert_pos` into temp file, then patch MHD_PROTECT in HEAD_MAIN
    // BEFORE computing recovery sectors so sector 0 protects the final HEAD_MAIN bytes.
    copy_range_cancellable(&mut orig_file, 0, insert_pos, &mut tmp_file, None)?;

    if let Some((main_off, main_sz)) = main_header {
        if main_sz >= 7 && main_off + (main_sz as u64) <= insert_pos {
            let mut main_hdr = vec![0u8; main_sz as usize];
            read_exact_at(&mut tmp_file, main_off, &mut main_hdr)?;
            let new_flags =
                u16::from_le_bytes([main_hdr[3], main_hdr[4]]) | RAR4_MHD_PROTECT;
            main_hdr[3..5].copy_from_slice(&new_flags.to_le_bytes());
            let new_crc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
            main_hdr[0..2].copy_from_slice(&new_crc.to_le_bytes());
            tmp_file.seek(SeekFrom::Start(main_off))?;
            tmp_file.write_all(&main_hdr)?;
        }
    }

    let mut crc_table = Vec::with_capacity(crc_table_len as usize);
    let mut rec_bufs = vec![[0u8; RAR4_SECTOR_SIZE]; rec_sectors as usize];
    let mut sector = [0u8; RAR4_SECTOR_SIZE];

    for s in 0..total_blocks {
        read_sector_padded(&mut tmp_file, s, RAR4_SECTOR_SIZE, insert_pos, &mut sector)?;
        let crc16 = (crc32fast::hash(&sector) & 0xFFFF) as u16;
        crc_table.extend_from_slice(&crc16.to_le_bytes());
        let stripe = (s as usize) % (rec_sectors as usize);
        for (dst, &src) in rec_bufs[stripe].iter_mut().zip(&sector) {
            *dst ^= src;
        }
    }

    let mut payload_hasher = crc32fast::Hasher::new();
    payload_hasher.update(&crc_table);
    for rb in &rec_bufs {
        payload_hasher.update(rb);
    }
    let payload_crc32 = payload_hasher.finalize();

    // Build 54-byte RAR4 0x7A "RR" header with official 20-byte SubData right after "RR":
    // `b"Protect+" || u32(rec_sectors) || u64(data_sectors)`.
    let head_size: u16 = 32 + 2 + 20;
    let mut hdr = vec![0u8; head_size as usize];
    hdr[2] = RAR4_HEAD_SUBBLOCK;
    hdr[3..5].copy_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
    hdr[5..7].copy_from_slice(&head_size.to_le_bytes());
    hdr[7..11].copy_from_slice(&data_size.to_le_bytes());
    hdr[11..15].copy_from_slice(&data_size.to_le_bytes());
    hdr[15] = 3; // Unix
    hdr[16..20].copy_from_slice(&payload_crc32.to_le_bytes());
    hdr[24] = 29; // UnpVer
    hdr[25] = 0x30; // Store
    hdr[26..28].copy_from_slice(&2u16.to_le_bytes()); // name_size = 2 ("RR")
    hdr[32..34].copy_from_slice(b"RR");
    hdr[34..42].copy_from_slice(RAR4_PROTECT_MARK);
    hdr[42..46].copy_from_slice(&(rec_sectors as u32).to_le_bytes());
    hdr[46..54].copy_from_slice(&total_blocks.to_le_bytes());

    let head_crc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
    hdr[0..2].copy_from_slice(&head_crc.to_le_bytes());

    tmp_file.seek(SeekFrom::Start(insert_pos))?;
    tmp_file.write_all(&hdr)?;
    tmp_file.write_all(&crc_table)?;
    for rb in &rec_bufs {
        tmp_file.write_all(rb)?;
    }

    if let Some((endarc_pos, endarc_next_pos)) = endarc {
        let endarc_len = (endarc_next_pos - endarc_pos) as usize;
        let mut endarc_bytes = vec![0u8; endarc_len];
        read_exact_at(&mut orig_file, endarc_pos, &mut endarc_bytes)?;
        let new_endarc_pos = tmp_file.stream_position()?;
        let eflags = u16::from_le_bytes([endarc_bytes[3], endarc_bytes[4]]);
        if (eflags & RAR4_EARC_DATACRC) != 0 && endarc_bytes.len() >= 11 {
            tmp_file.flush()?;
            let new_arc_crc = stream_crc32_range(&mut tmp_file, 0, new_endarc_pos, None)?;
            endarc_bytes[7..11].copy_from_slice(&new_arc_crc.to_le_bytes());
            let ecrc = (crc32fast::hash(&endarc_bytes[2..]) & 0xFFFF) as u16;
            endarc_bytes[0..2].copy_from_slice(&ecrc.to_le_bytes());
            tmp_file.seek(SeekFrom::Start(new_endarc_pos))?;
        }
        tmp_file.write_all(&endarc_bytes)?;
        if endarc_next_pos < orig_len {
            copy_range_cancellable(
                &mut orig_file,
                endarc_next_pos,
                orig_len - endarc_next_pos,
                &mut tmp_file,
                None,
            )?;
        }
    }

    tmp_file.flush()?;
    tmp_file.sync_data()?;
    drop(tmp_file);
    drop(orig_file);

    fs::rename(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

/// Verifies and repairs damaged 512-byte sectors in a RAR4 archive using its embedded
/// `Protect+` recovery record (`0x7A` `"RR"` or `0x78` `PROTECT_HEAD`).
///
/// Repairs are performed on a sibling temporary copy and verified against RAR4 archive header
/// structure (including `HEAD_ENDARC` `EARC_DATACRC` when present) before atomic commit.
/// Returns the number of repaired 512-byte sectors (`0` if intact, unrepairable, or no RR exists).
pub fn repair_rar4_recovery_record(path: &Path, cancel: Option<&AtomicBool>) -> Result<usize> {
    check_cancel(cancel)?;
    let mut src_file = File::open(path)?;
    let file_len = src_file.metadata()?.len();

    let Some(rr) = find_rar4_protect_record(&mut src_file, file_len, cancel)? else {
        return Ok(0);
    };

    debug_assert!(rr.protected_end <= rr.rr_header_offset);
    let rec_sectors = rr.rec_sectors as usize;
    let total_blocks = rr.total_blocks;
    let crc_table_off = rr.payload_offset;
    let rec_data_off = crc_table_off
        .checked_add(total_blocks * 2)
        .ok_or_else(|| NzbError::Archive("RAR4 recovery offset overflow".into()))?;

    // Pass 1: Stream sectors in 128-sector batches (64 KiB) to locate damaged sectors.
    let mut damaged_by_stripe: BTreeMap<usize, Vec<(u64, u16)>> = BTreeMap::new();
    const BATCH_SECTORS: usize = 128;
    let mut data_batch = vec![0u8; BATCH_SECTORS * RAR4_SECTOR_SIZE];
    let mut crc_batch = vec![0u8; BATCH_SECTORS * 2];

    let mut s = 0u64;
    while s < total_blocks {
        check_cancel(cancel)?;
        let count = (total_blocks - s).min(BATCH_SECTORS as u64) as usize;
        let crc_bytes = count * 2;
        read_exact_at(
            &mut src_file,
            crc_table_off + s * 2,
            &mut crc_batch[..crc_bytes],
        )?;

        let start_off = s * RAR4_SECTOR_SIZE as u64;
        let end_off = ((s + count as u64) * RAR4_SECTOR_SIZE as u64).min(rr.protected_end);
        let read_len = (end_off - start_off) as usize;
        let padded_len = count * RAR4_SECTOR_SIZE;
        read_exact_at(&mut src_file, start_off, &mut data_batch[..read_len])?;
        if read_len < padded_len {
            data_batch[read_len..padded_len].fill(0);
        }

        for i in 0..count {
            let expected = u16::from_le_bytes([crc_batch[2 * i], crc_batch[2 * i + 1]]);
            let slice = &data_batch[i * RAR4_SECTOR_SIZE..(i + 1) * RAR4_SECTOR_SIZE];
            let actual = (crc32fast::hash(slice) & 0xFFFF) as u16;
            if actual != expected {
                let sector_idx = s + i as u64;
                let stripe = (sector_idx as usize) % rec_sectors;
                damaged_by_stripe
                    .entry(stripe)
                    .or_default()
                    .push((sector_idx, expected));
            }
        }

        s += count as u64;
    }

    if damaged_by_stripe.is_empty() {
        return Ok(0);
    }

    // Refuse partial repair if any XOR stripe has > 1 damaged sector so we never commit a
    // half-repaired corrupt volume.
    if damaged_by_stripe.values().any(|bad| bad.len() != 1) {
        return Ok(0);
    }

    drop(src_file);

    // Perform repairs on a sibling temporary copy and verify before atomic rename.
    let tmp_path = sibling_temp_path(path, "._nzbrush_rr4_tmp_")?;
    let mut guard = TempFilesGuard::new(vec![tmp_path.clone()]);
    copy_file_cancellable(path, &tmp_path, cancel)?;

    let mut tmp_file = OpenOptions::new().read(true).write(true).open(&tmp_path)?;
    let mut repaired_sectors = 0usize;
    let mut accum = [0u8; RAR4_SECTOR_SIZE];
    let mut scratch = [0u8; RAR4_SECTOR_SIZE];

    for (stripe, bad_list) in damaged_by_stripe {
        check_cancel(cancel)?;
        let (bad_s, expected_crc16) = bad_list[0];
        let rec_off = rec_data_off
            .checked_add((stripe as u64) * (RAR4_SECTOR_SIZE as u64))
            .ok_or_else(|| NzbError::Archive("RAR4 recovery sector offset overflow".into()))?;
        read_exact_at(&mut tmp_file, rec_off, &mut accum)?;

        let mut idx = stripe as u64;
        let mut iter_count = 0usize;
        while idx < total_blocks {
            if (iter_count & 0x3F) == 0 {
                check_cancel(cancel)?;
            }
            iter_count += 1;
            if idx != bad_s {
                read_sector_padded(
                    &mut tmp_file,
                    idx,
                    RAR4_SECTOR_SIZE,
                    rr.protected_end,
                    &mut scratch,
                )?;
                for (d, &b) in accum.iter_mut().zip(&scratch) {
                    *d ^= b;
                }
            }
            idx += rec_sectors as u64;
        }

        let reconstructed_crc16 = (crc32fast::hash(&accum) & 0xFFFF) as u16;
        if reconstructed_crc16 != expected_crc16 {
            return Ok(0);
        }

        let write_off = bad_s * RAR4_SECTOR_SIZE as u64;
        let actual_len = (rr.protected_end - write_off).min(RAR4_SECTOR_SIZE as u64) as usize;
        if actual_len < RAR4_SECTOR_SIZE && accum[actual_len..].iter().any(|&b| b != 0) {
            return Ok(0);
        }

        tmp_file.seek(SeekFrom::Start(write_off))?;
        tmp_file.write_all(&accum[..actual_len])?;
        repaired_sectors += 1;
    }

    if repaired_sectors == 0 {
        return Ok(0);
    }

    tmp_file.flush()?;
    if inspect_rar4_archive(&mut tmp_file, file_len, true, cancel)?.is_none() {
        return Ok(0);
    }

    tmp_file.sync_data()?;
    drop(tmp_file);
    fs::rename(&tmp_path, path)?;
    guard.disarm();

    Ok(repaired_sectors)
}

// ============================================================================
// RAR5 Embedded Recovery Record (HEAD_SERVICE "RR", GF(2^8) RS, 4096B sectors)
// ============================================================================

#[derive(Debug, Clone)]
struct Rar5ServiceHeader {
    head_type: u64,
    header_offset: u64,
    payload_offset: u64,
    data_size: u64,
    name: Vec<u8>,
}

fn parse_rar5_service_header_at(
    file: &mut File,
    file_len: u64,
    hdr_off: u64,
) -> Result<Option<(Rar5ServiceHeader, u64)>> {
    if hdr_off.checked_add(8).is_none_or(|e| e > file_len) {
        return Ok(None);
    }
    let mut prefix = [0u8; 14];
    let avail = (file_len - hdr_off).min(prefix.len() as u64) as usize;
    read_exact_at(file, hdr_off, &mut prefix[..avail])?;

    let expected_crc = u32::from_le_bytes(prefix[0..4].try_into().unwrap());
    let mut pos = 4usize;
    let Ok(header_size) = read_vint(&prefix[..avail], &mut pos) else {
        return Ok(None);
    };
    if header_size == 0 || header_size > 2 * 1024 * 1024 {
        return Ok(None);
    }
    let vint_len = pos - 4;
    let Some(body_off) = hdr_off.checked_add(4 + vint_len as u64) else {
        return Ok(None);
    };
    let Some(payload_offset) = body_off.checked_add(header_size) else {
        return Ok(None);
    };
    if payload_offset > file_len {
        return Ok(None);
    }

    let mut body = vec![0u8; header_size as usize];
    read_exact_at(file, body_off, &mut body)?;

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&prefix[4..4 + vint_len]);
    hasher.update(&body);
    if hasher.finalize() != expected_crc {
        return Ok(None);
    }

    let mut bpos = 0usize;
    let Ok(head_type) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let Ok(head_flags) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
        let Ok(v) = read_vint(&body, &mut bpos) else {
            return Ok(None);
        };
        v
    } else {
        0
    };
    let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
        let Ok(v) = read_vint(&body, &mut bpos) else {
            return Ok(None);
        };
        v
    } else {
        0
    };

    let Some(next_off) = payload_offset.checked_add(data_size) else {
        return Ok(None);
    };
    if next_off > file_len {
        return Ok(None);
    }

    if head_type != RAR5_HEAD_SERVICE {
        return Ok(Some((
            Rar5ServiceHeader {
                head_type,
                header_offset: hdr_off,
                payload_offset,
                data_size,
                name: Vec::new(),
            },
            next_off,
        )));
    }

    let Ok(file_flags) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let Ok(_unpacked_size) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let Ok(_attrs) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    if (file_flags & RAR5_FHFL_UTIME) != 0 {
        if bpos + 4 > body.len() {
            return Ok(None);
        }
        bpos += 4;
    }
    if (file_flags & RAR5_FHFL_CRC32) != 0 {
        if bpos + 4 > body.len() {
            return Ok(None);
        }
        bpos += 4;
    }
    let Ok(_comp_info) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let Ok(_host_os) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let Ok(name_len) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let Ok(name_len_usize) = usize::try_from(name_len) else {
        return Ok(None);
    };
    if bpos
        .checked_add(name_len_usize)
        .is_none_or(|e| e > body.len())
    {
        return Ok(None);
    }
    let name = body[bpos..bpos + name_len_usize].to_vec();
    bpos += name_len_usize;

    let Ok(extra_usize) = usize::try_from(extra_size) else {
        return Ok(None);
    };
    if bpos.checked_add(extra_usize).is_none_or(|e| e > body.len()) {
        return Ok(None);
    }

    Ok(Some((
        Rar5ServiceHeader {
            head_type,
            header_offset: hdr_off,
            payload_offset,
            data_size,
            name,
        },
        next_off,
    )))
}

/// Rebuilds a RAR5 `HEAD_MAIN` block with `MHFL_PROTECT (0x0008)` set and a recomputed CRC32.
fn rebuild_rar5_main_with_protect(
    file: &mut File,
    file_len: u64,
    hdr_off: u64,
) -> Result<Option<(u64, Vec<u8>)>> {
    if hdr_off.checked_add(8).is_none_or(|e| e > file_len) {
        return Ok(None);
    }
    let mut prefix = [0u8; 14];
    let avail = (file_len - hdr_off).min(prefix.len() as u64) as usize;
    read_exact_at(file, hdr_off, &mut prefix[..avail])?;
    let expected_crc = u32::from_le_bytes(prefix[0..4].try_into().unwrap());
    let mut pos = 4usize;
    let Ok(header_size) = read_vint(&prefix[..avail], &mut pos) else {
        return Ok(None);
    };
    if header_size == 0 || header_size > 2 * 1024 * 1024 {
        return Ok(None);
    }
    let vint_len = pos - 4;
    let Some(body_off) = hdr_off.checked_add(4 + vint_len as u64) else {
        return Ok(None);
    };
    let Some(block_end) = body_off.checked_add(header_size) else {
        return Ok(None);
    };
    if block_end > file_len {
        return Ok(None);
    }

    let mut body = vec![0u8; header_size as usize];
    read_exact_at(file, body_off, &mut body)?;
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&prefix[4..4 + vint_len]);
    hasher.update(&body);
    if hasher.finalize() != expected_crc {
        return Ok(None);
    }

    let mut bpos = 0usize;
    let Ok(head_type) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    if head_type != RAR5_HEAD_MAIN {
        return Ok(None);
    }
    let Ok(head_flags) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
        let Ok(v) = read_vint(&body, &mut bpos) else {
            return Ok(None);
        };
        Some(v)
    } else {
        None
    };
    let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
        let Ok(v) = read_vint(&body, &mut bpos) else {
            return Ok(None);
        };
        Some(v)
    } else {
        None
    };
    let Ok(arch_flags) = read_vint(&body, &mut bpos) else {
        return Ok(None);
    };
    let tail = &body[bpos..];

    let mut new_body = Vec::with_capacity(body.len() + 2);
    write_vint(RAR5_HEAD_MAIN, &mut new_body);
    write_vint(head_flags, &mut new_body);
    if let Some(es) = extra_size {
        write_vint(es, &mut new_body);
    }
    if let Some(ds) = data_size {
        write_vint(ds, &mut new_body);
    }
    write_vint(arch_flags | RAR5_MHFL_PROTECT, &mut new_body);
    new_body.extend_from_slice(tail);

    Ok(Some((block_end, wrap_rar5_block(&new_body))))
}

#[derive(Debug, Clone)]
struct Rar5RrRecord {
    sector_size: usize,
    rec_per_group: usize,
    total_data_sectors: usize,
    total_rec_sectors: usize,
    protected_bytes: u64,
    data_crc_offset: u64,
    rec_crc_offset: u64,
    rec_data_offset: u64,
}

fn validate_rar5_rr_service(
    file: &mut File,
    file_len: u64,
    svc: &Rar5ServiceHeader,
) -> Result<Option<Rar5RrRecord>> {
    if svc.name != b"RR" || svc.data_size < RAR5_RR_HEADER_LEN as u64 {
        return Ok(None);
    }
    let Some(payload_end) = svc.payload_offset.checked_add(svc.data_size) else {
        return Ok(None);
    };
    if payload_end > file_len {
        return Ok(None);
    }

    let mut hdr = [0u8; RAR5_RR_HEADER_LEN];
    read_exact_at(file, svc.payload_offset, &mut hdr)?;
    if &hdr[0..4] != RAR5_RR_MAGIC || hdr[4] != RAR5_RR_VERSION {
        return Ok(None);
    }
    let rec_per_group = hdr[6] as usize;
    let sector_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
    let total_data_sectors = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    let total_rec_sectors = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let protected_bytes = u64::from_le_bytes(hdr[20..28].try_into().unwrap());

    if rec_per_group == 0 || rec_per_group >= 255 {
        return Ok(None);
    }
    if !(RAR5_RR_MIN_SECTOR_SIZE..=RAR5_RR_MAX_SECTOR_SIZE).contains(&sector_size)
        || !sector_size.is_power_of_two()
    {
        return Ok(None);
    }
    if total_data_sectors == 0 || total_rec_sectors == 0 {
        return Ok(None);
    }
    if protected_bytes == 0 || protected_bytes > svc.header_offset {
        return Ok(None);
    }
    let expected_data_sectors = protected_bytes.div_ceil(sector_size as u64);
    if expected_data_sectors != total_data_sectors as u64 {
        return Ok(None);
    }
    let max_data_per_group = 255 - rec_per_group;
    let num_groups = total_data_sectors.div_ceil(max_data_per_group);
    let Some(expected_rec_sectors) = num_groups.checked_mul(rec_per_group) else {
        return Ok(None);
    };
    if expected_rec_sectors != total_rec_sectors {
        return Ok(None);
    }

    let Some(data_crc_len) = (total_data_sectors as u64).checked_mul(4) else {
        return Ok(None);
    };
    let Some(rec_crc_len) = (total_rec_sectors as u64).checked_mul(4) else {
        return Ok(None);
    };
    let Some(rec_bytes_len) = (total_rec_sectors as u64).checked_mul(sector_size as u64) else {
        return Ok(None);
    };
    let Some(data_crc_offset) = svc.payload_offset.checked_add(RAR5_RR_HEADER_LEN as u64) else {
        return Ok(None);
    };
    let Some(rec_crc_offset) = data_crc_offset.checked_add(data_crc_len) else {
        return Ok(None);
    };
    let Some(rec_data_offset) = rec_crc_offset.checked_add(rec_crc_len) else {
        return Ok(None);
    };
    let Some(expected_end) = rec_data_offset.checked_add(rec_bytes_len) else {
        return Ok(None);
    };
    if expected_end > payload_end {
        return Ok(None);
    }

    Ok(Some(Rar5RrRecord {
        sector_size: sector_size as usize,
        rec_per_group,
        total_data_sectors,
        total_rec_sectors,
        protected_bytes,
        data_crc_offset,
        rec_crc_offset,
        rec_data_offset,
    }))
}

fn find_rar5_rr_record(
    file: &mut File,
    file_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Option<Rar5RrRecord>> {
    if file_len < 16 {
        return Ok(None);
    }

    // Fast path: walk valid RAR5 blocks if signature is intact.
    let mut sig = [0u8; 8];
    read_exact_at(file, 0, &mut sig)?;
    if &sig == RAR5_SIGNATURE {
        let mut pos = 8u64;
        while pos < file_len {
            check_cancel(cancel)?;
            match parse_rar5_service_header_at(file, file_len, pos)? {
                Some((svc, next_off)) => {
                    if svc.name == b"RR" {
                        if let Some(rr) = validate_rar5_rr_service(file, file_len, &svc)? {
                            return Ok(Some(rr));
                        }
                    }
                    if svc.head_type == RAR5_HEAD_ENDARC || next_off <= pos {
                        break;
                    }
                    pos = next_off;
                }
                None => break,
            }
        }
    }

    // Fallback scan: locate b"RR5\0" directly and validate the preceding CRC32-verified
    // RAR5 HEAD_SERVICE "RR" header so earlier corrupted bytes (including sector 0) cannot
    // prevent finding the recovery record.
    let overlap = RAR5_RR_MAGIC.len() - 1;
    let mut buf = vec![0u8; SCAN_CHUNK_SIZE + overlap];
    let mut pos = 0u64;
    let mut valid_prefix = 0usize;

    while pos < file_len {
        check_cancel(cancel)?;
        let to_read = (file_len - pos).min(SCAN_CHUNK_SIZE as u64) as usize;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut buf[valid_prefix..valid_prefix + to_read])?;
        let window_len = valid_prefix + to_read;
        let window_base = pos - valid_prefix as u64;

        let mut search_from = 0usize;
        while search_from + RAR5_RR_MAGIC.len() <= window_len {
            let Some(rel) = buf[search_from..window_len]
                .windows(RAR5_RR_MAGIC.len())
                .position(|w| w == RAR5_RR_MAGIC)
            else {
                break;
            };
            let match_in_window = search_from + rel;
            let payload_off = window_base + match_in_window as u64;

            let max_back = payload_off.min(512);
            for back in 16..=max_back {
                let cand_off = payload_off - back;
                if let Some((svc, _)) = parse_rar5_service_header_at(file, file_len, cand_off)? {
                    if svc.payload_offset == payload_off && svc.name == b"RR" {
                        if let Some(rr) = validate_rar5_rr_service(file, file_len, &svc)? {
                            return Ok(Some(rr));
                        }
                    }
                }
            }

            search_from = match_in_window + 1;
        }

        if window_len >= overlap {
            buf.copy_within(window_len - overlap..window_len, 0);
            valid_prefix = overlap;
        } else {
            valid_prefix = window_len;
        }
        pos += to_read as u64;
    }

    Ok(None)
}

/// Inserts a RAR5 `HEAD_SERVICE` `"RR"` Reed-Solomon (GF(2^8), 4096-byte sectors) recovery
/// record block before `HEAD_ENDARC` (or EOF), sets `MHFL_PROTECT` in `HEAD_MAIN`, adds
/// `FHEXTRA_SUBDATA (0x07)` with `vint(recovery_percent)`, and commits atomically via a sibling
/// temporary file.
pub fn append_rar5_recovery_record(path: &Path, rec_sectors_per_group: u8) -> Result<()> {
    if rec_sectors_per_group == 0 || rec_sectors_per_group == 255 {
        return Err(NzbError::Archive(
            "rec_sectors_per_group must be in 1..=254".into(),
        ));
    }

    let mut orig_file = File::open(path)?;
    let orig_len = orig_file.metadata()?.len();
    if orig_len == 0 {
        return Err(NzbError::Archive(
            "Cannot append RAR5 recovery record to empty file".into(),
        ));
    }

    // Locate HEAD_MAIN (to set MHFL_PROTECT) and HEAD_ENDARC (to insert RR before it).
    let mut main_patch: Option<(u64, u64, Vec<u8>)> = None;
    let mut endarc_pos: Option<u64> = None;
    if orig_len >= 8 {
        let mut sig = [0u8; 8];
        read_exact_at(&mut orig_file, 0, &mut sig)?;
        if &sig == RAR5_SIGNATURE {
            let mut pos = 8u64;
            while pos < orig_len {
                match parse_rar5_service_header_at(&mut orig_file, orig_len, pos)? {
                    Some((svc, next_off)) => {
                        if svc.head_type == RAR5_HEAD_CRYPT {
                            break;
                        }
                        if svc.head_type == RAR5_HEAD_MAIN && main_patch.is_none() {
                            if let Some((block_end, rebuilt)) =
                                rebuild_rar5_main_with_protect(&mut orig_file, orig_len, pos)?
                            {
                                main_patch = Some((pos, block_end, rebuilt));
                            }
                        } else if svc.head_type == RAR5_HEAD_ENDARC {
                            endarc_pos = Some(pos);
                            break;
                        }
                        if next_off <= pos {
                            break;
                        }
                        pos = next_off;
                    }
                    None => break,
                }
            }
        }
    }

    let insert_src_pos = endarc_pos.unwrap_or(orig_len);
    if insert_src_pos == 0 {
        return Err(NzbError::Archive(
            "Cannot append RAR5 recovery record to empty archive body".into(),
        ));
    }

    let tmp_path = sibling_temp_path(path, "._nzbrush_rr5_append_")?;
    let mut guard = TempFilesGuard::new(vec![tmp_path.clone()]);
    let mut tmp_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;

    // Copy protected prefix into temp file, substituting patched HEAD_MAIN when present.
    if let Some((main_start, main_end, rebuilt_main)) = main_patch {
        if main_end <= insert_src_pos {
            copy_range_cancellable(&mut orig_file, 0, main_start, &mut tmp_file, None)?;
            tmp_file.write_all(&rebuilt_main)?;
            copy_range_cancellable(
                &mut orig_file,
                main_end,
                insert_src_pos - main_end,
                &mut tmp_file,
                None,
            )?;
        } else {
            copy_range_cancellable(&mut orig_file, 0, insert_src_pos, &mut tmp_file, None)?;
        }
    } else {
        copy_range_cancellable(&mut orig_file, 0, insert_src_pos, &mut tmp_file, None)?;
    }

    let protected_len = tmp_file.stream_position()?;
    let sector_size = RAR5_RR_DEFAULT_SECTOR_SIZE as usize;
    let total_data_u64 = protected_len.div_ceil(sector_size as u64);
    let total_data_sectors = u32::try_from(total_data_u64)
        .map_err(|_| NzbError::Archive("Archive exceeds RAR5 RR sector limit".into()))?;
    let max_data_per_group = 255 - (rec_sectors_per_group as usize);
    let num_groups = (total_data_sectors as usize).div_ceil(max_data_per_group);
    let total_rec_usize = num_groups
        .checked_mul(rec_sectors_per_group as usize)
        .ok_or_else(|| NzbError::Archive("RAR5 RR recovery sector count overflow".into()))?;
    let total_rec_sectors = u32::try_from(total_rec_usize)
        .map_err(|_| NzbError::Archive("RAR5 RR recovery sector count exceeds u32".into()))?;

    let mut data_crcs = Vec::with_capacity(total_data_sectors as usize);
    let mut rec_crcs = Vec::with_capacity(total_rec_usize);
    let mut rec_sectors_data = Vec::with_capacity(total_rec_usize * sector_size);
    let rec_indices: Vec<usize> = (0..rec_sectors_per_group as usize).collect();

    let mut sector_buf = vec![0u8; sector_size];
    let mut group_start = 0usize;
    while group_start < total_data_sectors as usize {
        let group_data = ((total_data_sectors as usize) - group_start).min(max_data_per_group);
        let rs_rows = build_rs_rows_gf256(group_data, &rec_indices)?;
        let mut group_rec_bufs = vec![vec![0u8; sector_size]; rec_sectors_per_group as usize];

        for d in 0..group_data {
            read_sector_padded(
                &mut tmp_file,
                (group_start + d) as u64,
                sector_size,
                protected_len,
                &mut sector_buf,
            )?;
            data_crcs.push(crc32fast::hash(&sector_buf));
            for (rec_buf, rs_row) in group_rec_bufs.iter_mut().zip(&rs_rows) {
                gf256_mul_acc(rec_buf, &sector_buf, rs_row[d]);
            }
        }

        for rec_buf in group_rec_bufs {
            rec_crcs.push(crc32fast::hash(&rec_buf));
            rec_sectors_data.extend_from_slice(&rec_buf);
        }

        group_start += group_data;
    }

    let payload_len = RAR5_RR_HEADER_LEN
        + data_crcs.len() * 4
        + rec_crcs.len() * 4
        + rec_sectors_data.len();
    let mut payload = Vec::with_capacity(payload_len);
    payload.extend_from_slice(RAR5_RR_MAGIC);
    payload.push(RAR5_RR_VERSION);
    payload.push(0); // flags
    payload.push(rec_sectors_per_group);
    payload.push(0); // reserved
    payload.extend_from_slice(&RAR5_RR_DEFAULT_SECTOR_SIZE.to_le_bytes());
    payload.extend_from_slice(&total_data_sectors.to_le_bytes());
    payload.extend_from_slice(&total_rec_sectors.to_le_bytes());
    payload.extend_from_slice(&protected_len.to_le_bytes());
    for crc in &data_crcs {
        payload.extend_from_slice(&crc.to_le_bytes());
    }
    for crc in &rec_crcs {
        payload.extend_from_slice(&crc.to_le_bytes());
    }
    payload.extend_from_slice(&rec_sectors_data);

    let recovery_percent = (total_rec_sectors as u64)
        .saturating_mul(100)
        .div_ceil((total_data_sectors as u64).max(1))
        .clamp(1, 100);
    let mut subdata_rec = Vec::with_capacity(12);
    write_vint(RAR5_FHEXTRA_SUBDATA, &mut subdata_rec);
    write_vint(recovery_percent, &mut subdata_rec);
    let mut extra_buf = Vec::with_capacity(subdata_rec.len() + 4);
    write_vint(subdata_rec.len() as u64, &mut extra_buf);
    extra_buf.extend_from_slice(&subdata_rec);

    let payload_crc = crc32fast::hash(&payload);
    let mut sbody = Vec::new();
    write_vint(RAR5_HEAD_SERVICE, &mut sbody);
    write_vint(RAR5_HFL_EXTRA | RAR5_HFL_DATA, &mut sbody);
    write_vint(extra_buf.len() as u64, &mut sbody);
    write_vint(payload.len() as u64, &mut sbody);
    write_vint(RAR5_FHFL_CRC32, &mut sbody);
    write_vint(payload.len() as u64, &mut sbody);
    write_vint(0, &mut sbody); // attrs
    sbody.extend_from_slice(&payload_crc.to_le_bytes());
    write_vint(0, &mut sbody); // store
    write_vint(1, &mut sbody); // Unix
    write_vint(2, &mut sbody);
    sbody.extend_from_slice(b"RR");
    sbody.extend_from_slice(&extra_buf);

    let wrapped = wrap_rar5_block(&sbody);
    tmp_file.seek(SeekFrom::Start(protected_len))?;
    tmp_file.write_all(&wrapped)?;
    tmp_file.write_all(&payload)?;

    if let Some(ep) = endarc_pos {
        copy_range_cancellable(&mut orig_file, ep, orig_len - ep, &mut tmp_file, None)?;
    }

    tmp_file.flush()?;
    tmp_file.sync_data()?;
    drop(tmp_file);
    drop(orig_file);

    fs::rename(&tmp_path, path)?;
    guard.disarm();
    Ok(())
}

/// Verifies and repairs damaged 4096-byte sectors in a RAR5 archive using its embedded
/// `HEAD_SERVICE` `"RR"` Reed-Solomon (GF(2^8)) recovery record.
///
/// Repairs are performed on a sibling temporary copy and verified against RAR5 archive headers
/// before atomic commit. Returns the number of repaired sectors (`0` if intact, unrepairable,
/// or no recovery record exists).
pub fn repair_rar5_recovery_record(path: &Path, cancel: Option<&AtomicBool>) -> Result<usize> {
    check_cancel(cancel)?;
    let mut src_file = File::open(path)?;
    let file_len = src_file.metadata()?.len();

    let Some(rr) = find_rar5_rr_record(&mut src_file, file_len, cancel)? else {
        return Ok(0);
    };

    let sector_size = rr.sector_size;
    let rec_per_group = rr.rec_per_group;
    let max_data_per_group = 255 - rec_per_group;
    let num_groups = rr.total_data_sectors.div_ceil(max_data_per_group);
    debug_assert_eq!(num_groups * rec_per_group, rr.total_rec_sectors);

    let mut sector_buf = vec![0u8; sector_size];
    let mut crc_bytes = vec![0u8; 255 * 4];

    // Lazily materialize a sibling temp copy only when at least one group needs repair.
    let mut tmp_path_opt: Option<PathBuf> = None;
    let mut tmp_file_opt: Option<File> = None;
    let mut guard = TempFilesGuard::new(Vec::new());
    let mut repaired_sectors = 0usize;

    for g in 0..num_groups {
        check_cancel(cancel)?;
        let group_start = g * max_data_per_group;
        let group_data = (rr.total_data_sectors - group_start).min(max_data_per_group);
        let rec_group_start = g * rec_per_group;

        // Read expected data CRC32s for this group.
        let dc_len = group_data * 4;
        read_exact_at(
            &mut src_file,
            rr.data_crc_offset + (group_start as u64) * 4,
            &mut crc_bytes[..dc_len],
        )?;
        let mut expected_data_crc = Vec::with_capacity(group_data);
        for i in 0..group_data {
            expected_data_crc.push(u32::from_le_bytes(
                crc_bytes[4 * i..4 * i + 4].try_into().unwrap(),
            ));
        }

        // Check every data sector in this group.
        let mut damaged_data = Vec::new();
        for (d, &expected_crc) in expected_data_crc.iter().enumerate() {
            if (d & 0x1F) == 0 {
                check_cancel(cancel)?;
            }
            read_sector_padded(
                &mut src_file,
                (group_start + d) as u64,
                sector_size,
                rr.protected_bytes,
                &mut sector_buf,
            )?;
            if crc32fast::hash(&sector_buf) != expected_crc {
                damaged_data.push(d);
            }
        }

        if damaged_data.is_empty() {
            continue;
        }

        // Read expected recovery sector CRC32s and locate intact recovery sectors.
        let rc_len = rec_per_group * 4;
        read_exact_at(
            &mut src_file,
            rr.rec_crc_offset + (rec_group_start as u64) * 4,
            &mut crc_bytes[..rc_len],
        )?;
        let mut valid_rec_indices = Vec::new();
        for r in 0..rec_per_group {
            check_cancel(cancel)?;
            let expected_rcrc =
                u32::from_le_bytes(crc_bytes[4 * r..4 * r + 4].try_into().unwrap());
            let roff =
                rr.rec_data_offset + ((rec_group_start + r) as u64) * (sector_size as u64);
            read_exact_at(&mut src_file, roff, &mut sector_buf)?;
            if crc32fast::hash(&sector_buf) == expected_rcrc {
                valid_rec_indices.push(r);
                if valid_rec_indices.len() == damaged_data.len() {
                    break;
                }
            }
        }

        if valid_rec_indices.len() < damaged_data.len() {
            // Insufficient intact recovery sectors for this group; abort without committing a
            // half-repaired corrupt volume.
            return Ok(0);
        }

        if tmp_file_opt.is_none() {
            let tmp_path = sibling_temp_path(path, "._nzbrush_rr5_tmp_")?;
            guard.paths.push(tmp_path.clone());
            copy_file_cancellable(path, &tmp_path, cancel)?;
            let tf = OpenOptions::new().read(true).write(true).open(&tmp_path)?;
            tmp_path_opt = Some(tmp_path);
            tmp_file_opt = Some(tf);
        }
        let tmp_file = tmp_file_opt.as_mut().unwrap();

        let m = damaged_data.len();
        let used_recs = &valid_rec_indices[..m];
        let rs_rows = build_rs_rows_gf256(group_data, used_recs)?;

        // Build m x m submatrix for damaged columns and invert over GF(2^8).
        let mut sub = vec![vec![0u8; m]; m];
        for i in 0..m {
            for (j, &bad_d) in damaged_data.iter().enumerate() {
                sub[i][j] = rs_rows[i][bad_d];
            }
        }
        let inv_sub = invert_matrix_gf256(sub, cancel)?;

        // Initialize RHS buffers with the intact recovery sectors.
        let mut rhs = vec![vec![0u8; sector_size]; m];
        for (i, &r) in used_recs.iter().enumerate() {
            let roff =
                rr.rec_data_offset + ((rec_group_start + r) as u64) * (sector_size as u64);
            read_exact_at(&mut src_file, roff, &mut rhs[i])?;
        }

        // Subtract contributions of all intact data sectors in this group.
        let mut is_damaged = vec![false; group_data];
        for &d in &damaged_data {
            is_damaged[d] = true;
        }
        for (d, &damaged) in is_damaged.iter().enumerate() {
            if damaged {
                continue;
            }
            if (d & 0x1F) == 0 {
                check_cancel(cancel)?;
            }
            read_sector_padded(
                &mut src_file,
                (group_start + d) as u64,
                sector_size,
                rr.protected_bytes,
                &mut sector_buf,
            )?;
            for i in 0..m {
                gf256_mul_acc(&mut rhs[i], &sector_buf, rs_rows[i][d]);
            }
        }

        // Reconstruct each damaged sector and verify its CRC32 BEFORE writing to temp copy.
        let mut out_sector = vec![0u8; sector_size];
        for (j, &bad_d) in damaged_data.iter().enumerate() {
            check_cancel(cancel)?;
            out_sector.fill(0);
            for i in 0..m {
                gf256_mul_acc(&mut out_sector, &rhs[i], inv_sub[j][i]);
            }
            if crc32fast::hash(&out_sector) != expected_data_crc[bad_d] {
                return Ok(0);
            }
            let global_s = (group_start + bad_d) as u64;
            let write_off = global_s * (sector_size as u64);
            let actual_len = (rr.protected_bytes - write_off).min(sector_size as u64) as usize;
            if actual_len < sector_size && out_sector[actual_len..].iter().any(|&b| b != 0) {
                return Ok(0);
            }
            tmp_file.seek(SeekFrom::Start(write_off))?;
            tmp_file.write_all(&out_sector[..actual_len])?;
            repaired_sectors += 1;
        }
    }

    let (Some(mut tmp_file), Some(tmp_path)) = (tmp_file_opt, tmp_path_opt) else {
        return Ok(0);
    };
    if repaired_sectors == 0 {
        return Ok(0);
    }

    tmp_file.flush()?;
    if !verify_rar5_archive_structure(&tmp_path, cancel)? {
        return Ok(0);
    }

    tmp_file.sync_data()?;
    drop(tmp_file);
    drop(src_file);

    fs::rename(&tmp_path, path)?;
    guard.disarm();

    Ok(repaired_sectors)
}

// ============================================================================
// Multi-Volume .rev Recovery Volumes (RAR4 RecVol3 GF(2^8) & RAR5 RecVol5 GF(2^16))
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevFormat {
    Rar4Gf256,
    Rar5Gf65536,
}

#[derive(Debug, Clone)]
struct ParsedRevVolume {
    path: PathBuf,
    format: RevFormat,
    /// 0-based recovery volume index (`0..rec_count`).
    rev_idx: usize,
    data_count: usize,
    rec_count: usize,
    vol_size: u64,
    padded_vol_size: u64,
    payload_offset: u64,
    /// For RAR4: `true` for RAR 3.10+/4.x 7-byte footer format, `false` for legacy RAR 3.0.
    is_new_style: bool,
    /// Per-volume original byte sizes (populated for RAR5 `RecVol5`; empty for RAR4 `RecVol3`).
    orig_sizes: Vec<u64>,
    /// Per-volume CRC32s (populated for RAR5 `RecVol5`; empty for RAR4 `RecVol3`).
    vol_crc32s: Vec<u32>,
}

/// Parses legacy RAR 3.0 `.rev` naming `<stem>_<data_count>_<rec_count>_<rev_1based>.rev`
/// enforcing strict bounds (`1 <= D, R, P <= 255`, `D + R <= 255`, `P <= R`).
fn parse_legacy_rar4_rev_stem(base_without_rev_ext: &str) -> Option<(&str, usize, usize, usize)> {
    let mut parts = base_without_rev_ext.rsplitn(4, '_');
    let p_str = parts.next()?;
    let r_str = parts.next()?;
    let d_str = parts.next()?;
    let stem = parts.next()?;
    if stem.is_empty()
        || d_str.is_empty()
        || r_str.is_empty()
        || p_str.is_empty()
        || !d_str.bytes().all(|b| b.is_ascii_digit())
        || !r_str.bytes().all(|b| b.is_ascii_digit())
        || !p_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let data_count: usize = d_str.parse().ok()?;
    let rec_count: usize = r_str.parse().ok()?;
    let rev_1based: usize = p_str.parse().ok()?;
    if !(1..=255).contains(&data_count)
        || !(1..=255).contains(&rec_count)
        || !(1..=255).contains(&rev_1based)
    {
        return None;
    }
    if data_count.checked_add(rec_count).is_none_or(|t| t > 255) {
        return None;
    }
    if rev_1based > rec_count {
        return None;
    }
    let rev_idx = rev_1based - 1;
    if data_count + rev_idx >= 255 {
        return None;
    }
    Some((stem, data_count, rec_count, rev_idx))
}

fn parse_rar4_rev_volume(path: &Path, cancel: Option<&AtomicBool>) -> Result<ParsedRevVolume> {
    check_cancel(cancel)?;
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Err(NzbError::Archive("RAR4 .rev file is empty".into()));
    }

    // Attempt 1: Standard RAR 3.10+/4.x `.rev` with 7-byte footer:
    // `[data_count - 1, rec_count - 1, rev_idx, crc32(bytes[0..file_len - 4]) LE]`.
    if file_len >= RAR4_REV_FOOTER_LEN as u64 {
        let mut footer = [0u8; RAR4_REV_FOOTER_LEN];
        read_exact_at(&mut file, file_len - RAR4_REV_FOOTER_LEN as u64, &mut footer)?;
        let data_count = (footer[0] as usize) + 1;
        let rec_count = (footer[1] as usize) + 1;
        let rev_idx = footer[2] as usize;
        let expected_crc = u32::from_le_bytes(footer[3..7].try_into().unwrap());

        if (1..=255).contains(&data_count)
            && (1..=255).contains(&rec_count)
            && rev_idx < rec_count
            && data_count.checked_add(rec_count).is_some_and(|t| t <= 255)
            && data_count + rev_idx < 255
        {
            let actual_crc = stream_crc32_range(&mut file, 0, file_len - 4, cancel)?;
            if actual_crc == expected_crc {
                return Ok(ParsedRevVolume {
                    path: path.to_path_buf(),
                    format: RevFormat::Rar4Gf256,
                    rev_idx,
                    data_count,
                    rec_count,
                    vol_size: file_len,
                    padded_vol_size: file_len,
                    payload_offset: 0,
                    is_new_style: true,
                    orig_sizes: Vec::new(),
                    vol_crc32s: Vec::new(),
                });
            }
        }
    }

    // Attempt 2: Legacy RAR 3.0 `.rev` naming `<stem>_<data_count>_<rec_count>_<rev_1based>.rev`.
    if is_rar_rev_file(path) {
        if let Some(stem_full) = path.file_stem().and_then(|s| s.to_str()) {
            if let Some((_, data_count, rec_count, rev_idx)) =
                parse_legacy_rar4_rev_stem(stem_full)
            {
                return Ok(ParsedRevVolume {
                    path: path.to_path_buf(),
                    format: RevFormat::Rar4Gf256,
                    rev_idx,
                    data_count,
                    rec_count,
                    vol_size: file_len,
                    padded_vol_size: file_len,
                    payload_offset: 0,
                    is_new_style: false,
                    orig_sizes: Vec::new(),
                    vol_crc32s: Vec::new(),
                });
            }
        }
    }

    Err(NzbError::Archive(
        "Invalid RAR4 .rev footer CRC32 or bounds".into(),
    ))
}

fn parse_rar5_rev_volume(path: &Path, cancel: Option<&AtomicBool>) -> Result<ParsedRevVolume> {
    check_cancel(cancel)?;
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 16 {
        return Err(NzbError::Archive("RAR5 .rev file too small".into()));
    }

    let mut prefix = [0u8; 16];
    read_exact_at(&mut file, 0, &mut prefix)?;
    if &prefix[0..8] != RAR5_REV_SIGN {
        return Err(NzbError::Archive("Invalid RAR5 .rev signature".into()));
    }
    let expected_block_crc = u32::from_le_bytes(prefix[8..12].try_into().unwrap());
    let header_size = u32::from_le_bytes(prefix[12..16].try_into().unwrap());
    if header_size <= 5 || header_size > RAR5_REV_MAX_HEADER_SIZE {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev header_size {header_size} out of bounds"
        )));
    }

    let payload_offset = 16u64
        .checked_add(header_size as u64)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev payload offset overflow".into()))?;
    if payload_offset > file_len {
        return Err(NzbError::Archive("Truncated RAR5 .rev header".into()));
    }

    let mut header_body = vec![0u8; header_size as usize];
    read_exact_at(&mut file, 16, &mut header_body)?;

    let mut hdr_hasher = crc32fast::Hasher::new();
    hdr_hasher.update(&prefix[12..16]);
    hdr_hasher.update(&header_body);
    if hdr_hasher.finalize() != expected_block_crc {
        return Err(NzbError::Archive("RAR5 .rev block CRC32 mismatch".into()));
    }

    if header_body.len() < 11 {
        return Err(NzbError::Archive("RAR5 .rev header body too small".into()));
    }
    let version = header_body[0];
    if version != RAR5_REV_VERSION {
        return Err(NzbError::Archive(format!(
            "Unsupported RAR5 .rev version {version}"
        )));
    }
    let data_count = u16::from_le_bytes(header_body[1..3].try_into().unwrap()) as usize;
    let rec_count = u16::from_le_bytes(header_body[3..5].try_into().unwrap()) as usize;
    let rec_num = u16::from_le_bytes(header_body[5..7].try_into().unwrap()) as usize;
    let expected_rev_crc = u32::from_le_bytes(header_body[7..11].try_into().unwrap());

    if data_count == 0 || rec_count == 0 {
        return Err(NzbError::Archive(
            "RAR5 .rev has zero data_count or rec_count".into(),
        ));
    }
    let total_count = data_count
        .checked_add(rec_count)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev volume count overflow".into()))?;
    if total_count > 65535 {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev volume counts out of GF(2^16) bounds ({total_count} > 65535)"
        )));
    }
    if rec_num < data_count || rec_num >= total_count {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev rec_num {rec_num} out of bounds for range {data_count}..{total_count}"
        )));
    }
    let rev_idx = rec_num - data_count;

    let min_hdr_len = data_count
        .checked_mul(12)
        .and_then(|n| n.checked_add(11))
        .ok_or_else(|| NzbError::Archive("RAR5 .rev header table length overflow".into()))?;
    if header_body.len() < min_hdr_len {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev header too short for {data_count} volume descriptors"
        )));
    }

    let mut orig_sizes = Vec::with_capacity(data_count);
    let mut vol_crc32s = Vec::with_capacity(data_count);
    let mut max_vol_size = 0u64;
    for i in 0..data_count {
        let off = 11 + i * 12;
        let sz = u64::from_le_bytes(header_body[off..off + 8].try_into().unwrap());
        let crc = u32::from_le_bytes(header_body[off + 8..off + 12].try_into().unwrap());
        if sz == 0 {
            return Err(NzbError::Archive(format!(
                "RAR5 .rev volume {i} has zero size"
            )));
        }
        max_vol_size = max_vol_size.max(sz);
        orig_sizes.push(sz);
        vol_crc32s.push(crc);
    }

    let padded_vol_size = max_vol_size
        .checked_add(1)
        .map(|v| v & !1u64)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev max volume size overflow".into()))?;
    let expected_file_len = payload_offset
        .checked_add(padded_vol_size)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev total file size overflow".into()))?;
    if expected_file_len != file_len {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev payload length mismatch: expected {expected_file_len}, got {file_len}"
        )));
    }

    let actual_rev_crc = stream_crc32_range(&mut file, payload_offset, padded_vol_size, cancel)?;
    if actual_rev_crc != expected_rev_crc {
        return Err(NzbError::Archive("RAR5 .rev payload CRC32 mismatch".into()));
    }

    Ok(ParsedRevVolume {
        path: path.to_path_buf(),
        format: RevFormat::Rar5Gf65536,
        rev_idx,
        data_count,
        rec_count,
        vol_size: max_vol_size,
        padded_vol_size,
        payload_offset,
        is_new_style: true,
        orig_sizes,
        vol_crc32s,
    })
}

fn parse_any_rev_volume(path: &Path, cancel: Option<&AtomicBool>) -> Result<ParsedRevVolume> {
    check_cancel(cancel)?;
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut magic = [0u8; 8];
    let has_8 = file_len >= 8;
    if has_8 {
        file.read_exact(&mut magic)?;
    }
    drop(file);

    if has_8 && &magic == RAR5_REV_SIGN {
        parse_rar5_rev_volume(path, cancel)
    } else {
        parse_rar4_rev_volume(path, cancel)
    }
}

// ============================================================================
// Volume Naming & Discovery Helpers
// ============================================================================

#[derive(Debug, Clone)]
enum VolumeNamingScheme {
    Part {
        stem: String,
        part_tag: String,
        width: usize,
        ext: String,
    },
    OldStyle {
        stem: String,
        rar_ext: String,
    },
}

impl VolumeNamingScheme {
    fn volume_filename(&self, index_zero_based: usize) -> String {
        match self {
            Self::Part {
                stem,
                part_tag,
                width,
                ext,
            } => format!("{stem}.{part_tag}{:0width$}.{ext}", index_zero_based + 1),
            Self::OldStyle { stem, rar_ext } => {
                if index_zero_based == 0 {
                    format!("{stem}.{rar_ext}")
                } else {
                    let n = index_zero_based - 1;
                    let letter = (b'r' + ((n / 100) as u8).min(8)) as char;
                    format!("{stem}.{letter}{:02}", n % 100)
                }
            }
        }
    }
}

fn split_part_suffix(name_without_ext: &str) -> Option<(&str, &str, usize, usize)> {
    let dot = name_without_ext.rfind('.')?;
    let suffix = &name_without_ext[dot + 1..];
    if suffix.len() <= 4 {
        return None;
    }
    let (prefix, digits) = suffix.split_at(4);
    if !prefix.eq_ignore_ascii_case("part")
        || digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let part_num: usize = digits.parse().ok()?;
    if part_num == 0 {
        return None;
    }
    Some((&name_without_ext[..dot], prefix, digits.len(), part_num))
}

/// Extracts `(normalized_base_stem, naming_scheme, zero_based_index)` for a RAR volume.
fn classify_rar_volume(path: &Path) -> Option<(String, VolumeNamingScheme, usize)> {
    let fname = path.file_name()?.to_str()?;
    let dot = fname.rfind('.')?;
    let base = &fname[..dot];
    let ext = &fname[dot + 1..];

    if ext.eq_ignore_ascii_case("rar") {
        if let Some((stem, part_tag, width, part_num)) = split_part_suffix(base) {
            return Some((
                stem.to_ascii_lowercase(),
                VolumeNamingScheme::Part {
                    stem: stem.to_string(),
                    part_tag: part_tag.to_string(),
                    width,
                    ext: ext.to_string(),
                },
                part_num - 1,
            ));
        }
        return Some((
            base.to_ascii_lowercase(),
            VolumeNamingScheme::OldStyle {
                stem: base.to_string(),
                rar_ext: ext.to_string(),
            },
            0,
        ));
    }

    // Old-style `.r00`..`.r99`, `.s00`..`.s99`, etc.
    if ext.len() == 3 {
        let bytes = ext.as_bytes();
        let letter = bytes[0].to_ascii_lowercase();
        if (b'r'..=b'z').contains(&letter)
            && bytes[1].is_ascii_digit()
            && bytes[2].is_ascii_digit()
        {
            let num: usize = ext[1..].parse().ok()?;
            let idx = 1 + ((letter - b'r') as usize) * 100 + num;
            return Some((
                base.to_ascii_lowercase(),
                VolumeNamingScheme::OldStyle {
                    stem: base.to_string(),
                    rar_ext: "rar".to_string(),
                },
                idx,
            ));
        }
    }

    None
}

/// Extracts `(normalized_base_stem, original_stem, optional_part_width)` for a `.rev` file.
fn classify_rev_file(path: &Path) -> Option<(String, String, Option<usize>)> {
    if !is_rar_rev_file(path) {
        return None;
    }
    let fname = path.file_name()?.to_str()?;
    let dot = fname.rfind('.')?;
    let base = &fname[..dot];

    if let Some((stem, _tag, width, _num)) = split_part_suffix(base) {
        return Some((stem.to_ascii_lowercase(), stem.to_string(), Some(width)));
    }
    // Also handle `<stem>.01.rev` style.
    if let Some(d2) = base.rfind('.') {
        let tail = &base[d2 + 1..];
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            let stem = &base[..d2];
            if !stem.is_empty() {
                return Some((stem.to_ascii_lowercase(), stem.to_string(), Some(tail.len())));
            }
        }
    }
    // Also handle legacy RAR 3.0 `<stem>_<D>_<R>_<P>.rev` naming.
    if let Some((stem, _, _, _)) = parse_legacy_rar4_rev_stem(base) {
        return Some((stem.to_ascii_lowercase(), stem.to_string(), None));
    }
    Some((base.to_ascii_lowercase(), base.to_string(), None))
}

fn validate_single_filename(name: &str) -> Result<()> {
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

/// Creates wire-compatible RAR4 `.rev` (`RecVol3`, GF(2^8) `0x11D` BCH RS) recovery volumes
/// for the given ordered `.rar` volume set.
pub fn create_rar4_rev_volumes(rar_volumes: &[PathBuf], rev_count: usize) -> Result<Vec<PathBuf>> {
    create_rev_volumes_impl(rar_volumes, rev_count, RevFormat::Rar4Gf256)
}

/// Creates wire-compatible RAR5 `.rev` (`RecVol5`, `Rar!\x1aRev`, GF(2^16) `0x1100B` Cauchy RS)
/// recovery volumes for the given ordered `.rar` volume set.
pub fn create_rar5_rev_volumes(rar_volumes: &[PathBuf], rev_count: usize) -> Result<Vec<PathBuf>> {
    create_rev_volumes_impl(rar_volumes, rev_count, RevFormat::Rar5Gf65536)
}

fn create_rev_volumes_impl(
    rar_volumes: &[PathBuf],
    rev_count: usize,
    format: RevFormat,
) -> Result<Vec<PathBuf>> {
    let data_count = rar_volumes.len();
    if data_count == 0 || rev_count == 0 {
        return Err(NzbError::Archive(
            "Creating .rev volumes requires data_count >= 1 and rev_count >= 1".into(),
        ));
    }
    let max_total = match format {
        RevFormat::Rar4Gf256 => 255usize,
        RevFormat::Rar5Gf65536 => 65535usize,
    };
    if data_count.checked_add(rev_count).is_none_or(|t| t > max_total) {
        return Err(NzbError::Archive(format!(
            "Total volumes {} exceeds field limit {max_total}",
            data_count.saturating_add(rev_count)
        )));
    }

    let out_dir = rar_volumes[0]
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let (base_stem, width) = match classify_rar_volume(&rar_volumes[0]) {
        Some((_, VolumeNamingScheme::Part { stem, width, .. }, _)) => {
            (stem, width.max(rev_count.to_string().len()))
        }
        Some((_, VolumeNamingScheme::OldStyle { stem, .. }, _)) => {
            (stem, rev_count.to_string().len().max(2))
        }
        None => {
            let s = rar_volumes[0]
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("archive")
                .to_string();
            (s, rev_count.to_string().len().max(2))
        }
    };

    // Measure exact sizes (and CRC32s for RAR5) of every input volume.
    let mut orig_sizes = Vec::with_capacity(data_count);
    let mut vol_crc32s = Vec::with_capacity(data_count);
    let mut vol_size = 0u64;
    for vp in rar_volumes {
        let mut f = File::open(vp)?;
        let sz = f.metadata()?.len();
        if sz == 0 {
            return Err(NzbError::Archive(format!(
                "Cannot create .rev from empty volume {}",
                vp.display()
            )));
        }
        vol_size = vol_size.max(sz);
        if format == RevFormat::Rar5Gf65536 {
            let crc = stream_crc32_range(&mut f, 0, sz, None)?;
            vol_crc32s.push(crc);
        }
        orig_sizes.push(sz);
    }

    if format == RevFormat::Rar4Gf256 && vol_size < RAR4_REV_FOOTER_LEN as u64 {
        return Err(NzbError::Archive(
            "RAR4 .rev requires volume size >= 7 bytes".into(),
        ));
    }

    let encode_len = match format {
        // New-style RAR4 `.rev`: bytes `0..vol_size - 7` hold BCH RS data, last 7 bytes hold footer.
        RevFormat::Rar4Gf256 => vol_size - RAR4_REV_FOOTER_LEN as u64,
        RevFormat::Rar5Gf65536 => (vol_size + 1) & !1u64,
    };

    let rec_indices: Vec<usize> = (0..rev_count).collect();
    let rows_gf256 = match format {
        RevFormat::Rar4Gf256 => Some(build_rar4_bch_rows_gf256(
            data_count,
            rev_count,
            &rec_indices,
        )?),
        RevFormat::Rar5Gf65536 => None,
    };
    let rows_gf65536 = match format {
        RevFormat::Rar5Gf65536 => {
            Some(build_cauchy_rows_gf65536(data_count, rev_count, &rec_indices, None)?)
        }
        RevFormat::Rar4Gf256 => None,
    };

    let mut out_paths = Vec::with_capacity(rev_count);
    let mut tmp_paths = Vec::with_capacity(rev_count);
    let mut tmp_files = Vec::with_capacity(rev_count);
    let mut payload_hashers = vec![crc32fast::Hasher::new(); rev_count];

    for r in 0..rev_count {
        let rev_name = format!("{base_stem}.part{:0width$}.rev", r + 1);
        validate_single_filename(&rev_name)?;
        let final_path = out_dir.join(&rev_name);
        let tmp_path = out_dir.join(format!("._nzbrush_rev_gen_{rev_name}"));
        let f = File::create(&tmp_path)?;
        out_paths.push(final_path);
        tmp_paths.push(tmp_path);
        tmp_files.push(f);
    }

    let mut gen_guard = TempFilesGuard::new(tmp_paths.clone());

    let stripe_size = bounded_rev_stripe_size(rev_count);
    let mut batch = StripeBatch::new(stripe_size, rev_batch_count(stripe_size));
    let mut rec_stripes = vec![vec![0u8; stripe_size]; rev_count];

    let mut stripe_off = 0u64;
    while stripe_off < encode_len {
        let stripe_len = (encode_len - stripe_off).min(stripe_size as u64) as usize;
        for buf in &mut rec_stripes {
            buf[..stripe_len].fill(0);
        }

        let flush = |batch: &mut StripeBatch, rec: &mut [Vec<u8>]| {
            if batch.ids.is_empty() {
                return;
            }
            let srcs = batch.srcs(stripe_len);
            let ids = &batch.ids;
            match format {
                RevFormat::Rar4Gf256 => {
                    let rows = rows_gf256.as_ref().unwrap();
                    rows_mul_acc(rec, stripe_len, &srcs, &|r, k| rows[r][ids[k]], gf256_mul_acc);
                }
                RevFormat::Rar5Gf65536 => {
                    let rows = rows_gf65536.as_ref().unwrap();
                    rows_mul_acc(rec, stripe_len, &srcs, &|r, k| rows[r][ids[k]], gf65536_mul_acc);
                }
            }
            batch.ids.clear();
        };
        for (d, vp) in rar_volumes.iter().enumerate() {
            if stripe_off >= orig_sizes[d] {
                continue;
            }
            let read_len = (orig_sizes[d] - stripe_off).min(stripe_len as u64) as usize;
            let io_buf = batch.push(d);
            let mut f = File::open(vp)?;
            read_exact_at(&mut f, stripe_off, &mut io_buf[..read_len])?;
            if read_len < stripe_len {
                io_buf[read_len..stripe_len].fill(0);
            }
            if batch.is_full() {
                flush(&mut batch, &mut rec_stripes);
            }
        }
        flush(&mut batch, &mut rec_stripes);

        for r in 0..rev_count {
            tmp_files[r].write_all(&rec_stripes[r][..stripe_len])?;
            payload_hashers[r].update(&rec_stripes[r][..stripe_len]);
        }

        stripe_off += stripe_len as u64;
    }

    match format {
        RevFormat::Rar4Gf256 => {
            // Append the 7-byte RAR 3.10+/4.x footer directly to each temp `.rev` file and commit.
            for r in 0..rev_count {
                let meta3 = [(data_count - 1) as u8, (rev_count - 1) as u8, r as u8];
                payload_hashers[r].update(&meta3);
                let footer_crc = payload_hashers[r].clone().finalize();
                tmp_files[r].write_all(&meta3)?;
                tmp_files[r].write_all(&footer_crc.to_le_bytes())?;
                tmp_files[r].flush()?;
                tmp_files[r].sync_data()?;
            }
            drop(tmp_files);
            for r in 0..rev_count {
                fs::rename(&tmp_paths[r], &out_paths[r])?;
            }
            gen_guard.disarm();
        }
        RevFormat::Rar5Gf65536 => {
            for f in &mut tmp_files {
                f.flush()?;
            }
            drop(tmp_files);

            let header_size_u64 = 11u64
                .checked_add((data_count as u64) * 12)
                .ok_or_else(|| NzbError::Archive("RAR5 .rev header size overflow".into()))?;
            let header_size = u32::try_from(header_size_u64)
                .ok()
                .filter(|&sz| sz <= RAR5_REV_MAX_HEADER_SIZE)
                .ok_or_else(|| {
                    NzbError::Archive("RAR5 .rev header exceeds 1 MiB limit".into())
                })?;

            // Assemble final wire-compatible `Rar!\x1aRev` files via atomic temp rename.
            let mut final_tmp_paths = Vec::with_capacity(rev_count);
            for out_path in out_paths.iter().take(rev_count) {
                let rev_name = out_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("rev");
                final_tmp_paths.push(out_dir.join(format!("._nzbrush_rev_out_{rev_name}")));
            }
            let mut final_guard = TempFilesGuard::new(final_tmp_paths.clone());

            for r in 0..rev_count {
                let rev_crc = payload_hashers[r].clone().finalize();
                let rec_num = (data_count + r) as u16;

                let mut header_body = Vec::with_capacity(header_size as usize);
                header_body.push(RAR5_REV_VERSION);
                header_body.extend_from_slice(&(data_count as u16).to_le_bytes());
                header_body.extend_from_slice(&(rev_count as u16).to_le_bytes());
                header_body.extend_from_slice(&rec_num.to_le_bytes());
                header_body.extend_from_slice(&rev_crc.to_le_bytes());
                for i in 0..data_count {
                    header_body.extend_from_slice(&orig_sizes[i].to_le_bytes());
                    header_body.extend_from_slice(&vol_crc32s[i].to_le_bytes());
                }

                let mut hdr_hasher = crc32fast::Hasher::new();
                hdr_hasher.update(&header_size.to_le_bytes());
                hdr_hasher.update(&header_body);
                let block_crc = hdr_hasher.finalize();

                let mut out = File::create(&final_tmp_paths[r])?;
                out.write_all(RAR5_REV_SIGN)?;
                out.write_all(&block_crc.to_le_bytes())?;
                out.write_all(&header_size.to_le_bytes())?;
                out.write_all(&header_body)?;
                let mut src = File::open(&tmp_paths[r])?;
                std::io::copy(&mut src, &mut out)?;
                out.flush()?;
                out.sync_data()?;
            }

            for r in 0..rev_count {
                fs::rename(&final_tmp_paths[r], &out_paths[r])?;
            }
            final_guard.disarm();
        }
    }

    Ok(out_paths)
}

/// RAII guard that removes any temporary files still present on drop.
struct TempFilesGuard {
    paths: Vec<PathBuf>,
}

impl TempFilesGuard {
    fn new(paths: Vec<PathBuf>) -> Self {
        Self { paths }
    }

    fn disarm(&mut self) {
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

/// Reconstructs missing or damaged `.rar` volumes using `.rev` recovery volumes in `work_dir`
/// (supporting both RAR4 `RecVol3` GF(2^8) BCH and RAR5 `RecVol5` GF(2^16) Cauchy).
pub fn repair_rar_rev_volumes(
    work_dir: &Path,
    archive_files: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<RarRecoveryReport> {
    check_cancel(cancel)?;
    let mut report = RarRecoveryReport::default();

    if !work_dir.is_dir() {
        return Ok(report);
    }

    // Discover `.rev` files and existing `.rar`/`.rNN` files in `work_dir` grouped by base stem.
    let mut rev_groups: BTreeMap<String, Vec<(PathBuf, String, Option<usize>)>> = BTreeMap::new();
    let mut rar_by_stem: HashMap<String, Vec<(PathBuf, VolumeNamingScheme, usize)>> =
        HashMap::new();

    for entry in fs::read_dir(work_dir)? {
        check_cancel(cancel)?;
        let path = entry?.path();
        if !path.is_file() {
            continue;
        }
        if let Some((norm_stem, orig_stem, width)) = classify_rev_file(&path) {
            rev_groups
                .entry(norm_stem)
                .or_default()
                .push((path, orig_stem, width));
        } else if let Some((norm_stem, scheme, idx)) = classify_rar_volume(&path) {
            rar_by_stem
                .entry(norm_stem)
                .or_default()
                .push((path, scheme, idx));
        }
    }

    // Also index any archive_files passed by the caller.
    let mut caller_stems: HashSet<String> = HashSet::new();
    for p in archive_files {
        if let Some((norm_stem, scheme, idx)) = classify_rar_volume(p) {
            caller_stems.insert(norm_stem.clone());
            let list = rar_by_stem.entry(norm_stem).or_default();
            if !list.iter().any(|(existing, _, _)| existing == p) {
                list.push((p.clone(), scheme, idx));
            }
        }
    }

    for (norm_stem, mut rev_entries) in rev_groups {
        check_cancel(cancel)?;
        if !caller_stems.is_empty() && !caller_stems.contains(&norm_stem) {
            continue;
        }
        rev_entries.sort_by(|a, b| a.0.cmp(&b.0));

        // Parse and validate every candidate `.rev` file in this stem group.
        let mut parsed_revs: Vec<ParsedRevVolume> = Vec::new();
        for (rev_path, _, _) in &rev_entries {
            check_cancel(cancel)?;
            match parse_any_rev_volume(rev_path, cancel) {
                Ok(parsed) => parsed_revs.push(parsed),
                Err(NzbError::Cancelled) => return Err(NzbError::Cancelled),
                Err(e) => {
                    let name = rev_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("<rev>");
                    report
                        .actions
                        .push(format!("Skipped invalid recovery volume {name}: {e}"));
                }
            }
        }

        if parsed_revs.is_empty() {
            continue;
        }

        // Enforce strict cross-volume consistency and unique `rev_idx`.
        let reference = parsed_revs[0].clone();
        let mut valid_revs: Vec<ParsedRevVolume> = Vec::new();
        let mut seen_rev_indices: HashSet<usize> = HashSet::new();
        for rv in parsed_revs {
            let consistent = rv.format == reference.format
                && rv.data_count == reference.data_count
                && rv.rec_count == reference.rec_count
                && rv.vol_size == reference.vol_size
                && rv.padded_vol_size == reference.padded_vol_size
                && rv.is_new_style == reference.is_new_style
                && rv.orig_sizes == reference.orig_sizes
                && rv.vol_crc32s == reference.vol_crc32s;
            if !consistent {
                let name = rv
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("<rev>");
                report.actions.push(format!(
                    "Skipped inconsistent recovery volume {name} (metadata mismatch)"
                ));
                continue;
            }
            if !seen_rev_indices.insert(rv.rev_idx) {
                continue;
            }
            valid_revs.push(rv);
        }
        valid_revs.sort_by_key(|r| r.rev_idx);
        if valid_revs.is_empty() {
            continue;
        }

        let format = valid_revs[0].format;
        let data_count = valid_revs[0].data_count;
        let rec_count = valid_revs[0].rec_count;
        let vol_size = valid_revs[0].vol_size;
        let padded_vol_size = valid_revs[0].padded_vol_size;
        let is_new_style = valid_revs[0].is_new_style;
        let orig_sizes = &valid_revs[0].orig_sizes;
        let vol_crc32s = &valid_revs[0].vol_crc32s;

        // Determine volume naming scheme from surviving RAR volumes or `.rev` stem.
        let mut existing_by_idx: HashMap<usize, PathBuf> = HashMap::new();
        let mut detected_scheme: Option<VolumeNamingScheme> = None;
        if let Some(rars) = rar_by_stem.get(&norm_stem) {
            for (p, scheme, idx) in rars {
                if *idx < data_count {
                    existing_by_idx.entry(*idx).or_insert_with(|| p.clone());
                }
                if detected_scheme.is_none() {
                    detected_scheme = Some(scheme.clone());
                }
            }
        }
        let naming = detected_scheme.unwrap_or_else(|| {
            let orig_stem = rev_entries[0].1.clone();
            let width = rev_entries
                .iter()
                .filter_map(|e| e.2)
                .max()
                .unwrap_or_else(|| data_count.to_string().len().max(2));
            VolumeNamingScheme::Part {
                stem: orig_stem,
                part_tag: "part".to_string(),
                width,
                ext: "rar".to_string(),
            }
        });

        // Verify every expected data volume (0..data_count): classify as intact, damaged, or missing.
        let mut vol_paths: Vec<PathBuf> = Vec::with_capacity(data_count);
        let mut vol_disk_sizes: Vec<u64> = vec![0u64; data_count];
        let mut intact_indices: Vec<usize> = Vec::new();
        let mut damaged_or_missing: Vec<(usize, bool)> = Vec::new(); // (vol_idx, existed_before)

        for v in 0..data_count {
            check_cancel(cancel)?;
            let path = if let Some(p) = existing_by_idx.get(&v) {
                p.clone()
            } else {
                let fname = naming.volume_filename(v);
                validate_single_filename(&fname)?;
                work_dir.join(fname)
            };
            let existed = path.is_file();
            let (is_intact, disk_len) = if existed {
                match File::open(&path) {
                    Ok(mut f) => match f.metadata() {
                        Ok(meta) => {
                            let len = meta.len();
                            match format {
                                RevFormat::Rar5Gf65536 => {
                                    let ok = len == orig_sizes[v]
                                        && stream_crc32_range(&mut f, 0, orig_sizes[v], cancel)?
                                            == vol_crc32s[v];
                                    (ok, len)
                                }
                                RevFormat::Rar4Gf256 => {
                                    let size_ok = if v + 1 < data_count {
                                        len == vol_size
                                    } else {
                                        len > 0 && len <= vol_size
                                    };
                                    let ok = if size_ok {
                                        inspect_rar4_archive(&mut f, len, true, cancel)?.is_some_and(
                                            |st| {
                                                st.endarc
                                                    .is_some_and(|(_, next_pos)| next_pos == len)
                                            },
                                        )
                                    } else {
                                        false
                                    };
                                    (ok, len)
                                }
                            }
                        }
                        Err(_) => (false, 0),
                    },
                    Err(_) => (false, 0),
                }
            } else {
                (false, 0)
            };

            if is_intact {
                intact_indices.push(v);
                vol_disk_sizes[v] = disk_len;
            } else {
                damaged_or_missing.push((v, existed));
            }
            vol_paths.push(path);
        }

        let m = damaged_or_missing.len();
        if m == 0 {
            continue;
        }
        if m > valid_revs.len() {
            report.actions.push(format!(
                "Cannot reconstruct {m} missing/damaged volume(s) for {norm_stem}: only {} valid .rev volume(s) available",
                valid_revs.len()
            ));
            continue;
        }

        // Solve the m x m RS system and reconstruct in memory-bounded stripes.
        let used_revs = &valid_revs[..m];
        let used_rev_indices: Vec<usize> = used_revs.iter().map(|r| r.rev_idx).collect();
        let bad_indices: Vec<usize> = damaged_or_missing.iter().map(|(idx, _)| *idx).collect();

        let (rows_256, inv_256, rows_65536, inv_65536) = match format {
            RevFormat::Rar4Gf256 => {
                let rows = build_rar4_bch_rows_gf256(data_count, rec_count, &used_rev_indices)?;
                let mut sub = vec![vec![0u8; m]; m];
                for i in 0..m {
                    for (j, &bad_d) in bad_indices.iter().enumerate() {
                        sub[i][j] = rows[i][bad_d];
                    }
                }
                let inv = invert_matrix_gf256(sub, cancel)?;
                (Some(rows), Some(inv), None, None)
            }
            RevFormat::Rar5Gf65536 => {
                let rows =
                    build_cauchy_rows_gf65536(data_count, rec_count, &used_rev_indices, cancel)?;
                let mut sub = vec![vec![0u16; m]; m];
                for i in 0..m {
                    for (j, &bad_d) in bad_indices.iter().enumerate() {
                        sub[i][j] = rows[i][bad_d];
                    }
                }
                let inv = invert_matrix_gf65536(sub, cancel)?;
                (None, None, Some(rows), Some(inv))
            }
        };

        // Create sibling temp files for every target volume.
        let mut tmp_paths = Vec::with_capacity(m);
        let mut tmp_files = Vec::with_capacity(m);
        let mut hashers = vec![crc32fast::Hasher::new(); m];
        for &bad_d in &bad_indices {
            let target = &vol_paths[bad_d];
            let fname = target
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| NzbError::Archive("Target volume has invalid filename".into()))?;
            validate_single_filename(fname)?;
            let parent = target.parent().unwrap_or(work_dir);
            let tmp = parent.join(format!("._nzbrush_rev_tmp_{fname}"));
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            tmp_paths.push(tmp);
            tmp_files.push(f);
        }
        let mut guard = TempFilesGuard::new(tmp_paths.clone());

        // Keep file handles open when handle count is small; otherwise open per-stripe to avoid EMFILE.
        let keep_open = intact_indices.len() + used_revs.len() <= MAX_OPEN_REV_HANDLES;
        let mut open_intact: Vec<Option<File>> = if keep_open {
            let mut v = Vec::with_capacity(intact_indices.len());
            for &d in &intact_indices {
                v.push(Some(File::open(&vol_paths[d])?));
            }
            v
        } else {
            Vec::new()
        };
        let mut open_revs: Vec<Option<File>> = if keep_open {
            let mut v = Vec::with_capacity(used_revs.len());
            for rv in used_revs {
                v.push(Some(File::open(&rv.path)?));
            }
            v
        } else {
            Vec::new()
        };

        let stripe_size = bounded_rev_stripe_size(m);
        let mut rhs = vec![vec![0u8; stripe_size]; m];
        let mut batch = StripeBatch::new(stripe_size, rev_batch_count(stripe_size));
        let mut out_bufs = vec![vec![0u8; stripe_size]; m];

        let decode_len = match format {
            RevFormat::Rar4Gf256 if is_new_style => vol_size - RAR4_REV_FOOTER_LEN as u64,
            RevFormat::Rar4Gf256 => vol_size,
            RevFormat::Rar5Gf65536 => padded_vol_size,
        };

        let mut stripe_off = 0u64;
        while stripe_off < decode_len {
            check_cancel(cancel)?;
            let stripe_len = (decode_len - stripe_off).min(stripe_size as u64) as usize;

            // Load recovery volume stripes into RHS.
            for (i, rv) in used_revs.iter().enumerate() {
                if keep_open {
                    let f = open_revs[i].as_mut().unwrap();
                    read_exact_at(f, rv.payload_offset + stripe_off, &mut rhs[i][..stripe_len])?;
                } else {
                    let mut f = File::open(&rv.path)?;
                    read_exact_at(
                        &mut f,
                        rv.payload_offset + stripe_off,
                        &mut rhs[i][..stripe_len],
                    )?;
                }
            }

            // Subtract all intact data volume contributions, a batch of stripes at a time.
            let flush = |batch: &mut StripeBatch, rhs: &mut [Vec<u8>]| {
                if batch.ids.is_empty() {
                    return;
                }
                let srcs = batch.srcs(stripe_len);
                let ids = &batch.ids;
                match format {
                    RevFormat::Rar4Gf256 => {
                        let rows = rows_256.as_ref().unwrap();
                        rows_mul_acc(rhs, stripe_len, &srcs, &|i, k| rows[i][ids[k]], gf256_mul_acc);
                    }
                    RevFormat::Rar5Gf65536 => {
                        let rows = rows_65536.as_ref().unwrap();
                        rows_mul_acc(rhs, stripe_len, &srcs, &|i, k| rows[i][ids[k]], gf65536_mul_acc);
                    }
                }
                batch.ids.clear();
            };
            for (slot, &d) in intact_indices.iter().enumerate() {
                let d_size = match format {
                    RevFormat::Rar5Gf65536 => orig_sizes[d],
                    RevFormat::Rar4Gf256 => vol_disk_sizes[d],
                };
                if stripe_off >= d_size {
                    continue;
                }
                let read_len = (d_size - stripe_off).min(stripe_len as u64) as usize;
                let io_buf = batch.push(d);
                if keep_open {
                    let f = open_intact[slot].as_mut().unwrap();
                    read_exact_at(f, stripe_off, &mut io_buf[..read_len])?;
                } else {
                    let mut f = File::open(&vol_paths[d])?;
                    read_exact_at(&mut f, stripe_off, &mut io_buf[..read_len])?;
                }
                if read_len < stripe_len {
                    io_buf[read_len..stripe_len].fill(0);
                }
                if batch.is_full() {
                    check_cancel(cancel)?;
                    flush(&mut batch, &mut rhs);
                }
            }
            flush(&mut batch, &mut rhs);

            // Reconstruct every damaged/missing volume stripe, then stream to temp files.
            for out in &mut out_bufs {
                out[..stripe_len].fill(0);
            }
            let srcs: Vec<&[u8]> = rhs.iter().map(|r| &r[..stripe_len]).collect();
            match format {
                RevFormat::Rar4Gf256 => {
                    let inv = inv_256.as_ref().unwrap();
                    rows_mul_acc(&mut out_bufs, stripe_len, &srcs, &|j, i| inv[j][i], gf256_mul_acc);
                }
                RevFormat::Rar5Gf65536 => {
                    let inv = inv_65536.as_ref().unwrap();
                    rows_mul_acc(&mut out_bufs, stripe_len, &srcs, &|j, i| inv[j][i], gf65536_mul_acc);
                }
            }
            for (j, &bad_d) in bad_indices.iter().enumerate() {
                let out_buf = &out_bufs[j];
                match format {
                    RevFormat::Rar4Gf256 => {
                        tmp_files[j].write_all(&out_buf[..stripe_len])?;
                    }
                    RevFormat::Rar5Gf65536 => {
                        if stripe_off < orig_sizes[bad_d] {
                            let write_len = (orig_sizes[bad_d] - stripe_off)
                                .min(stripe_len as u64)
                                as usize;
                            tmp_files[j].write_all(&out_buf[..write_len])?;
                            hashers[j].update(&out_buf[..write_len]);
                        }
                    }
                }
            }

            stripe_off += stripe_len as u64;
        }

        // For new-style RAR4 `.rev`, the last 7 bytes correspond to `EARC_REVSPACE` zero tail.
        if format == RevFormat::Rar4Gf256 && is_new_style {
            for tf in &mut tmp_files {
                tf.write_all(&[0u8; RAR4_REV_FOOTER_LEN])?;
            }
        }

        // Verify every reconstructed temp file BEFORE committing any atomic rename.
        let mut all_verified = true;
        for (j, &bad_d) in bad_indices.iter().enumerate() {
            check_cancel(cancel)?;
            tmp_files[j].flush()?;
            match format {
                RevFormat::Rar5Gf65536 => {
                    let actual_crc = hashers[j].clone().finalize();
                    if actual_crc != vol_crc32s[bad_d] {
                        all_verified = false;
                        report.actions.push(format!(
                            "Reconstructed volume {} failed CRC32 verification (expected {:08x}, got {:08x})",
                            vol_paths[bad_d].display(),
                            vol_crc32s[bad_d],
                            actual_crc
                        ));
                        break;
                    }
                }
                RevFormat::Rar4Gf256 => {
                    let Some(st) =
                        inspect_rar4_archive(&mut tmp_files[j], vol_size, true, cancel)?
                    else {
                        all_verified = false;
                        report.actions.push(format!(
                            "Reconstructed RAR4 volume {} failed header/CRC verification",
                            vol_paths[bad_d].display()
                        ));
                        break;
                    };
                    let Some((_, endarc_next_pos)) = st.endarc else {
                        all_verified = false;
                        report.actions.push(format!(
                            "Reconstructed RAR4 volume {} missing valid HEAD_ENDARC",
                            vol_paths[bad_d].display()
                        ));
                        break;
                    };
                    if bad_d + 1 == data_count {
                        if endarc_next_pos < vol_size {
                            if !is_all_zero_range(
                                &mut tmp_files[j],
                                endarc_next_pos,
                                vol_size - endarc_next_pos,
                                cancel,
                            )? {
                                all_verified = false;
                                report.actions.push(format!(
                                    "Reconstructed final RAR4 volume {} has non-zero trailing bytes after HEAD_ENDARC",
                                    vol_paths[bad_d].display()
                                ));
                                break;
                            }
                            tmp_files[j].set_len(endarc_next_pos)?;
                        }
                    } else if endarc_next_pos != vol_size {
                        all_verified = false;
                        report.actions.push(format!(
                            "Reconstructed RAR4 volume {} HEAD_ENDARC offset {endarc_next_pos} != vol_size {vol_size}",
                            vol_paths[bad_d].display()
                        ));
                        break;
                    }
                }
            }
            tmp_files[j].sync_data()?;
        }

        drop(tmp_files);
        drop(open_intact);
        drop(open_revs);

        if !all_verified {
            // TempFilesGuard removes all unverified temp files on drop.
            continue;
        }

        for (j, &(bad_d, existed_before)) in damaged_or_missing.iter().enumerate() {
            let target = &vol_paths[bad_d];
            fs::rename(&tmp_paths[j], target)?;
            let fname = target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<volume>");
            let fmt_label = match format {
                RevFormat::Rar4Gf256 => "RAR4 GF(2^8)",
                RevFormat::Rar5Gf65536 => "RAR5 GF(2^16)",
            };
            if existed_before {
                report.repaired_volumes.push(target.clone());
                report
                    .actions
                    .push(format!("Repaired damaged volume {fname} via {fmt_label} .rev"));
            } else {
                report.reconstructed_volumes.push(target.clone());
                report.actions.push(format!(
                    "Reconstructed missing volume {fname} via {fmt_label} .rev"
                ));
            }
        }
        guard.disarm();
    }

    Ok(report)
}

// ============================================================================
// High-Level Entrypoint
// ============================================================================

/// Attempts full RAR recovery on an archive set:
/// 1. Reconstructs missing or damaged volumes using `.rev` recovery volumes in `work_dir`.
/// 2. Scans all RAR volumes for embedded RAR4 `Protect+` or RAR5 `RR` recovery records and
///    repairs any damaged sectors via verified atomic commit.
pub fn attempt_rar_recovery(
    work_dir: &Path,
    archive_files: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<RarRecoveryReport> {
    check_cancel(cancel)?;

    let mut report = RarRecoveryReport::default();

    // Stage 1: Multi-volume `.rev` reconstruction if any `.rev` files exist in `work_dir`.
    let has_rev = work_dir.is_dir()
        && fs::read_dir(work_dir)?
            .filter_map(|e| e.ok())
            .any(|e| e.path().is_file() && is_rar_rev_file(&e.path()));

    if has_rev {
        report = repair_rar_rev_volumes(work_dir, archive_files, cancel)?;
    }

    // Stage 2: Scan all RAR volumes for embedded RAR4 Protect+ or RAR5 RR records.
    let mut scan_targets: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for p in archive_files {
        if !is_rar_rev_file(p) && p.is_file() && seen.insert(p.clone()) {
            scan_targets.push(p.clone());
        }
    }
    for p in &report.reconstructed_volumes {
        if !is_rar_rev_file(p) && p.is_file() && seen.insert(p.clone()) {
            scan_targets.push(p.clone());
        }
    }
    if scan_targets.is_empty() && work_dir.is_dir() {
        for entry in fs::read_dir(work_dir)? {
            check_cancel(cancel)?;
            let p = entry?.path();
            if p.is_file()
                && !is_rar_rev_file(&p)
                && classify_rar_volume(&p).is_some()
                && seen.insert(p.clone())
            {
                scan_targets.push(p);
            }
        }
        scan_targets.sort();
    }

    for vol in scan_targets {
        check_cancel(cancel)?;
        let mut sig = [0u8; 8];
        let sig_len = {
            let mut f = File::open(&vol)?;
            f.read(&mut sig)?
        };

        let (repaired, kind) = if sig_len >= 8 && &sig == RAR5_SIGNATURE {
            (repair_rar5_recovery_record(&vol, cancel)?, "RAR5 RR")
        } else if sig_len >= 7 && &sig[..7] == RAR4_SIGNATURE {
            (repair_rar4_recovery_record(&vol, cancel)?, "RAR4 Protect+")
        } else {
            // Sector 0 signature itself may be damaged: probe RAR5 RR first, then RAR4 Protect+.
            let r5 = repair_rar5_recovery_record(&vol, cancel)?;
            if r5 > 0 {
                (r5, "RAR5 RR")
            } else {
                (repair_rar4_recovery_record(&vol, cancel)?, "RAR4 Protect+")
            }
        };

        if repaired > 0 {
            report.repaired_sectors += repaired;
            if !report.repaired_volumes.contains(&vol) {
                report.repaired_volumes.push(vol.clone());
            }
            let fname = vol
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("<volume>");
            report.actions.push(format!(
                "Repaired {repaired} sector(s) in {fname} via {kind}"
            ));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rar::{create_rar4_volumes_real, create_rar5_volumes, parse_any_rar_volume};
    use tempfile::TempDir;

    #[test]
    fn rows_mul_acc_threaded_column_split_matches_naive() {
        let len = 262_142usize; // even, not a multiple of the column block
        let srcs_owned: Vec<Vec<u8>> = (0..5u32)
            .map(|k| (0..len as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> (k + 5)) as u8).collect())
            .collect();
        let srcs: Vec<&[u8]> = srcs_owned.iter().map(|v| v.as_slice()).collect();
        let init: Vec<Vec<u8>> = (0..4u32)
            .map(|r| (0..len as u32 + 10).map(|i| (i ^ r.wrapping_mul(77)) as u8).collect())
            .collect();
        let c8 = |i: usize, k: usize| (3 + 17 * i + 29 * k) as u8;
        let c16 = |i: usize, k: usize| (0x1001 + 4099 * i + 257 * k) as u16;

        let mut want8 = init.clone();
        let mut want16 = init.clone();
        for i in 0..4 {
            for (k, src) in srcs.iter().enumerate() {
                for b in 0..len {
                    want8[i][b] ^= gf256().mul(c8(i, k), src[b]);
                }
                for w in (0..len).step_by(2) {
                    let p = gf65536().mul(c16(i, k), u16::from_le_bytes([src[w], src[w + 1]]));
                    let d = u16::from_le_bytes([want16[i][w], want16[i][w + 1]]) ^ p;
                    want16[i][w..w + 2].copy_from_slice(&d.to_le_bytes());
                }
            }
        }
        let mut got8 = init.clone();
        rows_mul_acc(&mut got8, len, &srcs, &c8, gf256_mul_acc);
        assert_eq!(got8, want8);
        let mut got16 = init;
        rows_mul_acc(&mut got16, len, &srcs, &c16, gf65536_mul_acc);
        assert_eq!(got16, want16);
    }

    #[test]
    fn gf65536_mul_acc_matches_log_exp_product_at_every_simd_level() {
        let gf = gf65536();
        let src: Vec<u8> = (0..4102u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let base: Vec<u8> = (0..4102u32).map(|i| (i.wrapping_mul(40_503) >> 3) as u8).collect();
        for caps in crate::simd::all_supported() {
            for &coeff in &[0u16, 1, 2, 0x100B, 0x8000, 0xFFFF, 0x1234] {
                for &len in &[0usize, 2, 30, 32, 34, 510, 4102] {
                    let mut want = base[..len].to_vec();
                    for (w, s) in want.as_chunks_mut::<2>().0.iter_mut().zip(src.as_chunks::<2>().0) {
                        let d = u16::from_le_bytes(*w) ^ gf.mul(coeff, u16::from_le_bytes(*s));
                        *w = d.to_le_bytes();
                    }
                    let mut got = base[..len].to_vec();
                    crate::simd::with_caps(caps, || gf65536_mul_acc(&mut got, &src[..len], coeff));
                    assert_eq!(got, want, "{} coeff={coeff:#x} len={len}", caps.describe());
                }
            }
        }
    }

    fn make_synthetic_rar4(payload_len: usize, seed: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity(payload_len + 96);
        buf.extend_from_slice(RAR4_SIGNATURE);
        // Valid RAR4 MAIN_HEAD (0x73, 13 bytes)
        let mut main = [0u8; 13];
        main[2] = RAR4_HEAD_MAIN;
        main[5..7].copy_from_slice(&13u16.to_le_bytes());
        let mcrc = (crc32fast::hash(&main[2..]) & 0xFFFF) as u16;
        main[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main);

        // Deterministic stored file payload wrapped in a valid RAR4 HEAD_FILE (0x74)
        let mut payload = Vec::with_capacity(payload_len);
        for i in 0..payload_len {
            payload.push(seed.wrapping_add((i.wrapping_mul(37) ^ (i >> 5)) as u8));
        }
        let name = b"data.bin";
        let fhead_size = (32 + name.len()) as u16;
        let mut fhdr = Vec::with_capacity(fhead_size as usize);
        fhdr.extend_from_slice(&[0u8, 0u8]);
        fhdr.push(RAR4_HEAD_FILE);
        fhdr.extend_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
        fhdr.extend_from_slice(&fhead_size.to_le_bytes());
        fhdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        fhdr.push(3); // Unix
        fhdr.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29); // UnpVer
        fhdr.push(0x30); // Store
        fhdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(name);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
        buf.extend_from_slice(&fhdr);
        buf.extend_from_slice(&payload);

        // Valid RAR4 HEAD_ENDARC (0x7B, 18 bytes) with EARC_DATACRC | EARC_REVSPACE
        let arc_data_crc = crc32fast::hash(&buf);
        let eflags: u16 = RAR4_EARC_DATACRC | 0x0004;
        let mut ehdr = Vec::with_capacity(18);
        ehdr.extend_from_slice(&[0u8, 0u8]);
        ehdr.push(RAR4_HEAD_ENDARC);
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&18u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);
        buf
    }

    fn make_synthetic_rar5(payload_len: usize, seed: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity(payload_len + 64);
        buf.extend_from_slice(RAR5_SIGNATURE);
        let mut mbody = Vec::new();
        write_vint(RAR5_HEAD_MAIN, &mut mbody);
        write_vint(0, &mut mbody);
        write_vint(0, &mut mbody);
        buf.extend_from_slice(&wrap_rar5_block(&mbody));
        let mut payload = Vec::with_capacity(payload_len);
        for i in 0..payload_len {
            payload.push(seed.wrapping_add((i.wrapping_mul(53) ^ (i >> 3)) as u8));
        }
        let mut fbody = Vec::new();
        write_vint(2, &mut fbody); // HEAD_FILE
        write_vint(RAR5_HFL_DATA, &mut fbody);
        write_vint(payload.len() as u64, &mut fbody);
        write_vint(RAR5_FHFL_CRC32, &mut fbody);
        write_vint(payload.len() as u64, &mut fbody);
        write_vint(0o644, &mut fbody);
        fbody.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
        write_vint(0, &mut fbody);
        write_vint(1, &mut fbody);
        write_vint(8, &mut fbody);
        fbody.extend_from_slice(b"data.bin");
        buf.extend_from_slice(&wrap_rar5_block(&fbody));
        buf.extend_from_slice(&payload);
        let mut ebody = Vec::new();
        write_vint(RAR5_HEAD_ENDARC, &mut ebody);
        write_vint(0, &mut ebody);
        write_vint(0, &mut ebody);
        buf.extend_from_slice(&wrap_rar5_block(&ebody));
        buf
    }

    #[test]
    fn test_rar4_bch_syndrome_zero_and_all_erasure_patterns() {
        let gf = gf256();
        let data_count = 5usize;
        let rec_count = 3usize;
        let n = data_count + rec_count;
        let gx = build_rar4_bch_gx_gf256(rec_count);
        let rec_indices: Vec<usize> = (0..rec_count).collect();
        let rows = build_rar4_bch_rows_gf256(data_count, rec_count, &rec_indices).unwrap();

        let data: [u8; 5] = [0x12, 0xA7, 0x00, 0xFF, 0x5D];

        // Reference LFSR encoder
        let mut reg = vec![0u8; rec_count];
        for &b in &data {
            let fb = b ^ reg[rec_count - 1];
            for j in (1..rec_count).rev() {
                reg[j] = reg[j - 1] ^ gf.mul(gx[j], fb);
            }
            reg[0] = gf.mul(gx[0], fb);
        }
        let lfsr_rec: Vec<u8> = (0..rec_count).map(|i| reg[rec_count - 1 - i]).collect();

        // Matrix encoder must be bit-identical to LFSR
        let mut mat_rec = vec![0u8; rec_count];
        for r in 0..rec_count {
            let mut acc = 0u8;
            for d in 0..data_count {
                acc ^= gf.mul(rows[r][d], data[d]);
            }
            mat_rec[r] = acc;
        }
        assert_eq!(mat_rec, lfsr_rec);

        // Verify all BCH syndromes C(alpha^i) == 0 for i = 1..=rec_count
        let mut codeword = data.to_vec();
        codeword.extend_from_slice(&mat_rec);
        for i in 1..=rec_count {
            let alpha_i = gf.exp_at(i);
            let mut eval = 0u8;
            for &sym in &codeword {
                eval = gf.mul(eval, alpha_i) ^ sym;
            }
            assert_eq!(eval, 0, "BCH syndrome {i} must be zero (N={n})");
        }

        // Verify every 3-data-erasure pattern recovers exact data using the 3 rec symbols
        for a in 0..data_count {
            for b in (a + 1)..data_count {
                for c in (b + 1)..data_count {
                    let bad = [a, b, c];
                    let mut sub = vec![vec![0u8; 3]; 3];
                    for r in 0..3 {
                        for (j, &bd) in bad.iter().enumerate() {
                            sub[r][j] = rows[r][bd];
                        }
                    }
                    let inv = invert_matrix_gf256(sub, None).unwrap();
                    let mut rhs = mat_rec.clone();
                    for d in 0..data_count {
                        if !bad.contains(&d) {
                            for r in 0..3 {
                                rhs[r] ^= gf.mul(rows[r][d], data[d]);
                            }
                        }
                    }
                    for (j, &bd) in bad.iter().enumerate() {
                        let mut val = 0u8;
                        for r in 0..3 {
                            val ^= gf.mul(inv[j][r], rhs[r]);
                        }
                        assert_eq!(val, data[bd]);
                    }
                }
            }
        }
    }

    #[test]
    fn test_rar4_recovery_record_repairs_contiguous_burst_and_rejects_unrepairable() {
        let tmp = TempDir::new().unwrap();
        let archive_path = tmp.path().join("sample.rar");

        // Non-512-aligned size so final partial sector padding is also exercised.
        let orig_archive = make_synthetic_rar4(32_123, 0x41);
        fs::write(&archive_path, &orig_archive).unwrap();
        append_rar4_recovery_record(&archive_path, 8).unwrap();

        let intact_with_rr = fs::read(&archive_path).unwrap();
        // Verify MHD_PROTECT flag (0x0040) is set in HEAD_MAIN and HEAD_ENDARC validates cleanly.
        let main_flags = u16::from_le_bytes([intact_with_rr[10], intact_with_rr[11]]);
        assert_ne!(main_flags & RAR4_MHD_PROTECT, 0, "MHD_PROTECT must be set");
        {
            let mut f = File::open(&archive_path).unwrap();
            let st = inspect_rar4_archive(&mut f, intact_with_rr.len() as u64, true, None)
                .unwrap()
                .expect("RAR4 archive with RR must validate cleanly including HEAD_ENDARC CRC");
            assert!(st.endarc.is_some());
        }
        assert!(parse_any_rar_volume(&intact_with_rr).is_ok());
        assert_eq!(repair_rar4_recovery_record(&archive_path, None).unwrap(), 0);

        // Locate protected_end (right before 0x7A "RR" subblock).
        let protected_end = {
            let mut f = File::open(&archive_path).unwrap();
            find_rar4_protect_record(&mut f, intact_with_rr.len() as u64, None)
                .unwrap()
                .unwrap()
                .protected_end as usize
        };

        // Corrupt a contiguous 8-sector (4096-byte) burst spanning sectors 5..13.
        let mut burst_corrupt = intact_with_rr.clone();
        for b in &mut burst_corrupt[5 * 512..13 * 512] {
            *b ^= 0xA5;
        }
        fs::write(&archive_path, &burst_corrupt).unwrap();

        let repaired = repair_rar4_recovery_record(&archive_path, None).unwrap();
        assert_eq!(repaired, 8);
        assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

        // Corrupt sector 0 (including signature) + final partial protected sector (distinct stripes).
        let last_sector = (protected_end - 1) / 512;
        assert_ne!(last_sector % 8, 0);
        let mut edge_corrupt = intact_with_rr.clone();
        edge_corrupt[0] ^= 0xFF;
        edge_corrupt[protected_end - 1] ^= 0x7E;
        fs::write(&archive_path, &edge_corrupt).unwrap();

        let report =
            attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), None).unwrap();
        assert!(report.did_repair());
        assert_eq!(report.repaired_sectors, 2);
        assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

        // Corrupt 2 sectors in the SAME stripe (sector 2 and sector 10, both % 8 == 2) PLUS
        // 1 sector in a distinct stripe (sector 3): atomic RR repair must reject partial
        // unrepairable damage and leave the original file untouched!
        let mut unrepairable = intact_with_rr.clone();
        unrepairable[2 * 512 + 10] ^= 0x33;
        unrepairable[10 * 512 + 20] ^= 0x44;
        unrepairable[3 * 512 + 5] ^= 0x55;
        fs::write(&archive_path, &unrepairable).unwrap();

        let repaired_unrep = repair_rar4_recovery_record(&archive_path, None).unwrap();
        assert_eq!(repaired_unrep, 0);
        assert_eq!(fs::read(&archive_path).unwrap(), unrepairable);

        // Also verify HEAD_ENDARC corruption prevents atomic commit when archive remains corrupt.
        let mut endarc_bad = intact_with_rr.clone();
        endarc_bad[512 + 7] ^= 0xAA; // repairable data sector
        let elen = endarc_bad.len();
        endarc_bad[elen - 10] ^= 0xFF; // corrupt HEAD_ENDARC (outside protected range!)
        fs::write(&archive_path, &endarc_bad).unwrap();
        assert_eq!(repair_rar4_recovery_record(&archive_path, None).unwrap(), 0);
        assert_eq!(fs::read(&archive_path).unwrap(), endarc_bad);

        // Also test legacy 0x78 PROTECT_HEAD format.
        let legacy_path = tmp.path().join("legacy78.rar");
        let legacy_orig = make_synthetic_rar4(4096, 0x22);
        let total_blocks = (legacy_orig.len() as u64).div_ceil(512) as u32;
        let rec_sectors = 2u16;
        let mut crc_tbl = Vec::new();
        let mut recs = vec![[0u8; 512]; rec_sectors as usize];
        for s in 0..total_blocks as usize {
            let mut sec = [0u8; 512];
            let start = s * 512;
            let len = (legacy_orig.len() - start).min(512);
            sec[..len].copy_from_slice(&legacy_orig[start..start + len]);
            let c16 = (crc32fast::hash(&sec) & 0xFFFF) as u16;
            crc_tbl.extend_from_slice(&c16.to_le_bytes());
            for (d, &b) in recs[s % rec_sectors as usize].iter_mut().zip(&sec) {
                *d ^= b;
            }
        }
        let data_size = (crc_tbl.len() + recs.len() * 512) as u32;
        let mut hdr78 = [0u8; 26];
        hdr78[2] = RAR4_HEAD_PROTECT;
        hdr78[3..5].copy_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
        hdr78[5..7].copy_from_slice(&26u16.to_le_bytes());
        hdr78[7..11].copy_from_slice(&data_size.to_le_bytes());
        hdr78[12..14].copy_from_slice(&rec_sectors.to_le_bytes());
        hdr78[14..18].copy_from_slice(&total_blocks.to_le_bytes());
        hdr78[18..26].copy_from_slice(RAR4_PROTECT_MARK);
        let hcrc78 = (crc32fast::hash(&hdr78[2..]) & 0xFFFF) as u16;
        hdr78[0..2].copy_from_slice(&hcrc78.to_le_bytes());
        let mut legacy_full = legacy_orig.clone();
        legacy_full.extend_from_slice(&hdr78);
        legacy_full.extend_from_slice(&crc_tbl);
        for rb in &recs {
            legacy_full.extend_from_slice(rb);
        }
        let mut legacy_bad = legacy_full.clone();
        legacy_bad[512 + 33] ^= 0x99;
        legacy_bad[2 * 512 + 44] ^= 0x88;
        fs::write(&legacy_path, &legacy_bad).unwrap();
        assert_eq!(repair_rar4_recovery_record(&legacy_path, None).unwrap(), 2);
        assert_eq!(fs::read(&legacy_path).unwrap(), legacy_full);
    }

    #[test]
    fn test_rar5_recovery_record_gf256_repairs_multiple_damaged_sectors() {
        let tmp = TempDir::new().unwrap();
        let archive_path = tmp.path().join("archive_v5.rar");

        // ~65 KiB (non-4096-aligned) RAR5 archive -> 17 sectors in 1 RS group.
        let orig_archive = make_synthetic_rar5(66_013, 0x19);
        fs::write(&archive_path, &orig_archive).unwrap();
        append_rar5_recovery_record(&archive_path, 4).unwrap();

        let intact_with_rr = fs::read(&archive_path).unwrap();
        // Verify HEAD_MAIN has MHFL_PROTECT (0x0008) set and RAR5 parses cleanly.
        assert!(parse_any_rar_volume(&intact_with_rr).is_ok());
        {
            let mut pos = 12usize; // skip 8-byte sig + 4-byte block CRC
            let _hsz = read_vint(&intact_with_rr, &mut pos).unwrap();
            let htype = read_vint(&intact_with_rr, &mut pos).unwrap();
            let _hflags = read_vint(&intact_with_rr, &mut pos).unwrap();
            let arch_flags = read_vint(&intact_with_rr, &mut pos).unwrap();
            assert_eq!(htype, RAR5_HEAD_MAIN);
            assert_ne!(arch_flags & RAR5_MHFL_PROTECT, 0, "MHFL_PROTECT must be set");
        }
        assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);

        let protected_bytes = {
            let mut f = File::open(&archive_path).unwrap();
            find_rar5_rr_record(&mut f, intact_with_rr.len() as u64, None)
                .unwrap()
                .unwrap()
                .protected_bytes as usize
        };

        // Corrupt 4 sectors (including sector 0 with the RAR5 signature and the final partial
        // protected sector!) — full RS capacity of 4 recovery sectors.
        let last_sector = (protected_bytes - 1) / 4096;
        let mut damaged = intact_with_rr.clone();
        for &s in &[0usize, 3, 9, last_sector] {
            let start = s * 4096;
            let end = (start + 128).min(protected_bytes);
            for b in &mut damaged[start..end] {
                *b ^= 0xCC;
            }
        }
        fs::write(&archive_path, &damaged).unwrap();

        let report =
            attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), None).unwrap();
        assert!(report.did_repair());
        assert_eq!(report.repaired_sectors, 4);
        assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

        // Now corrupt 3 data sectors AND 1 recovery sector (leaving 3 intact recovery sectors):
        // systematic Vandermonde RS must still recover all 3 damaged data sectors!
        let mut mixed = intact_with_rr.clone();
        for &s in &[1usize, 5, 11] {
            mixed[s * 4096 + 77] ^= 0x5A;
        }
        let rec0_approx = intact_with_rr.len() - 4 * 4096 + 16;
        mixed[rec0_approx] ^= 0xFF;
        fs::write(&archive_path, &mixed).unwrap();

        let repaired_mixed = repair_rar5_recovery_record(&archive_path, None).unwrap();
        assert_eq!(repaired_mixed, 3);
        let after = fs::read(&archive_path).unwrap();
        assert_eq!(&after[..protected_bytes], &intact_with_rr[..protected_bytes]);

        // Unrepairable (5 damaged data sectors > 4 capacity): must leave file untouched.
        let mut too_many = intact_with_rr.clone();
        for &s in &[1usize, 2, 4, 6, 8] {
            too_many[s * 4096 + 33] ^= 0xEE;
        }
        fs::write(&archive_path, &too_many).unwrap();
        assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);
        assert_eq!(fs::read(&archive_path).unwrap(), too_many);

        // Also exercise multi-group RS partitioning (> 255 - rec_per_group sectors -> 2 groups).
        let big_path = tmp.path().join("multigroup_v5.rar");
        let big_orig = make_synthetic_rar5(260 * 4096 + 123, 0x77);
        fs::write(&big_path, &big_orig).unwrap();
        append_rar5_recovery_record(&big_path, 3).unwrap();
        let big_intact = fs::read(&big_path).unwrap();
        let mut big_bad = big_intact.clone();
        // Corrupt 2 sectors in group 0 and 2 sectors in group 1 (past sector 252).
        for &s in &[2usize, 100, 253, 259] {
            big_bad[s * 4096 + 19] ^= 0xAA;
        }
        fs::write(&big_path, &big_bad).unwrap();
        assert_eq!(repair_rar5_recovery_record(&big_path, None).unwrap(), 4);
        assert_eq!(fs::read(&big_path).unwrap(), big_intact);
    }

    #[test]
    fn test_rar4_rev_volumes_gf256_wire_format_and_reconstruction() {
        let tmp = TempDir::new().unwrap();
        // Real multi-volume RAR4 set created via create_rar4_volumes_real (with MHD_NEWNUMBERING
        // and HEAD_ENDARC EARC_DATACRC | EARC_REVSPACE), with shorter final volume!
        let payload: Vec<u8> = (0..1_323_457usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        let vol_names: Vec<String> = (1..=5)
            .map(|i| format!("release.part{i:02}.rar"))
            .collect();
        let vols = create_rar4_volumes_real(
            &[("movie.bin", payload.as_slice())],
            tmp.path(),
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let orig_bytes: Vec<Vec<u8>> = vols.iter().map(|p| fs::read(p).unwrap()).collect();
        let max_vol_size = orig_bytes.iter().map(Vec::len).max().unwrap();
        assert!(orig_bytes[4].len() < max_vol_size);

        // Verify MHD_NEWNUMBERING (0x0010) is set on multi-volume .partNN.rar
        for vb in &orig_bytes {
            let mflags = u16::from_le_bytes([vb[10], vb[11]]);
            assert_ne!(mflags & 0x0010, 0, "MHD_NEWNUMBERING must be set");
            // Verify last 7 bytes are EARC_REVSPACE zeros
            assert_eq!(&vb[vb.len() - 7..], &[0u8; 7]);
        }

        let revs = create_rar4_rev_volumes(&vols, 2).unwrap();
        assert_eq!(revs.len(), 2);
        assert!(revs.iter().all(|p| is_rar_rev_file(p)));

        // Verify exact official RAR4 RecVol3 wire layout on every `.rev` file
        let rev0_bytes = fs::read(&revs[0]).unwrap();
        let rev1_bytes = fs::read(&revs[1]).unwrap();
        for (idx, rb) in [&rev0_bytes, &rev1_bytes].into_iter().enumerate() {
            assert_eq!(rb.len(), max_vol_size, "RAR4 .rev length must equal max vol size");
            let flen = rb.len();
            assert_eq!(rb[flen - 7], 4, "data_count - 1");
            assert_eq!(rb[flen - 6], 1, "rec_count - 1");
            assert_eq!(rb[flen - 5], idx as u8, "rev_idx");
            let stored_crc = u32::from_le_bytes(rb[flen - 4..].try_into().unwrap());
            assert_eq!(stored_crc, crc32fast::hash(&rb[..flen - 4]));
        }

        // Verify GF(2^8) BCH syndromes == 0 at sample offsets across the RS-coded range `0..max_vol_size - 7`
        let gf = gf256();
        for &off in &[0usize, 7, 100, 12345, orig_bytes[4].len() - 18, max_vol_size - 8] {
            let mut cw = Vec::with_capacity(7);
            for vb in &orig_bytes {
                cw.push(vb.get(off).copied().unwrap_or(0));
            }
            cw.push(rev0_bytes[off]);
            cw.push(rev1_bytes[off]);
            for i in 1..=2usize {
                let alpha_i = gf.exp_at(i);
                let mut eval = 0u8;
                for &sym in &cw {
                    eval = gf.mul(eval, alpha_i) ^ sym;
                }
                assert_eq!(eval, 0, "BCH syndrome {i} failed at byte offset {off}");
            }
        }

        // Case 1: Delete volume 0 (missing first) AND corrupt volume 4 (3-byte shorter final volume).
        fs::remove_file(&vols[0]).unwrap();
        let mut bad4 = orig_bytes[4].clone();
        bad4[1000] ^= 0xEE;
        fs::write(&vols[4], &bad4).unwrap();

        let report = repair_rar_rev_volumes(tmp.path(), &vols[1..], None).unwrap();
        assert!(report.did_repair());
        assert_eq!(report.reconstructed_volumes, vec![vols[0].clone()]);
        assert_eq!(report.repaired_volumes, vec![vols[4].clone()]);
        assert_eq!(fs::read(&vols[0]).unwrap(), orig_bytes[0]);
        assert_eq!(fs::read(&vols[4]).unwrap(), orig_bytes[4]);

        // Case 2: Delete middle volume 2 AND corrupt volume 3 -> reconstruct both bit-exact!
        fs::remove_file(&vols[2]).unwrap();
        let mut bad3 = orig_bytes[3].clone();
        bad3[50_000] ^= 0x77;
        fs::write(&vols[3], &bad3).unwrap();
        let report2 = repair_rar_rev_volumes(tmp.path(), &vols, None).unwrap();
        assert!(report2.did_repair());
        assert_eq!(fs::read(&vols[2]).unwrap(), orig_bytes[2]);
        assert_eq!(fs::read(&vols[3]).unwrap(), orig_bytes[3]);

        // Case 3: Dramatically shorter final volume (123 KiB vs 400 KiB) missing -> reconstructed & truncated bit-exact!
        let short_dir = TempDir::new().unwrap();
        let short_sizes = [400_000usize, 400_000, 400_000, 123_457];
        let mut short_vols = Vec::new();
        let mut short_orig = Vec::new();
        for (i, &sz) in short_sizes.iter().enumerate() {
            let p = short_dir.path().join(format!("short.part{:02}.rar", i + 1));
            let data = make_synthetic_rar4(sz, (i as u8).wrapping_mul(29));
            fs::write(&p, &data).unwrap();
            short_vols.push(p);
            short_orig.push(data);
        }
        create_rar4_rev_volumes(&short_vols, 2).unwrap();
        fs::remove_file(&short_vols[0]).unwrap();
        fs::remove_file(&short_vols[3]).unwrap();
        let report3 = repair_rar_rev_volumes(short_dir.path(), &short_vols[1..3], None).unwrap();
        assert!(report3.did_repair());
        assert_eq!(fs::read(&short_vols[0]).unwrap(), short_orig[0]);
        assert_eq!(fs::read(&short_vols[3]).unwrap(), short_orig[3]);
    }

    #[test]
    fn test_rar5_rev_volumes_gf65536_wire_format_and_reconstruction() {
        let tmp = TempDir::new().unwrap();
        // Odd sizes > 256 KiB to exercise multi-stripe streaming AND odd-byte GF(2^16) padding!
        let payload: Vec<u8> = (0..1_277_777usize)
            .map(|i| ((i.wrapping_mul(43) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let vol_names: Vec<String> = (1..=5).map(|i| format!("movie.part{i:02}.rar")).collect();
        let vols = create_rar5_volumes(
            &[("movie.mkv", payload.as_slice())],
            tmp.path(),
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let orig_bytes: Vec<Vec<u8>> = vols.iter().map(|p| fs::read(p).unwrap()).collect();
        let max_vol_size = orig_bytes.iter().map(Vec::len).max().unwrap();
        let padded_vol_size = (max_vol_size + 1) & !1;

        let revs = create_rar5_rev_volumes(&vols, 3).unwrap();
        assert_eq!(revs.len(), 3);

        // Verify exact official RAR5 RecVol5 (`Rar!\x1aRev`) wire layout!
        for (r, rp) in revs.iter().enumerate() {
            let rb = fs::read(rp).unwrap();
            assert_eq!(&rb[0..8], RAR5_REV_SIGN);
            let block_crc = u32::from_le_bytes(rb[8..12].try_into().unwrap());
            let header_size = u32::from_le_bytes(rb[12..16].try_into().unwrap()) as usize;
            assert_eq!(header_size, 11 + 12 * 5);
            assert_eq!(block_crc, crc32fast::hash(&rb[12..16 + header_size]));

            let hbody = &rb[16..16 + header_size];
            assert_eq!(hbody[0], 1, "version == 1");
            assert_eq!(u16::from_le_bytes(hbody[1..3].try_into().unwrap()), 5);
            assert_eq!(u16::from_le_bytes(hbody[3..5].try_into().unwrap()), 3);
            assert_eq!(
                u16::from_le_bytes(hbody[5..7].try_into().unwrap()),
                (5 + r) as u16,
                "rec_num must be data_count + r"
            );
            let rev_crc = u32::from_le_bytes(hbody[7..11].try_into().unwrap());
            let payload_slice = &rb[16 + header_size..];
            assert_eq!(payload_slice.len(), padded_vol_size);
            assert_eq!(rev_crc, crc32fast::hash(payload_slice));
            for (i, ob) in orig_bytes.iter().enumerate().take(5) {
                let off = 11 + i * 12;
                let sz = u64::from_le_bytes(hbody[off..off + 8].try_into().unwrap()) as usize;
                let crc = u32::from_le_bytes(hbody[off + 8..off + 12].try_into().unwrap());
                assert_eq!(sz, ob.len());
                assert_eq!(crc, crc32fast::hash(ob));
            }
        }

        // Delete volumes 1 & 4 (missing) AND corrupt volume 2 (length-truncated/damaged).
        fs::remove_file(&vols[1]).unwrap();
        fs::remove_file(&vols[4]).unwrap();
        fs::write(&vols[2], &orig_bytes[2][..1024]).unwrap();

        let report = attempt_rar_recovery(tmp.path(), &vols, None).unwrap();
        assert!(report.did_repair());
        assert_eq!(report.reconstructed_volumes.len(), 2);
        assert_eq!(report.repaired_volumes, vec![vols[2].clone()]);
        for i in 0..vols.len() {
            assert_eq!(fs::read(&vols[i]).unwrap(), orig_bytes[i]);
        }
    }

    #[test]
    fn test_malformed_and_oob_rev_headers_rejected_safely() {
        let tmp = TempDir::new().unwrap();

        // Create a valid 2-volume RAR4 + 1 .rev set as baseline.
        let v1 = tmp.path().join("badset.part01.rar");
        let v2 = tmp.path().join("badset.part02.rar");
        let d1 = make_synthetic_rar4(4096, 1);
        let d2 = make_synthetic_rar4(4096, 2);
        fs::write(&v1, &d1).unwrap();
        fs::write(&v2, &d2).unwrap();
        let revs = create_rar4_rev_volumes(&[v1.clone(), v2.clone()], 1).unwrap();
        let valid_rar4_rev = fs::read(&revs[0]).unwrap();

        // Case 1: CVE-2023-40477 style OOB `rev_idx >= rec_count` in RAR4 .rev footer
        let mut oob_rev = valid_rar4_rev.clone();
        let flen = oob_rev.len();
        oob_rev[flen - 5] = 5; // rev_idx = 5 >= rec_count = 1
        let new_crc = crc32fast::hash(&oob_rev[..flen - 4]);
        oob_rev[flen - 4..].copy_from_slice(&new_crc.to_le_bytes());
        let p_oob = tmp.path().join("oob.part01.rev");
        fs::write(&p_oob, &oob_rev).unwrap();
        assert!(parse_rar4_rev_volume(&p_oob, None).is_err());

        // Case 2: data_count + rec_count > 255 overflow in RAR4 .rev footer
        let mut over_rev = valid_rar4_rev.clone();
        over_rev[flen - 7] = 199; // data_count = 200
        over_rev[flen - 6] = 99; // rec_count = 100 -> 300 > 255
        over_rev[flen - 5] = 0;
        let over_crc = crc32fast::hash(&over_rev[..flen - 4]);
        over_rev[flen - 4..].copy_from_slice(&over_crc.to_le_bytes());
        let p_over = tmp.path().join("overflow.part01.rev");
        fs::write(&p_over, &over_rev).unwrap();
        assert!(parse_rar4_rev_volume(&p_over, None).is_err());

        // Case 3: Legacy RAR 3.0 filename with OOB rev_1based > rec_count or sum > 255
        let p_leg_oob = tmp.path().join("legacy_200_100_1.rev");
        fs::write(&p_leg_oob, vec![0u8; 64]).unwrap();
        assert!(parse_rar4_rev_volume(&p_leg_oob, None).is_err());

        // Case 4: RAR5 .rev with flipped payload byte -> CRC32 must reject it
        let r5_v1 = tmp.path().join("r5bad.part01.rar");
        let r5_v2 = tmp.path().join("r5bad.part02.rar");
        fs::write(&r5_v1, make_synthetic_rar5(4096, 11)).unwrap();
        fs::write(&r5_v2, make_synthetic_rar5(4096, 12)).unwrap();
        let r5_revs = create_rar5_rev_volumes(&[r5_v1, r5_v2], 1).unwrap();
        let mut r5_bytes = fs::read(&r5_revs[0]).unwrap();
        let mid = r5_bytes.len() / 2;
        r5_bytes[mid] ^= 0xFF;
        fs::write(&r5_revs[0], &r5_bytes).unwrap();
        assert!(parse_rar5_rev_volume(&r5_revs[0], None).is_err());

        // Case 5: CVE-2026-14191 crafted RAR5 `Rar!\x1aRev` with OOB rec_num < data_count and overflow
        let mut hbody = Vec::new();
        hbody.push(1u8); // version
        hbody.extend_from_slice(&40000u16.to_le_bytes()); // data_count
        hbody.extend_from_slice(&40000u16.to_le_bytes()); // rec_count -> 80000 > 65535
        hbody.extend_from_slice(&0u16.to_le_bytes()); // OOB rec_num < data_count
        hbody.extend_from_slice(&0u32.to_le_bytes()); // rev_crc
        let hsz = hbody.len() as u32;
        let mut hhash = crc32fast::Hasher::new();
        hhash.update(&hsz.to_le_bytes());
        hhash.update(&hbody);
        let bcrc = hhash.finalize();
        let mut crafted_r5 = Vec::new();
        crafted_r5.extend_from_slice(RAR5_REV_SIGN);
        crafted_r5.extend_from_slice(&bcrc.to_le_bytes());
        crafted_r5.extend_from_slice(&hsz.to_le_bytes());
        crafted_r5.extend_from_slice(&hbody);
        let p_crafted_r5 = tmp.path().join("crafted5.part01.rev");
        fs::write(&p_crafted_r5, &crafted_r5).unwrap();
        assert!(parse_rar5_rev_volume(&p_crafted_r5, None).is_err());

        // Case 6: Crafted RAR4 Protect+ header with overflowing total_blocks / rec_sectors
        let p_bad_rr = tmp.path().join("bad_rr.rar");
        let mut bad_rr = make_synthetic_rar4(2048, 7);
        let mut hdr = [0u8; 26];
        hdr[2] = RAR4_HEAD_PROTECT;
        hdr[3..5].copy_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
        hdr[5..7].copy_from_slice(&26u16.to_le_bytes());
        hdr[7..11].copy_from_slice(&u32::MAX.to_le_bytes());
        hdr[12..14].copy_from_slice(&u16::MAX.to_le_bytes());
        hdr[14..18].copy_from_slice(&u32::MAX.to_le_bytes());
        hdr[18..26].copy_from_slice(RAR4_PROTECT_MARK);
        let hcrc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
        hdr[0..2].copy_from_slice(&hcrc.to_le_bytes());
        bad_rr.extend_from_slice(&hdr);
        fs::write(&p_bad_rr, &bad_rr).unwrap();
        assert_eq!(repair_rar4_recovery_record(&p_bad_rr, None).unwrap(), 0);

        // High-level repair must skip all malformed `.rev` files safely without panic or damage.
        let bad_dir = TempDir::new().unwrap();
        fs::write(bad_dir.path().join("x.part01.rar"), &d1).unwrap();
        fs::write(bad_dir.path().join("x.part01.rev"), &oob_rev).unwrap();
        fs::write(bad_dir.path().join("x.part02.rev"), &crafted_r5).unwrap();
        let rep = repair_rar_rev_volumes(bad_dir.path(), &[], None).unwrap();
        assert!(!rep.did_repair());
        assert_eq!(fs::read(bad_dir.path().join("x.part01.rar")).unwrap(), d1);
    }

    #[test]
    fn test_rar_recovery_respects_cancellation_and_gf65536_inversion_cancel() {
        let tmp = TempDir::new().unwrap();
        let archive_path = tmp.path().join("cancel_test.rar");
        let orig = make_synthetic_rar4(16_384, 0x55);
        fs::write(&archive_path, &orig).unwrap();
        append_rar4_recovery_record(&archive_path, 4).unwrap();

        let cancel = AtomicBool::new(true);

        let err1 = repair_rar4_recovery_record(&archive_path, Some(&cancel)).unwrap_err();
        assert!(matches!(err1, NzbError::Cancelled));

        let err2 = repair_rar5_recovery_record(&archive_path, Some(&cancel)).unwrap_err();
        assert!(matches!(err2, NzbError::Cancelled));

        let err3 = repair_rar_rev_volumes(tmp.path(), &[], Some(&cancel)).unwrap_err();
        assert!(matches!(err3, NzbError::Cancelled));

        let err4 =
            attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), Some(&cancel))
                .unwrap_err();
        assert!(matches!(err4, NzbError::Cancelled));

        // Direct cancellation test during GF(2^16) Cauchy matrix inversion
        let rev_indices: Vec<usize> = (0..64).collect();
        let rows = build_cauchy_rows_gf65536(64, 64, &rev_indices, None).unwrap();
        let inv_err = invert_matrix_gf65536(rows, Some(&cancel)).unwrap_err();
        assert!(matches!(inv_err, NzbError::Cancelled));

        // Verify bounded stripe size stays within memory budget for large rev counts
        assert_eq!(bounded_rev_stripe_size(1), 256 * 1024);
        let large_stripe = bounded_rev_stripe_size(2000);
        assert!((4096..=8192).contains(&large_stripe));
        assert!(large_stripe.is_multiple_of(2));
        assert!(large_stripe * 2000 <= 16 * 1024 * 1024);
    }

    #[test]
    fn test_rar4_legacy_30_rev_filename_reconstructs_missing_volume() {
        let tmp = TempDir::new().unwrap();
        let payload: Vec<u8> = (0..18_000usize).map(|i| (i.wrapping_mul(23)) as u8).collect();
        let vol_names = vec![
            "oldset.rar".to_string(),
            "oldset.r00".to_string(),
            "oldset.r01".to_string(),
        ];
        let vols = create_rar4_volumes_real(
            &[("clip.dat", payload.as_slice())],
            tmp.path(),
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let orig_bytes: Vec<Vec<u8>> = vols.iter().map(|p| fs::read(p).unwrap()).collect();
        let max_vol_size = orig_bytes.iter().map(Vec::len).max().unwrap();

        // Build legacy RAR 3.0 `oldset_3_1_1.rev` (full-length BCH RS, no 7-byte footer).
        let rows = build_rar4_bch_rows_gf256(3, 1, &[0]).unwrap();
        let mut rev_data = vec![0u8; max_vol_size];
        for (d, vb) in orig_bytes.iter().enumerate() {
            let mut padded = vb.clone();
            padded.resize(max_vol_size, 0);
            gf256_mul_acc(&mut rev_data, &padded, rows[0][d]);
        }
        fs::write(tmp.path().join("oldset_3_1_1.rev"), &rev_data).unwrap();

        // Remove the shorter final volume `oldset.r01` and reconstruct bit-exact!
        fs::remove_file(&vols[2]).unwrap();
        let rep = repair_rar_rev_volumes(tmp.path(), &vols[..2], None).unwrap();
        assert!(rep.did_repair());
        assert_eq!(rep.reconstructed_volumes, vec![vols[2].clone()]);
        assert_eq!(fs::read(&vols[2]).unwrap(), orig_bytes[2]);
    }
}
