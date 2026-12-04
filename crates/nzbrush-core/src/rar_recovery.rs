//! Pure-Rust RAR recovery record and `.rev` recovery volume engine.
//!
//! Supports:
//! - RAR4 embedded recovery records (`Protect+` in `0x7A` `"RR"` subblocks and `0x78` `PROTECT_HEAD`,
//!   512-byte sectors with interleaved XOR redundancy).
//! - RAR5 embedded recovery records (`HEAD_SERVICE` `"RR"`, 4096-byte sectors protected by
//!   systematic Vandermonde Reed-Solomon over GF(2^8), polynomial `0x11D`).
//! - Multi-volume `.rev` recovery volumes for both RAR4 (`RecVol3`, GF(2^8) `0x11D`) and
//!   RAR5 (`RecVol5`, GF(2^16) `0x1100B`), with bounded 256 KiB streaming reconstruction and
//!   atomic temp-file verification before commit.

use crate::error::{NzbError, Result};
use crate::rar::{RAR4_SIGNATURE, RAR5_SIGNATURE};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

const RAR4_HEAD_PROTECT: u8 = 0x78;
const RAR4_HEAD_SUBBLOCK: u8 = 0x7A;
const RAR4_LHD_LARGE: u16 = 0x0100;
const RAR4_LHD_LONG_BLOCK: u16 = 0x8000;
const RAR4_PROTECT_MARK: &[u8; 8] = b"Protect+";
const RAR4_SECTOR_SIZE: usize = 512;

const RAR5_HEAD_MAIN: u64 = 1;
const RAR5_HEAD_SERVICE: u64 = 3;
const RAR5_HEAD_ENDARC: u64 = 5;
const RAR5_HFL_EXTRA: u64 = 0x0001;
const RAR5_HFL_DATA: u64 = 0x0002;
const RAR5_FHFL_UTIME: u64 = 0x0002;
const RAR5_FHFL_CRC32: u64 = 0x0004;

const RAR5_RR_MAGIC: &[u8; 4] = b"RR5\0";
const RAR5_RR_VERSION: u8 = 1;
const RAR5_RR_DEFAULT_SECTOR_SIZE: u32 = 4096;
const RAR5_RR_MIN_SECTOR_SIZE: u32 = 512;
const RAR5_RR_MAX_SECTOR_SIZE: u32 = 1024 * 1024;
const RAR5_RR_HEADER_LEN: usize = 28;

const RAR4_REV_MAGIC: &[u8; 8] = b"Rar!REV3";
const RAR4_REV_FOOTER_MAGIC: &[u8; 4] = b"REV3";
const RAR4_REV_FOOTER_LEN: usize = 7;
const RAR4_REV_VERSION: u8 = 1;

const RAR5_REV_EXTRA_TYPE: u64 = 0x01;
const RAR5_REV_EXTRA_MAGIC: &[u8; 4] = b"REV5";
const RAR5_REV_VERSION: u8 = 1;

const REV_STRIPE_SIZE: usize = 256 * 1024;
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

    fn mul_table(&self, coeff: u8) -> [u8; 256] {
        let mut tbl = [0u8; 256];
        if coeff == 0 {
            return tbl;
        }
        let lc = self.log[coeff as usize] as usize;
        for (i, slot) in tbl.iter_mut().enumerate().skip(1) {
            *slot = self.exp[lc + (self.log[i] as usize)];
        }
        tbl
    }
}

#[inline]
fn gf256_mul_acc(dst: &mut [u8], src: &[u8], coeff: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
        return;
    }
    let tbl = gf256().mul_table(coeff);
    for (d, &s) in dst.iter_mut().zip(src) {
        *d ^= tbl[s as usize];
    }
}

/// Builds the systematic Vandermonde encoding rows `E[row]` (`0..data_count`) for the
/// requested recovery indices `rec_indices` over GF(2^8).
///
/// Uses evaluation points `x_i = alpha^i` (`0..data_count + rec_count <= 255`), so
/// `E[r][d] = L_d(x_{data_count + r})` equals `(V_rec * V_data^{-1})[r][d]`, ensuring
/// every square submatrix is invertible for any subset of damaged inputs and available
/// recovery records.
fn build_rs_rows_gf256(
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

/// Inverts a square matrix over GF(2^8) using Gauss-Jordan elimination.
fn invert_matrix_gf256(mut mat: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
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
        let pivot_row = (col..n).find(|&r| mat[r][col] != 0).ok_or_else(|| {
            NzbError::Archive("Singular GF(2^8) recovery matrix".into())
        })?;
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
// GF(2^16) (polynomial 0x1100B) Reed-Solomon Codec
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
    fn exp_at(&self, idx: usize) -> u16 {
        self.exp[idx % 65535]
    }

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
    fn div(&self, a: u16, b: u16) -> Result<u16> {
        if b == 0 {
            return Err(NzbError::Archive("GF(2^16) division by zero".into()));
        }
        if a == 0 {
            return Ok(0);
        }
        let diff = (self.log[a as usize] as i32) - (self.log[b as usize] as i32);
        let idx = if diff < 0 { diff + 65535 } else { diff };
        Ok(self.exp[idx as usize])
    }

    #[inline]
    fn inv(&self, a: u16) -> Result<u16> {
        if a == 0 {
            return Err(NzbError::Archive("GF(2^16) inverse of zero".into()));
        }
        let idx = (65535 - (self.log[a as usize] as usize)) % 65535;
        Ok(self.exp[idx])
    }

    fn nibble_tables(&self, coeff: u16) -> [[u16; 16]; 4] {
        let mut tbl = [[0u16; 16]; 4];
        if coeff == 0 {
            return tbl;
        }
        for (nib, slot) in tbl.iter_mut().enumerate() {
            let shift = nib * 4;
            let p1 = self.mul(coeff, 1u16 << shift);
            let p2 = self.mul(coeff, 2u16 << shift);
            let p4 = self.mul(coeff, 4u16 << shift);
            let p8 = self.mul(coeff, 8u16 << shift);
            for (x, entry) in slot.iter_mut().enumerate().skip(1) {
                let mut acc = 0u16;
                if (x & 1) != 0 {
                    acc ^= p1;
                }
                if (x & 2) != 0 {
                    acc ^= p2;
                }
                if (x & 4) != 0 {
                    acc ^= p4;
                }
                if (x & 8) != 0 {
                    acc ^= p8;
                }
                *entry = acc;
            }
        }
        tbl
    }
}

#[inline]
fn gf65536_mul_acc(dst: &mut [u8], src: &[u8], coeff: u16) {
    debug_assert_eq!(dst.len(), src.len());
    debug_assert!(dst.len().is_multiple_of(2));
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d ^= s;
        }
        return;
    }
    let tbl = gf65536().nibble_tables(coeff);
    for (dc, sc) in dst
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(src.as_chunks::<2>().0)
    {
        let lo = sc[0] as usize;
        let hi = sc[1] as usize;
        let prod = tbl[0][lo & 0x0F]
            ^ tbl[1][lo >> 4]
            ^ tbl[2][hi & 0x0F]
            ^ tbl[3][hi >> 4];
        let bytes = prod.to_le_bytes();
        dc[0] ^= bytes[0];
        dc[1] ^= bytes[1];
    }
}

fn build_rs_rows_gf65536(
    data_count: usize,
    rec_indices: &[usize],
) -> Result<Vec<Vec<u16>>> {
    if data_count == 0 || rec_indices.is_empty() {
        return Err(NzbError::Archive("Empty GF(2^16) RS dimensions".into()));
    }
    let max_rec = rec_indices.iter().copied().max().unwrap_or(0);
    let total = data_count
        .checked_add(max_rec)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| NzbError::Archive("GF(2^16) RS dimension overflow".into()))?;
    if total > 65535 {
        return Err(NzbError::Archive(format!(
            "GF(2^16) RS total slices {total} exceeds 65535"
        )));
    }

    let gf = gf65536();
    let xs: Vec<u16> = (0..data_count).map(|i| gf.exp_at(i)).collect();
    let mut denom = vec![1u16; data_count];
    for d in 0..data_count {
        let xd = xs[d];
        let mut prod = 1u16;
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
        let mut numer_all = 1u16;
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

fn invert_matrix_gf65536(mut mat: Vec<Vec<u16>>) -> Result<Vec<Vec<u16>>> {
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
        let pivot_row = (col..n).find(|&r| mat[r][col] != 0).ok_or_else(|| {
            NzbError::Archive("Singular GF(2^16) recovery matrix".into())
        })?;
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
// RAR5 Varint & Header Helpers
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

// ============================================================================
// RAR4 Embedded Recovery Record (Protect+ / 0x7A "RR" & 0x78 PROTECT_HEAD)
// ============================================================================

#[derive(Debug, Clone)]
struct Rar4ProtectRecord {
    rr_header_offset: u64,
    payload_offset: u64,
    protected_end: u64,
    rec_sectors: u16,
    total_blocks: u32,
}

fn try_parse_rar4_protect_at_mark(
    file: &mut File,
    file_len: u64,
    mark_pos: u64,
) -> Result<Option<Rar4ProtectRecord>> {
    if mark_pos < 18 || mark_pos.checked_add(8).is_none_or(|e| e > file_len) {
        return Ok(None);
    }

    // Read the 11 bytes immediately preceding "Protect+":
    // data_size (u32), version (u8), rec_sectors (u16), total_blocks (u32).
    let mut pfields = [0u8; 11];
    read_exact_at(file, mark_pos - 11, &mut pfields)?;
    let data_size = u32::from_le_bytes(pfields[0..4].try_into().unwrap());
    let _version = pfields[4];
    let rec_sectors = u16::from_le_bytes(pfields[5..7].try_into().unwrap());
    let total_blocks = u32::from_le_bytes(pfields[7..11].try_into().unwrap());

    if rec_sectors == 0 || total_blocks == 0 {
        return Ok(None);
    }

    // Candidate 1: RAR4 HEAD_SUBBLOCK (0x7A, name "RR"), normal (offset 45) or LARGE (offset 53).
    // Candidate 2: RAR4 PROTECT_HEAD (0x78), offset 18.
    let candidates: [(u64, u8); 3] = [
        (45, RAR4_HEAD_SUBBLOCK),
        (53, RAR4_HEAD_SUBBLOCK),
        (18, RAR4_HEAD_PROTECT),
    ];

    for (back, expected_type) in candidates {
        if mark_pos < back {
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

        if head_type != expected_type || (head_flags & RAR4_LHD_LONG_BLOCK) == 0 {
            continue;
        }
        let min_head_size = (back + 8) as u16;
        if head_size < min_head_size {
            continue;
        }
        if expected_type == RAR4_HEAD_SUBBLOCK {
            let is_large = (head_flags & RAR4_LHD_LARGE) != 0;
            if (back == 53) != is_large {
                continue;
            }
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

        if expected_type == RAR4_HEAD_SUBBLOCK {
            let pack_size = u32::from_le_bytes(hdr[7..11].try_into().unwrap());
            let name_size = u16::from_le_bytes(hdr[26..28].try_into().unwrap());
            if pack_size != data_size || name_size != 2 {
                continue;
            }
            let name_off = if (head_flags & RAR4_LHD_LARGE) != 0 {
                40usize
            } else {
                32usize
            };
            if hdr.get(name_off..name_off + 2) != Some(b"RR") {
                continue;
            }
        }

        // Strict checked bounds on protected range and payload size.
        let Some(last_sector_start) = (total_blocks as u64 - 1).checked_mul(RAR4_SECTOR_SIZE as u64)
        else {
            continue;
        };
        if last_sector_start >= hdr_off {
            continue;
        }
        let Some(full_protected_len) = (total_blocks as u64).checked_mul(RAR4_SECTOR_SIZE as u64)
        else {
            continue;
        };
        let protected_end = full_protected_len.min(hdr_off);
        if protected_end > hdr_off || protected_end == 0 {
            continue;
        }

        let Some(crc_table_len) = (total_blocks as u64).checked_mul(2) else {
            continue;
        };
        let Some(rec_data_len) = (rec_sectors as u64).checked_mul(RAR4_SECTOR_SIZE as u64) else {
            continue;
        };
        let Some(min_payload_len) = crc_table_len.checked_add(rec_data_len) else {
            continue;
        };
        if (data_size as u64) < min_payload_len {
            continue;
        }
        if payload_offset
            .checked_add(data_size as u64)
            .is_none_or(|end| end > file_len)
        {
            continue;
        }

        return Ok(Some(Rar4ProtectRecord {
            rr_header_offset: hdr_off,
            payload_offset,
            protected_end,
            rec_sectors,
            total_blocks,
        }));
    }

    Ok(None)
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

/// Appends a valid RAR4 `0x7A` `"RR"` `Protect+` recovery record subblock before EOF.
pub fn append_rar4_recovery_record(path: &Path, rec_sectors: u16) -> Result<()> {
    if rec_sectors == 0 {
        return Err(NzbError::Archive(
            "RAR4 recovery record requires rec_sectors >= 1".into(),
        ));
    }

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let orig_len = file.metadata()?.len();
    if orig_len == 0 {
        return Err(NzbError::Archive(
            "Cannot append RAR4 recovery record to empty file".into(),
        ));
    }

    let total_blocks_u64 = orig_len.div_ceil(RAR4_SECTOR_SIZE as u64);
    let total_blocks = u32::try_from(total_blocks_u64)
        .map_err(|_| NzbError::Archive("Archive exceeds RAR4 recovery block limit".into()))?;
    let crc_table_len = (total_blocks as u64)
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

    let mut crc_table = Vec::with_capacity(crc_table_len as usize);
    let mut rec_bufs = vec![[0u8; RAR4_SECTOR_SIZE]; rec_sectors as usize];
    let mut sector = [0u8; RAR4_SECTOR_SIZE];

    for s in 0..total_blocks {
        read_sector_padded(&mut file, s as u64, RAR4_SECTOR_SIZE, orig_len, &mut sector)?;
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

    // Build 53-byte RAR4 0x7A "RR" header with ProtectHeader fields immediately before "Protect+".
    let head_size: u16 = 32 + 2 + 19;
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
    hdr[34..38].copy_from_slice(&data_size.to_le_bytes());
    hdr[38] = 0; // version
    hdr[39..41].copy_from_slice(&rec_sectors.to_le_bytes());
    hdr[41..45].copy_from_slice(&total_blocks.to_le_bytes());
    hdr[45..53].copy_from_slice(RAR4_PROTECT_MARK);

    let head_crc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
    hdr[0..2].copy_from_slice(&head_crc.to_le_bytes());

    file.seek(SeekFrom::End(0))?;
    file.write_all(&hdr)?;
    file.write_all(&crc_table)?;
    for rb in &rec_bufs {
        file.write_all(rb)?;
    }
    file.flush()?;
    file.sync_data()?;
    Ok(())
}

/// Verifies and repairs damaged 512-byte sectors in a RAR4 archive using its embedded
/// `Protect+` recovery record (`0x7A` `"RR"` or `0x78` `PROTECT_HEAD`).
///
/// Returns the number of repaired 512-byte sectors (`0` if intact or no recovery record exists).
pub fn repair_rar4_recovery_record(path: &Path, cancel: Option<&AtomicBool>) -> Result<usize> {
    check_cancel(cancel)?;
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = file.metadata()?.len();

    let Some(rr) = find_rar4_protect_record(&mut file, file_len, cancel)? else {
        return Ok(0);
    };

    debug_assert!(rr.protected_end <= rr.rr_header_offset);
    let rec_sectors = rr.rec_sectors as usize;
    let total_blocks = rr.total_blocks as u64;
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
        read_exact_at(&mut file, crc_table_off + s * 2, &mut crc_batch[..crc_bytes])?;

        let start_off = s * RAR4_SECTOR_SIZE as u64;
        let end_off = ((s + count as u64) * RAR4_SECTOR_SIZE as u64).min(rr.protected_end);
        let read_len = (end_off - start_off) as usize;
        let padded_len = count * RAR4_SECTOR_SIZE;
        read_exact_at(&mut file, start_off, &mut data_batch[..read_len])?;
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

    // Pass 2: Repair every stripe that has exactly 1 damaged sector.
    let mut repaired_sectors = 0usize;
    let mut accum = [0u8; RAR4_SECTOR_SIZE];
    let mut scratch = [0u8; RAR4_SECTOR_SIZE];

    for (stripe, bad_list) in damaged_by_stripe {
        check_cancel(cancel)?;
        if bad_list.len() != 1 {
            // Multiple damaged sectors in the same XOR stripe cannot be recovered safely.
            continue;
        }
        let (bad_s, expected_crc16) = bad_list[0];
        let rec_off = rec_data_off
            .checked_add((stripe as u64) * (RAR4_SECTOR_SIZE as u64))
            .ok_or_else(|| NzbError::Archive("RAR4 recovery sector offset overflow".into()))?;
        read_exact_at(&mut file, rec_off, &mut accum)?;

        let mut idx = stripe as u64;
        let mut iter_count = 0usize;
        while idx < total_blocks {
            if (iter_count & 0x3F) == 0 {
                check_cancel(cancel)?;
            }
            iter_count += 1;
            if idx != bad_s {
                read_sector_padded(
                    &mut file,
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
            // Recovery sector itself may be damaged; refuse to write unverified data.
            continue;
        }

        let write_off = bad_s * RAR4_SECTOR_SIZE as u64;
        let actual_len = (rr.protected_end - write_off).min(RAR4_SECTOR_SIZE as u64) as usize;
        if actual_len < RAR4_SECTOR_SIZE && accum[actual_len..].iter().any(|&b| b != 0) {
            continue;
        }

        file.seek(SeekFrom::Start(write_off))?;
        file.write_all(&accum[..actual_len])?;
        repaired_sectors += 1;
    }

    if repaired_sectors > 0 {
        file.flush()?;
        file.sync_data()?;
    }

    Ok(repaired_sectors)
}

// ============================================================================
// RAR5 Embedded Recovery Record (HEAD_SERVICE "RR", GF(2^8) RS, 4096B sectors)
// ============================================================================

#[derive(Debug, Clone)]
struct Rar5ServiceHeader {
    header_offset: u64,
    payload_offset: u64,
    data_size: u64,
    data_crc32: Option<u32>,
    name: Vec<u8>,
    extra: Vec<u8>,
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
                header_offset: hdr_off,
                payload_offset,
                data_size,
                data_crc32: None,
                name: Vec::new(),
                extra: Vec::new(),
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
    let data_crc32 = if (file_flags & RAR5_FHFL_CRC32) != 0 {
        if bpos + 4 > body.len() {
            return Ok(None);
        }
        let crc = u32::from_le_bytes(body[bpos..bpos + 4].try_into().unwrap());
        bpos += 4;
        Some(crc)
    } else {
        None
    };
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
    if bpos.checked_add(name_len_usize).is_none_or(|e| e > body.len()) {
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
    let extra = body[bpos..bpos + extra_usize].to_vec();

    Ok(Some((
        Rar5ServiceHeader {
            header_offset: hdr_off,
            payload_offset,
            data_size,
            data_crc32,
            name,
            extra,
        },
        next_off,
    )))
}

#[derive(Debug, Clone)]
struct Rar5RrRecord {
    payload_offset: u64,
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
        payload_offset: svc.payload_offset,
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
                    if next_off <= pos {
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

/// Appends a RAR5 `HEAD_SERVICE` `"RR"` Reed-Solomon (GF(2^8), 4096-byte sectors) recovery
/// record block to `path`.
pub fn append_rar5_recovery_record(path: &Path, rec_sectors_per_group: u8) -> Result<()> {
    if rec_sectors_per_group == 0 || rec_sectors_per_group == 255 {
        return Err(NzbError::Archive(
            "rec_sectors_per_group must be in 1..=254".into(),
        ));
    }

    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let orig_len = file.metadata()?.len();
    if orig_len == 0 {
        return Err(NzbError::Archive(
            "Cannot append RAR5 recovery record to empty file".into(),
        ));
    }

    let sector_size = RAR5_RR_DEFAULT_SECTOR_SIZE as usize;
    let total_data_u64 = orig_len.div_ceil(sector_size as u64);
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
                &mut file,
                (group_start + d) as u64,
                sector_size,
                orig_len,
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
    payload.extend_from_slice(&orig_len.to_le_bytes());
    for crc in &data_crcs {
        payload.extend_from_slice(&crc.to_le_bytes());
    }
    for crc in &rec_crcs {
        payload.extend_from_slice(&crc.to_le_bytes());
    }
    payload.extend_from_slice(&rec_sectors_data);

    let payload_crc = crc32fast::hash(&payload);
    let mut sbody = Vec::new();
    write_vint(RAR5_HEAD_SERVICE, &mut sbody);
    write_vint(RAR5_HFL_DATA, &mut sbody);
    write_vint(payload.len() as u64, &mut sbody);
    write_vint(RAR5_FHFL_CRC32, &mut sbody);
    write_vint(payload.len() as u64, &mut sbody);
    write_vint(0, &mut sbody); // attrs
    sbody.extend_from_slice(&payload_crc.to_le_bytes());
    write_vint(0, &mut sbody); // store
    write_vint(1, &mut sbody); // Unix
    write_vint(2, &mut sbody);
    sbody.extend_from_slice(b"RR");

    let wrapped = wrap_rar5_block(&sbody);
    file.seek(SeekFrom::End(0))?;
    file.write_all(&wrapped)?;
    file.write_all(&payload)?;
    file.flush()?;
    file.sync_data()?;
    Ok(())
}

/// Verifies and repairs damaged 4096-byte sectors in a RAR5 archive using its embedded
/// `HEAD_SERVICE` `"RR"` Reed-Solomon (GF(2^8)) recovery record.
///
/// Returns the number of repaired sectors (`0` if intact or no recovery record exists).
pub fn repair_rar5_recovery_record(path: &Path, cancel: Option<&AtomicBool>) -> Result<usize> {
    check_cancel(cancel)?;
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = file.metadata()?.len();

    let Some(rr) = find_rar5_rr_record(&mut file, file_len, cancel)? else {
        return Ok(0);
    };

    let _ = rr.payload_offset;
    let sector_size = rr.sector_size;
    let rec_per_group = rr.rec_per_group;
    let max_data_per_group = 255 - rec_per_group;
    let num_groups = rr.total_data_sectors.div_ceil(max_data_per_group);
    debug_assert_eq!(num_groups * rec_per_group, rr.total_rec_sectors);

    let mut repaired_sectors = 0usize;
    let mut sector_buf = vec![0u8; sector_size];
    let mut crc_bytes = vec![0u8; 255 * 4];

    for g in 0..num_groups {
        check_cancel(cancel)?;
        let group_start = g * max_data_per_group;
        let group_data = (rr.total_data_sectors - group_start).min(max_data_per_group);
        let rec_group_start = g * rec_per_group;

        // Read expected data CRC32s for this group.
        let dc_len = group_data * 4;
        read_exact_at(
            &mut file,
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
                &mut file,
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
            &mut file,
            rr.rec_crc_offset + (rec_group_start as u64) * 4,
            &mut crc_bytes[..rc_len],
        )?;
        let mut valid_rec_indices = Vec::new();
        for r in 0..rec_per_group {
            check_cancel(cancel)?;
            let expected_rcrc =
                u32::from_le_bytes(crc_bytes[4 * r..4 * r + 4].try_into().unwrap());
            let roff = rr.rec_data_offset + ((rec_group_start + r) as u64) * (sector_size as u64);
            read_exact_at(&mut file, roff, &mut sector_buf)?;
            if crc32fast::hash(&sector_buf) == expected_rcrc {
                valid_rec_indices.push(r);
                if valid_rec_indices.len() == damaged_data.len() {
                    break;
                }
            }
        }

        if valid_rec_indices.len() < damaged_data.len() {
            // Insufficient intact recovery sectors for this group; skip cleanly.
            continue;
        }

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
        let inv_sub = invert_matrix_gf256(sub)?;

        // Initialize RHS buffers with the intact recovery sectors.
        let mut rhs = vec![vec![0u8; sector_size]; m];
        for (i, &r) in used_recs.iter().enumerate() {
            let roff = rr.rec_data_offset + ((rec_group_start + r) as u64) * (sector_size as u64);
            read_exact_at(&mut file, roff, &mut rhs[i])?;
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
                &mut file,
                (group_start + d) as u64,
                sector_size,
                rr.protected_bytes,
                &mut sector_buf,
            )?;
            for i in 0..m {
                gf256_mul_acc(&mut rhs[i], &sector_buf, rs_rows[i][d]);
            }
        }

        // Reconstruct each damaged sector and verify its CRC32 BEFORE writing back.
        let mut out_sector = vec![0u8; sector_size];
        for (j, &bad_d) in damaged_data.iter().enumerate() {
            check_cancel(cancel)?;
            out_sector.fill(0);
            for i in 0..m {
                gf256_mul_acc(&mut out_sector, &rhs[i], inv_sub[j][i]);
            }
            if crc32fast::hash(&out_sector) != expected_data_crc[bad_d] {
                continue;
            }
            let global_s = (group_start + bad_d) as u64;
            let write_off = global_s * (sector_size as u64);
            let actual_len = (rr.protected_bytes - write_off).min(sector_size as u64) as usize;
            if actual_len < sector_size && out_sector[actual_len..].iter().any(|&b| b != 0) {
                continue;
            }
            file.seek(SeekFrom::Start(write_off))?;
            file.write_all(&out_sector[..actual_len])?;
            repaired_sectors += 1;
        }
    }

    if repaired_sectors > 0 {
        file.flush()?;
        file.sync_data()?;
    }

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
    rev_num: usize,
    data_count: usize,
    rec_count: usize,
    vol_size: u64,
    padded_vol_size: u64,
    payload_offset: u64,
    orig_sizes: Vec<u64>,
    vol_crc32s: Vec<u32>,
}

fn parse_rar4_rev_volume(path: &Path, cancel: Option<&AtomicBool>) -> Result<ParsedRevVolume> {
    check_cancel(cancel)?;
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();

    // Minimum size: 8 magic + 4 hdr_crc + 1 ver + 1 rev + 1 data + 1 rec + 8 vol_size + 4 payload_crc
    //               + 1*(8+4) table + 1 payload + 7 footer = 48 bytes.
    const FIXED_HDR_LEN: u64 = 28;
    if file_len < FIXED_HDR_LEN + 12 + 1 + RAR4_REV_FOOTER_LEN as u64 {
        return Err(NzbError::Archive("RAR4 .rev file too small".into()));
    }

    let mut fixed = [0u8; FIXED_HDR_LEN as usize];
    read_exact_at(&mut file, 0, &mut fixed)?;
    if &fixed[0..8] != RAR4_REV_MAGIC {
        return Err(NzbError::Archive("Invalid RAR4 .rev magic".into()));
    }
    let expected_hdr_crc = u32::from_le_bytes(fixed[8..12].try_into().unwrap());
    let version = fixed[12];
    let rev_num = fixed[13] as usize;
    let data_count = fixed[14] as usize;
    let rec_count = fixed[15] as usize;
    let vol_size = u64::from_le_bytes(fixed[16..24].try_into().unwrap());
    let expected_payload_crc = u32::from_le_bytes(fixed[24..28].try_into().unwrap());

    if version != RAR4_REV_VERSION {
        return Err(NzbError::Archive(format!(
            "Unsupported RAR4 .rev version {version}"
        )));
    }
    if data_count == 0 || rec_count == 0 || vol_size == 0 {
        return Err(NzbError::Archive(
            "RAR4 .rev has zero data_count, rec_count, or vol_size".into(),
        ));
    }
    if data_count.checked_add(rec_count).is_none_or(|t| t > 255) {
        return Err(NzbError::Archive(format!(
            "RAR4 .rev volume counts out of GF(2^8) bounds ({data_count} + {rec_count} > 255)"
        )));
    }
    if rev_num >= rec_count {
        return Err(NzbError::Archive(format!(
            "RAR4 .rev index {rev_num} out of bounds for rec_count {rec_count}"
        )));
    }

    // Validate 7-byte footer before reading variable table.
    let mut footer = [0u8; RAR4_REV_FOOTER_LEN];
    read_exact_at(&mut file, file_len - RAR4_REV_FOOTER_LEN as u64, &mut footer)?;
    if &footer[0..4] != RAR4_REV_FOOTER_MAGIC {
        return Err(NzbError::Archive("Invalid RAR4 .rev footer magic".into()));
    }
    if footer[4] as usize != rev_num
        || footer[5] as usize != data_count
        || footer[6] as usize != rec_count
    {
        return Err(NzbError::Archive(
            "RAR4 .rev header/footer metadata mismatch".into(),
        ));
    }

    let table_len = (data_count as u64)
        .checked_mul(12)
        .ok_or_else(|| NzbError::Archive("RAR4 .rev table length overflow".into()))?;
    let payload_offset = FIXED_HDR_LEN
        .checked_add(table_len)
        .ok_or_else(|| NzbError::Archive("RAR4 .rev payload offset overflow".into()))?;
    let expected_file_len = payload_offset
        .checked_add(vol_size)
        .and_then(|v| v.checked_add(RAR4_REV_FOOTER_LEN as u64))
        .ok_or_else(|| NzbError::Archive("RAR4 .rev total length overflow".into()))?;
    if expected_file_len != file_len {
        return Err(NzbError::Archive(format!(
            "RAR4 .rev length mismatch: expected {expected_file_len}, got {file_len}"
        )));
    }

    let mut table_bytes = vec![0u8; table_len as usize];
    read_exact_at(&mut file, FIXED_HDR_LEN, &mut table_bytes)?;

    let mut hdr_hasher = crc32fast::Hasher::new();
    hdr_hasher.update(&fixed[12..]);
    hdr_hasher.update(&table_bytes);
    if hdr_hasher.finalize() != expected_hdr_crc {
        return Err(NzbError::Archive("RAR4 .rev header CRC32 mismatch".into()));
    }

    let mut orig_sizes = Vec::with_capacity(data_count);
    let mut vol_crc32s = Vec::with_capacity(data_count);
    let sizes_bytes = data_count * 8;
    for i in 0..data_count {
        let sz = u64::from_le_bytes(table_bytes[8 * i..8 * i + 8].try_into().unwrap());
        if sz == 0 || sz > vol_size {
            return Err(NzbError::Archive(format!(
                "RAR4 .rev volume {i} size {sz} out of bounds (vol_size={vol_size})"
            )));
        }
        orig_sizes.push(sz);
    }
    for i in 0..data_count {
        let off = sizes_bytes + 4 * i;
        vol_crc32s.push(u32::from_le_bytes(
            table_bytes[off..off + 4].try_into().unwrap(),
        ));
    }

    // Verify recovery payload CRC32 streamingly.
    let actual_payload_crc = stream_crc32_range(&mut file, payload_offset, vol_size, cancel)?;
    if actual_payload_crc != expected_payload_crc {
        return Err(NzbError::Archive("RAR4 .rev payload CRC32 mismatch".into()));
    }

    Ok(ParsedRevVolume {
        path: path.to_path_buf(),
        format: RevFormat::Rar4Gf256,
        rev_num,
        data_count,
        rec_count,
        vol_size,
        padded_vol_size: vol_size,
        payload_offset,
        orig_sizes,
        vol_crc32s,
    })
}

fn parse_rar5_rev_extra(extra: &[u8]) -> Result<(usize, usize, usize, u64, u32)> {
    let mut pos = 0usize;
    while pos < extra.len() {
        let rec_size = usize::try_from(read_vint(extra, &mut pos)?)
            .map_err(|_| NzbError::Archive("RAR5 .rev extra record size overflow".into()))?;
        let rec_end = pos
            .checked_add(rec_size)
            .ok_or_else(|| NzbError::Archive("RAR5 .rev extra record offset overflow".into()))?;
        if rec_end > extra.len() {
            return Err(NzbError::Archive("Truncated RAR5 .rev extra record".into()));
        }
        let rec = &extra[pos..rec_end];
        pos = rec_end;

        let mut rpos = 0usize;
        let rec_type = read_vint(rec, &mut rpos)?;
        if rec_type != RAR5_REV_EXTRA_TYPE {
            continue;
        }
        let body = &rec[rpos..];
        if body.len() != 23 || &body[0..4] != RAR5_REV_EXTRA_MAGIC {
            return Err(NzbError::Archive("Malformed RAR5 .rev descriptor".into()));
        }
        let version = body[4];
        if version != RAR5_REV_VERSION {
            return Err(NzbError::Archive(format!(
                "Unsupported RAR5 .rev version {version}"
            )));
        }
        let rev_num = u16::from_le_bytes(body[5..7].try_into().unwrap()) as usize;
        let data_count = u16::from_le_bytes(body[7..9].try_into().unwrap()) as usize;
        let rec_count = u16::from_le_bytes(body[9..11].try_into().unwrap()) as usize;
        let vol_size = u64::from_le_bytes(body[11..19].try_into().unwrap());
        let payload_crc32 = u32::from_le_bytes(body[19..23].try_into().unwrap());
        return Ok((rev_num, data_count, rec_count, vol_size, payload_crc32));
    }
    Err(NzbError::Archive(
        "Missing RAR5 .rev descriptor in HEAD_SERVICE extra area".into(),
    ))
}

fn parse_rar5_rev_volume(path: &Path, cancel: Option<&AtomicBool>) -> Result<ParsedRevVolume> {
    check_cancel(cancel)?;
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < 24 {
        return Err(NzbError::Archive("RAR5 .rev file too small".into()));
    }

    let mut sig = [0u8; 8];
    read_exact_at(&mut file, 0, &mut sig)?;
    if &sig != RAR5_SIGNATURE {
        return Err(NzbError::Archive("Invalid RAR5 .rev signature".into()));
    }

    let mut pos = 8u64;
    let mut found_svc = None;
    while pos < file_len {
        check_cancel(cancel)?;
        let Some((svc, next_off)) = parse_rar5_service_header_at(&mut file, file_len, pos)? else {
            return Err(NzbError::Archive("Corrupted RAR5 .rev header".into()));
        };
        if svc.name == b"REV" {
            found_svc = Some(svc);
            break;
        }
        if next_off <= pos {
            break;
        }
        pos = next_off;
    }

    let svc = found_svc.ok_or_else(|| {
        NzbError::Archive("Missing HEAD_SERVICE \"REV\" block in RAR5 .rev".into())
    })?;
    let (rev_num, data_count, rec_count, vol_size, expected_payload_crc) =
        parse_rar5_rev_extra(&svc.extra)?;

    if data_count == 0 || rec_count == 0 || vol_size == 0 {
        return Err(NzbError::Archive(
            "RAR5 .rev has zero data_count, rec_count, or vol_size".into(),
        ));
    }
    if data_count.checked_add(rec_count).is_none_or(|t| t > 65535) {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev volume counts out of GF(2^16) bounds ({data_count} + {rec_count} > 65535)"
        )));
    }
    if rev_num >= rec_count {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev index {rev_num} out of bounds for rec_count {rec_count}"
        )));
    }

    let padded_vol_size = vol_size
        .checked_add(1)
        .map(|v| v & !1u64)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev vol_size overflow".into()))?;
    let table_len = (data_count as u64)
        .checked_mul(12)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev table size overflow".into()))?;
    let table_with_crc_len = table_len
        .checked_add(4)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev table CRC offset overflow".into()))?;
    let expected_data_size = table_with_crc_len
        .checked_add(padded_vol_size)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev data size overflow".into()))?;

    if svc.data_size != expected_data_size {
        return Err(NzbError::Archive(format!(
            "RAR5 .rev service data size mismatch: expected {expected_data_size}, got {}",
            svc.data_size
        )));
    }
    let payload_offset = svc
        .payload_offset
        .checked_add(table_with_crc_len)
        .ok_or_else(|| NzbError::Archive("RAR5 .rev payload offset overflow".into()))?;
    if payload_offset
        .checked_add(padded_vol_size)
        .is_none_or(|e| e > file_len)
    {
        return Err(NzbError::Archive("RAR5 .rev payload truncated".into()));
    }

    let table_usize = usize::try_from(table_with_crc_len)
        .map_err(|_| NzbError::Archive("RAR5 .rev table exceeds addressable memory".into()))?;
    let mut table_buf = vec![0u8; table_usize];
    read_exact_at(&mut file, svc.payload_offset, &mut table_buf)?;

    let expected_table_crc =
        u32::from_le_bytes(table_buf[table_usize - 4..].try_into().unwrap());
    if crc32fast::hash(&table_buf[..table_usize - 4]) != expected_table_crc {
        return Err(NzbError::Archive("RAR5 .rev volume table CRC32 mismatch".into()));
    }

    let mut orig_sizes = Vec::with_capacity(data_count);
    let mut vol_crc32s = Vec::with_capacity(data_count);
    let sizes_bytes = data_count * 8;
    for i in 0..data_count {
        let sz = u64::from_le_bytes(table_buf[8 * i..8 * i + 8].try_into().unwrap());
        if sz == 0 || sz > vol_size {
            return Err(NzbError::Archive(format!(
                "RAR5 .rev volume {i} size {sz} out of bounds (vol_size={vol_size})"
            )));
        }
        orig_sizes.push(sz);
    }
    for i in 0..data_count {
        let off = sizes_bytes + 4 * i;
        vol_crc32s.push(u32::from_le_bytes(
            table_buf[off..off + 4].try_into().unwrap(),
        ));
    }

    // Verify full service data CRC32 (if present) and recovery payload CRC32 streamingly.
    let actual_payload_crc =
        stream_crc32_range(&mut file, payload_offset, padded_vol_size, cancel)?;
    if actual_payload_crc != expected_payload_crc {
        return Err(NzbError::Archive("RAR5 .rev payload CRC32 mismatch".into()));
    }
    if let Some(expected_svc_crc) = svc.data_crc32 {
        let actual_svc_crc =
            stream_crc32_range(&mut file, svc.payload_offset, svc.data_size, cancel)?;
        if actual_svc_crc != expected_svc_crc {
            return Err(NzbError::Archive("RAR5 .rev service data CRC32 mismatch".into()));
        }
    }

    Ok(ParsedRevVolume {
        path: path.to_path_buf(),
        format: RevFormat::Rar5Gf65536,
        rev_num,
        data_count,
        rec_count,
        vol_size,
        padded_vol_size,
        payload_offset,
        orig_sizes,
        vol_crc32s,
    })
}

fn parse_any_rev_volume(path: &Path, cancel: Option<&AtomicBool>) -> Result<ParsedRevVolume> {
    check_cancel(cancel)?;
    let mut file = File::open(path)?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    drop(file);

    if &magic == RAR5_SIGNATURE {
        parse_rar5_rev_volume(path, cancel)
    } else if &magic == RAR4_REV_MAGIC {
        parse_rar4_rev_volume(path, cancel)
    } else {
        Err(NzbError::Archive(
            "Unrecognized .rev recovery volume signature".into(),
        ))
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
    if !prefix.eq_ignore_ascii_case("part") || digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part_num: usize = digits.parse().ok()?;
    if part_num == 0 {
        return None;
    }
    Some((&name_without_ext[..dot], prefix, digits.len(), part_num))
}

/// Extracts `(normalized_base_stem, original_stem, naming_scheme, zero_based_index)` for a RAR volume.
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

/// Creates RAR4 `.rev` (`RecVol3`, GF(2^8) `0x11D`) recovery volumes for the given ordered
/// `.rar` volume set.
pub fn create_rar4_rev_volumes(rar_volumes: &[PathBuf], rev_count: usize) -> Result<Vec<PathBuf>> {
    create_rev_volumes_impl(rar_volumes, rev_count, RevFormat::Rar4Gf256)
}

/// Creates RAR5 `.rev` (`RecVol5`, GF(2^16) `0x1100B`) recovery volumes for the given ordered
/// `.rar` volume set.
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

    // Measure exact sizes and CRC32s of every input volume.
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
        let crc = stream_crc32_range(&mut f, 0, sz, None)?;
        orig_sizes.push(sz);
        vol_crc32s.push(crc);
    }

    let padded_vol_size = match format {
        RevFormat::Rar4Gf256 => vol_size,
        RevFormat::Rar5Gf65536 => (vol_size + 1) & !1u64,
    };

    // Precompute RS rows.
    let rec_indices: Vec<usize> = (0..rev_count).collect();
    let rows_gf256 = match format {
        RevFormat::Rar4Gf256 => Some(build_rs_rows_gf256(data_count, &rec_indices)?),
        RevFormat::Rar5Gf65536 => None,
    };
    let rows_gf65536 = match format {
        RevFormat::Rar5Gf65536 => Some(build_rs_rows_gf65536(data_count, &rec_indices)?),
        RevFormat::Rar4Gf256 => None,
    };

    // Build shared volume table bytes (orig_sizes || vol_crc32s).
    let mut table_bytes = Vec::with_capacity(data_count * 12);
    for &sz in &orig_sizes {
        table_bytes.extend_from_slice(&sz.to_le_bytes());
    }
    for &crc in &vol_crc32s {
        table_bytes.extend_from_slice(&crc.to_le_bytes());
    }
    let table_crc32 = crc32fast::hash(&table_bytes);

    // Stream-generate each recovery volume payload into temp files, computing payload CRC32s,
    // then assemble headers + payload + footers cleanly.
    let mut out_paths = Vec::with_capacity(rev_count);
    let mut tmp_payload_paths = Vec::with_capacity(rev_count);
    let mut tmp_payload_files = Vec::with_capacity(rev_count);
    let mut payload_hashers = vec![crc32fast::Hasher::new(); rev_count];

    for r in 0..rev_count {
        let rev_name = format!("{base_stem}.part{:0width$}.rev", r + 1);
        validate_single_filename(&rev_name)?;
        let final_path = out_dir.join(&rev_name);
        let tmp_path = out_dir.join(format!("._nzbrush_rev_gen_{rev_name}"));
        let f = File::create(&tmp_path)?;
        out_paths.push(final_path);
        tmp_payload_paths.push(tmp_path);
        tmp_payload_files.push(f);
    }

    let _cleanup = TempFilesGuard::new(tmp_payload_paths.clone());

    let mut io_buf = vec![0u8; REV_STRIPE_SIZE];
    let mut rec_stripes = vec![vec![0u8; REV_STRIPE_SIZE]; rev_count];

    let mut stripe_off = 0u64;
    while stripe_off < padded_vol_size {
        let stripe_len = (padded_vol_size - stripe_off).min(REV_STRIPE_SIZE as u64) as usize;
        for buf in &mut rec_stripes {
            buf[..stripe_len].fill(0);
        }

        for (d, vp) in rar_volumes.iter().enumerate() {
            if stripe_off >= orig_sizes[d] {
                continue;
            }
            let read_len = (orig_sizes[d] - stripe_off).min(stripe_len as u64) as usize;
            let mut f = File::open(vp)?;
            read_exact_at(&mut f, stripe_off, &mut io_buf[..read_len])?;
            if read_len < stripe_len {
                io_buf[read_len..stripe_len].fill(0);
            }
            match format {
                RevFormat::Rar4Gf256 => {
                    let rows = rows_gf256.as_ref().unwrap();
                    for (r, rbuf) in rec_stripes.iter_mut().enumerate() {
                        gf256_mul_acc(&mut rbuf[..stripe_len], &io_buf[..stripe_len], rows[r][d]);
                    }
                }
                RevFormat::Rar5Gf65536 => {
                    let rows = rows_gf65536.as_ref().unwrap();
                    for (r, rbuf) in rec_stripes.iter_mut().enumerate() {
                        gf65536_mul_acc(&mut rbuf[..stripe_len], &io_buf[..stripe_len], rows[r][d]);
                    }
                }
            }
        }

        for r in 0..rev_count {
            tmp_payload_files[r].write_all(&rec_stripes[r][..stripe_len])?;
            payload_hashers[r].update(&rec_stripes[r][..stripe_len]);
        }

        stripe_off += stripe_len as u64;
    }

    for f in &mut tmp_payload_files {
        f.flush()?;
    }
    drop(tmp_payload_files);

    // Write final .rev files with headers, verified payload copy, and footers.
    for r in 0..rev_count {
        let payload_crc = payload_hashers[r].clone().finalize();
        let mut out = File::create(&out_paths[r])?;
        match format {
            RevFormat::Rar4Gf256 => {
                let mut meta = Vec::with_capacity(16 + table_bytes.len());
                meta.push(RAR4_REV_VERSION);
                meta.push(r as u8);
                meta.push(data_count as u8);
                meta.push(rev_count as u8);
                meta.extend_from_slice(&vol_size.to_le_bytes());
                meta.extend_from_slice(&payload_crc.to_le_bytes());
                meta.extend_from_slice(&table_bytes);
                let hdr_crc = crc32fast::hash(&meta);

                out.write_all(RAR4_REV_MAGIC)?;
                out.write_all(&hdr_crc.to_le_bytes())?;
                out.write_all(&meta)?;

                let mut src = File::open(&tmp_payload_paths[r])?;
                std::io::copy(&mut src, &mut out)?;

                out.write_all(RAR4_REV_FOOTER_MAGIC)?;
                out.write_all(&[r as u8, data_count as u8, rev_count as u8])?;
            }
            RevFormat::Rar5Gf65536 => {
                out.write_all(RAR5_SIGNATURE)?;

                // Minimal HEAD_MAIN block.
                let mut mbody = Vec::new();
                write_vint(RAR5_HEAD_MAIN, &mut mbody);
                write_vint(0, &mut mbody);
                write_vint(0, &mut mbody);
                out.write_all(&wrap_rar5_block(&mbody))?;

                // Build extra record containing RAR5 REV descriptor.
                let mut rec = Vec::with_capacity(24);
                write_vint(RAR5_REV_EXTRA_TYPE, &mut rec);
                rec.extend_from_slice(RAR5_REV_EXTRA_MAGIC);
                rec.push(RAR5_REV_VERSION);
                rec.extend_from_slice(&(r as u16).to_le_bytes());
                rec.extend_from_slice(&(data_count as u16).to_le_bytes());
                rec.extend_from_slice(&(rev_count as u16).to_le_bytes());
                rec.extend_from_slice(&vol_size.to_le_bytes());
                rec.extend_from_slice(&payload_crc.to_le_bytes());
                let mut extra_buf = Vec::with_capacity(rec.len() + 4);
                write_vint(rec.len() as u64, &mut extra_buf);
                extra_buf.extend_from_slice(&rec);

                // Compute service data CRC32 = crc32(table_bytes || table_crc32 || payload).
                let svc_data_len = (table_bytes.len() as u64) + 4 + padded_vol_size;
                let mut svc_hasher = crc32fast::Hasher::new();
                svc_hasher.update(&table_bytes);
                svc_hasher.update(&table_crc32.to_le_bytes());
                {
                    let mut src = File::open(&tmp_payload_paths[r])?;
                    let mut cbuf = vec![0u8; SCAN_CHUNK_SIZE];
                    loop {
                        let n = src.read(&mut cbuf)?;
                        if n == 0 {
                            break;
                        }
                        svc_hasher.update(&cbuf[..n]);
                    }
                }
                let svc_data_crc = svc_hasher.finalize();

                let mut sbody = Vec::new();
                write_vint(RAR5_HEAD_SERVICE, &mut sbody);
                write_vint(RAR5_HFL_EXTRA | RAR5_HFL_DATA, &mut sbody);
                write_vint(extra_buf.len() as u64, &mut sbody);
                write_vint(svc_data_len, &mut sbody);
                write_vint(RAR5_FHFL_CRC32, &mut sbody);
                write_vint(svc_data_len, &mut sbody);
                write_vint(0, &mut sbody); // attrs
                sbody.extend_from_slice(&svc_data_crc.to_le_bytes());
                write_vint(0, &mut sbody); // store
                write_vint(1, &mut sbody); // Unix
                write_vint(3, &mut sbody);
                sbody.extend_from_slice(b"REV");
                sbody.extend_from_slice(&extra_buf);
                out.write_all(&wrap_rar5_block(&sbody))?;

                out.write_all(&table_bytes)?;
                out.write_all(&table_crc32.to_le_bytes())?;
                let mut src = File::open(&tmp_payload_paths[r])?;
                std::io::copy(&mut src, &mut out)?;

                // Trailing HEAD_ENDARC block.
                let mut ebody = Vec::new();
                write_vint(RAR5_HEAD_ENDARC, &mut ebody);
                write_vint(0, &mut ebody);
                write_vint(0, &mut ebody);
                out.write_all(&wrap_rar5_block(&ebody))?;
            }
        }
        out.flush()?;
        out.sync_data()?;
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
/// (supporting both RAR4 `RecVol3` GF(2^8) and RAR5 `RecVol5` GF(2^16)).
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

    // Also index any archive_files passed by the caller (in case some reside outside read_dir order).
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
        // If caller supplied explicit archive_files with recognizable stems, only process
        // matching stem sets (plus any set that has no surviving RARs at all when archive_files is empty).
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

        // Enforce strict cross-volume consistency and unique `rev_num`.
        let reference = parsed_revs[0].clone();
        let mut valid_revs: Vec<ParsedRevVolume> = Vec::new();
        let mut seen_rev_nums: HashSet<usize> = HashSet::new();
        for rv in parsed_revs {
            let consistent = rv.format == reference.format
                && rv.data_count == reference.data_count
                && rv.rec_count == reference.rec_count
                && rv.vol_size == reference.vol_size
                && rv.padded_vol_size == reference.padded_vol_size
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
            if !seen_rev_nums.insert(rv.rev_num) {
                continue;
            }
            valid_revs.push(rv);
        }
        valid_revs.sort_by_key(|r| r.rev_num);
        if valid_revs.is_empty() {
            continue;
        }

        let format = valid_revs[0].format;
        let data_count = valid_revs[0].data_count;
        let padded_vol_size = valid_revs[0].padded_vol_size;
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
            let is_intact = if existed {
                match File::open(&path) {
                    Ok(mut f) => match f.metadata() {
                        Ok(meta) if meta.len() == orig_sizes[v] => {
                            stream_crc32_range(&mut f, 0, orig_sizes[v], cancel)? == vol_crc32s[v]
                        }
                        _ => false,
                    },
                    Err(_) => false,
                }
            } else {
                false
            };

            if is_intact {
                intact_indices.push(v);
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

        // Solve the m x m Vandermonde RS system and reconstruct in 256 KiB stripes.
        let used_revs = &valid_revs[..m];
        let used_rev_nums: Vec<usize> = used_revs.iter().map(|r| r.rev_num).collect();
        let bad_indices: Vec<usize> = damaged_or_missing.iter().map(|(idx, _)| *idx).collect();

        let (rows_256, inv_256, rows_65536, inv_65536) = match format {
            RevFormat::Rar4Gf256 => {
                let rows = build_rs_rows_gf256(data_count, &used_rev_nums)?;
                let mut sub = vec![vec![0u8; m]; m];
                for i in 0..m {
                    for (j, &bad_d) in bad_indices.iter().enumerate() {
                        sub[i][j] = rows[i][bad_d];
                    }
                }
                let inv = invert_matrix_gf256(sub)?;
                (Some(rows), Some(inv), None, None)
            }
            RevFormat::Rar5Gf65536 => {
                let rows = build_rs_rows_gf65536(data_count, &used_rev_nums)?;
                let mut sub = vec![vec![0u16; m]; m];
                for i in 0..m {
                    for (j, &bad_d) in bad_indices.iter().enumerate() {
                        sub[i][j] = rows[i][bad_d];
                    }
                }
                let inv = invert_matrix_gf65536(sub)?;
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
            let f = File::create(&tmp)?;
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

        let mut rhs = vec![vec![0u8; REV_STRIPE_SIZE]; m];
        let mut io_buf = vec![0u8; REV_STRIPE_SIZE];
        let mut out_buf = vec![0u8; REV_STRIPE_SIZE];

        let mut stripe_off = 0u64;
        while stripe_off < padded_vol_size {
            check_cancel(cancel)?;
            let stripe_len = (padded_vol_size - stripe_off).min(REV_STRIPE_SIZE as u64) as usize;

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

            // Subtract all intact data volume contributions.
            for (slot, &d) in intact_indices.iter().enumerate() {
                if stripe_off >= orig_sizes[d] {
                    continue;
                }
                let read_len = (orig_sizes[d] - stripe_off).min(stripe_len as u64) as usize;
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

                match format {
                    RevFormat::Rar4Gf256 => {
                        let rows = rows_256.as_ref().unwrap();
                        for (i, rbuf) in rhs.iter_mut().enumerate() {
                            gf256_mul_acc(
                                &mut rbuf[..stripe_len],
                                &io_buf[..stripe_len],
                                rows[i][d],
                            );
                        }
                    }
                    RevFormat::Rar5Gf65536 => {
                        let rows = rows_65536.as_ref().unwrap();
                        for (i, rbuf) in rhs.iter_mut().enumerate() {
                            gf65536_mul_acc(
                                &mut rbuf[..stripe_len],
                                &io_buf[..stripe_len],
                                rows[i][d],
                            );
                        }
                    }
                }
            }

            // Reconstruct each damaged/missing volume stripe and stream to temp file.
            for (j, &bad_d) in bad_indices.iter().enumerate() {
                out_buf[..stripe_len].fill(0);
                match format {
                    RevFormat::Rar4Gf256 => {
                        let inv = inv_256.as_ref().unwrap();
                        for (i, rbuf) in rhs.iter().enumerate() {
                            gf256_mul_acc(
                                &mut out_buf[..stripe_len],
                                &rbuf[..stripe_len],
                                inv[j][i],
                            );
                        }
                    }
                    RevFormat::Rar5Gf65536 => {
                        let inv = inv_65536.as_ref().unwrap();
                        for (i, rbuf) in rhs.iter().enumerate() {
                            gf65536_mul_acc(
                                &mut out_buf[..stripe_len],
                                &rbuf[..stripe_len],
                                inv[j][i],
                            );
                        }
                    }
                }

                if stripe_off < orig_sizes[bad_d] {
                    let write_len =
                        (orig_sizes[bad_d] - stripe_off).min(stripe_len as u64) as usize;
                    tmp_files[j].write_all(&out_buf[..write_len])?;
                    hashers[j].update(&out_buf[..write_len]);
                }
            }

            stripe_off += stripe_len as u64;
        }

        // Verify reconstructed CRC32s and sync temp files before atomic rename.
        let mut all_verified = true;
        for (j, &bad_d) in bad_indices.iter().enumerate() {
            check_cancel(cancel)?;
            tmp_files[j].flush()?;
            tmp_files[j].sync_data()?;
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
///    repairs any damaged sectors in place.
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
    use tempfile::TempDir;

    fn make_synthetic_rar4(payload_len: usize, seed: u8) -> Vec<u8> {
        let mut buf = Vec::with_capacity(payload_len + 64);
        buf.extend_from_slice(RAR4_SIGNATURE);
        // Minimal valid RAR4 MAIN_HEAD (0x73, 13 bytes)
        let mut main = [0u8; 13];
        main[2] = 0x73;
        main[5..7].copy_from_slice(&13u16.to_le_bytes());
        let mcrc = (crc32fast::hash(&main[2..]) & 0xFFFF) as u16;
        main[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main);
        // Deterministic archive body bytes
        for i in 0..payload_len {
            buf.push(seed.wrapping_add((i.wrapping_mul(37) ^ (i >> 5)) as u8));
        }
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
    fn test_rar4_recovery_record_repairs_contiguous_burst_and_rejects_unrepairable() {
        let tmp = TempDir::new().unwrap();
        let archive_path = tmp.path().join("sample.rar");

        // Non-512-aligned size so final partial sector padding is also exercised.
        let orig_archive = make_synthetic_rar4(32_123, 0x41);
        fs::write(&archive_path, &orig_archive).unwrap();
        append_rar4_recovery_record(&archive_path, 8).unwrap();

        let intact_with_rr = fs::read(&archive_path).unwrap();
        assert_eq!(repair_rar4_recovery_record(&archive_path, None).unwrap(), 0);

        // Corrupt a contiguous 8-sector (4096-byte) burst spanning sectors 5..13.
        let mut burst_corrupt = intact_with_rr.clone();
        for b in &mut burst_corrupt[5 * 512..13 * 512] {
            *b ^= 0xA5;
        }
        fs::write(&archive_path, &burst_corrupt).unwrap();

        let repaired = repair_rar4_recovery_record(&archive_path, None).unwrap();
        assert_eq!(repaired, 8);
        assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

        // Corrupt sector 0 (including signature) + final partial sector (distinct stripes).
        let last_sector = orig_archive.len() / 512;
        assert_ne!(last_sector % 8, 0);
        let mut edge_corrupt = intact_with_rr.clone();
        edge_corrupt[0] ^= 0xFF;
        edge_corrupt[orig_archive.len() - 1] ^= 0x7E;
        fs::write(&archive_path, &edge_corrupt).unwrap();

        let report = attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), None).unwrap();
        assert!(report.did_repair());
        assert_eq!(report.repaired_sectors, 2);
        assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

        // Corrupt 2 sectors in the SAME stripe (sector 2 and sector 10, both % 8 == 2):
        // unrepairable stripe must be skipped cleanly without corrupting other bytes.
        let mut unrepairable = intact_with_rr.clone();
        unrepairable[2 * 512 + 10] ^= 0x33;
        unrepairable[10 * 512 + 20] ^= 0x44;
        fs::write(&archive_path, &unrepairable).unwrap();

        let repaired_unrep = repair_rar4_recovery_record(&archive_path, None).unwrap();
        assert_eq!(repaired_unrep, 0);
        assert_eq!(fs::read(&archive_path).unwrap(), unrepairable);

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
        assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);

        // Corrupt 4 sectors (including sector 0 with the RAR5 signature and the final partial
        // sector!) — full RS capacity of 4 recovery sectors.
        let last_sector = orig_archive.len() / 4096;
        let mut damaged = intact_with_rr.clone();
        for &s in &[0usize, 3, 9, last_sector] {
            let start = s * 4096;
            let end = (start + 128).min(orig_archive.len());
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
        // Corrupt the first recovery sector inside the RR payload (near the end of the file).
        let rec0_approx = intact_with_rr.len() - 4 * 4096 + 16;
        mixed[rec0_approx] ^= 0xFF;
        fs::write(&archive_path, &mixed).unwrap();

        let repaired_mixed = repair_rar5_recovery_record(&archive_path, None).unwrap();
        assert_eq!(repaired_mixed, 3);
        let after = fs::read(&archive_path).unwrap();
        assert_eq!(&after[..orig_archive.len()], &orig_archive[..]);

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
    fn test_rar4_rev_volumes_gf256_reconstructs_missing_and_corrupt_volumes() {
        let tmp = TempDir::new().unwrap();
        let mut vols = Vec::new();
        let mut orig_bytes = Vec::new();
        // 5 volumes with different sizes (including shorter final volume)
        let sizes = [400_000usize, 400_000, 400_000, 400_000, 123_457];
        for (i, &sz) in sizes.iter().enumerate() {
            let p = tmp.path().join(format!("release.part{:02}.rar", i + 1));
            let data = make_synthetic_rar4(sz, (i as u8).wrapping_mul(29));
            fs::write(&p, &data).unwrap();
            vols.push(p);
            orig_bytes.push(data);
        }

        let revs = create_rar4_rev_volumes(&vols, 2).unwrap();
        assert_eq!(revs.len(), 2);
        assert!(revs.iter().all(|p| is_rar_rev_file(p)));

        // Delete volume 0 (missing) AND corrupt volume 4 (shorter final volume, damaged).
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
    }

    #[test]
    fn test_rar5_rev_volumes_gf65536_reconstructs_missing_and_corrupt_volumes() {
        let tmp = TempDir::new().unwrap();
        let mut vols = Vec::new();
        let mut orig_bytes = Vec::new();
        // Odd sizes > 256 KiB to exercise multi-stripe streaming AND odd-byte GF(2^16) padding!
        let sizes = [300_001usize, 300_001, 300_001, 300_001, 77_777];
        for (i, &sz) in sizes.iter().enumerate() {
            let p = tmp.path().join(format!("movie.part{:02}.rar", i + 1));
            let data = make_synthetic_rar5(sz, (i as u8).wrapping_mul(43));
            fs::write(&p, &data).unwrap();
            vols.push(p);
            orig_bytes.push(data);
        }

        let revs = create_rar5_rev_volumes(&vols, 3).unwrap();
        assert_eq!(revs.len(), 3);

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

        // Case 1: CVE-2023-40477 style OOB `rev_num >= rec_count` in RAR4 .rev
        let mut oob_rev = valid_rar4_rev.clone();
        oob_rev[13] = 5; // rev_num = 5 >= rec_count = 1
        let flen = oob_rev.len();
        oob_rev[flen - 3] = 5; // update footer rev_num
        let new_crc = crc32fast::hash(&oob_rev[12..28 + 2 * 12]);
        oob_rev[8..12].copy_from_slice(&new_crc.to_le_bytes());
        let p_oob = tmp.path().join("oob.part01.rev");
        fs::write(&p_oob, &oob_rev).unwrap();
        assert!(parse_rar4_rev_volume(&p_oob, None).is_err());

        // Case 2: data_count + rec_count > 255 overflow in RAR4 .rev
        let mut over_rev = valid_rar4_rev.clone();
        over_rev[14] = 200; // data_count = 200
        over_rev[15] = 100; // rec_count = 100 -> 300 > 255
        over_rev[flen - 2] = 200;
        over_rev[flen - 1] = 100;
        let p_over = tmp.path().join("overflow.part01.rev");
        fs::write(&p_over, &over_rev).unwrap();
        assert!(parse_rar4_rev_volume(&p_over, None).is_err());

        // Case 3: CVE-2026-14191 style huge vol_size = u64::MAX / truncated payload
        let mut huge_rev = valid_rar4_rev.clone();
        huge_rev[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        let p_huge = tmp.path().join("huge.part01.rev");
        fs::write(&p_huge, &huge_rev).unwrap();
        assert!(parse_rar4_rev_volume(&p_huge, None).is_err());

        // Case 4: RAR5 .rev with OOB rev_num >= rec_count and data_count + rec_count > 65535
        let r5_v1 = tmp.path().join("r5bad.part01.rar");
        let r5_v2 = tmp.path().join("r5bad.part02.rar");
        fs::write(&r5_v1, make_synthetic_rar5(4096, 11)).unwrap();
        fs::write(&r5_v2, make_synthetic_rar5(4096, 12)).unwrap();
        let r5_revs = create_rar5_rev_volumes(&[r5_v1, r5_v2], 1).unwrap();
        let mut r5_bytes = fs::read(&r5_revs[0]).unwrap();
        // Flip a byte inside the payload -> CRC32 must reject it
        let mid = r5_bytes.len() / 2;
        r5_bytes[mid] ^= 0xFF;
        fs::write(&r5_revs[0], &r5_bytes).unwrap();
        assert!(parse_rar5_rev_volume(&r5_revs[0], None).is_err());

        // Case 5: Crafted RAR5 .rev extra area with rev_num = 99, rec_count = 2 and huge counts
        let mut crafted_r5 = Vec::new();
        crafted_r5.extend_from_slice(RAR5_SIGNATURE);
        let mut rec = Vec::new();
        write_vint(RAR5_REV_EXTRA_TYPE, &mut rec);
        rec.extend_from_slice(RAR5_REV_EXTRA_MAGIC);
        rec.push(RAR5_REV_VERSION);
        rec.extend_from_slice(&99u16.to_le_bytes()); // OOB rev_num
        rec.extend_from_slice(&40000u16.to_le_bytes()); // data_count
        rec.extend_from_slice(&40000u16.to_le_bytes()); // rec_count -> 80000 > 65535
        rec.extend_from_slice(&u64::MAX.to_le_bytes()); // vol_size overflow
        rec.extend_from_slice(&0u32.to_le_bytes());
        let mut extra = Vec::new();
        write_vint(rec.len() as u64, &mut extra);
        extra.extend_from_slice(&rec);
        let mut sbody = Vec::new();
        write_vint(RAR5_HEAD_SERVICE, &mut sbody);
        write_vint(RAR5_HFL_EXTRA | RAR5_HFL_DATA, &mut sbody);
        write_vint(extra.len() as u64, &mut sbody);
        write_vint(16, &mut sbody);
        write_vint(0, &mut sbody);
        write_vint(16, &mut sbody);
        write_vint(0, &mut sbody);
        write_vint(0, &mut sbody);
        write_vint(1, &mut sbody);
        write_vint(3, &mut sbody);
        sbody.extend_from_slice(b"REV");
        sbody.extend_from_slice(&extra);
        crafted_r5.extend_from_slice(&wrap_rar5_block(&sbody));
        crafted_r5.extend_from_slice(&[0u8; 16]);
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
        hdr[7..11].copy_from_slice(&u32::MAX.to_le_bytes()); // data_size
        hdr[12..14].copy_from_slice(&u16::MAX.to_le_bytes()); // rec_sectors
        hdr[14..18].copy_from_slice(&u32::MAX.to_le_bytes()); // total_blocks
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
    fn test_rar_recovery_respects_cancellation() {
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
    }
}
