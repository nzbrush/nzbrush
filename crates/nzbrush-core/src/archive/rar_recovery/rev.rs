use super::super::rar::{RAR4_SIGNATURE, RAR5_SIGNATURE};
use super::galois::*;
use super::records::{
    inspect_rar4_archive, repair_rar4_recovery_record, repair_rar5_recovery_record,
};
use crate::error::{NzbError, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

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

    fn flush_into<C: Copy + Send + Sync>(
        &mut self,
        dst: &mut [Vec<u8>],
        len: usize,
        rows: &[Vec<C>],
        mul_acc: fn(&mut [u8], &[u8], C),
    ) {
        if self.ids.is_empty() {
            return;
        }
        let srcs = self.srcs(len);
        let ids = &self.ids;
        rows_mul_acc(dst, len, &srcs, &|r, k| rows[r][ids[k]], mul_acc);
        self.ids.clear();
    }

    fn flush_rev(
        &mut self,
        dst: &mut [Vec<u8>],
        len: usize,
        format: RevFormat,
        rows_256: Option<&[Vec<u8>]>,
        rows_65536: Option<&[Vec<u16>]>,
    ) {
        match format {
            RevFormat::Rar4Gf256 => {
                self.flush_into(dst, len, rows_256.unwrap(), gf256_mul_acc);
            }
            RevFormat::Rar5Gf65536 => {
                self.flush_into(dst, len, rows_65536.unwrap(), gf65536_mul_acc);
            }
        }
    }
}

/// `dsts[i][..len] ^= sum_k coeff(i, k) * srcs[k][..len]` over GF(2^8) or GF(2^16).
///
/// Large passes split the byte range into column blocks handled by scoped worker threads;
/// every block is independent because the field operations are element-wise.

// ============================================================================
// Multi-Volume .rev Recovery Volumes (RAR4 RecVol3 GF(2^8) & RAR5 RecVol5 GF(2^16))
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevFormat {
    Rar4Gf256,
    Rar5Gf65536,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedRevVolume {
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

pub(super) fn parse_rar4_rev_volume(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<ParsedRevVolume> {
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
        read_exact_at(
            &mut file,
            file_len - RAR4_REV_FOOTER_LEN as u64,
            &mut footer,
        )?;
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
            if let Some((_, data_count, rec_count, rev_idx)) = parse_legacy_rar4_rev_stem(stem_full)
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

pub(super) fn parse_rar5_rev_volume(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<ParsedRevVolume> {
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

fn is_dedup_rar_filename(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .and_then(super::strip_dedup_numeric_suffix)
        .is_some()
}

/// Extracts `(normalized_base_stem, naming_scheme, zero_based_index)` for a RAR volume.
fn classify_rar_volume(path: &Path) -> Option<(String, VolumeNamingScheme, usize)> {
    let raw_fname = path.file_name()?.to_str()?;
    let stripped = super::strip_dedup_numeric_suffix(raw_fname);
    let fname = stripped
        .as_ref()
        .map(|(s, _)| s.as_str())
        .unwrap_or(raw_fname);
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
        if (b'r'..=b'z').contains(&letter) && bytes[1].is_ascii_digit() && bytes[2].is_ascii_digit()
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
    let raw_fname = path.file_name()?.to_str()?;
    let dot = raw_fname.rfind('.')?;
    let raw_base = &raw_fname[..dot];

    if let Some((stem, _tag, width, _num)) = split_part_suffix(raw_base) {
        return Some((stem.to_ascii_lowercase(), stem.to_string(), Some(width)));
    }
    let stripped = super::super::rar_extract::strip_dedup_numeric_suffix(raw_fname);
    let fname = stripped
        .as_ref()
        .map(|(s, _)| s.as_str())
        .unwrap_or(raw_fname);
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
                return Some((
                    stem.to_ascii_lowercase(),
                    stem.to_string(),
                    Some(tail.len()),
                ));
            }
        }
    }
    // Also handle legacy RAR 3.0 `<stem>_<D>_<R>_<P>.rev` naming.
    if let Some((stem, _, _, _)) = parse_legacy_rar4_rev_stem(base) {
        return Some((stem.to_ascii_lowercase(), stem.to_string(), None));
    }
    Some((base.to_ascii_lowercase(), base.to_string(), None))
}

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
    if data_count
        .checked_add(rev_count)
        .is_none_or(|t| t > max_total)
    {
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
        RevFormat::Rar5Gf65536 => Some(build_cauchy_rows_gf65536(
            data_count,
            rev_count,
            &rec_indices,
            None,
        )?),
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
                batch.flush_rev(
                    &mut rec_stripes,
                    stripe_len,
                    format,
                    rows_gf256.as_deref(),
                    rows_gf65536.as_deref(),
                );
            }
        }
        batch.flush_rev(
            &mut rec_stripes,
            stripe_len,
            format,
            rows_gf256.as_deref(),
            rows_gf65536.as_deref(),
        );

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
                .ok_or_else(|| NzbError::Archive("RAR5 .rev header exceeds 1 MiB limit".into()))?;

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
        let has_rar_on_disk = rar_by_stem.get(&norm_stem).is_some_and(|v| !v.is_empty());
        if !caller_stems.is_empty() && !caller_stems.contains(&norm_stem) && has_rar_on_disk {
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

        // Determine volume naming scheme from surviving RAR volumes or `.rev` stem,
        // preferring primary non-dedup volume paths over dedup-suffixed copies.
        let mut existing_by_idx: HashMap<usize, PathBuf> = HashMap::new();
        let mut detected_scheme: Option<VolumeNamingScheme> = None;
        if let Some(rars) = rar_by_stem.get(&norm_stem) {
            let mut ordered_rars: Vec<&(PathBuf, VolumeNamingScheme, usize)> = rars.iter().collect();
            ordered_rars.sort_by(|a, b| {
                is_dedup_rar_filename(&a.0)
                    .cmp(&is_dedup_rar_filename(&b.0))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (p, scheme, idx) in ordered_rars {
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
                                        inspect_rar4_archive(&mut f, len, true, cancel)?
                                            .is_some_and(|st| {
                                                st.endarc
                                                    .is_some_and(|(_, next_pos)| next_pos == len)
                                            })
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
                    batch.flush_rev(
                        &mut rhs,
                        stripe_len,
                        format,
                        rows_256.as_deref(),
                        rows_65536.as_deref(),
                    );
                }
            }
            batch.flush_rev(
                &mut rhs,
                stripe_len,
                format,
                rows_256.as_deref(),
                rows_65536.as_deref(),
            );

            // Reconstruct every damaged/missing volume stripe, then stream to temp files.
            for out in &mut out_bufs {
                out[..stripe_len].fill(0);
            }
            let srcs: Vec<&[u8]> = rhs.iter().map(|r| &r[..stripe_len]).collect();
            match format {
                RevFormat::Rar4Gf256 => {
                    let inv = inv_256.as_ref().unwrap();
                    rows_mul_acc(
                        &mut out_bufs,
                        stripe_len,
                        &srcs,
                        &|j, i| inv[j][i],
                        gf256_mul_acc,
                    );
                }
                RevFormat::Rar5Gf65536 => {
                    let inv = inv_65536.as_ref().unwrap();
                    rows_mul_acc(
                        &mut out_bufs,
                        stripe_len,
                        &srcs,
                        &|j, i| inv[j][i],
                        gf65536_mul_acc,
                    );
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
                            let write_len =
                                (orig_sizes[bad_d] - stripe_off).min(stripe_len as u64) as usize;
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
                    let Some(st) = inspect_rar4_archive(&mut tmp_files[j], vol_size, true, cancel)?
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
                report.actions.push(format!(
                    "Repaired damaged volume {fname} via {fmt_label} .rev"
                ));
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
