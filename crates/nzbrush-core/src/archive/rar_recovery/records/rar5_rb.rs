//! Official RAR5 embedded `{RB}` recovery record scanner, organizer, and GF(2^16) Cauchy RS repair.

use super::super::galois::*;
use super::rar5_service::{
    search_rar5_rr_service_payloads, verify_rar5_archive_structure, verify_rar5_protected_prefix,
    Rar5RrServiceSearch,
};
use crate::error::{NzbError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

// ============================================================================
// Official RAR5 Embedded Recovery Record ({RB} blocks, GF(2^16) Cauchy RS)
// ============================================================================

#[derive(Debug, Clone)]
struct ValidatedRbBlock {
    block_offset: u64,
    rec_block_size: u32,
    hashes_offset: u64,
    parity_offset: u64,
    slice_offset: u64,
    slice_len: usize,
    protected_size: u64,
    sector_size: u64,
    n_data: usize,
    n_rec: usize,
    rec_idx: usize,
    rr_id: [u8; 8],
    hashes_digest: (u64, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RbGroupKey {
    protected_size: u64,
    sector_size: u64,
    n_data: usize,
    n_rec: usize,
    rr_id: [u8; 8],
}

#[derive(Debug, Clone)]
struct RbStripeBlock {
    rec_idx: usize,
    hashes_offset: u64,
    parity_offset: u64,
    block_offset: u64,
}

#[derive(Debug, Clone)]
pub(in super::super) struct RbStripeInfo {
    pub(in super::super) slice_offset: u64,
    pub(in super::super) slice_len: usize,
    rec_blocks: Vec<RbStripeBlock>,
}

#[derive(Debug, Clone)]
pub(in super::super) struct Rar5RbRecord {
    pub(in super::super) protected_size: u64,
    pub(in super::super) sector_size: u64,
    pub(in super::super) n_data: usize,
    pub(in super::super) n_rec: usize,
    pub(in super::super) stripes: Vec<RbStripeInfo>,
}

/// Validates a candidate official RAR5 `{RB}` recovery block at `block_off` strictly inside
/// `[0..range_end]`, streaming `raw[12..rec_block_size]` through `scratch` to verify its
/// standard ECMA-182 CRC-64 without holding parity bytes in RAM.
fn validate_rb_block_at(
    file: &mut File,
    file_len: u64,
    range_end: u64,
    block_off: u64,
    scratch: &mut [u8],
    cancel: Option<&AtomicBool>,
) -> Result<Option<ValidatedRbBlock>> {
    let Some(fixed_end) = block_off.checked_add(RAR5_RB_FIXED_HEADER_LEN as u64) else {
        return Ok(None);
    };
    if fixed_end > range_end || range_end > file_len {
        return Ok(None);
    }

    let mut hdr = [0u8; RAR5_RB_FIXED_HEADER_LEN];
    read_exact_at(file, block_off, &mut hdr)?;
    if &hdr[0..4] != RAR5_RB_MAGIC {
        return Ok(None);
    }

    let block_crc64 = u64::from_le_bytes(hdr[4..12].try_into().unwrap());
    let rec_block_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
    let header_size = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    let version = hdr[20];
    let subtype = hdr[21];
    let slice_offset = u64::from_le_bytes(hdr[22..30].try_into().unwrap());
    let _last_slice_len = u32::from_le_bytes(hdr[30..34].try_into().unwrap());
    let protected_size = u64::from_le_bytes(hdr[34..42].try_into().unwrap());
    let sector_size = u64::from_le_bytes(hdr[42..50].try_into().unwrap());
    let total_rec_slice_bytes = u64::from_le_bytes(hdr[50..58].try_into().unwrap());
    let n_data = u16::from_le_bytes(hdr[58..60].try_into().unwrap()) as usize;
    let n_rec = u16::from_le_bytes(hdr[60..62].try_into().unwrap()) as usize;
    let rec_idx = u16::from_le_bytes(hdr[62..64].try_into().unwrap()) as usize;

    if version != 1 || subtype != 1 {
        return Ok(None);
    }
    if n_data == 0 || n_rec == 0 || n_data + n_rec > 65535 || rec_idx >= n_rec {
        return Ok(None);
    }
    let expected_header_size = (RAR5_RB_FIXED_HEADER_LEN as u64) + ((n_data as u64) + 1) * 8;
    if (header_size as u64) != expected_header_size {
        return Ok(None);
    }
    if rec_block_size <= header_size {
        return Ok(None);
    }
    let slice_len = (rec_block_size - header_size) as usize;
    if !(2..=RAR5_RB_MAX_SLICE_LEN).contains(&slice_len) || !slice_len.is_multiple_of(2) {
        return Ok(None);
    }
    if total_rec_slice_bytes < (rec_block_size as u64) {
        return Ok(None);
    }
    if protected_size == 0 || protected_size >= file_len {
        return Ok(None);
    }
    if sector_size == 0 || !sector_size.is_multiple_of(2) {
        return Ok(None);
    }
    if slice_offset >= sector_size {
        return Ok(None);
    }
    if slice_offset
        .checked_add(slice_len as u64)
        .is_none_or(|end| end > sector_size)
    {
        return Ok(None);
    }
    let Some(prev_full) = ((n_data - 1) as u64).checked_mul(sector_size) else {
        return Ok(None);
    };
    if prev_full >= protected_size || protected_size.div_ceil(sector_size) != n_data as u64 {
        return Ok(None);
    }
    if block_off < protected_size {
        return Ok(None);
    }
    let Some(block_end) = block_off.checked_add(rec_block_size as u64) else {
        return Ok(None);
    };
    if block_end > range_end {
        return Ok(None);
    }

    let hashes_offset = fixed_end;
    let hashes_len = (n_data as u64) * 8;
    let parity_offset = block_off + (header_size as u64);

    // Verify standard ECMA-182 CRC-64 over `raw[12..rec_block_size]` while fingerprinting
    // `data_hashes` and extracting the 8-byte `rr_id`. Use a single contiguous read into
    // `scratch` when the block fits (covers standard <=64 KiB stripes), streaming otherwise.
    let crc_payload_len = (rec_block_size - 12) as usize;
    let (calc_crc64, hashes_digest, rr_id) = if crc_payload_len <= scratch.len() {
        let fixed_tail_len = RAR5_RB_FIXED_HEADER_LEN - 12; // 52
        scratch[..fixed_tail_len].copy_from_slice(&hdr[12..RAR5_RB_FIXED_HEADER_LEN]);
        read_exact_at(
            file,
            hashes_offset,
            &mut scratch[fixed_tail_len..crc_payload_len],
        )?;
        let calc = crc64_ecma_std(&scratch[..crc_payload_len]);
        if calc != block_crc64 {
            return Ok(None);
        }
        let hashes_end = fixed_tail_len + (hashes_len as usize);
        let hashes_slice = &scratch[fixed_tail_len..hashes_end];
        let digest = (crc64_ecma_std(hashes_slice), crc32fast::hash(hashes_slice));
        let rr_id: [u8; 8] = scratch[hashes_end..hashes_end + 8].try_into().unwrap();
        (calc, digest, rr_id)
    } else {
        let mut block_crc = crc64_ecma_update(!0u64, &hdr[12..RAR5_RB_FIXED_HEADER_LEN]);
        let mut hashes_crc64 = !0u64;
        let mut hashes_crc32 = crc32fast::Hasher::new();

        file.seek(SeekFrom::Start(hashes_offset))?;
        let mut rem = hashes_len;
        while rem > 0 {
            check_cancel(cancel)?;
            let to_read = rem.min(scratch.len() as u64) as usize;
            file.read_exact(&mut scratch[..to_read])?;
            block_crc = crc64_ecma_update(block_crc, &scratch[..to_read]);
            hashes_crc64 = crc64_ecma_update(hashes_crc64, &scratch[..to_read]);
            hashes_crc32.update(&scratch[..to_read]);
            rem -= to_read as u64;
        }

        let mut rr_id = [0u8; 8];
        file.read_exact(&mut rr_id)?;
        block_crc = crc64_ecma_update(block_crc, &rr_id);

        let mut parity_rem = slice_len as u64;
        while parity_rem > 0 {
            check_cancel(cancel)?;
            let to_read = parity_rem.min(scratch.len() as u64) as usize;
            file.read_exact(&mut scratch[..to_read])?;
            block_crc = crc64_ecma_update(block_crc, &scratch[..to_read]);
            parity_rem -= to_read as u64;
        }

        (!block_crc, (!hashes_crc64, hashes_crc32.finalize()), rr_id)
    };

    if calc_crc64 != block_crc64 {
        return Ok(None);
    }

    Ok(Some(ValidatedRbBlock {
        block_offset: block_off,
        rec_block_size,
        hashes_offset,
        parity_offset,
        slice_offset,
        slice_len,
        protected_size,
        sector_size,
        n_data,
        n_rec,
        rec_idx,
        rr_id,
        hashes_digest,
    }))
}

/// Collects all CRC-64-validated `{RB}` blocks inside `[range_start..range_end]`.
///
/// Adjacent intact `{RB}` blocks are stepped directly by `rec_block_size` without rescanning
/// parity bytes; whenever a block is corrupted or non-`{RB}` data is encountered, streaming
/// `SCAN_CHUNK_SIZE` window scanning locates the next intact `{RB}` block so corruption inside
/// one `{RB}` block never aborts discovery of later intact blocks.
fn scan_rb_blocks_in_range(
    file: &mut File,
    file_len: u64,
    range_start: u64,
    range_end: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<ValidatedRbBlock>> {
    if range_end <= range_start || range_end - range_start < RAR5_RB_FIXED_HEADER_LEN as u64 {
        return Ok(Vec::new());
    }

    let mut blocks = Vec::new();
    let mut scratch = vec![0u8; 128 * 1024];
    let overlap = RAR5_RB_MAGIC.len() - 1;
    let mut scan_buf = vec![0u8; SCAN_CHUNK_SIZE + overlap];
    let mut pos = range_start;

    while pos + (RAR5_RB_FIXED_HEADER_LEN as u64) <= range_end {
        check_cancel(cancel)?;

        // Fast contiguous advance: test `pos` directly first.
        if let Some(blk) =
            validate_rb_block_at(file, file_len, range_end, pos, &mut scratch, cancel)?
        {
            let next_pos = blk.block_offset + (blk.rec_block_size as u64);
            blocks.push(blk);
            pos = next_pos;
            continue;
        }

        // Stream-scan `[pos + 1..range_end)` in 64 KiB windows with 3-byte overlap for b"{RB}".
        let mut chunk_pos = pos + 1;
        let mut valid_prefix = 0usize;
        let mut found_jump: Option<u64> = None;

        while chunk_pos < range_end {
            check_cancel(cancel)?;
            let to_read = (range_end - chunk_pos).min(SCAN_CHUNK_SIZE as u64) as usize;
            file.seek(SeekFrom::Start(chunk_pos))?;
            file.read_exact(&mut scan_buf[valid_prefix..valid_prefix + to_read])?;
            let window_len = valid_prefix + to_read;
            let window_base = chunk_pos - (valid_prefix as u64);

            let mut search_from = 0usize;
            while search_from + RAR5_RB_MAGIC.len() <= window_len {
                let Some(rel) = scan_buf[search_from..window_len]
                    .windows(RAR5_RB_MAGIC.len())
                    .position(|w| w == RAR5_RB_MAGIC)
                else {
                    break;
                };
                let match_in_window = search_from + rel;
                let cand_off = window_base + (match_in_window as u64);
                if cand_off + (RAR5_RB_FIXED_HEADER_LEN as u64) > range_end {
                    break;
                }
                if let Some(blk) =
                    validate_rb_block_at(file, file_len, range_end, cand_off, &mut scratch, cancel)?
                {
                    let next_pos = blk.block_offset + (blk.rec_block_size as u64);
                    blocks.push(blk);
                    found_jump = Some(next_pos);
                    break;
                }
                search_from = match_in_window + 1;
            }

            if found_jump.is_some() {
                break;
            }

            if window_len >= overlap {
                scan_buf.copy_within(window_len - overlap..window_len, 0);
                valid_prefix = overlap;
            } else {
                valid_prefix = window_len;
            }
            chunk_pos += to_read as u64;
        }

        match found_jump {
            Some(next_pos) => pos = next_pos,
            None => break,
        }
    }

    Ok(blocks)
}

/// Groups validated `{RB}` blocks by `(protected_size, sector_size, n_data, n_rec, rr_id)`,
/// selects the dominant group, organizes deduplicated stripes by `slice_offset` with consistent
/// `slice_len` and `data_hashes`, and requires full contiguous coverage of `[0..sector_size)`.
fn organize_rb_record(blocks: Vec<ValidatedRbBlock>) -> Result<Option<Rar5RbRecord>> {
    if blocks.is_empty() {
        return Ok(None);
    }

    let mut groups: BTreeMap<RbGroupKey, Vec<ValidatedRbBlock>> = BTreeMap::new();
    for blk in blocks {
        let key = RbGroupKey {
            protected_size: blk.protected_size,
            sector_size: blk.sector_size,
            n_data: blk.n_data,
            n_rec: blk.n_rec,
            rr_id: blk.rr_id,
        };
        groups.entry(key).or_default().push(blk);
    }

    struct RankedRbGroup {
        rank: (usize, u64, u64),
        key: RbGroupKey,
        blocks: Vec<ValidatedRbBlock>,
    }

    let mut best_group: Option<RankedRbGroup> = None;
    for (key, grp) in groups {
        let mut unique_slots = BTreeSet::new();
        let mut max_off = 0u64;
        for blk in &grp {
            unique_slots.insert((blk.slice_offset, blk.rec_idx));
            max_off = max_off.max(blk.block_offset);
        }
        let rank = (unique_slots.len(), key.protected_size, max_off);
        if best_group.as_ref().is_none_or(|best| rank > best.rank) {
            best_group = Some(RankedRbGroup {
                rank,
                key,
                blocks: grp,
            });
        }
    }

    let Some(RankedRbGroup {
        key,
        blocks: chosen_blocks,
        ..
    }) = best_group
    else {
        return Ok(None);
    };

    let mut by_slice_offset: BTreeMap<u64, Vec<ValidatedRbBlock>> = BTreeMap::new();
    for blk in chosen_blocks {
        by_slice_offset
            .entry(blk.slice_offset)
            .or_default()
            .push(blk);
    }

    type StripeVariantKey = (usize, (u64, u32));
    struct RankedStripeVariant {
        rank: (usize, u64),
        slice_len: usize,
        by_rec: BTreeMap<usize, RbStripeBlock>,
    }
    let mut stripes_map: BTreeMap<u64, RbStripeInfo> = BTreeMap::new();
    for (slice_offset, candidates) in by_slice_offset {
        let mut variants: BTreeMap<StripeVariantKey, BTreeMap<usize, RbStripeBlock>> =
            BTreeMap::new();
        for blk in candidates {
            let vkey = (blk.slice_len, blk.hashes_digest);
            variants
                .entry(vkey)
                .or_default()
                .entry(blk.rec_idx)
                .or_insert(RbStripeBlock {
                    rec_idx: blk.rec_idx,
                    hashes_offset: blk.hashes_offset,
                    parity_offset: blk.parity_offset,
                    block_offset: blk.block_offset,
                });
        }

        let mut best_variant: Option<RankedStripeVariant> = None;
        for ((slice_len, _), by_rec) in variants {
            let max_off = by_rec.values().map(|b| b.block_offset).max().unwrap_or(0);
            let rank = (by_rec.len(), max_off);
            if best_variant.as_ref().is_none_or(|best| rank > best.rank) {
                best_variant = Some(RankedStripeVariant {
                    rank,
                    slice_len,
                    by_rec,
                });
            }
        }

        if let Some(RankedStripeVariant {
            slice_len, by_rec, ..
        }) = best_variant
        {
            stripes_map.insert(
                slice_offset,
                RbStripeInfo {
                    slice_offset,
                    slice_len,
                    rec_blocks: by_rec.into_values().collect(),
                },
            );
        }
    }

    // Require full contiguous stripe coverage across `[0..sector_size)`.
    let mut expected = 0u64;
    let mut stripes = Vec::with_capacity(stripes_map.len());
    for (slice_offset, stripe) in stripes_map {
        if slice_offset != expected {
            return Ok(None);
        }
        expected = expected
            .checked_add(stripe.slice_len as u64)
            .ok_or_else(|| NzbError::Archive("RAR5 {RB} stripe offset overflow".into()))?;
        stripes.push(stripe);
    }
    if expected != key.sector_size || stripes.is_empty() {
        return Ok(None);
    }

    Ok(Some(Rar5RbRecord {
        protected_size: key.protected_size,
        sector_size: key.sector_size,
        n_data: key.n_data,
        n_rec: key.n_rec,
        stripes,
    }))
}

/// Discovers a complete official RAR5 `{RB}` recovery record in `file`.
///
/// Tries walking intact RAR5 headers to locate `HEAD_SERVICE "RR"` first, scanning the entire RR
/// payload even if individual `{RB}` blocks inside it are corrupted. Falls back to a full-file
/// streaming scan when sector 0, archive headers, `-hp` encryption, or the `HEAD_SERVICE "RR"`
/// header prevent header walking.
pub(in super::super) fn find_rar5_rb_record(
    file: &mut File,
    file_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<Option<Rar5RbRecord>> {
    if file_len < (RAR5_RB_FIXED_HEADER_LEN as u64) + 16 {
        return Ok(None);
    }

    match search_rar5_rr_service_payloads(file, file_len, cancel, |f, start, end| {
        let blocks = scan_rb_blocks_in_range(f, file_len, start, end, cancel)?;
        organize_rb_record(blocks)
    })? {
        Rar5RrServiceSearch::LegacyRr5 => return Ok(None),
        Rar5RrServiceSearch::Found(rec) => return Ok(Some(rec)),
        Rar5RrServiceSearch::NotFound => {}
    }

    // Fallback scan: stream-scan the entire file for `{RB}` blocks so corruption in sector 0,
    // `HEAD_MAIN`, `HEAD_SERVICE "RR"`, or `-hp` encrypted headers cannot prevent recovery.
    let blocks = scan_rb_blocks_in_range(file, file_len, 0, file_len, cancel)?;
    organize_rb_record(blocks)
}

/// Repairs damaged data sectors in a RAR5 archive using an official `{RB}` GF(2^16) Cauchy
/// Reed-Solomon recovery record.
pub(super) fn repair_rar5_rb_recovery_record(
    path: &Path,
    mut src_file: File,
    rr: Rar5RbRecord,
    cancel: Option<&AtomicBool>,
) -> Result<usize> {
    let hashes_byte_len = rr
        .n_data
        .checked_mul(8)
        .ok_or_else(|| NzbError::Archive("RAR5 {RB} hash table size overflow".into()))?;

    let mut tmp_path_opt: Option<PathBuf> = None;
    let mut tmp_file_opt: Option<File> = None;
    let mut guard = TempFilesGuard::new(Vec::new());
    let mut repaired_sectors = 0usize;

    let mut raw_hashes = vec![0u8; hashes_byte_len];
    let mut expected_hashes = vec![0u64; rr.n_data];
    let mut is_damaged = vec![false; rr.n_data];

    for stripe in &rr.stripes {
        check_cancel(cancel)?;
        let slice_len = stripe.slice_len;
        if stripe.rec_blocks.is_empty() {
            return Ok(0);
        }

        // Load expected per-sector uninverted ECMA-182 CRC-64 hashes for this stripe.
        read_exact_at(
            &mut src_file,
            stripe.rec_blocks[0].hashes_offset,
            &mut raw_hashes,
        )?;
        for (dst, chunk) in expected_hashes
            .iter_mut()
            .zip(raw_hashes.as_chunks::<8>().0)
        {
            *dst = u64::from_le_bytes(*chunk);
        }

        // Verify every data sector slice in this stripe against its expected CRC-64.
        let mut slice_buf = vec![0u8; slice_len];
        let mut damaged_data = Vec::new();
        is_damaged.fill(false);

        for (s, &expected_hash) in expected_hashes.iter().enumerate() {
            if (s & 0x1F) == 0 {
                check_cancel(cancel)?;
            }
            let Some(off) = (s as u64)
                .checked_mul(rr.sector_size)
                .and_then(|base| base.checked_add(stripe.slice_offset))
            else {
                return Ok(0);
            };
            if off >= rr.protected_size {
                continue;
            }
            let actual_len = (rr.protected_size - off).min(slice_len as u64) as usize;
            read_exact_at(&mut src_file, off, &mut slice_buf[..actual_len])?;
            if crc64_ecma_uninit(&slice_buf[..actual_len]) != expected_hash {
                damaged_data.push(s);
                is_damaged[s] = true;
            }
        }

        if damaged_data.is_empty() {
            continue;
        }

        let m = damaged_data.len();
        if stripe.rec_blocks.len() < m {
            // Insufficient intact recovery blocks for this stripe; abort without modifying original.
            return Ok(0);
        }

        // Confirm byte-exact `data_hashes` equality across the `m` recovery blocks we will use.
        let mut used_recs: Vec<&RbStripeBlock> = Vec::with_capacity(m);
        used_recs.push(&stripe.rec_blocks[0]);
        if used_recs.len() < m {
            let mut cmp_hashes = vec![0u8; hashes_byte_len];
            for blk in &stripe.rec_blocks[1..] {
                check_cancel(cancel)?;
                read_exact_at(&mut src_file, blk.hashes_offset, &mut cmp_hashes)?;
                if cmp_hashes == raw_hashes {
                    used_recs.push(blk);
                    if used_recs.len() == m {
                        break;
                    }
                }
            }
        }
        if used_recs.len() < m {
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

        let rec_indices: Vec<usize> = used_recs.iter().map(|b| b.rec_idx).collect();
        let rs_rows = build_cauchy_rows_gf65536(rr.n_data, rr.n_rec, &rec_indices, cancel)?;

        let mut sub = vec![vec![0u16; m]; m];
        for (i, rs_row) in rs_rows.iter().enumerate() {
            for (j, &bad_d) in damaged_data.iter().enumerate() {
                sub[i][j] = rs_row[bad_d];
            }
        }
        let inv_sub = invert_matrix_gf65536(sub, cancel)?;

        // Bound RHS buffer memory to ~16 MiB while keeping all normal repairs single-pass.
        let col_chunk_len = ((16 * 1024 * 1024) / m).clamp(2, slice_len) & !1;
        let single_pass = col_chunk_len >= slice_len;
        let mut rhs = vec![vec![0u8; col_chunk_len]; m];
        let mut sector_buf = vec![0u8; col_chunk_len];
        let mut out_chunk = vec![0u8; col_chunk_len];
        let mut sector_crcs = vec![0u64; m];

        let mut col_off = 0usize;
        while col_off < slice_len {
            check_cancel(cancel)?;
            let col_len = (slice_len - col_off).min(col_chunk_len);

            // Initialize RHS buffers with intact parity slices.
            for (i, blk) in used_recs.iter().enumerate() {
                check_cancel(cancel)?;
                read_exact_at(
                    &mut src_file,
                    blk.parity_offset + (col_off as u64),
                    &mut rhs[i][..col_len],
                )?;
            }

            // Subtract contributions of all intact data sectors (zero-padded past actual_len).
            for (d, &damaged) in is_damaged.iter().enumerate() {
                if damaged {
                    continue;
                }
                if (d & 0x1F) == 0 {
                    check_cancel(cancel)?;
                }
                let off = (d as u64) * rr.sector_size + stripe.slice_offset;
                if off >= rr.protected_size {
                    continue;
                }
                let actual_len = (rr.protected_size - off).min(slice_len as u64) as usize;
                if col_off >= actual_len {
                    continue;
                }
                let read_len = (actual_len - col_off).min(col_len);
                read_exact_at(
                    &mut src_file,
                    off + (col_off as u64),
                    &mut sector_buf[..read_len],
                )?;
                if read_len < col_len {
                    sector_buf[read_len..col_len].fill(0);
                }
                for i in 0..m {
                    gf65536_mul_acc(
                        &mut rhs[i][..col_len],
                        &sector_buf[..col_len],
                        rs_rows[i][d],
                    );
                }
            }

            // Reconstruct each damaged sector slice, verifying zero padding and CRC-64.
            for (j, &bad_d) in damaged_data.iter().enumerate() {
                check_cancel(cancel)?;
                out_chunk[..col_len].fill(0);
                for i in 0..m {
                    gf65536_mul_acc(&mut out_chunk[..col_len], &rhs[i][..col_len], inv_sub[j][i]);
                }

                let off = (bad_d as u64) * rr.sector_size + stripe.slice_offset;
                let actual_len = (rr.protected_size - off).min(slice_len as u64) as usize;
                let data_in_chunk = actual_len.saturating_sub(col_off).min(col_len);
                if data_in_chunk < col_len
                    && out_chunk[data_in_chunk..col_len].iter().any(|&b| b != 0)
                {
                    return Ok(0);
                }
                if data_in_chunk > 0 {
                    sector_crcs[j] = crc64_ecma_update(sector_crcs[j], &out_chunk[..data_in_chunk]);
                    if single_pass && sector_crcs[j] != expected_hashes[bad_d] {
                        return Ok(0);
                    }
                    tmp_file.seek(SeekFrom::Start(off + (col_off as u64)))?;
                    tmp_file.write_all(&out_chunk[..data_in_chunk])?;
                }
            }

            col_off += col_len;
        }

        if !single_pass {
            for (j, &bad_d) in damaged_data.iter().enumerate() {
                if sector_crcs[j] != expected_hashes[bad_d] {
                    return Ok(0);
                }
            }
        }
        repaired_sectors += m;
    }

    let (Some(mut tmp_file), Some(tmp_path)) = (tmp_file_opt, tmp_path_opt) else {
        return Ok(0);
    };
    if repaired_sectors == 0 {
        return Ok(0);
    }

    tmp_file.flush()?;
    if !verify_rar5_archive_structure(&tmp_path, cancel)? {
        // When `HEAD_SERVICE "RR"` (starting at `protected_size`) or `HEAD_ENDARC` is itself
        // damaged outside the RR-protected range, full-file RAR5 header parsing fails at
        // `protected_size` even though every protected block in `[0..protected_size)` was
        // restored cleanly. Match official `rar r` by truncating the corrupt unprotected tail
        // only when the entire protected prefix validates cleanly.
        if !verify_rar5_protected_prefix(&mut tmp_file, rr.protected_size, cancel)? {
            return Ok(0);
        }
        tmp_file.set_len(rr.protected_size)?;
        tmp_file.flush()?;
        if !verify_rar5_archive_structure(&tmp_path, cancel)? {
            return Ok(0);
        }
    }

    tmp_file.sync_data()?;
    drop(tmp_file);
    drop(src_file);

    fs::rename(&tmp_path, path)?;
    guard.disarm();

    Ok(repaired_sectors)
}
