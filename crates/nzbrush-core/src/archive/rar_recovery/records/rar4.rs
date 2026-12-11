//! RAR4 archive structure verification and embedded `Protect+` (`0x7A` `"RR"` / `0x78`) recovery records.

use super::super::super::rar::RAR4_SIGNATURE;
use super::super::galois::*;
use crate::error::{NzbError, Result};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone)]
pub(in super::super) struct Rar4ArchiveStructure {
    main_header: Option<(u64, u16)>,
    pub(in super::super) endarc: Option<(u64, u64)>,
}

/// Validates RAR4 signature, every block header CRC16, payload bounds, and (when requested)
/// `HEAD_ENDARC` `EARC_DATACRC`.
///
/// Returns `Ok(Some(structure))` when the archive headers are structurally intact, or `Ok(None)`
/// if any signature, header CRC16, truncation, or `EARC_DATACRC` check fails.
pub(in super::super) fn inspect_rar4_archive(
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

// ============================================================================
// RAR4 Embedded Recovery Record (Protect+ / 0x7A "RR" & 0x78 PROTECT_HEAD)
// ============================================================================

#[derive(Debug, Clone)]
pub(in super::super) struct Rar4ProtectRecord {
    rr_header_offset: u64,
    payload_offset: u64,
    pub(in super::super) protected_end: u64,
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

pub(in super::super) fn find_rar4_protect_record(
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
            let new_flags = u16::from_le_bytes([main_hdr[3], main_hdr[4]]) | RAR4_MHD_PROTECT;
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
