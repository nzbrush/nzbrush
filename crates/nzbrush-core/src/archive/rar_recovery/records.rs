use std::collections::BTreeMap;
use super::galois::*;
use crate::error::{NzbError, Result};
use super::super::rar::{parse_rar_volume_headers_from_file_cancellable, RAR4_SIGNATURE, RAR5_SIGNATURE};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

#[derive(Debug, Clone)]
pub(super) struct Rar4ArchiveStructure {
    main_header: Option<(u64, u16)>,
    pub(super) endarc: Option<(u64, u64)>,
}

/// Validates RAR4 signature, every block header CRC16, payload bounds, and (when requested)
/// `HEAD_ENDARC` `EARC_DATACRC`.
///
/// Returns `Ok(Some(structure))` when the archive headers are structurally intact, or `Ok(None)`
/// if any signature, header CRC16, truncation, or `EARC_DATACRC` check fails.
pub(super) fn inspect_rar4_archive(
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
pub(super) fn verify_rar5_archive_structure(path: &Path, cancel: Option<&AtomicBool>) -> Result<bool> {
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
pub(super) struct Rar4ProtectRecord {
    rr_header_offset: u64,
    payload_offset: u64,
    pub(super) protected_end: u64,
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

pub(super) fn find_rar4_protect_record(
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
pub(super) struct Rar5RrRecord {
    sector_size: usize,
    rec_per_group: usize,
    total_data_sectors: usize,
    total_rec_sectors: usize,
    pub(super) protected_bytes: u64,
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

pub(super) fn find_rar5_rr_record(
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
