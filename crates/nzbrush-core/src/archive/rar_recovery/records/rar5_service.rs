//! RAR5 structure verification, `HEAD_SERVICE "RR"` parser, and legacy `RR5\0` GF(2^8) recovery records.

use super::super::super::rar::{parse_rar_volume_headers_from_file_cancellable, RAR5_SIGNATURE};
use super::super::galois::*;
use crate::error::{NzbError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

/// Validates RAR5 archive headers via the core RAR5 header parser, propagating cancellation.
///
/// Also accepts encrypted-header (`-hp`) RAR5 archives whose `RAR5_SIGNATURE` and CRC32-verified
/// `HEAD_CRYPT` block at offset 8 are intact, even when header parsing without a password returns
/// an error.
pub(in super::super) fn verify_rar5_archive_structure(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    match parse_rar_volume_headers_from_file_cancellable(path, None, cancel) {
        Ok(info) => Ok(info.is_rar5),
        Err(NzbError::Cancelled) => Err(NzbError::Cancelled),
        Err(_) => {
            let mut f = File::open(path)?;
            let file_len = f.metadata()?.len();
            if file_len < 16 {
                return Ok(false);
            }
            let mut sig = [0u8; 8];
            read_exact_at(&mut f, 0, &mut sig)?;
            if &sig != RAR5_SIGNATURE {
                return Ok(false);
            }
            Ok(matches!(
                parse_rar5_service_header_at(&mut f, file_len, 8)?,
                Some((hdr, _)) if hdr.head_type == RAR5_HEAD_CRYPT
            ))
        }
    }
}

/// Validates that the protected prefix `[0..protected_size)` of a RAR5 archive starts with
/// `RAR5_SIGNATURE` and consists solely of CRC32-verified RAR5 blocks ending cleanly at
/// `protected_size` (or begins with a CRC32-verified `HEAD_CRYPT` block for `-hp` archives).
pub(super) fn verify_rar5_protected_prefix(
    file: &mut File,
    protected_size: u64,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    if protected_size < 16 {
        return Ok(false);
    }
    let mut sig = [0u8; 8];
    read_exact_at(file, 0, &mut sig)?;
    if &sig != RAR5_SIGNATURE {
        return Ok(false);
    }
    let Some((first_hdr, first_next)) = parse_rar5_service_header_at(file, protected_size, 8)?
    else {
        return Ok(false);
    };
    if first_hdr.head_type == RAR5_HEAD_CRYPT {
        return Ok(true);
    }
    let mut saw_main = first_hdr.head_type == RAR5_HEAD_MAIN;
    if first_hdr.head_type == RAR5_HEAD_ENDARC {
        return Ok(saw_main);
    }
    if first_next <= 8 {
        return Ok(false);
    }
    let mut pos = first_next;
    while pos < protected_size {
        check_cancel(cancel)?;
        let Some((hdr, next_off)) = parse_rar5_service_header_at(file, protected_size, pos)? else {
            return Ok(false);
        };
        if hdr.head_type == RAR5_HEAD_MAIN {
            saw_main = true;
        } else if hdr.head_type == RAR5_HEAD_ENDARC {
            return Ok(saw_main);
        }
        if next_off <= pos {
            return Ok(false);
        }
        pos = next_off;
    }
    Ok(saw_main && pos == protected_size)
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
pub(in super::super) struct Rar5RrRecord {
    sector_size: usize,
    rec_per_group: usize,
    total_data_sectors: usize,
    total_rec_sectors: usize,
    pub(in super::super) protected_bytes: u64,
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

pub(in super::super) fn find_rar5_rr_record(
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

    let payload_len =
        RAR5_RR_HEADER_LEN + data_crcs.len() * 4 + rec_crcs.len() * 4 + rec_sectors_data.len();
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

pub(super) enum Rar5RrServiceSearch<T> {
    LegacyRr5,
    Found(T),
    NotFound,
}

/// Walks intact RAR5 headers from offset 8 looking for `HEAD_SERVICE "RR"` payloads.
/// Returns `LegacyRr5` immediately if a legacy `RR5\0` service record is validated, or
/// invokes `on_payload(file, payload_offset, payload_end)` for each non-legacy RR service block.
pub(super) fn search_rar5_rr_service_payloads<T>(
    file: &mut File,
    file_len: u64,
    cancel: Option<&AtomicBool>,
    mut on_payload: impl FnMut(&mut File, u64, u64) -> Result<Option<T>>,
) -> Result<Rar5RrServiceSearch<T>> {
    let mut sig = [0u8; 8];
    read_exact_at(file, 0, &mut sig)?;
    if &sig != RAR5_SIGNATURE {
        return Ok(Rar5RrServiceSearch::NotFound);
    }
    let mut pos = 8u64;
    while pos < file_len {
        check_cancel(cancel)?;
        match parse_rar5_service_header_at(file, file_len, pos)? {
            Some((svc, next_off)) => {
                if svc.head_type == RAR5_HEAD_CRYPT {
                    break;
                }
                if svc.name == b"RR" && svc.data_size >= 4 {
                    if validate_rar5_rr_service(file, file_len, &svc)?.is_some() {
                        return Ok(Rar5RrServiceSearch::LegacyRr5);
                    }
                    let payload_end = svc
                        .payload_offset
                        .checked_add(svc.data_size)
                        .unwrap_or(file_len)
                        .min(file_len);
                    if let Some(found) = on_payload(file, svc.payload_offset, payload_end)? {
                        return Ok(Rar5RrServiceSearch::Found(found));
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
    Ok(Rar5RrServiceSearch::NotFound)
}

pub(super) fn repair_rar5_rr_recovery_record(
    path: &Path,
    mut src_file: File,
    rr: Rar5RrRecord,
    cancel: Option<&AtomicBool>,
) -> Result<usize> {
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
            let expected_rcrc = u32::from_le_bytes(crc_bytes[4 * r..4 * r + 4].try_into().unwrap());
            let roff = rr.rec_data_offset + ((rec_group_start + r) as u64) * (sector_size as u64);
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
            let roff = rr.rec_data_offset + ((rec_group_start + r) as u64) * (sector_size as u64);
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
