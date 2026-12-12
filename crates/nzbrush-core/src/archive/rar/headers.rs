use super::codec::{rar5_dict_size, RAR4_DICT_SIZE};
use super::crypto::{
    aes_cbc_decrypt, is_cancelled, rar4_derive_aes128_key_iv_cached, rar5_derive_keys,
    rar5_derive_keys_cached, RarKeyCache,
};
use super::lz::decode_rar4_unicode_name;
use crate::error::{NzbError, Result};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

pub const RAR4_SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
pub const RAR5_SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

pub(super) const RAR5_HEAD_MAIN: u64 = 1;
pub(super) const RAR5_HEAD_FILE: u64 = 2;
const RAR5_HEAD_CRYPT: u64 = 4;
pub(super) const RAR5_HEAD_ENDARC: u64 = 5;

pub(super) const RAR5_HFL_EXTRA: u64 = 0x0001;
pub(super) const RAR5_HFL_DATA: u64 = 0x0002;
pub(super) const RAR5_HFL_SPLITBEFORE: u64 = 0x0008;
pub(super) const RAR5_HFL_SPLITAFTER: u64 = 0x0010;

pub(super) const RAR5_MHFL_VOLUME: u64 = 0x0001;
pub(super) const RAR5_MHFL_VOLNUMBER: u64 = 0x0002;
pub(super) const RAR5_EARC_NEXT_VOLUME: u64 = 0x0001;

const RAR5_FHFL_DIRECTORY: u64 = 0x0001;
const RAR5_FHFL_UTIME: u64 = 0x0002;
pub(super) const RAR5_FHFL_CRC32: u64 = 0x0004;
const RAR5_FHFL_UNPUNKNOWN: u64 = 0x0008;

pub(super) const RAR5_FHEXTRA_CRYPT: u64 = 0x01;
const RAR5_FHEXTRA_HASH: u64 = 0x02;
const RAR5_HTYPE_BLAKE2: u64 = 0x00;
pub(super) const RAR5_FHCRYPT_PSWCHECK: u64 = 0x0001;
pub(super) const RAR5_FHCRYPT_CHKSUM: u64 = 0x0002;
const MAX_RAR5_HEADER_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Rar5EncryptionInfo {
    pub lg2_count: u8,
    pub salt: [u8; 16],
    pub iv: [u8; 16],
    pub pw_check: Option<([u8; 8], [u8; 4])>,
    pub use_hash_key: bool,
}

#[derive(Debug, Clone)]
pub struct UnifiedRarChunk {
    pub is_rar5: bool,
    pub filename: String,
    pub unpacked_size: u64,
    pub unp_unknown: bool,
    pub file_crc32: u32,
    pub has_crc32: bool,
    pub blake2sp: Option<[u8; 32]>,
    /// Compression method: 0 = store (RAR5) / 0x30 = store (RAR4); >0 = compressed
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
    /// Dictionary size in bytes the archiver declared for this file (RAR4: 4 MiB format maximum).
    pub dict_size: u64,
    pub split_before: bool,
    pub split_after: bool,
    pub encrypted: bool,
    pub rar4_salt: Option<[u8; 8]>,
    pub rar5_crypt: Option<Rar5EncryptionInfo>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UnifiedRarVolume {
    pub is_rar5: bool,
    pub is_multivolume: bool,
    pub is_first_volume: bool,
    pub has_next_volume: bool,
    pub volume_number: Option<u64>,
    pub header_encrypted: bool,
    pub header_decrypted_ok: bool,
    pub chunks: Vec<UnifiedRarChunk>,
}

fn read_vint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *pos >= data.len() {
            return Err(NzbError::Archive("Truncated RAR5 vint".into()));
        }
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(NzbError::Archive("RAR5 vint overflow".into()))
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

/// Parse a RAR5 volume (`Rar!\x1a\x07\x01\x00`) with full CRC32 verification and encryption extra records.
pub fn parse_rar5_volume(data: &[u8]) -> Result<UnifiedRarVolume> {
    parse_rar5_volume_with_password(data, None)
}

/// Parse a RAR5 volume, optionally decrypting `-hp` encrypted archive headers (`RAR5_HEAD_CRYPT`).
pub fn parse_rar5_volume_with_password(
    data: &[u8],
    password: Option<&str>,
) -> Result<UnifiedRarVolume> {
    if data.len() < 8 || &data[..8] != RAR5_SIGNATURE {
        return Err(NzbError::Archive("Not a valid RAR5 volume".into()));
    }
    let mut pos = 8usize;
    let mut is_multivolume = false;
    let mut is_first_volume = true;
    let mut has_next_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut hdr_aes_key: Option<[u8; 32]> = None;
    let mut chunks = Vec::new();

    while pos.checked_add(4).is_some_and(|end| end <= data.len()) {
        let (hdr_slice, next_data_start): (Vec<u8>, usize) = if let Some(ref key) = hdr_aes_key {
            // Encrypted RAR5 block: 16-byte IV followed by AES-256-CBC encrypted header (multiple of 16B)
            if pos.checked_add(32).is_none_or(|e| e > data.len()) {
                break;
            }
            let iv: [u8; 16] = data[pos..pos + 16].try_into().unwrap();
            let first_pt = aes_cbc_decrypt(key, &iv, &data[pos + 16..pos + 32]);
            let mut probe = 4usize;
            let head_size = match read_vint(&first_pt, &mut probe) {
                Ok(v) if v <= MAX_RAR5_HEADER_BYTES as u64 => v as usize,
                _ => {
                    return Ok(UnifiedRarVolume {
                        is_rar5: true,
                        is_multivolume,
                        is_first_volume,
                        has_next_volume: false,
                        volume_number,
                        header_encrypted: true,
                        header_decrypted_ok: false,
                        chunks: Vec::new(),
                    });
                }
            };
            let raw_hdr_len = probe + head_size;
            let enc_hdr_len = raw_hdr_len.div_ceil(16) * 16;
            let Some(enc_end) = pos
                .checked_add(16)
                .and_then(|p| p.checked_add(enc_hdr_len))
                .filter(|&e| e <= data.len())
            else {
                return Ok(UnifiedRarVolume {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
                    has_next_volume: false,
                    volume_number,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    chunks: Vec::new(),
                });
            };
            let full_pt = aes_cbc_decrypt(key, &iv, &data[pos + 16..enc_end]);
            (full_pt[..raw_hdr_len].to_vec(), enc_end)
        } else {
            let mut cur = pos + 4;
            let head_size_u64 = read_vint(data, &mut cur)?;
            if head_size_u64 > MAX_RAR5_HEADER_BYTES as u64 {
                return Err(NzbError::Archive("RAR5 header size exceeds limit".into()));
            }
            let head_size = usize::try_from(head_size_u64)
                .map_err(|_| NzbError::Archive("RAR5 header size overflow".into()))?;
            let head_end = cur
                .checked_add(head_size)
                .ok_or_else(|| NzbError::Archive("RAR5 header size overflow".into()))?;
            if head_end > data.len() {
                return Err(NzbError::Archive("Truncated RAR5 header".into()));
            }
            (data[pos..head_end].to_vec(), head_end)
        };

        let head_crc = u32::from_le_bytes(hdr_slice[0..4].try_into().unwrap());
        let mut cur = 4usize;
        let head_size = usize::try_from(read_vint(&hdr_slice, &mut cur)?)
            .map_err(|_| NzbError::Archive("RAR5 header size overflow".into()))?;
        let head_end = cur
            .checked_add(head_size)
            .filter(|&e| e <= hdr_slice.len())
            .ok_or_else(|| NzbError::Archive("Truncated RAR5 header".into()))?;
        let actual_crc = crc32fast::hash(&hdr_slice[4..head_end]);
        let hdr_slice = &hdr_slice[..head_end];
        if actual_crc != head_crc {
            if hdr_aes_key.is_some() {
                // Wrong password on header-encrypted archive
                return Ok(UnifiedRarVolume {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
                    has_next_volume: false,
                    volume_number,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    chunks: Vec::new(),
                });
            }
            return Err(NzbError::Archive(format!(
                "RAR5 header CRC32 mismatch at offset {pos}: expected {head_crc:08x}, got {actual_crc:08x}"
            )));
        }

        let head_type = read_vint(hdr_slice, &mut cur)?;
        let head_flags = read_vint(hdr_slice, &mut cur)?;
        let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
            usize::try_from(read_vint(hdr_slice, &mut cur)?)
                .map_err(|_| NzbError::Archive("RAR5 extra size overflow".into()))?
        } else {
            0
        };
        let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
            usize::try_from(read_vint(hdr_slice, &mut cur)?)
                .map_err(|_| NzbError::Archive("RAR5 data size overflow".into()))?
        } else {
            0
        };
        if extra_size > head_end.saturating_sub(cur) {
            return Err(NzbError::Archive("RAR5 extra area exceeds header".into()));
        }

        let data_end = next_data_start
            .checked_add(data_size)
            .ok_or_else(|| NzbError::Archive("RAR5 data size overflow".into()))?;
        if data_end > data.len() {
            return Err(NzbError::Archive("Truncated RAR5 data area".into()));
        }

        match head_type {
            RAR5_HEAD_CRYPT => {
                header_encrypted = true;
                let _enc_ver = read_vint(hdr_slice, &mut cur)?;
                let enc_flags = read_vint(hdr_slice, &mut cur)?;
                if head_end.saturating_sub(cur) < 17 {
                    break;
                }
                let lg2_count = hdr_slice[cur];
                cur += 1;
                let salt: [u8; 16] = hdr_slice[cur..cur + 16].try_into().unwrap();
                cur += 16;
                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                    && head_end.saturating_sub(cur) >= 12
                {
                    let chk: [u8; 8] = hdr_slice[cur..cur + 8].try_into().unwrap();
                    let csum: [u8; 4] = hdr_slice[cur + 8..cur + 12].try_into().unwrap();
                    Some((chk, csum))
                } else {
                    None
                };
                if let Some(pw) = password {
                    let (aes_key, _, derived_chk, derived_csum) =
                        rar5_derive_keys(pw, &salt, lg2_count);
                    if let Some((exp_chk, exp_csum)) = pw_check {
                        if derived_chk != exp_chk || derived_csum != exp_csum {
                            return Ok(UnifiedRarVolume {
                                is_rar5: true,
                                is_multivolume,
                                is_first_volume,
                                has_next_volume: false,
                                volume_number,
                                header_encrypted: true,
                                header_decrypted_ok: false,
                                chunks: Vec::new(),
                            });
                        }
                    }
                    hdr_aes_key = Some(aes_key);
                    header_decrypted_ok = true;
                } else {
                    break;
                }
            }
            RAR5_HEAD_MAIN => {
                let arch_flags = read_vint(hdr_slice, &mut cur)?;
                is_multivolume = (arch_flags & RAR5_MHFL_VOLUME) != 0;
                if (arch_flags & RAR5_MHFL_VOLNUMBER) != 0 {
                    let vn = read_vint(hdr_slice, &mut cur)?;
                    volume_number = Some(vn);
                    is_first_volume = vn == 0;
                } else {
                    volume_number = Some(0);
                    is_first_volume = true;
                }
            }
            RAR5_HEAD_FILE => {
                let file_flags = read_vint(hdr_slice, &mut cur)?;
                let unpacked_size = read_vint(hdr_slice, &mut cur)?;
                let unp_unknown = (file_flags & RAR5_FHFL_UNPUNKNOWN) != 0;
                let _attrs = read_vint(hdr_slice, &mut cur)?;
                if (file_flags & RAR5_FHFL_UTIME) != 0 {
                    if head_end.saturating_sub(cur) < 4 {
                        return Err(NzbError::Archive("Truncated RAR5 file mtime".into()));
                    }
                    cur += 4;
                }
                let has_crc32 = (file_flags & RAR5_FHFL_CRC32) != 0;
                let file_crc32 = if has_crc32 {
                    if head_end.saturating_sub(cur) < 4 {
                        return Err(NzbError::Archive("Truncated RAR5 file CRC32".into()));
                    }
                    let c = u32::from_le_bytes(hdr_slice[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    c
                } else {
                    0
                };
                let comp_info = read_vint(hdr_slice, &mut cur)?;
                let unp_ver = (comp_info & 0x3F) as u8;
                let is_solid = (comp_info & 0x0040) != 0;
                let method = ((comp_info >> 7) & 0x07) as u8;
                let dict_bits = ((comp_info >> 10) & 0x1F) as u32;
                let dict_size = rar5_dict_size(comp_info);
                // RAR 7.0 (unp_ver >= 1) uses DC=80 when dict > 4 GiB
                let use_large_dc = unp_ver >= 1 && dict_bits >= 15;
                let _host_os = read_vint(hdr_slice, &mut cur)?;
                let name_len = usize::try_from(read_vint(hdr_slice, &mut cur)?)
                    .map_err(|_| NzbError::Archive("RAR5 filename exceeds header".into()))?;
                let name_end = cur
                    .checked_add(name_len)
                    .filter(|&e| e <= head_end)
                    .ok_or_else(|| NzbError::Archive("RAR5 filename exceeds header".into()))?;
                let filename =
                    String::from_utf8_lossy(&hdr_slice[cur..name_end]).replace('\\', "/");
                cur = name_end;

                // Parse Extra Area for Encryption Record (0x01) and Hash Record (0x02)
                let mut crypt_info = None;
                let mut blake2sp: Option<[u8; 32]> = None;
                if extra_size > 0 {
                    let extra_start = head_end
                        .checked_sub(extra_size)
                        .filter(|&s| s >= cur)
                        .ok_or_else(|| {
                            NzbError::Archive("RAR5 extra area exceeds header".into())
                        })?;
                    let mut ex = extra_start;
                    while ex < head_end {
                        let rec_size = usize::try_from(read_vint(hdr_slice, &mut ex)?)
                            .map_err(|_| {
                                NzbError::Archive("RAR5 extra record size overflow".into())
                            })?;
                        if rec_size == 0 {
                            return Err(NzbError::Archive("Empty RAR5 extra record".into()));
                        }
                        let rec_end = ex
                            .checked_add(rec_size)
                            .filter(|&e| e <= head_end)
                            .ok_or_else(|| {
                                NzbError::Archive("RAR5 extra record exceeds header".into())
                            })?;
                        let rec_slice = &hdr_slice[..rec_end];
                        let rec_type = read_vint(rec_slice, &mut ex)?;
                        if rec_type == RAR5_FHEXTRA_CRYPT {
                            let _enc_ver = read_vint(rec_slice, &mut ex)?;
                            let enc_flags = read_vint(rec_slice, &mut ex)?;
                            if rec_end.saturating_sub(ex) >= 33 {
                                let lg2_count = rec_slice[ex];
                                ex += 1;
                                let salt: [u8; 16] = rec_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let iv: [u8; 16] = rec_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                                    && rec_end.saturating_sub(ex) >= 12
                                {
                                    let chk: [u8; 8] = rec_slice[ex..ex + 8].try_into().unwrap();
                                    let csum: [u8; 4] =
                                        rec_slice[ex + 8..ex + 12].try_into().unwrap();
                                    Some((chk, csum))
                                } else {
                                    None
                                };
                                crypt_info = Some(Rar5EncryptionInfo {
                                    lg2_count,
                                    salt,
                                    iv,
                                    pw_check,
                                    use_hash_key: (enc_flags & RAR5_FHCRYPT_CHKSUM) != 0,
                                });
                            }
                        } else if rec_type == RAR5_FHEXTRA_HASH {
                            let hash_type = read_vint(rec_slice, &mut ex)?;
                            if hash_type == RAR5_HTYPE_BLAKE2 && rec_end.saturating_sub(ex) >= 32 {
                                let digest: [u8; 32] = rec_slice[ex..ex + 32].try_into().unwrap();
                                blake2sp = Some(digest);
                            } else {
                                return Err(NzbError::Archive(format!(
                                    "Unsupported or truncated RAR5 file hash record (type={hash_type})"
                                )));
                            }
                        }
                        ex = rec_end;
                    }
                }

                if (file_flags & RAR5_FHFL_DIRECTORY) == 0 {
                    chunks.push(UnifiedRarChunk {
                        is_rar5: true,
                        filename,
                        unpacked_size,
                        unp_unknown,
                        file_crc32,
                        has_crc32,
                        blake2sp,
                        method,
                        unp_ver,
                        is_solid,
                        use_large_dc,
                        dict_size,
                        split_before: (head_flags & RAR5_HFL_SPLITBEFORE) != 0,
                        split_after: (head_flags & RAR5_HFL_SPLITAFTER) != 0,
                        encrypted: crypt_info.is_some(),
                        rar4_salt: None,
                        rar5_crypt: crypt_info,
                        data: data[next_data_start..data_end].to_vec(),
                    });
                }
            }
            RAR5_HEAD_ENDARC => {
                if cur < head_end {
                    if let Ok(endarc_flags) = read_vint(hdr_slice, &mut cur) {
                        has_next_volume = (endarc_flags & RAR5_EARC_NEXT_VOLUME) != 0;
                    }
                }
                break;
            }
            _ => {}
        }

        pos = data_end;
    }

    Ok(UnifiedRarVolume {
        is_rar5: true,
        is_multivolume,
        is_first_volume,
        has_next_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        chunks,
    })
}

/// Auto-detect and parse either RAR4 or RAR5 volume into `UnifiedRarVolume`.
pub fn parse_any_rar_volume(data: &[u8]) -> Result<UnifiedRarVolume> {
    parse_any_rar_volume_with_password(data, None)
}

/// Auto-detect and parse either RAR4 or RAR5 volume, optionally decrypting `-hp` encrypted headers.
pub fn parse_any_rar_volume_with_password(
    data: &[u8],
    password: Option<&str>,
) -> Result<UnifiedRarVolume> {
    if data.len() >= 8 && &data[..8] == RAR5_SIGNATURE {
        return parse_rar5_volume_with_password(data, password);
    }
    if data.len() >= 7 && &data[..7] == RAR4_SIGNATURE {
        return parse_rar4_unified_with_password(data, password);
    }
    Err(NzbError::Archive("Unrecognized RAR signature".into()))
}

pub(super) const RAR4_HEAD_MAIN: u8 = 0x73;
pub(super) const RAR4_HEAD_FILE: u8 = 0x74;
pub(super) const RAR4_HEAD_ENDARC: u8 = 0x7B;
pub(super) const RAR4_MHD_VOLUME: u16 = 0x0001;
pub(super) const RAR4_MHD_NEWNUMBERING: u16 = 0x0010;
const RAR4_MHD_PASSWORD: u16 = 0x0080;
pub(super) const RAR4_MHD_FIRSTVOLUME: u16 = 0x0100;
const RAR4_MHD_ENCRYPTVER: u16 = 0x0200;
pub(super) const RAR4_EARC_NEXT_VOLUME: u16 = 0x0001;
pub(super) const RAR4_EARC_DATACRC: u16 = 0x0002;
pub(super) const RAR4_EARC_REVSPACE: u16 = 0x0004;
pub(super) const RAR4_EARC_VOLNUMBER: u16 = 0x0008;
pub(super) const RAR4_HEAD_SUB: u8 = 0x7A;
pub(super) const RAR4_LHD_SPLIT_BEFORE: u16 = 0x0001;
pub(super) const RAR4_LHD_SPLIT_AFTER: u16 = 0x0002;
pub(super) const RAR4_LHD_PASSWORD: u16 = 0x0004;
const RAR4_LHD_SOLID: u16 = 0x0010;
const RAR4_LHD_DIRECTORY: u16 = 0x00E0;
pub(super) const RAR4_LHD_LARGE: u16 = 0x0100;
const RAR4_LHD_UNICODE: u16 = 0x0200;
pub(super) const RAR4_LHD_SALT: u16 = 0x0400;
pub(super) const RAR4_LHD_LONG_BLOCK: u16 = 0x8000;

pub(crate) fn is_plausible_rar4_file_chunk_fields(
    unp_ver: u8,
    method: u8,
    filename: &str,
) -> bool {
    (15..=50).contains(&unp_ver)
        && (0x30..=0x35).contains(&method)
        && !filename.is_empty()
        && !filename.contains('\0')
}

fn is_plausible_decrypted_rar4_header(
    candidate: &[u8],
    data_start_abs: u64,
    file_len: u64,
    saw_prior_block: bool,
) -> bool {
    if candidate.len() < 7 {
        return false;
    }
    let head_type = candidate[2];
    let head_flags = u16::from_le_bytes([candidate[3], candidate[4]]);
    let head_size = u16::from_le_bytes([candidate[5], candidate[6]]) as usize;
    if head_size != candidate.len() || !(0x74..=0x7B).contains(&head_type) {
        return false;
    }
    if head_type == RAR4_HEAD_FILE {
        if head_size < 32 {
            return false;
        }
        let pack_low = u32::from_le_bytes(candidate[7..11].try_into().unwrap()) as u64;
        let unp_ver = candidate[24];
        let method = candidate[25];
        let name_size = u16::from_le_bytes([candidate[26], candidate[27]]) as usize;
        if name_size == 0 {
            return false;
        }
        let (pack_size, name_start) = if (head_flags & RAR4_LHD_LARGE) != 0 {
            if head_size < 40 {
                return false;
            }
            let pack_hi = u32::from_le_bytes(candidate[32..36].try_into().unwrap()) as u64;
            ((pack_hi << 32) | pack_low, 40usize)
        } else {
            (pack_low, 32usize)
        };
        let salt_extra = if (head_flags & RAR4_LHD_SALT) != 0 {
            8usize
        } else {
            0usize
        };
        let Some(name_end) = name_start.checked_add(name_size) else {
            return false;
        };
        if name_end
            .checked_add(salt_extra)
            .is_none_or(|end| end > head_size)
        {
            return false;
        }
        let raw_name = &candidate[name_start..name_end];
        let is_unicode = (head_flags & RAR4_LHD_UNICODE) != 0;
        if !is_unicode && raw_name.contains(&0) {
            return false;
        }
        if is_unicode && raw_name[0] == 0 {
            return false;
        }
        let filename = decode_rar4_unicode_name(raw_name, is_unicode);
        if !is_plausible_rar4_file_chunk_fields(unp_ver, method, &filename) {
            return false;
        }
        return data_start_abs
            .checked_add(pack_size)
            .is_some_and(|end| end <= file_len);
    }
    if head_type == RAR4_HEAD_ENDARC {
        if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 || head_size > 64 {
            return false;
        }
        if !saw_prior_block && data_start_abs.saturating_add(32) < file_len {
            return false;
        }
        return true;
    }
    if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 {
        if head_size < 11 {
            return false;
        }
        let lo = u32::from_le_bytes(candidate[7..11].try_into().unwrap()) as u64;
        let add_size =
            if head_type == RAR4_HEAD_SUB && (head_flags & RAR4_LHD_LARGE) != 0 && head_size >= 36 {
                let hi = u32::from_le_bytes(candidate[32..36].try_into().unwrap()) as u64;
                (hi << 32) | lo
            } else {
                lo
            };
        return data_start_abs
            .checked_add(add_size)
            .is_some_and(|end| end <= file_len);
    }
    true
}

pub fn parse_rar4_unified(data: &[u8]) -> Result<UnifiedRarVolume> {
    parse_rar4_unified_with_password(data, None)
}

pub fn parse_rar4_unified_with_password(
    data: &[u8],
    password: Option<&str>,
) -> Result<UnifiedRarVolume> {
    if data.len() < 7 || &data[..7] != RAR4_SIGNATURE {
        return Err(NzbError::Archive("Not a valid RAR4 volume".into()));
    }
    let mut pos = 7usize;
    let mut is_multivolume = false;
    let mut is_first_volume = false;
    let mut has_next_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut saw_decrypted_file_or_endarc = false;
    let mut saw_any_decrypted_block = false;
    let mut decrypt_headers = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut local_key_cache = RarKeyCache::default();
    let mut chunks = Vec::new();

    while pos.checked_add(7).is_some_and(|end| end <= data.len()) {
        let (hdr_buf, data_start_abs): (Vec<u8>, usize) = if decrypt_headers {
            let Some(pw) = password else {
                break;
            };
            // RAR4 encrypted block: 8-byte salt followed by AES-128-CBC encrypted header (multiple of 16B)
            if pos.checked_add(24).is_none_or(|e| e > data.len()) {
                break;
            }
            let salt: [u8; 8] = data[pos..pos + 8].try_into().unwrap();
            let pw_long = pw.encode_utf16().count() >= 28;
            let primary_mode = confirmed_rar350_mode.unwrap_or(main_encrypt_ver < 36);
            let modes_to_try: &[bool] = if pw_long && confirmed_rar350_mode.is_none() {
                if primary_mode {
                    &[true, false]
                } else {
                    &[false, true]
                }
            } else if primary_mode {
                &[true]
            } else {
                &[false]
            };

            let mut decrypted_hdr: Option<(Vec<u8>, usize, bool)> = None;
            for &mode in modes_to_try {
                let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                    pw,
                    Some(&salt),
                    mode,
                    None,
                    Some(&mut local_key_cache),
                )?;
                let first16 = aes_cbc_decrypt(&aes_key, &iv, &data[pos + 8..pos + 24]);
                let head_size = u16::from_le_bytes([first16[5], first16[6]]) as usize;
                if head_size < 7 {
                    continue;
                }
                let enc_len = head_size.div_ceil(16) * 16;
                let Some(next_off) = pos
                    .checked_add(8)
                    .and_then(|p| p.checked_add(enc_len))
                    .filter(|&e| e <= data.len())
                else {
                    continue;
                };
                let full_pt = aes_cbc_decrypt(&aes_key, &iv, &data[pos + 8..next_off]);
                let candidate = &full_pt[..head_size];
                let head_crc = u16::from_le_bytes([candidate[0], candidate[1]]);
                let calc_crc = (crc32fast::hash(&candidate[2..head_size]) & 0xFFFF) as u16;
                if calc_crc == head_crc
                    && is_plausible_decrypted_rar4_header(
                        candidate,
                        next_off as u64,
                        data.len() as u64,
                        saw_any_decrypted_block,
                    )
                {
                    decrypted_hdr = Some((candidate.to_vec(), next_off, mode));
                    break;
                }
            }

            match decrypted_hdr {
                Some((buf, next_off, used_mode)) => {
                    saw_any_decrypted_block = true;
                    confirmed_rar350_mode = Some(used_mode);
                    (buf, next_off)
                }
                None => {
                    if saw_decrypted_file_or_endarc || !chunks.is_empty() {
                        // Trailing padding / unencrypted ENDARC after already-decrypted headers
                        break;
                    }
                    return Ok(UnifiedRarVolume {
                        is_rar5: false,
                        is_multivolume,
                        is_first_volume,
                        has_next_volume: false,
                        volume_number: None,
                        header_encrypted: true,
                        header_decrypted_ok: false,
                        chunks: Vec::new(),
                    });
                }
            }
        } else {
            let head_size = u16::from_le_bytes([data[pos + 5], data[pos + 6]]) as usize;
            let Some(head_end) = (head_size >= 7)
                .then(|| pos.checked_add(head_size))
                .flatten()
                .filter(|&e| e <= data.len())
            else {
                return Err(NzbError::Archive("Truncated RAR4 header".into()));
            };
            (data[pos..head_end].to_vec(), head_end)
        };

        let head_crc = u16::from_le_bytes([hdr_buf[0], hdr_buf[1]]);
        let head_type = hdr_buf[2];
        let head_flags = u16::from_le_bytes([hdr_buf[3], hdr_buf[4]]);
        let head_size = u16::from_le_bytes([hdr_buf[5], hdr_buf[6]]) as usize;

        let calc_crc = (crc32fast::hash(&hdr_buf[2..head_size]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            if decrypt_headers {
                if saw_decrypted_file_or_endarc || !chunks.is_empty() {
                    break;
                }
                return Ok(UnifiedRarVolume {
                    is_rar5: false,
                    is_multivolume,
                    is_first_volume,
                    has_next_volume: false,
                    volume_number: None,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    chunks: Vec::new(),
                });
            }
            return Err(NzbError::Archive(format!(
                "RAR4 header CRC mismatch at offset {pos}"
            )));
        }

        let mut add_size: u64 = if (head_flags & RAR4_LHD_LONG_BLOCK) != 0
            || head_type == RAR4_HEAD_FILE
        {
            if head_size < 11 {
                return Err(NzbError::Archive("Truncated RAR4 ADD_SIZE".into()));
            }
            let lo = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
            if head_type == RAR4_HEAD_SUB && (head_flags & RAR4_LHD_LARGE) != 0 && head_size >= 36 {
                let hi = u32::from_le_bytes(hdr_buf[32..36].try_into().unwrap()) as u64;
                (hi << 32) | lo
            } else {
                lo
            }
        } else {
            0
        };

        if head_type == RAR4_HEAD_MAIN {
            is_multivolume = (head_flags & RAR4_MHD_VOLUME) != 0;
            is_first_volume = (head_flags & RAR4_MHD_FIRSTVOLUME) != 0;
            header_encrypted = (head_flags & RAR4_MHD_PASSWORD) != 0;
            if (head_flags & RAR4_MHD_ENCRYPTVER) != 0 && head_size >= 14 {
                main_encrypt_ver = hdr_buf[13];
            }
            if header_encrypted {
                if password.is_none() {
                    break;
                }
                decrypt_headers = true;
            }
        } else if head_type == RAR4_HEAD_FILE {
            if head_size < 32 {
                return Err(NzbError::Archive("Invalid RAR4 file header size".into()));
            }
            let pack_low = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
            let unp_low = u32::from_le_bytes(hdr_buf[11..15].try_into().unwrap()) as u64;
            let file_crc = u32::from_le_bytes(hdr_buf[16..20].try_into().unwrap());
            let unp_ver = hdr_buf[24];
            let method = hdr_buf[25];
            let name_size = u16::from_le_bytes([hdr_buf[26], hdr_buf[27]]) as usize;

            let (pack_size, unp_size, name_start) = if (head_flags & RAR4_LHD_LARGE) != 0 {
                if head_size < 40 {
                    return Err(NzbError::Archive("Truncated RAR4 LHD_LARGE header".into()));
                }
                let pack_hi = u32::from_le_bytes(hdr_buf[32..36].try_into().unwrap()) as u64;
                let unp_hi = u32::from_le_bytes(hdr_buf[36..40].try_into().unwrap()) as u64;
                let full_pack = (pack_hi << 32) | pack_low;
                add_size = full_pack;
                let pack_usize = usize::try_from(full_pack)
                    .map_err(|_| NzbError::Archive("RAR4 payload size overflow".into()))?;
                (pack_usize, (unp_hi << 32) | unp_low, 40usize)
            } else {
                let pack_usize = usize::try_from(pack_low)
                    .map_err(|_| NzbError::Archive("RAR4 payload size overflow".into()))?;
                (pack_usize, unp_low, 32usize)
            };

            let name_end = name_start
                .checked_add(name_size)
                .filter(|&e| e <= head_size)
                .ok_or_else(|| NzbError::Archive("RAR4 filename exceeds header".into()))?;
            let filename = decode_rar4_unicode_name(
                &hdr_buf[name_start..name_end],
                (head_flags & RAR4_LHD_UNICODE) != 0,
            );
            let salt_off = name_end;
            let rar4_salt = if (head_flags & RAR4_LHD_SALT) != 0
                && salt_off.checked_add(8).is_some_and(|e| e <= head_size)
            {
                Some(hdr_buf[salt_off..salt_off + 8].try_into().unwrap())
            } else {
                None
            };

            let data_end = data_start_abs
                .checked_add(pack_size)
                .ok_or_else(|| NzbError::Archive("RAR4 payload size overflow".into()))?;
            if data_end > data.len() {
                return Err(NzbError::Archive("Truncated RAR4 file payload".into()));
            }

            let is_dir = (head_flags & RAR4_LHD_DIRECTORY) == RAR4_LHD_DIRECTORY;
            if decrypt_headers {
                saw_decrypted_file_or_endarc = true;
                header_decrypted_ok = true;
            }
            if !is_dir {
                chunks.push(UnifiedRarChunk {
                    is_rar5: false,
                    filename,
                    unpacked_size: unp_size,
                    unp_unknown: false,
                    file_crc32: file_crc,
                    has_crc32: true,
                    blake2sp: None,
                    method,
                    unp_ver,
                    is_solid: (head_flags & RAR4_LHD_SOLID) != 0,
                    use_large_dc: false,
                    dict_size: RAR4_DICT_SIZE,
                    split_before: (head_flags & RAR4_LHD_SPLIT_BEFORE) != 0,
                    split_after: (head_flags & RAR4_LHD_SPLIT_AFTER) != 0,
                    encrypted: (head_flags & RAR4_LHD_PASSWORD) != 0,
                    rar4_salt,
                    rar5_crypt: None,
                    data: data[data_start_abs..data_end].to_vec(),
                });
            }
        } else if head_type == RAR4_HEAD_ENDARC {
            has_next_volume = (head_flags & RAR4_EARC_NEXT_VOLUME) != 0;
            if decrypt_headers {
                saw_decrypted_file_or_endarc = true;
                header_decrypted_ok = true;
            }
            let mut off = 7usize;
            if (head_flags & RAR4_EARC_DATACRC) != 0 {
                off += 4;
            }
            if (head_flags & RAR4_EARC_VOLNUMBER) != 0
                && off.checked_add(2).is_some_and(|e| e <= hdr_buf.len())
            {
                volume_number = Some(u16::from_le_bytes([hdr_buf[off], hdr_buf[off + 1]]) as u64);
            }
            break;
        }

        let add_usize = usize::try_from(add_size)
            .map_err(|_| NzbError::Archive("RAR4 block size overflow".into()))?;
        let next_pos = data_start_abs
            .checked_add(add_usize)
            .ok_or_else(|| NzbError::Archive("RAR4 block size overflow".into()))?;
        if next_pos > data.len() {
            return Err(NzbError::Archive("Truncated RAR4 block payload".into()));
        }
        pos = next_pos;
    }

    if decrypt_headers && !saw_decrypted_file_or_endarc {
        header_decrypted_ok = false;
    }

    Ok(UnifiedRarVolume {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        has_next_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        chunks,
    })
}

/// Disk location of one packed chunk belonging to a RAR entry.
#[derive(Debug, Clone)]
pub struct RarChunkDiskSlice {
    pub volume_path: PathBuf,
    pub data_offset: u64,
    pub pack_size: u64,
}

/// Header-only metadata for one chunk inside a RAR4 or RAR5 volume (zero payload bytes buffered).
#[derive(Debug, Clone)]
pub struct RarChunkHeaderRef {
    pub volume_path: PathBuf,
    pub data_offset: u64,
    pub pack_size: u64,
    pub is_rar5: bool,
    pub filename: String,
    pub unpacked_size: u64,
    pub unp_unknown: bool,
    pub file_crc32: u32,
    pub has_crc32: bool,
    pub blake2sp: Option<[u8; 32]>,
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
    /// Dictionary size in bytes the archiver declared for this file (RAR4: 4 MiB format maximum).
    pub dict_size: u64,
    pub split_before: bool,
    pub split_after: bool,
    pub encrypted: bool,
    pub rar4_salt: Option<[u8; 8]>,
    pub rar5_crypt: Option<Rar5EncryptionInfo>,
}

/// Header-only summary of a RAR4 or RAR5 volume scanned from disk via `File` + `Seek`.
#[derive(Debug, Clone)]
pub struct RarVolumeHeaderInfo {
    pub is_rar5: bool,
    pub is_multivolume: bool,
    pub is_first_volume: bool,
    pub has_next_volume: bool,
    pub volume_number: Option<u64>,
    pub header_encrypted: bool,
    pub header_decrypted_ok: bool,
    pub confirmed_rar350_mode: Option<bool>,
    pub chunks: Vec<RarChunkHeaderRef>,
}

/// Streaming `std::io::Read` over a sequence of packed chunk slices spanning multiple volume files.
/// Opens at most one volume `File` at a time and never buffers whole volumes in RAM.
pub struct MultiVolumeChunkReader {
    slices: Vec<RarChunkDiskSlice>,
    cur_idx: usize,
    cur_file: Option<File>,
    cur_remaining: u64,
    disk_fault: Arc<Mutex<Option<String>>>,
}

impl MultiVolumeChunkReader {
    pub fn new(slices: Vec<RarChunkDiskSlice>) -> Self {
        Self {
            slices,
            cur_idx: 0,
            cur_file: None,
            cur_remaining: 0,
            disk_fault: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn disk_fault_handle(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.disk_fault)
    }

    fn record_fault(&self, msg: String) {
        let mut guard = self.disk_fault.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(msg);
        }
    }
}

impl Read for MultiVolumeChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.cur_file.is_none() {
            while self.cur_idx < self.slices.len() && self.slices[self.cur_idx].pack_size == 0 {
                self.cur_idx += 1;
            }
            if self.cur_idx >= self.slices.len() {
                return Ok(0);
            }
            let sl = &self.slices[self.cur_idx];
            let mut f = match File::open(&sl.volume_path) {
                Ok(f) => f,
                Err(e) => {
                    self.record_fault(format!(
                        "Failed opening RAR volume '{}': {e}",
                        sl.volume_path.display()
                    ));
                    return Err(e);
                }
            };
            if let Err(e) = f.seek(SeekFrom::Start(sl.data_offset)) {
                self.record_fault(format!(
                    "Failed seeking RAR volume '{}': {e}",
                    sl.volume_path.display()
                ));
                return Err(e);
            }
            self.cur_remaining = sl.pack_size;
            self.cur_file = Some(f);
        }

        let to_read = (buf.len() as u64).min(self.cur_remaining) as usize;
        let vol_path = &self.slices[self.cur_idx].volume_path;
        let f = self.cur_file.as_mut().unwrap();
        let n = match f.read(&mut buf[..to_read]) {
            Ok(n) => n,
            Err(e) => {
                self.record_fault(format!(
                    "Read error on RAR volume '{}': {e}",
                    vol_path.display()
                ));
                return Err(e);
            }
        };
        if n == 0 {
            let msg = format!(
                "Truncated RAR volume chunk on disk: '{}'",
                vol_path.display()
            );
            self.record_fault(msg.clone());
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, msg));
        }
        self.cur_remaining -= n as u64;
        if self.cur_remaining == 0 {
            self.cur_file = None;
            self.cur_idx += 1;
        }
        Ok(n)
    }
}

/// Parse only the headers of a RAR4 or RAR5 volume directly from disk using `File` + `Seek`,
/// seeking over packed payloads without ever reading payload bytes into RAM.
pub fn parse_rar_volume_headers_from_file(
    path: &Path,
    password: Option<&str>,
) -> Result<RarVolumeHeaderInfo> {
    parse_rar_volume_headers_from_file_cancellable(path, password, None)
}

/// Parse only the headers of a RAR4 or RAR5 volume directly from disk with cooperative cancellation.
pub fn parse_rar_volume_headers_from_file_cancellable(
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
) -> Result<RarVolumeHeaderInfo> {
    parse_rar_volume_headers_from_file_cached(path, password, cancel, None)
}

pub(crate) fn parse_rar_volume_headers_from_file_cached(
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: Option<&mut RarKeyCache>,
) -> Result<RarVolumeHeaderInfo> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut sig = [0u8; 8];
    let n = f.read(&mut sig)?;
    if n >= 8 && &sig[..8] == RAR5_SIGNATURE {
        return parse_rar5_headers_from_file(&mut f, file_len, path, password, cancel, key_cache);
    }
    if n >= 7 && &sig[..7] == RAR4_SIGNATURE {
        return parse_rar4_headers_from_file(&mut f, file_len, path, password, cancel, key_cache);
    }
    Err(NzbError::Archive("Unrecognized RAR signature".into()))
}

fn parse_rar5_headers_from_file(
    f: &mut File,
    file_len: u64,
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
    mut key_cache: Option<&mut RarKeyCache>,
) -> Result<RarVolumeHeaderInfo> {
    let mut pos = 8u64;
    let mut is_multivolume = false;
    let mut is_first_volume = true;
    let mut has_next_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut hdr_aes_key: Option<[u8; 32]> = None;
    let mut chunks = Vec::new();

    while pos.checked_add(4).is_some_and(|end| end <= file_len) {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        f.seek(SeekFrom::Start(pos))?;
        let (hdr_slice, next_data_start): (Vec<u8>, u64) = if let Some(ref key) = hdr_aes_key {
            if pos.checked_add(32).is_none_or(|e| e > file_len) {
                break;
            }
            let mut iv_and_first = [0u8; 32];
            f.read_exact(&mut iv_and_first)?;
            let iv: [u8; 16] = iv_and_first[0..16].try_into().unwrap();
            let first_pt = aes_cbc_decrypt(key, &iv, &iv_and_first[16..32]);
            let mut probe = 4usize;
            let head_size = match read_vint(&first_pt, &mut probe) {
                Ok(v) if v <= MAX_RAR5_HEADER_BYTES as u64 => v as usize,
                _ => {
                    return Ok(RarVolumeHeaderInfo {
                        is_rar5: true,
                        is_multivolume,
                        is_first_volume,
                        has_next_volume: false,
                        volume_number,
                        header_encrypted: true,
                        header_decrypted_ok: false,
                        confirmed_rar350_mode: None,
                        chunks: Vec::new(),
                    });
                }
            };
            let raw_hdr_len = probe + head_size;
            let enc_hdr_len = raw_hdr_len.div_ceil(16) * 16;
            let Some(enc_end) = pos
                .checked_add(16)
                .and_then(|p| p.checked_add(enc_hdr_len as u64))
                .filter(|&e| e <= file_len)
            else {
                return Ok(RarVolumeHeaderInfo {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
                    has_next_volume: false,
                    volume_number,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    confirmed_rar350_mode: None,
                    chunks: Vec::new(),
                });
            };
            let full_pt = if enc_hdr_len == 16 {
                first_pt
            } else {
                let mut enc_buf = vec![0u8; enc_hdr_len];
                enc_buf[..16].copy_from_slice(&iv_and_first[16..32]);
                f.read_exact(&mut enc_buf[16..])?;
                aes_cbc_decrypt(key, &iv, &enc_buf)
            };
            (full_pt[..raw_hdr_len].to_vec(), enc_end)
        } else {
            let probe_len = (file_len - pos).min(16) as usize;
            let mut probe_buf = [0u8; 16];
            f.read_exact(&mut probe_buf[..probe_len])?;
            let mut cur = 4usize;
            let head_size_u64 = read_vint(&probe_buf[..probe_len], &mut cur)?;
            if head_size_u64 > MAX_RAR5_HEADER_BYTES as u64 {
                return Err(NzbError::Archive("RAR5 header size exceeds limit".into()));
            }
            let head_size = usize::try_from(head_size_u64)
                .map_err(|_| NzbError::Archive("RAR5 header size overflow".into()))?;
            let head_end_rel = cur
                .checked_add(head_size)
                .ok_or_else(|| NzbError::Archive("RAR5 header size overflow".into()))?;
            let next_off = pos
                .checked_add(head_end_rel as u64)
                .ok_or_else(|| NzbError::Archive("RAR5 header offset overflow".into()))?;
            if next_off > file_len {
                return Err(NzbError::Archive("Truncated RAR5 header".into()));
            }
            let mut full_hdr = vec![0u8; head_end_rel];
            let copy_len = probe_len.min(head_end_rel);
            full_hdr[..copy_len].copy_from_slice(&probe_buf[..copy_len]);
            if head_end_rel > probe_len {
                f.read_exact(&mut full_hdr[probe_len..])?;
            }
            (full_hdr, next_off)
        };

        let head_crc = u32::from_le_bytes(hdr_slice[0..4].try_into().unwrap());
        let mut cur = 4usize;
        let head_size = usize::try_from(read_vint(&hdr_slice, &mut cur)?)
            .map_err(|_| NzbError::Archive("RAR5 header size overflow".into()))?;
        let head_end = cur
            .checked_add(head_size)
            .filter(|&e| e <= hdr_slice.len())
            .ok_or_else(|| NzbError::Archive("Truncated RAR5 header".into()))?;
        let actual_crc = crc32fast::hash(&hdr_slice[4..head_end]);
        let hdr_slice = &hdr_slice[..head_end];
        if actual_crc != head_crc {
            if hdr_aes_key.is_some() {
                return Ok(RarVolumeHeaderInfo {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
                    has_next_volume: false,
                    volume_number,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    confirmed_rar350_mode: None,
                    chunks: Vec::new(),
                });
            }
            return Err(NzbError::Archive(format!(
                "RAR5 header CRC32 mismatch at offset {pos}: expected {head_crc:08x}, got {actual_crc:08x}"
            )));
        }

        let head_type = read_vint(hdr_slice, &mut cur)?;
        let head_flags = read_vint(hdr_slice, &mut cur)?;
        let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
            usize::try_from(read_vint(hdr_slice, &mut cur)?)
                .map_err(|_| NzbError::Archive("RAR5 extra size overflow".into()))?
        } else {
            0
        };
        let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
            read_vint(hdr_slice, &mut cur)?
        } else {
            0
        };
        if extra_size > head_end.saturating_sub(cur) {
            return Err(NzbError::Archive("RAR5 extra area exceeds header".into()));
        }

        let data_end = next_data_start
            .checked_add(data_size)
            .ok_or_else(|| NzbError::Archive("RAR5 data size overflow".into()))?;
        if data_end > file_len {
            return Err(NzbError::Archive("Truncated RAR5 data area".into()));
        }

        match head_type {
            RAR5_HEAD_CRYPT => {
                header_encrypted = true;
                let _enc_ver = read_vint(hdr_slice, &mut cur)?;
                let enc_flags = read_vint(hdr_slice, &mut cur)?;
                if head_end.saturating_sub(cur) < 17 {
                    break;
                }
                let lg2_count = hdr_slice[cur];
                cur += 1;
                let salt: [u8; 16] = hdr_slice[cur..cur + 16].try_into().unwrap();
                cur += 16;
                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                    && head_end.saturating_sub(cur) >= 12
                {
                    let chk: [u8; 8] = hdr_slice[cur..cur + 8].try_into().unwrap();
                    let csum: [u8; 4] = hdr_slice[cur + 8..cur + 12].try_into().unwrap();
                    Some((chk, csum))
                } else {
                    None
                };
                if let Some(pw) = password {
                    let (aes_key, _, derived_chk, derived_csum) = rar5_derive_keys_cached(
                        pw,
                        &salt,
                        lg2_count,
                        cancel,
                        key_cache.as_deref_mut(),
                    )?;
                    if let Some((exp_chk, exp_csum)) = pw_check {
                        if derived_chk != exp_chk || derived_csum != exp_csum {
                            return Ok(RarVolumeHeaderInfo {
                                is_rar5: true,
                                is_multivolume,
                                is_first_volume,
                                has_next_volume: false,
                                volume_number,
                                header_encrypted: true,
                                header_decrypted_ok: false,
                                confirmed_rar350_mode: None,
                                chunks: Vec::new(),
                            });
                        }
                    }
                    hdr_aes_key = Some(aes_key);
                    header_decrypted_ok = true;
                } else {
                    break;
                }
            }
            RAR5_HEAD_MAIN => {
                let arch_flags = read_vint(hdr_slice, &mut cur)?;
                is_multivolume = (arch_flags & RAR5_MHFL_VOLUME) != 0;
                if (arch_flags & RAR5_MHFL_VOLNUMBER) != 0 {
                    let vn = read_vint(hdr_slice, &mut cur)?;
                    volume_number = Some(vn);
                    is_first_volume = vn == 0;
                } else {
                    volume_number = Some(0);
                    is_first_volume = true;
                }
            }
            RAR5_HEAD_FILE => {
                let file_flags = read_vint(hdr_slice, &mut cur)?;
                let unpacked_size = read_vint(hdr_slice, &mut cur)?;
                let unp_unknown = (file_flags & RAR5_FHFL_UNPUNKNOWN) != 0;
                let _attrs = read_vint(hdr_slice, &mut cur)?;
                if (file_flags & RAR5_FHFL_UTIME) != 0 {
                    if head_end.saturating_sub(cur) < 4 {
                        return Err(NzbError::Archive("Truncated RAR5 file mtime".into()));
                    }
                    cur += 4;
                }
                let has_crc32 = (file_flags & RAR5_FHFL_CRC32) != 0;
                let file_crc32 = if has_crc32 {
                    if head_end.saturating_sub(cur) < 4 {
                        return Err(NzbError::Archive("Truncated RAR5 file CRC32".into()));
                    }
                    let c = u32::from_le_bytes(hdr_slice[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    c
                } else {
                    0
                };
                let comp_info = read_vint(hdr_slice, &mut cur)?;
                let unp_ver = (comp_info & 0x3F) as u8;
                let is_solid = (comp_info & 0x0040) != 0;
                let method = ((comp_info >> 7) & 0x07) as u8;
                let dict_bits = ((comp_info >> 10) & 0x1F) as u32;
                let dict_size = rar5_dict_size(comp_info);
                let use_large_dc = unp_ver >= 1 && dict_bits >= 15;
                let _host_os = read_vint(hdr_slice, &mut cur)?;
                let name_len = usize::try_from(read_vint(hdr_slice, &mut cur)?)
                    .map_err(|_| NzbError::Archive("RAR5 filename exceeds header".into()))?;
                let name_end = cur
                    .checked_add(name_len)
                    .filter(|&e| e <= head_end)
                    .ok_or_else(|| NzbError::Archive("RAR5 filename exceeds header".into()))?;
                let filename =
                    String::from_utf8_lossy(&hdr_slice[cur..name_end]).replace('\\', "/");
                cur = name_end;

                let mut crypt_info = None;
                let mut blake2sp: Option<[u8; 32]> = None;
                if extra_size > 0 {
                    let extra_start = head_end
                        .checked_sub(extra_size)
                        .filter(|&s| s >= cur)
                        .ok_or_else(|| {
                            NzbError::Archive("RAR5 extra area exceeds header".into())
                        })?;
                    let mut ex = extra_start;
                    while ex < head_end {
                        let rec_size = usize::try_from(read_vint(hdr_slice, &mut ex)?)
                            .map_err(|_| {
                                NzbError::Archive("RAR5 extra record size overflow".into())
                            })?;
                        if rec_size == 0 {
                            return Err(NzbError::Archive("Empty RAR5 extra record".into()));
                        }
                        let rec_end = ex
                            .checked_add(rec_size)
                            .filter(|&e| e <= head_end)
                            .ok_or_else(|| {
                                NzbError::Archive("RAR5 extra record exceeds header".into())
                            })?;
                        let rec_slice = &hdr_slice[..rec_end];
                        let rec_type = read_vint(rec_slice, &mut ex)?;
                        if rec_type == RAR5_FHEXTRA_CRYPT {
                            let _enc_ver = read_vint(rec_slice, &mut ex)?;
                            let enc_flags = read_vint(rec_slice, &mut ex)?;
                            if rec_end.saturating_sub(ex) >= 33 {
                                let lg2_count = rec_slice[ex];
                                ex += 1;
                                let salt: [u8; 16] = rec_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let iv: [u8; 16] = rec_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                                    && rec_end.saturating_sub(ex) >= 12
                                {
                                    let chk: [u8; 8] = rec_slice[ex..ex + 8].try_into().unwrap();
                                    let csum: [u8; 4] =
                                        rec_slice[ex + 8..ex + 12].try_into().unwrap();
                                    Some((chk, csum))
                                } else {
                                    None
                                };
                                crypt_info = Some(Rar5EncryptionInfo {
                                    lg2_count,
                                    salt,
                                    iv,
                                    pw_check,
                                    use_hash_key: (enc_flags & RAR5_FHCRYPT_CHKSUM) != 0,
                                });
                            }
                        } else if rec_type == RAR5_FHEXTRA_HASH {
                            let hash_type = read_vint(rec_slice, &mut ex)?;
                            if hash_type == RAR5_HTYPE_BLAKE2 && rec_end.saturating_sub(ex) >= 32 {
                                let digest: [u8; 32] = rec_slice[ex..ex + 32].try_into().unwrap();
                                blake2sp = Some(digest);
                            } else {
                                return Err(NzbError::Archive(format!(
                                    "Unsupported or truncated RAR5 file hash record (type={hash_type})"
                                )));
                            }
                        }
                        ex = rec_end;
                    }
                }

                if (file_flags & RAR5_FHFL_DIRECTORY) == 0 {
                    chunks.push(RarChunkHeaderRef {
                        volume_path: path.to_path_buf(),
                        data_offset: next_data_start,
                        pack_size: data_size,
                        is_rar5: true,
                        filename,
                        unpacked_size,
                        unp_unknown,
                        file_crc32,
                        has_crc32,
                        blake2sp,
                        method,
                        unp_ver,
                        is_solid,
                        use_large_dc,
                        dict_size,
                        split_before: (head_flags & RAR5_HFL_SPLITBEFORE) != 0,
                        split_after: (head_flags & RAR5_HFL_SPLITAFTER) != 0,
                        encrypted: crypt_info.is_some(),
                        rar4_salt: None,
                        rar5_crypt: crypt_info,
                    });
                }
            }
            RAR5_HEAD_ENDARC => {
                if cur < head_end {
                    if let Ok(endarc_flags) = read_vint(hdr_slice, &mut cur) {
                        has_next_volume = (endarc_flags & RAR5_EARC_NEXT_VOLUME) != 0;
                    }
                }
                break;
            }
            _ => {}
        }

        pos = data_end;
    }

    Ok(RarVolumeHeaderInfo {
        is_rar5: true,
        is_multivolume,
        is_first_volume,
        has_next_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        confirmed_rar350_mode: None,
        chunks,
    })
}

fn parse_rar4_headers_from_file(
    f: &mut File,
    file_len: u64,
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
    key_cache: Option<&mut RarKeyCache>,
) -> Result<RarVolumeHeaderInfo> {
    let mut local_cache = RarKeyCache::default();
    let cache_ref: &mut RarKeyCache = match key_cache {
        Some(c) => c,
        None => &mut local_cache,
    };
    let mut pos = 7u64;
    let mut is_multivolume = false;
    let mut is_first_volume = false;
    let mut has_next_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut saw_decrypted_file_or_endarc = false;
    let mut saw_any_decrypted_block = false;
    let mut decrypt_headers = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut chunks = Vec::new();

    while pos.checked_add(7).is_some_and(|end| end <= file_len) {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        f.seek(SeekFrom::Start(pos))?;
        let (hdr_buf, data_start_abs): (Vec<u8>, u64) = if decrypt_headers {
            let Some(pw) = password else {
                break;
            };
            if pos.checked_add(24).is_none_or(|e| e > file_len) {
                break;
            }
            let mut salt_and_first = [0u8; 24];
            f.read_exact(&mut salt_and_first)?;
            let salt: [u8; 8] = salt_and_first[0..8].try_into().unwrap();
            let first_ct = &salt_and_first[8..24];

            let pw_long = pw.encode_utf16().count() >= 28;
            let primary_mode = confirmed_rar350_mode.unwrap_or(main_encrypt_ver < 36);
            let modes_to_try: &[bool] = if pw_long && confirmed_rar350_mode.is_none() {
                if primary_mode {
                    &[true, false]
                } else {
                    &[false, true]
                }
            } else if primary_mode {
                &[true]
            } else {
                &[false]
            };

            let mut decrypted_hdr: Option<(Vec<u8>, u64, bool)> = None;
            for &mode in modes_to_try {
                let (aes_key, iv) = rar4_derive_aes128_key_iv_cached(
                    pw,
                    Some(&salt),
                    mode,
                    cancel,
                    Some(&mut *cache_ref),
                )?;
                let first16 = aes_cbc_decrypt(&aes_key, &iv, first_ct);
                let head_size = u16::from_le_bytes([first16[5], first16[6]]) as usize;
                if head_size < 7 {
                    continue;
                }
                let enc_len = head_size.div_ceil(16) * 16;
                let Some(next_off) = pos
                    .checked_add(8)
                    .and_then(|p| p.checked_add(enc_len as u64))
                    .filter(|&e| e <= file_len)
                else {
                    continue;
                };
                let full_pt = if enc_len == 16 {
                    first16
                } else {
                    let mut enc_buf = vec![0u8; enc_len];
                    enc_buf[..16].copy_from_slice(first_ct);
                    f.seek(SeekFrom::Start(pos + 24))?;
                    f.read_exact(&mut enc_buf[16..])?;
                    aes_cbc_decrypt(&aes_key, &iv, &enc_buf)
                };
                let candidate = &full_pt[..head_size];
                let head_crc = u16::from_le_bytes([candidate[0], candidate[1]]);
                let calc_crc = (crc32fast::hash(&candidate[2..head_size]) & 0xFFFF) as u16;
                if calc_crc == head_crc
                    && is_plausible_decrypted_rar4_header(
                        candidate,
                        next_off,
                        file_len,
                        saw_any_decrypted_block,
                    )
                {
                    decrypted_hdr = Some((candidate.to_vec(), next_off, mode));
                    break;
                }
            }

            match decrypted_hdr {
                Some((buf, next_off, used_mode)) => {
                    saw_any_decrypted_block = true;
                    confirmed_rar350_mode = Some(used_mode);
                    (buf, next_off)
                }
                None => {
                    if saw_decrypted_file_or_endarc || !chunks.is_empty() {
                        break;
                    }
                    return Ok(RarVolumeHeaderInfo {
                        is_rar5: false,
                        is_multivolume,
                        is_first_volume,
                        has_next_volume: false,
                        volume_number: None,
                        header_encrypted: true,
                        header_decrypted_ok: false,
                        confirmed_rar350_mode: None,
                        chunks: Vec::new(),
                    });
                }
            }
        } else {
            let mut base = [0u8; 7];
            f.read_exact(&mut base)?;
            let head_size = u16::from_le_bytes([base[5], base[6]]) as usize;
            let Some(head_end) = (head_size >= 7)
                .then(|| pos.checked_add(head_size as u64))
                .flatten()
                .filter(|&e| e <= file_len)
            else {
                return Err(NzbError::Archive("Truncated RAR4 header".into()));
            };
            let mut full = vec![0u8; head_size];
            full[..7].copy_from_slice(&base);
            if head_size > 7 {
                f.read_exact(&mut full[7..])?;
            }
            (full, head_end)
        };

        let head_crc = u16::from_le_bytes([hdr_buf[0], hdr_buf[1]]);
        let head_type = hdr_buf[2];
        let head_flags = u16::from_le_bytes([hdr_buf[3], hdr_buf[4]]);
        let head_size = u16::from_le_bytes([hdr_buf[5], hdr_buf[6]]) as usize;

        let calc_crc = (crc32fast::hash(&hdr_buf[2..head_size]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            if decrypt_headers {
                if saw_decrypted_file_or_endarc || !chunks.is_empty() {
                    break;
                }
                return Ok(RarVolumeHeaderInfo {
                    is_rar5: false,
                    is_multivolume,
                    is_first_volume,
                    has_next_volume: false,
                    volume_number: None,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    confirmed_rar350_mode: None,
                    chunks: Vec::new(),
                });
            }
            return Err(NzbError::Archive(format!(
                "RAR4 header CRC mismatch at offset {pos}"
            )));
        }

        let mut add_size: u64 = if (head_flags & RAR4_LHD_LONG_BLOCK) != 0
            || head_type == RAR4_HEAD_FILE
        {
            if head_size < 11 {
                return Err(NzbError::Archive("Truncated RAR4 ADD_SIZE".into()));
            }
            let lo = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
            if head_type == RAR4_HEAD_SUB && (head_flags & RAR4_LHD_LARGE) != 0 && head_size >= 36 {
                let hi = u32::from_le_bytes(hdr_buf[32..36].try_into().unwrap()) as u64;
                (hi << 32) | lo
            } else {
                lo
            }
        } else {
            0
        };

        if head_type == RAR4_HEAD_MAIN {
            is_multivolume = (head_flags & RAR4_MHD_VOLUME) != 0;
            is_first_volume = (head_flags & RAR4_MHD_FIRSTVOLUME) != 0;
            header_encrypted = (head_flags & RAR4_MHD_PASSWORD) != 0;
            if (head_flags & RAR4_MHD_ENCRYPTVER) != 0 && head_size >= 14 {
                main_encrypt_ver = hdr_buf[13];
            }
            if header_encrypted {
                if password.is_none() {
                    break;
                }
                decrypt_headers = true;
            }
        } else if head_type == RAR4_HEAD_FILE {
            if head_size < 32 {
                return Err(NzbError::Archive("Invalid RAR4 file header size".into()));
            }
            let pack_low = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
            let unp_low = u32::from_le_bytes(hdr_buf[11..15].try_into().unwrap()) as u64;
            let file_crc = u32::from_le_bytes(hdr_buf[16..20].try_into().unwrap());
            let unp_ver = hdr_buf[24];
            let method = hdr_buf[25];
            let name_size = u16::from_le_bytes([hdr_buf[26], hdr_buf[27]]) as usize;

            let (pack_size, unp_size, name_start) = if (head_flags & RAR4_LHD_LARGE) != 0 {
                if head_size < 40 {
                    return Err(NzbError::Archive("Truncated RAR4 LHD_LARGE header".into()));
                }
                let pack_hi = u32::from_le_bytes(hdr_buf[32..36].try_into().unwrap()) as u64;
                let unp_hi = u32::from_le_bytes(hdr_buf[36..40].try_into().unwrap()) as u64;
                let full_pack = (pack_hi << 32) | pack_low;
                add_size = full_pack;
                (full_pack, (unp_hi << 32) | unp_low, 40usize)
            } else {
                (pack_low, unp_low, 32usize)
            };

            let name_end = name_start
                .checked_add(name_size)
                .filter(|&e| e <= head_size)
                .ok_or_else(|| NzbError::Archive("RAR4 filename exceeds header".into()))?;
            let filename = decode_rar4_unicode_name(
                &hdr_buf[name_start..name_end],
                (head_flags & RAR4_LHD_UNICODE) != 0,
            );
            let salt_off = name_end;
            let rar4_salt = if (head_flags & RAR4_LHD_SALT) != 0
                && salt_off.checked_add(8).is_some_and(|e| e <= head_size)
            {
                Some(hdr_buf[salt_off..salt_off + 8].try_into().unwrap())
            } else {
                None
            };

            let data_end = data_start_abs
                .checked_add(pack_size)
                .ok_or_else(|| NzbError::Archive("RAR4 payload size overflow".into()))?;
            if data_end > file_len {
                return Err(NzbError::Archive("Truncated RAR4 file payload".into()));
            }

            let is_dir = (head_flags & RAR4_LHD_DIRECTORY) == RAR4_LHD_DIRECTORY;
            if decrypt_headers {
                saw_decrypted_file_or_endarc = true;
                header_decrypted_ok = true;
            }
            if !is_dir {
                chunks.push(RarChunkHeaderRef {
                    volume_path: path.to_path_buf(),
                    data_offset: data_start_abs,
                    pack_size,
                    is_rar5: false,
                    filename,
                    unpacked_size: unp_size,
                    unp_unknown: false,
                    file_crc32: file_crc,
                    has_crc32: true,
                    blake2sp: None,
                    method,
                    unp_ver,
                    is_solid: (head_flags & RAR4_LHD_SOLID) != 0,
                    use_large_dc: false,
                    dict_size: RAR4_DICT_SIZE,
                    split_before: (head_flags & RAR4_LHD_SPLIT_BEFORE) != 0,
                    split_after: (head_flags & RAR4_LHD_SPLIT_AFTER) != 0,
                    encrypted: (head_flags & RAR4_LHD_PASSWORD) != 0,
                    rar4_salt,
                    rar5_crypt: None,
                });
            }
        } else if head_type == RAR4_HEAD_ENDARC {
            has_next_volume = (head_flags & RAR4_EARC_NEXT_VOLUME) != 0;
            if decrypt_headers {
                saw_decrypted_file_or_endarc = true;
                header_decrypted_ok = true;
            }
            let mut off = 7usize;
            if (head_flags & RAR4_EARC_DATACRC) != 0 {
                off += 4;
            }
            if (head_flags & RAR4_EARC_VOLNUMBER) != 0
                && off.checked_add(2).is_some_and(|e| e <= hdr_buf.len())
            {
                volume_number = Some(u16::from_le_bytes([hdr_buf[off], hdr_buf[off + 1]]) as u64);
            }
            break;
        }

        let next_pos = data_start_abs
            .checked_add(add_size)
            .ok_or_else(|| NzbError::Archive("RAR4 block size overflow".into()))?;
        if next_pos > file_len {
            return Err(NzbError::Archive("Truncated RAR4 block payload".into()));
        }
        pos = next_pos;
    }

    if decrypt_headers && !saw_decrypted_file_or_endarc {
        header_decrypted_ok = false;
        confirmed_rar350_mode = None;
    }

    Ok(RarVolumeHeaderInfo {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        has_next_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        confirmed_rar350_mode,
        chunks,
    })
}
