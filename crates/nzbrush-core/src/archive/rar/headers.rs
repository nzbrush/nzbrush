use super::codec::{compress_rar5_stream, rar5_dict_size, RAR4_DICT_SIZE};
use super::crypto::{
    aes_cbc_decrypt, aes_cbc_encrypt, is_cancelled, rar4_derive_aes128_key_iv,
    rar4_derive_aes128_key_iv_cached, rar5_derive_keys, rar5_derive_keys_cached, rar5_mac_crc32,
    RarKeyCache,
};
use super::lz::{compress_rar29_stream, decode_rar4_unicode_name};
use crate::error::{NzbError, Result};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

pub const RAR4_SIGNATURE: &[u8; 7] = b"Rar!\x1a\x07\x00";
pub const RAR5_SIGNATURE: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";

const RAR5_HEAD_MAIN: u64 = 1;
const RAR5_HEAD_FILE: u64 = 2;
const RAR5_HEAD_CRYPT: u64 = 4;
const RAR5_HEAD_ENDARC: u64 = 5;

const RAR5_HFL_EXTRA: u64 = 0x0001;
const RAR5_HFL_DATA: u64 = 0x0002;
const RAR5_HFL_SPLITBEFORE: u64 = 0x0008;
const RAR5_HFL_SPLITAFTER: u64 = 0x0010;

const RAR5_MHFL_VOLUME: u64 = 0x0001;
const RAR5_MHFL_VOLNUMBER: u64 = 0x0002;

const RAR5_FHFL_DIRECTORY: u64 = 0x0001;
const RAR5_FHFL_UTIME: u64 = 0x0002;
const RAR5_FHFL_CRC32: u64 = 0x0004;
const RAR5_FHFL_UNPUNKNOWN: u64 = 0x0008;

const RAR5_FHEXTRA_CRYPT: u64 = 0x01;
const RAR5_FHEXTRA_HASH: u64 = 0x02;
const RAR5_HTYPE_BLAKE2: u64 = 0x00;
const RAR5_FHCRYPT_PSWCHECK: u64 = 0x0001;
const RAR5_FHCRYPT_CHKSUM: u64 = 0x0002;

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
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut hdr_aes_key: Option<[u8; 32]> = None;
    let mut chunks = Vec::new();

    while pos + 4 <= data.len() {
        let (hdr_slice, next_data_start): (Vec<u8>, usize) = if let Some(ref key) = hdr_aes_key {
            // Encrypted RAR5 block: 16-byte IV followed by AES-256-CBC encrypted header (multiple of 16B)
            if pos + 32 > data.len() {
                break;
            }
            let iv: [u8; 16] = data[pos..pos + 16].try_into().unwrap();
            let first_pt = aes_cbc_decrypt(key, &iv, &data[pos + 16..pos + 32]);
            let mut probe = 4usize;
            let head_size = read_vint(&first_pt, &mut probe)? as usize;
            let raw_hdr_len = probe + head_size;
            let enc_hdr_len = raw_hdr_len.div_ceil(16) * 16;
            if pos + 16 + enc_hdr_len > data.len() {
                return Err(NzbError::Archive(
                    "Truncated or wrong-password encrypted RAR5 header".into(),
                ));
            }
            let full_pt = aes_cbc_decrypt(key, &iv, &data[pos + 16..pos + 16 + enc_hdr_len]);
            (full_pt[..raw_hdr_len].to_vec(), pos + 16 + enc_hdr_len)
        } else {
            let mut cur = pos + 4;
            let head_size = read_vint(data, &mut cur)? as usize;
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
        let head_size = read_vint(&hdr_slice, &mut cur)? as usize;
        let head_end = cur + head_size;
        let actual_crc = crc32fast::hash(&hdr_slice[4..head_end]);
        if actual_crc != head_crc {
            if hdr_aes_key.is_some() {
                // Wrong password on header-encrypted archive
                return Ok(UnifiedRarVolume {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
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

        let head_type = read_vint(&hdr_slice, &mut cur)?;
        let head_flags = read_vint(&hdr_slice, &mut cur)?;
        let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
            read_vint(&hdr_slice, &mut cur)? as usize
        } else {
            0
        };
        let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
            read_vint(&hdr_slice, &mut cur)? as usize
        } else {
            0
        };

        let data_end = next_data_start
            .checked_add(data_size)
            .ok_or_else(|| NzbError::Archive("RAR5 data size overflow".into()))?;
        if data_end > data.len() {
            return Err(NzbError::Archive("Truncated RAR5 data area".into()));
        }

        match head_type {
            RAR5_HEAD_CRYPT => {
                header_encrypted = true;
                let _enc_ver = read_vint(&hdr_slice, &mut cur)?;
                let enc_flags = read_vint(&hdr_slice, &mut cur)?;
                if cur + 17 > head_end {
                    break;
                }
                let lg2_count = hdr_slice[cur];
                cur += 1;
                let salt: [u8; 16] = hdr_slice[cur..cur + 16].try_into().unwrap();
                cur += 16;
                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0 && cur + 12 <= head_end {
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
                let arch_flags = read_vint(&hdr_slice, &mut cur)?;
                is_multivolume = (arch_flags & RAR5_MHFL_VOLUME) != 0;
                if (arch_flags & RAR5_MHFL_VOLNUMBER) != 0 {
                    let vn = read_vint(&hdr_slice, &mut cur)?;
                    volume_number = Some(vn);
                    is_first_volume = vn == 0;
                } else {
                    volume_number = Some(0);
                    is_first_volume = true;
                }
            }
            RAR5_HEAD_FILE => {
                let file_flags = read_vint(&hdr_slice, &mut cur)?;
                let unpacked_size = read_vint(&hdr_slice, &mut cur)?;
                let unp_unknown = (file_flags & RAR5_FHFL_UNPUNKNOWN) != 0;
                let _attrs = read_vint(&hdr_slice, &mut cur)?;
                if (file_flags & RAR5_FHFL_UTIME) != 0 {
                    cur += 4;
                }
                let has_crc32 = (file_flags & RAR5_FHFL_CRC32) != 0;
                let file_crc32 = if has_crc32 {
                    if cur + 4 > head_end {
                        return Err(NzbError::Archive("Truncated RAR5 file CRC32".into()));
                    }
                    let c = u32::from_le_bytes(hdr_slice[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    c
                } else {
                    0
                };
                let comp_info = read_vint(&hdr_slice, &mut cur)?;
                let unp_ver = (comp_info & 0x3F) as u8;
                let is_solid = (comp_info & 0x0040) != 0;
                let method = ((comp_info >> 7) & 0x07) as u8;
                let dict_bits = ((comp_info >> 10) & 0x1F) as u32;
                let dict_size = rar5_dict_size(comp_info);
                // RAR 7.0 (unp_ver >= 1) uses DC=80 when dict > 4 GiB
                let use_large_dc = unp_ver >= 1 && dict_bits >= 15;
                let _host_os = read_vint(&hdr_slice, &mut cur)?;
                let name_len = read_vint(&hdr_slice, &mut cur)? as usize;
                if cur + name_len > head_end {
                    return Err(NzbError::Archive("RAR5 filename exceeds header".into()));
                }
                let filename =
                    String::from_utf8_lossy(&hdr_slice[cur..cur + name_len]).replace('\\', "/");
                cur += name_len;

                // Parse Extra Area for Encryption Record (0x01) and Hash Record (0x02)
                let mut crypt_info = None;
                let mut blake2sp: Option<[u8; 32]> = None;
                let extra_start = head_end.saturating_sub(extra_size);
                if extra_size > 0 && extra_start >= cur {
                    let mut ex = extra_start;
                    while ex < head_end {
                        let rec_size = read_vint(&hdr_slice, &mut ex)? as usize;
                        let rec_end = (ex + rec_size).min(head_end);
                        let rec_type = read_vint(&hdr_slice, &mut ex)?;
                        if rec_type == RAR5_FHEXTRA_CRYPT {
                            let _enc_ver = read_vint(&hdr_slice, &mut ex)?;
                            let enc_flags = read_vint(&hdr_slice, &mut ex)?;
                            if ex + 1 + 16 + 16 <= rec_end {
                                let lg2_count = hdr_slice[ex];
                                ex += 1;
                                let salt: [u8; 16] = hdr_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let iv: [u8; 16] = hdr_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                                    && ex + 12 <= rec_end
                                {
                                    let chk: [u8; 8] = hdr_slice[ex..ex + 8].try_into().unwrap();
                                    let csum: [u8; 4] =
                                        hdr_slice[ex + 8..ex + 12].try_into().unwrap();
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
                            let hash_type = read_vint(&hdr_slice, &mut ex)?;
                            if hash_type == RAR5_HTYPE_BLAKE2 && ex + 32 <= rec_end {
                                let digest: [u8; 32] = hdr_slice[ex..ex + 32].try_into().unwrap();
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
            RAR5_HEAD_ENDARC => break,
            _ => {}
        }

        pos = data_end;
    }

    Ok(UnifiedRarVolume {
        is_rar5: true,
        is_multivolume,
        is_first_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        chunks,
    })
}

/// Create genuine spec-compliant RAR5 single or multi-volume archives:
/// - `compress == false`: stored (method 0)
/// - `compress == true`: real RAR5 LZ77 + Canonical Huffman compressed (method 3)
/// - `password == Some(pw)`: real RAR5 AES-256-CBC + PBKDF2-HMAC-SHA256 encryption with PswCheck!
pub fn create_rar5_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    compress: bool,
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(output_dir)?;
    let num_vols = volume_names.len().max(1);
    let is_multi = num_vols > 1;

    struct EncodedFile {
        filename: String,
        unpacked_size: u64,
        file_crc32: u32,
        method: u8,
        crypt: Option<Rar5EncryptionInfo>,
        payload: Vec<u8>,
    }

    let mut prepared = Vec::new();
    for (idx, &(fname, raw)) in files.iter().enumerate() {
        let file_crc32 = crc32fast::hash(raw);
        let (method, encoded) = if compress {
            (3u8, compress_rar5_stream(raw))
        } else {
            (0u8, raw.to_vec())
        };

        let (crypt, payload, stored_crc) = if let Some(pw) = password {
            let mut salt = [0u8; 16];
            let mut iv = [0u8; 16];
            for i in 0..16 {
                salt[i] = ((idx * 37 + i * 19 + 11) & 0xFF) as u8;
                iv[i] = ((idx * 53 + i * 23 + 7) & 0xFF) as u8;
            }
            // Use lg2_count = 10 (1024 PBKDF2 iterations — standard RAR5 spec-compliant, fast in tests)
            let lg2_count = 10u8;
            let (aes_key, hash_key, pw_check, pw_check_csum) =
                rar5_derive_keys(pw, &salt, lg2_count);
            let ct = aes_cbc_encrypt(&aes_key, &iv, &encoded);
            // Use RAR5 spec-standard CHKSUM HMAC-SHA256 MAC-CRC32 when encrypted
            let stored_crc = rar5_mac_crc32(&hash_key, file_crc32);
            (
                Some(Rar5EncryptionInfo {
                    lg2_count,
                    salt,
                    iv,
                    pw_check: Some((pw_check, pw_check_csum)),
                    use_hash_key: true,
                }),
                ct,
                stored_crc,
            )
        } else {
            (None, encoded, file_crc32)
        };

        prepared.push(EncodedFile {
            filename: fname.to_string(),
            unpacked_size: raw.len() as u64,
            file_crc32: stored_crc,
            method,
            crypt,
            payload,
        });
    }

    let wrap_rar5_block = |body: &[u8]| -> Vec<u8> {
        let mut size_vint = Vec::new();
        write_vint(body.len() as u64, &mut size_vint);
        let mut to_crc = Vec::with_capacity(size_vint.len() + body.len());
        to_crc.extend_from_slice(&size_vint);
        to_crc.extend_from_slice(body);
        let crc = crc32fast::hash(&to_crc);
        let mut out = Vec::with_capacity(4 + to_crc.len());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&to_crc);
        out
    };

    type VolSlice<'a> = (&'a EncodedFile, usize, usize, bool, bool);
    let mut per_vol: Vec<Vec<VolSlice<'_>>> = vec![Vec::new(); num_vols];
    for ef in &prepared {
        let chunk_sz = ef.payload.len().div_ceil(num_vols).max(1);
        for (v, vol) in per_vol.iter_mut().enumerate().take(num_vols) {
            let start = v * chunk_sz;
            if start >= ef.payload.len() && !ef.payload.is_empty() {
                continue;
            }
            let end = ((v + 1) * chunk_sz).min(ef.payload.len());
            vol.push((ef, start, end, v > 0, end < ef.payload.len()));
        }
    }

    let mut out_paths = Vec::new();
    for (vidx, vname) in volume_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR5_SIGNATURE);

        // Main header
        let mut main_body = Vec::new();
        write_vint(RAR5_HEAD_MAIN, &mut main_body);
        write_vint(0, &mut main_body); // head_flags
        let mut arch_flags = 0u64;
        if is_multi {
            arch_flags |= RAR5_MHFL_VOLUME;
            if vidx > 0 {
                arch_flags |= RAR5_MHFL_VOLNUMBER;
            }
        }
        write_vint(arch_flags, &mut main_body);
        if is_multi && vidx > 0 {
            write_vint(vidx as u64, &mut main_body);
        }
        buf.extend_from_slice(&wrap_rar5_block(&main_body));

        // File headers + data
        for &(ef, start, end, split_before, split_after) in &per_vol[vidx] {
            let slice = &ef.payload[start..end];
            let mut extra_buf = Vec::new();
            if let Some(ref c) = ef.crypt {
                let mut rec = Vec::new();
                write_vint(RAR5_FHEXTRA_CRYPT, &mut rec);
                write_vint(0, &mut rec); // version 0 = AES-256
                let mut enc_flags = 0u64;
                if c.pw_check.is_some() {
                    enc_flags |= RAR5_FHCRYPT_PSWCHECK;
                }
                if c.use_hash_key {
                    enc_flags |= RAR5_FHCRYPT_CHKSUM;
                }
                write_vint(enc_flags, &mut rec);
                rec.push(c.lg2_count);
                rec.extend_from_slice(&c.salt);
                rec.extend_from_slice(&c.iv);
                if let Some((chk, csum)) = c.pw_check {
                    rec.extend_from_slice(&chk);
                    rec.extend_from_slice(&csum);
                }
                write_vint(rec.len() as u64, &mut extra_buf);
                extra_buf.extend_from_slice(&rec);
            }

            let mut hflags = RAR5_HFL_DATA;
            if !extra_buf.is_empty() {
                hflags |= RAR5_HFL_EXTRA;
            }
            if split_before {
                hflags |= RAR5_HFL_SPLITBEFORE;
            }
            if split_after {
                hflags |= RAR5_HFL_SPLITAFTER;
            }

            let mut fbody = Vec::new();
            write_vint(RAR5_HEAD_FILE, &mut fbody);
            write_vint(hflags, &mut fbody);
            if !extra_buf.is_empty() {
                write_vint(extra_buf.len() as u64, &mut fbody);
            }
            write_vint(slice.len() as u64, &mut fbody); // data_size
                                                        // Spec-authentic RAR5 multi-volume behavior: non-final split chunks omit FHFL_CRC32;
                                                        // final volume sets FHFL_CRC32 with the authoritative whole-file CRC32!
            let file_flags = if split_after { 0 } else { RAR5_FHFL_CRC32 };
            write_vint(file_flags, &mut fbody);
            write_vint(ef.unpacked_size, &mut fbody);
            write_vint(0o644, &mut fbody); // attrs
            if !split_after {
                fbody.extend_from_slice(&ef.file_crc32.to_le_bytes());
            }
            let comp_info = ((ef.method as u64) << 7) | (1u64 << 10); // dict 256KiB
            write_vint(comp_info, &mut fbody);
            write_vint(1, &mut fbody); // host OS Unix
            let nb = ef.filename.as_bytes();
            write_vint(nb.len() as u64, &mut fbody);
            fbody.extend_from_slice(nb);
            fbody.extend_from_slice(&extra_buf);

            buf.extend_from_slice(&wrap_rar5_block(&fbody));
            buf.extend_from_slice(slice);
        }

        // End of archive header
        let mut ebody = Vec::new();
        write_vint(RAR5_HEAD_ENDARC, &mut ebody);
        write_vint(0, &mut ebody);
        write_vint(if vidx + 1 < num_vols { 1 } else { 0 }, &mut ebody);
        buf.extend_from_slice(&wrap_rar5_block(&ebody));

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }

    Ok(out_paths)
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

const RAR4_HEAD_MAIN: u8 = 0x73;
const RAR4_HEAD_FILE: u8 = 0x74;
const RAR4_HEAD_ENDARC: u8 = 0x7B;
const RAR4_MHD_VOLUME: u16 = 0x0001;
const RAR4_MHD_NEWNUMBERING: u16 = 0x0010;
const RAR4_MHD_PASSWORD: u16 = 0x0080;
const RAR4_MHD_FIRSTVOLUME: u16 = 0x0100;
const RAR4_MHD_ENCRYPTVER: u16 = 0x0200;
const RAR4_EARC_NEXT_VOLUME: u16 = 0x0001;
const RAR4_EARC_DATACRC: u16 = 0x0002;
const RAR4_EARC_REVSPACE: u16 = 0x0004;
const RAR4_EARC_VOLNUMBER: u16 = 0x0008;
const RAR4_HEAD_SUB: u8 = 0x7A;
const RAR4_LHD_SPLIT_BEFORE: u16 = 0x0001;
const RAR4_LHD_SPLIT_AFTER: u16 = 0x0002;
const RAR4_LHD_PASSWORD: u16 = 0x0004;
const RAR4_LHD_SOLID: u16 = 0x0010;
const RAR4_LHD_DIRECTORY: u16 = 0x00E0;
const RAR4_LHD_LARGE: u16 = 0x0100;
const RAR4_LHD_UNICODE: u16 = 0x0200;
const RAR4_LHD_SALT: u16 = 0x0400;
const RAR4_LHD_LONG_BLOCK: u16 = 0x8000;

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
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut decrypt_headers = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut local_key_cache = RarKeyCache::default();
    let mut chunks = Vec::new();

    while pos + 7 <= data.len() {
        let (hdr_buf, data_start_abs): (Vec<u8>, usize) = if decrypt_headers {
            let Some(pw) = password else {
                break;
            };
            // RAR4 encrypted block: 8-byte salt followed by AES-128-CBC encrypted header (multiple of 16B)
            if pos + 24 > data.len() {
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
                if pos + 8 + enc_len > data.len() {
                    continue;
                }
                let full_pt = aes_cbc_decrypt(&aes_key, &iv, &data[pos + 8..pos + 8 + enc_len]);
                let candidate = &full_pt[..head_size];
                let head_crc = u16::from_le_bytes([candidate[0], candidate[1]]);
                let calc_crc = (crc32fast::hash(&candidate[2..head_size]) & 0xFFFF) as u16;
                if calc_crc == head_crc {
                    decrypted_hdr = Some((candidate.to_vec(), pos + 8 + enc_len, mode));
                    break;
                }
            }

            match decrypted_hdr {
                Some((buf, next_off, used_mode)) => {
                    header_decrypted_ok = true;
                    confirmed_rar350_mode = Some(used_mode);
                    (buf, next_off)
                }
                None => {
                    if header_decrypted_ok || !chunks.is_empty() {
                        // Trailing padding / unencrypted ENDARC after already-decrypted headers
                        break;
                    }
                    return Ok(UnifiedRarVolume {
                        is_rar5: false,
                        is_multivolume,
                        is_first_volume,
                        volume_number: None,
                        header_encrypted: true,
                        header_decrypted_ok: false,
                        chunks: Vec::new(),
                    });
                }
            }
        } else {
            let head_size = u16::from_le_bytes([data[pos + 5], data[pos + 6]]) as usize;
            if head_size < 7 || pos + head_size > data.len() {
                return Err(NzbError::Archive("Truncated RAR4 header".into()));
            }
            (data[pos..pos + head_size].to_vec(), pos + head_size)
        };

        let head_crc = u16::from_le_bytes([hdr_buf[0], hdr_buf[1]]);
        let head_type = hdr_buf[2];
        let head_flags = u16::from_le_bytes([hdr_buf[3], hdr_buf[4]]);
        let head_size = u16::from_le_bytes([hdr_buf[5], hdr_buf[6]]) as usize;

        let calc_crc = (crc32fast::hash(&hdr_buf[2..head_size]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            if decrypt_headers {
                if header_decrypted_ok || !chunks.is_empty() {
                    break;
                }
                return Ok(UnifiedRarVolume {
                    is_rar5: false,
                    is_multivolume,
                    is_first_volume,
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
                (full_pack as usize, (unp_hi << 32) | unp_low, 40usize)
            } else {
                (pack_low as usize, unp_low, 32usize)
            };

            if name_start + name_size > head_size {
                return Err(NzbError::Archive("RAR4 filename exceeds header".into()));
            }
            let filename = decode_rar4_unicode_name(
                &hdr_buf[name_start..name_start + name_size],
                (head_flags & RAR4_LHD_UNICODE) != 0,
            );
            let salt_off = name_start + name_size;
            let rar4_salt = if (head_flags & RAR4_LHD_SALT) != 0 && salt_off + 8 <= head_size {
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
            let mut off = 7usize;
            if (head_flags & RAR4_EARC_DATACRC) != 0 {
                off += 4;
            }
            if (head_flags & RAR4_EARC_VOLNUMBER) != 0 && off + 2 <= hdr_buf.len() {
                volume_number = Some(u16::from_le_bytes([hdr_buf[off], hdr_buf[off + 1]]) as u64);
            }
            break;
        }

        pos = data_start_abs.saturating_add(add_size as usize);
    }

    Ok(UnifiedRarVolume {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        chunks,
    })
}

/// Create a spec-compliant RAR4 archive (stored or genuine RAR 2.9 LZ77+Huffman compressed,
/// optionally using REAL RAR4 AES-128-CBC + SHA-1 salt encryption).
pub fn create_rar4_volumes_real(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    compress: bool,
    password: Option<&str>,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(output_dir)?;
    let num_vols = volume_names.len().max(1);
    let is_multi = num_vols > 1;

    let mut per_vol: Vec<Vec<UnifiedRarChunk>> = vec![Vec::new(); num_vols];
    for (idx, &(fname, raw)) in files.iter().enumerate() {
        let file_crc = crc32fast::hash(raw);
        let (method, encoded) = if compress {
            (0x33u8, compress_rar29_stream(raw))
        } else {
            (0x30u8, raw.to_vec())
        };
        let (salt, payload) = if let Some(pw) = password {
            let mut s = [0u8; 8];
            for (i, b) in s.iter_mut().enumerate() {
                *b = ((idx * 17 + i * 29 + 5) & 0xFF) as u8;
            }
            let (key, iv) = rar4_derive_aes128_key_iv(pw, Some(&s));
            (Some(s), aes_cbc_encrypt(&key, &iv, &encoded))
        } else {
            (None, encoded)
        };

        let chunk_sz = payload.len().div_ceil(num_vols).max(1);
        for (v, vol) in per_vol.iter_mut().enumerate().take(num_vols) {
            let start = v * chunk_sz;
            if start >= payload.len() && !payload.is_empty() {
                continue;
            }
            let end = ((v + 1) * chunk_sz).min(payload.len());
            let split_after = end < payload.len();
            vol.push(UnifiedRarChunk {
                is_rar5: false,
                filename: fname.to_string(),
                unpacked_size: raw.len() as u64,
                unp_unknown: false,
                // Authentic RAR4 multi-volume: intermediate chunks carry partial CRC, final chunk carries whole-file CRC
                file_crc32: if split_after {
                    crc32fast::hash(&payload[start..end])
                } else {
                    file_crc
                },
                has_crc32: true,
                blake2sp: None,
                method,
                unp_ver: 29,
                is_solid: false,
                use_large_dc: false,
                dict_size: RAR4_DICT_SIZE,
                split_before: v > 0,
                split_after,
                encrypted: password.is_some(),
                rar4_salt: salt,
                rar5_crypt: None,
                data: payload[start..end].to_vec(),
            });
        }
    }

    let use_new_numbering = is_multi
        && volume_names.iter().any(|name| {
            let Some(dot) = name.rfind('.') else {
                return false;
            };
            if !name[dot + 1..].eq_ignore_ascii_case("rar") {
                return false;
            }
            let stem = &name[..dot];
            let Some(dot2) = stem.rfind('.') else {
                return false;
            };
            let suffix = &stem[dot2 + 1..];
            suffix.len() > 4
                && suffix[..4].eq_ignore_ascii_case("part")
                && suffix[4..].bytes().all(|b| b.is_ascii_digit())
        });

    let mut out_paths = Vec::new();
    for (vidx, vname) in volume_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        let mut mflags: u16 = 0;
        if is_multi {
            mflags |= RAR4_MHD_VOLUME;
            if use_new_numbering {
                mflags |= RAR4_MHD_NEWNUMBERING;
            }
            if vidx == 0 {
                mflags |= RAR4_MHD_FIRSTVOLUME;
            }
        }
        let mut main_hdr = vec![0, 0, RAR4_HEAD_MAIN];
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        for ch in &per_vol[vidx] {
            let nb = ch.filename.as_bytes();
            let extra_salt = if ch.rar4_salt.is_some() { 8 } else { 0 };
            let head_size = (32 + nb.len() + extra_salt) as u16;
            let mut flags = RAR4_LHD_LONG_BLOCK;
            if ch.split_before {
                flags |= RAR4_LHD_SPLIT_BEFORE;
            }
            if ch.split_after {
                flags |= RAR4_LHD_SPLIT_AFTER;
            }
            if ch.encrypted {
                flags |= RAR4_LHD_PASSWORD;
            }
            if ch.rar4_salt.is_some() {
                flags |= RAR4_LHD_SALT;
            }

            let mut fhdr = Vec::with_capacity(head_size as usize);
            fhdr.extend_from_slice(&[0, 0]);
            fhdr.push(RAR4_HEAD_FILE);
            fhdr.extend_from_slice(&flags.to_le_bytes());
            fhdr.extend_from_slice(&head_size.to_le_bytes());
            fhdr.extend_from_slice(&(ch.data.len() as u32).to_le_bytes());
            fhdr.extend_from_slice(&(ch.unpacked_size as u32).to_le_bytes());
            fhdr.push(3); // Unix host OS
            fhdr.extend_from_slice(&ch.file_crc32.to_le_bytes());
            fhdr.extend_from_slice(&0u32.to_le_bytes());
            fhdr.push(ch.unp_ver);
            fhdr.push(ch.method);
            fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
            fhdr.extend_from_slice(nb);
            if let Some(s) = ch.rar4_salt {
                fhdr.extend_from_slice(&s);
            }
            let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
            fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
            buf.extend_from_slice(&fhdr);
            buf.extend_from_slice(&ch.data);
        }

        let arc_data_crc = crc32fast::hash(&buf);
        let write_vol_number = is_multi && vidx <= u16::MAX as usize;
        let mut eflags: u16 = RAR4_EARC_DATACRC | RAR4_EARC_REVSPACE;
        if write_vol_number {
            eflags |= RAR4_EARC_VOLNUMBER;
        }
        if vidx + 1 < num_vols {
            eflags |= RAR4_EARC_NEXT_VOLUME;
        }
        let end_head_size: u16 = if write_vol_number { 20 } else { 18 };
        let mut ehdr = Vec::with_capacity(end_head_size as usize);
        ehdr.extend_from_slice(&[0u8, 0u8]);
        ehdr.push(RAR4_HEAD_ENDARC);
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&end_head_size.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        if write_vol_number {
            ehdr.extend_from_slice(&(vidx as u16).to_le_bytes());
        }
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        buf.extend_from_slice(&ehdr);

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }

    Ok(out_paths)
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
}

impl MultiVolumeChunkReader {
    pub fn new(slices: Vec<RarChunkDiskSlice>) -> Self {
        Self {
            slices,
            cur_idx: 0,
            cur_file: None,
            cur_remaining: 0,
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
            let mut f = File::open(&sl.volume_path)?;
            f.seek(SeekFrom::Start(sl.data_offset))?;
            self.cur_remaining = sl.pack_size;
            self.cur_file = Some(f);
        }

        let to_read = (buf.len() as u64).min(self.cur_remaining) as usize;
        let f = self.cur_file.as_mut().unwrap();
        let n = f.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Truncated RAR volume chunk on disk",
            ));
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
    const MAX_HEADER_BYTES: usize = 16 * 1024 * 1024;
    let mut pos = 8u64;
    let mut is_multivolume = false;
    let mut is_first_volume = true;
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut hdr_aes_key: Option<[u8; 32]> = None;
    let mut chunks = Vec::new();

    while pos + 4 <= file_len {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        f.seek(SeekFrom::Start(pos))?;
        let (hdr_slice, next_data_start): (Vec<u8>, u64) = if let Some(ref key) = hdr_aes_key {
            if pos + 32 > file_len {
                break;
            }
            let mut iv_and_first = [0u8; 32];
            f.read_exact(&mut iv_and_first)?;
            let iv: [u8; 16] = iv_and_first[0..16].try_into().unwrap();
            let first_pt = aes_cbc_decrypt(key, &iv, &iv_and_first[16..32]);
            let mut probe = 4usize;
            let head_size = match read_vint(&first_pt, &mut probe) {
                Ok(v) if v <= MAX_HEADER_BYTES as u64 => v as usize,
                _ => {
                    return Ok(RarVolumeHeaderInfo {
                        is_rar5: true,
                        is_multivolume,
                        is_first_volume,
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
            if pos + 16 + enc_hdr_len as u64 > file_len {
                return Ok(RarVolumeHeaderInfo {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
                    volume_number,
                    header_encrypted: true,
                    header_decrypted_ok: false,
                    confirmed_rar350_mode: None,
                    chunks: Vec::new(),
                });
            }
            let full_pt = if enc_hdr_len == 16 {
                first_pt
            } else {
                let mut enc_buf = vec![0u8; enc_hdr_len];
                enc_buf[..16].copy_from_slice(&iv_and_first[16..32]);
                f.read_exact(&mut enc_buf[16..])?;
                aes_cbc_decrypt(key, &iv, &enc_buf)
            };
            (
                full_pt[..raw_hdr_len].to_vec(),
                pos + 16 + enc_hdr_len as u64,
            )
        } else {
            let probe_len = (file_len - pos).min(16) as usize;
            let mut probe_buf = [0u8; 16];
            f.read_exact(&mut probe_buf[..probe_len])?;
            let mut cur = 4usize;
            let head_size_u64 = read_vint(&probe_buf[..probe_len], &mut cur)?;
            if head_size_u64 > MAX_HEADER_BYTES as u64 {
                return Err(NzbError::Archive("RAR5 header size exceeds limit".into()));
            }
            let head_size = head_size_u64 as usize;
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
        let head_size = read_vint(&hdr_slice, &mut cur)? as usize;
        let head_end = cur + head_size;
        let actual_crc = crc32fast::hash(&hdr_slice[4..head_end]);
        if actual_crc != head_crc {
            if hdr_aes_key.is_some() {
                return Ok(RarVolumeHeaderInfo {
                    is_rar5: true,
                    is_multivolume,
                    is_first_volume,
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

        let head_type = read_vint(&hdr_slice, &mut cur)?;
        let head_flags = read_vint(&hdr_slice, &mut cur)?;
        let extra_size = if (head_flags & RAR5_HFL_EXTRA) != 0 {
            read_vint(&hdr_slice, &mut cur)? as usize
        } else {
            0
        };
        let data_size = if (head_flags & RAR5_HFL_DATA) != 0 {
            read_vint(&hdr_slice, &mut cur)?
        } else {
            0
        };

        let data_end = next_data_start
            .checked_add(data_size)
            .ok_or_else(|| NzbError::Archive("RAR5 data size overflow".into()))?;
        if data_end > file_len {
            return Err(NzbError::Archive("Truncated RAR5 data area".into()));
        }

        match head_type {
            RAR5_HEAD_CRYPT => {
                header_encrypted = true;
                let _enc_ver = read_vint(&hdr_slice, &mut cur)?;
                let enc_flags = read_vint(&hdr_slice, &mut cur)?;
                if cur + 17 > head_end {
                    break;
                }
                let lg2_count = hdr_slice[cur];
                cur += 1;
                let salt: [u8; 16] = hdr_slice[cur..cur + 16].try_into().unwrap();
                cur += 16;
                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0 && cur + 12 <= head_end {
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
                let arch_flags = read_vint(&hdr_slice, &mut cur)?;
                is_multivolume = (arch_flags & RAR5_MHFL_VOLUME) != 0;
                if (arch_flags & RAR5_MHFL_VOLNUMBER) != 0 {
                    let vn = read_vint(&hdr_slice, &mut cur)?;
                    volume_number = Some(vn);
                    is_first_volume = vn == 0;
                } else {
                    volume_number = Some(0);
                    is_first_volume = true;
                }
            }
            RAR5_HEAD_FILE => {
                let file_flags = read_vint(&hdr_slice, &mut cur)?;
                let unpacked_size = read_vint(&hdr_slice, &mut cur)?;
                let unp_unknown = (file_flags & RAR5_FHFL_UNPUNKNOWN) != 0;
                let _attrs = read_vint(&hdr_slice, &mut cur)?;
                if (file_flags & RAR5_FHFL_UTIME) != 0 {
                    cur += 4;
                }
                let has_crc32 = (file_flags & RAR5_FHFL_CRC32) != 0;
                let file_crc32 = if has_crc32 {
                    if cur + 4 > head_end {
                        return Err(NzbError::Archive("Truncated RAR5 file CRC32".into()));
                    }
                    let c = u32::from_le_bytes(hdr_slice[cur..cur + 4].try_into().unwrap());
                    cur += 4;
                    c
                } else {
                    0
                };
                let comp_info = read_vint(&hdr_slice, &mut cur)?;
                let unp_ver = (comp_info & 0x3F) as u8;
                let is_solid = (comp_info & 0x0040) != 0;
                let method = ((comp_info >> 7) & 0x07) as u8;
                let dict_bits = ((comp_info >> 10) & 0x1F) as u32;
                let dict_size = rar5_dict_size(comp_info);
                let use_large_dc = unp_ver >= 1 && dict_bits >= 15;
                let _host_os = read_vint(&hdr_slice, &mut cur)?;
                let name_len = read_vint(&hdr_slice, &mut cur)? as usize;
                if cur + name_len > head_end {
                    return Err(NzbError::Archive("RAR5 filename exceeds header".into()));
                }
                let filename =
                    String::from_utf8_lossy(&hdr_slice[cur..cur + name_len]).replace('\\', "/");
                cur += name_len;

                let mut crypt_info = None;
                let mut blake2sp: Option<[u8; 32]> = None;
                let extra_start = head_end.saturating_sub(extra_size);
                if extra_size > 0 && extra_start >= cur {
                    let mut ex = extra_start;
                    while ex < head_end {
                        let rec_size = read_vint(&hdr_slice, &mut ex)? as usize;
                        let rec_end = (ex + rec_size).min(head_end);
                        let rec_type = read_vint(&hdr_slice, &mut ex)?;
                        if rec_type == RAR5_FHEXTRA_CRYPT {
                            let _enc_ver = read_vint(&hdr_slice, &mut ex)?;
                            let enc_flags = read_vint(&hdr_slice, &mut ex)?;
                            if ex + 1 + 16 + 16 <= rec_end {
                                let lg2_count = hdr_slice[ex];
                                ex += 1;
                                let salt: [u8; 16] = hdr_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let iv: [u8; 16] = hdr_slice[ex..ex + 16].try_into().unwrap();
                                ex += 16;
                                let pw_check = if (enc_flags & RAR5_FHCRYPT_PSWCHECK) != 0
                                    && ex + 12 <= rec_end
                                {
                                    let chk: [u8; 8] = hdr_slice[ex..ex + 8].try_into().unwrap();
                                    let csum: [u8; 4] =
                                        hdr_slice[ex + 8..ex + 12].try_into().unwrap();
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
                            let hash_type = read_vint(&hdr_slice, &mut ex)?;
                            if hash_type == RAR5_HTYPE_BLAKE2 && ex + 32 <= rec_end {
                                let digest: [u8; 32] = hdr_slice[ex..ex + 32].try_into().unwrap();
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
            RAR5_HEAD_ENDARC => break,
            _ => {}
        }

        pos = data_end;
    }

    Ok(RarVolumeHeaderInfo {
        is_rar5: true,
        is_multivolume,
        is_first_volume,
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
    let mut volume_number: Option<u64> = None;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut decrypt_headers = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut chunks = Vec::new();

    while pos + 7 <= file_len {
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        f.seek(SeekFrom::Start(pos))?;
        let (hdr_buf, data_start_abs): (Vec<u8>, u64) = if decrypt_headers {
            let Some(pw) = password else {
                break;
            };
            if pos + 24 > file_len {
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
                if pos + 8 + enc_len as u64 > file_len {
                    continue;
                }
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
                if calc_crc == head_crc {
                    decrypted_hdr = Some((candidate.to_vec(), pos + 8 + enc_len as u64, mode));
                    break;
                }
            }

            match decrypted_hdr {
                Some((buf, next_off, used_mode)) => {
                    header_decrypted_ok = true;
                    confirmed_rar350_mode = Some(used_mode);
                    (buf, next_off)
                }
                None => {
                    if header_decrypted_ok || !chunks.is_empty() {
                        break;
                    }
                    return Ok(RarVolumeHeaderInfo {
                        is_rar5: false,
                        is_multivolume,
                        is_first_volume,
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
            if head_size < 7 || pos + head_size as u64 > file_len {
                return Err(NzbError::Archive("Truncated RAR4 header".into()));
            }
            let mut full = vec![0u8; head_size];
            full[..7].copy_from_slice(&base);
            if head_size > 7 {
                f.read_exact(&mut full[7..])?;
            }
            (full, pos + head_size as u64)
        };

        let head_crc = u16::from_le_bytes([hdr_buf[0], hdr_buf[1]]);
        let head_type = hdr_buf[2];
        let head_flags = u16::from_le_bytes([hdr_buf[3], hdr_buf[4]]);
        let head_size = u16::from_le_bytes([hdr_buf[5], hdr_buf[6]]) as usize;

        let calc_crc = (crc32fast::hash(&hdr_buf[2..head_size]) & 0xFFFF) as u16;
        if calc_crc != head_crc {
            if decrypt_headers {
                if header_decrypted_ok || !chunks.is_empty() {
                    break;
                }
                return Ok(RarVolumeHeaderInfo {
                    is_rar5: false,
                    is_multivolume,
                    is_first_volume,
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

            if name_start + name_size > head_size {
                return Err(NzbError::Archive("RAR4 filename exceeds header".into()));
            }
            let filename = decode_rar4_unicode_name(
                &hdr_buf[name_start..name_start + name_size],
                (head_flags & RAR4_LHD_UNICODE) != 0,
            );
            let salt_off = name_start + name_size;
            let rar4_salt = if (head_flags & RAR4_LHD_SALT) != 0 && salt_off + 8 <= head_size {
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
            let mut off = 7usize;
            if (head_flags & RAR4_EARC_DATACRC) != 0 {
                off += 4;
            }
            if (head_flags & RAR4_EARC_VOLNUMBER) != 0 && off + 2 <= hdr_buf.len() {
                volume_number = Some(u16::from_le_bytes([hdr_buf[off], hdr_buf[off + 1]]) as u64);
            }
            break;
        }

        pos = data_start_abs.saturating_add(add_size);
    }

    Ok(RarVolumeHeaderInfo {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        volume_number,
        header_encrypted,
        header_decrypted_ok,
        confirmed_rar350_mode,
        chunks,
    })
}
