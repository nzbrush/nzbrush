use super::codec::{compress_rar5_stream, RAR4_DICT_SIZE};
use super::crypto::{
    aes_cbc_encrypt, rar4_derive_aes128_key_iv, rar5_derive_keys, rar5_mac_crc32,
};
use super::headers::{
    write_vint, Rar5EncryptionInfo, UnifiedRarChunk, RAR4_EARC_DATACRC, RAR4_EARC_NEXT_VOLUME,
    RAR4_EARC_REVSPACE, RAR4_EARC_VOLNUMBER, RAR4_HEAD_ENDARC, RAR4_HEAD_FILE, RAR4_HEAD_MAIN,
    RAR4_LHD_LONG_BLOCK, RAR4_LHD_PASSWORD, RAR4_LHD_SALT, RAR4_LHD_SPLIT_AFTER,
    RAR4_LHD_SPLIT_BEFORE, RAR4_MHD_FIRSTVOLUME, RAR4_MHD_NEWNUMBERING, RAR4_MHD_VOLUME,
    RAR4_SIGNATURE, RAR5_EARC_NEXT_VOLUME, RAR5_FHCRYPT_CHKSUM, RAR5_FHCRYPT_PSWCHECK,
    RAR5_FHEXTRA_CRYPT, RAR5_FHFL_CRC32, RAR5_HEAD_ENDARC, RAR5_HEAD_FILE, RAR5_HEAD_MAIN,
    RAR5_HFL_DATA, RAR5_HFL_EXTRA, RAR5_HFL_SPLITAFTER, RAR5_HFL_SPLITBEFORE,
    RAR5_MHFL_VOLNUMBER, RAR5_MHFL_VOLUME, RAR5_SIGNATURE,
};
use super::lz::compress_rar29_stream;
use crate::error::Result;
use std::path::{Path, PathBuf};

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
            write_vint(slice.len() as u64, &mut fbody);
            let file_flags = if split_after { 0 } else { RAR5_FHFL_CRC32 };
            write_vint(file_flags, &mut fbody);
            write_vint(ef.unpacked_size, &mut fbody);
            write_vint(0o644, &mut fbody);
            if !split_after {
                fbody.extend_from_slice(&ef.file_crc32.to_le_bytes());
            }
            let comp_info = ((ef.method as u64) << 7) | (1u64 << 10);
            write_vint(comp_info, &mut fbody);
            write_vint(1, &mut fbody);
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
        write_vint(
            if vidx + 1 < num_vols {
                RAR5_EARC_NEXT_VOLUME
            } else {
                0
            },
            &mut ebody,
        );
        buf.extend_from_slice(&wrap_rar5_block(&ebody));

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }

    Ok(out_paths)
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
            fhdr.push(3);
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
