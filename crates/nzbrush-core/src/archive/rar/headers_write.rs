use super::codec::compress_rar5_stream;
use super::crypto::{aes_cbc_encrypt, rar4_derive_aes128_key_iv, rar5_derive_keys, rar5_mac_crc32};
use super::headers::{
    write_vint, Rar5EncryptionInfo, RAR4_EARC_DATACRC, RAR4_EARC_NEXT_VOLUME, RAR4_EARC_REVSPACE,
    RAR4_EARC_VOLNUMBER, RAR4_HEAD_ENDARC, RAR4_HEAD_FILE, RAR4_HEAD_MAIN, RAR4_LHD_LONG_BLOCK,
    RAR4_LHD_PASSWORD, RAR4_LHD_SALT, RAR4_LHD_SPLIT_AFTER, RAR4_LHD_SPLIT_BEFORE,
    RAR4_MHD_FIRSTVOLUME, RAR4_MHD_NEWNUMBERING, RAR4_MHD_VOLUME, RAR4_SIGNATURE,
    RAR5_EARC_NEXT_VOLUME, RAR5_FHCRYPT_CHKSUM, RAR5_FHCRYPT_PSWCHECK, RAR5_FHEXTRA_CRYPT,
    RAR5_FHFL_CRC32, RAR5_HEAD_ENDARC, RAR5_HEAD_FILE, RAR5_HEAD_MAIN, RAR5_HFL_DATA,
    RAR5_HFL_EXTRA, RAR5_HFL_SPLITAFTER, RAR5_HFL_SPLITBEFORE, RAR5_MHFL_VOLNUMBER,
    RAR5_MHFL_VOLUME, RAR5_SIGNATURE,
};
use super::lz::compress_rar29_stream;
use crate::error::Result;
use std::path::{Path, PathBuf};

#[cfg(test)]
const RAR5_HEAD_CRYPT: u64 = 4;
#[cfg(test)]
const RAR4_MHD_PASSWORD: u16 = 0x0080;

fn wrap_rar5_block(body: &[u8]) -> Vec<u8> {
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
}

#[cfg(test)]
fn encrypt_rar5_block(hdr_key: &[u8; 32], iv: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let plain = wrap_rar5_block(body);
    let ct = aes_cbc_encrypt(hdr_key, iv, &plain);
    let mut out = Vec::with_capacity(16 + ct.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

fn emit_rar5_block(
    buf: &mut Vec<u8>,
    body: &[u8],
    #[allow(unused_variables)] hdr_crypt: Option<(&[u8; 32], &[u8; 16])>,
) {
    #[cfg(test)]
    if let Some((hdr_key, iv)) = hdr_crypt {
        buf.extend_from_slice(&encrypt_rar5_block(hdr_key, iv, body));
        return;
    }
    buf.extend_from_slice(&wrap_rar5_block(body));
}

fn create_rar5_volumes_inner(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    compress: bool,
    password: Option<&str>,
    #[allow(unused_variables)] encrypt_headers: bool,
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

    #[cfg(test)]
    let hp_ctx = if encrypt_headers {
        let pw = password.expect("encrypt_headers requires password");
        let lg2_count = 10u8;
        let hdr_salt = [
            0x41u8, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56,
            0x57, 0x58,
        ];
        let (hdr_aes_key, _, hdr_chk, hdr_csum) = rar5_derive_keys(pw, &hdr_salt, lg2_count);
        Some((lg2_count, hdr_salt, hdr_aes_key, hdr_chk, hdr_csum))
    } else {
        None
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

        #[cfg(test)]
        if let Some((lg2_count, ref hdr_salt, _, ref hdr_chk, ref hdr_csum)) = hp_ctx {
            let mut crypt_body = Vec::new();
            write_vint(RAR5_HEAD_CRYPT, &mut crypt_body);
            write_vint(0, &mut crypt_body);
            write_vint(0, &mut crypt_body);
            write_vint(RAR5_FHCRYPT_PSWCHECK, &mut crypt_body);
            crypt_body.push(lg2_count);
            crypt_body.extend_from_slice(hdr_salt);
            crypt_body.extend_from_slice(hdr_chk);
            crypt_body.extend_from_slice(hdr_csum);
            buf.extend_from_slice(&wrap_rar5_block(&crypt_body));
        }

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
        #[cfg(test)]
        let main_iv = [0x10u8.wrapping_add(vidx as u8); 16];
        #[cfg(test)]
        let main_crypt = hp_ctx.as_ref().map(|(_, _, ref k, _, _)| (k, &main_iv));
        #[cfg(not(test))]
        let main_crypt: Option<(&[u8; 32], &[u8; 16])> = None;
        emit_rar5_block(&mut buf, &main_body, main_crypt);

        // File headers + data
        for (fidx, &(ef, start, end, split_before, split_after)) in per_vol[vidx].iter().enumerate()
        {
            let _ = fidx;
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

            #[cfg(test)]
            let file_iv = [0x40u8.wrapping_add((vidx * 7 + fidx) as u8); 16];
            #[cfg(test)]
            let file_crypt = hp_ctx.as_ref().map(|(_, _, ref k, _, _)| (k, &file_iv));
            #[cfg(not(test))]
            let file_crypt: Option<(&[u8; 32], &[u8; 16])> = None;
            emit_rar5_block(&mut buf, &fbody, file_crypt);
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
        #[cfg(test)]
        let end_iv = [0x90u8.wrapping_add(vidx as u8); 16];
        #[cfg(test)]
        let end_crypt = hp_ctx.as_ref().map(|(_, _, ref k, _, _)| (k, &end_iv));
        #[cfg(not(test))]
        let end_crypt: Option<(&[u8; 32], &[u8; 16])> = None;
        emit_rar5_block(&mut buf, &ebody, end_crypt);

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }

    Ok(out_paths)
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
    create_rar5_volumes_inner(files, output_dir, volume_names, compress, password, false)
}

#[cfg(test)]
pub(in crate::archive) fn create_rar5_hp_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Result<Vec<PathBuf>> {
    create_rar5_volumes_inner(files, output_dir, volume_names, false, Some(password), true)
}

#[cfg(test)]
pub(in crate::archive) type Rar5RawEntry<'a> = (&'a str, &'a [u8], u64, u32, bool, bool);

#[cfg(test)]
pub(in crate::archive) fn encode_rar5_raw_volume(
    arch_flags: u64,
    vol_num: Option<u64>,
    endarc_next_vol: Option<bool>,
    entries: &[Rar5RawEntry<'_>],
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(RAR5_SIGNATURE);

    let mut main_body = Vec::new();
    write_vint(RAR5_HEAD_MAIN, &mut main_body);
    write_vint(0, &mut main_body);
    write_vint(arch_flags, &mut main_body);
    if let Some(vn) = vol_num {
        write_vint(vn, &mut main_body);
    }
    buf.extend_from_slice(&wrap_rar5_block(&main_body));

    for &(name, slice, unpacked_size, crc32, split_before, split_after) in entries {
        let mut hflags = RAR5_HFL_DATA;
        if split_before {
            hflags |= RAR5_HFL_SPLITBEFORE;
        }
        if split_after {
            hflags |= RAR5_HFL_SPLITAFTER;
        }
        let mut fbody = Vec::new();
        write_vint(RAR5_HEAD_FILE, &mut fbody);
        write_vint(hflags, &mut fbody);
        write_vint(slice.len() as u64, &mut fbody);
        let file_flags = if split_after { 0 } else { RAR5_FHFL_CRC32 };
        write_vint(file_flags, &mut fbody);
        write_vint(unpacked_size, &mut fbody);
        write_vint(0o644, &mut fbody);
        if !split_after {
            fbody.extend_from_slice(&crc32.to_le_bytes());
        }
        write_vint(1u64 << 10, &mut fbody);
        write_vint(1, &mut fbody);
        let nb = name.as_bytes();
        write_vint(nb.len() as u64, &mut fbody);
        fbody.extend_from_slice(nb);
        buf.extend_from_slice(&wrap_rar5_block(&fbody));
        buf.extend_from_slice(slice);
    }

    if let Some(has_next) = endarc_next_vol {
        let mut ebody = Vec::new();
        write_vint(RAR5_HEAD_ENDARC, &mut ebody);
        write_vint(0, &mut ebody);
        write_vint(if has_next { RAR5_EARC_NEXT_VOLUME } else { 0 }, &mut ebody);
        buf.extend_from_slice(&wrap_rar5_block(&ebody));
    }
    buf
}

#[derive(Clone, Copy)]
pub(in crate::archive) struct Rar4RawEntry<'a> {
    name: &'a str,
    data: &'a [u8],
    unp_size: u32,
    crc32: u32,
    unp_ver: u8,
    method: u8,
    extra_flags: u16,
    split_before: bool,
    split_after: bool,
    salt: Option<[u8; 8]>,
}

impl<'a> Rar4RawEntry<'a> {
    pub(in crate::archive) fn stored(
        name: &'a str,
        data: &'a [u8],
        unp_size: u32,
        crc32: u32,
        split_before: bool,
        split_after: bool,
    ) -> Self {
        Self {
            name,
            data,
            unp_size,
            crc32,
            unp_ver: 29,
            method: 0x30,
            extra_flags: 0,
            split_before,
            split_after,
            salt: None,
        }
    }

    pub(in crate::archive) fn with_codec(mut self, unp_ver: u8, method: u8) -> Self {
        self.unp_ver = unp_ver;
        self.method = method;
        self
    }

    #[cfg(test)]
    pub(in crate::archive) fn with_extra_flags(mut self, extra_flags: u16) -> Self {
        self.extra_flags |= extra_flags;
        self
    }

    pub(in crate::archive) fn with_salt(mut self, salt: Option<[u8; 8]>) -> Self {
        self.salt = salt;
        self
    }
}

#[derive(Clone, Copy)]
pub(in crate::archive) enum Rar4Endarc {
    #[cfg(test)]
    Minimal(u16),
    DataCrc {
        has_next: bool,
        vol_number: Option<u16>,
    },
}

pub(in crate::archive) type Rar4BlockKey<'a> = (&'a [u8; 8], &'a [u8; 16], &'a [u8; 16]);

pub(in crate::archive) fn encode_rar4_raw_volume(
    mflags: u16,
    entries: &[Rar4RawEntry<'_>],
    endarc: Rar4Endarc,
    hdr_crypt: Option<Rar4BlockKey<'_>>,
    end_crypt: Option<Rar4BlockKey<'_>>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(RAR4_SIGNATURE);

    let mut main_hdr = vec![0, 0, RAR4_HEAD_MAIN];
    main_hdr.extend_from_slice(&mflags.to_le_bytes());
    main_hdr.extend_from_slice(&13u16.to_le_bytes());
    main_hdr.extend_from_slice(&[0u8; 6]);
    let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
    main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
    buf.extend_from_slice(&main_hdr);

    for entry in entries {
        let nb = entry.name.as_bytes();
        let extra_salt = if entry.salt.is_some() { 8 } else { 0 };
        let head_size = (32 + nb.len() + extra_salt) as u16;
        let mut flags = RAR4_LHD_LONG_BLOCK | entry.extra_flags;
        if entry.split_before {
            flags |= RAR4_LHD_SPLIT_BEFORE;
        }
        if entry.split_after {
            flags |= RAR4_LHD_SPLIT_AFTER;
        }
        if entry.salt.is_some() {
            flags |= RAR4_LHD_PASSWORD | RAR4_LHD_SALT;
        }

        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0, 0, RAR4_HEAD_FILE]);
        fhdr.extend_from_slice(&flags.to_le_bytes());
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&entry.unp_size.to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&entry.crc32.to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(entry.unp_ver);
        fhdr.push(entry.method);
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        if let Some(s) = entry.salt {
            fhdr.extend_from_slice(&s);
        }
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
        if let Some((salt, key, iv)) = hdr_crypt {
            buf.extend_from_slice(salt);
            buf.extend_from_slice(&aes_cbc_encrypt(key, iv, &fhdr));
        } else {
            buf.extend_from_slice(&fhdr);
        }
        buf.extend_from_slice(entry.data);
    }

    let mut ehdr = match endarc {
        #[cfg(test)]
        Rar4Endarc::Minimal(eflags) => {
            let mut h = vec![0u8, 0, RAR4_HEAD_ENDARC];
            h.extend_from_slice(&eflags.to_le_bytes());
            h.extend_from_slice(&7u16.to_le_bytes());
            h
        }
        Rar4Endarc::DataCrc {
            has_next,
            vol_number,
        } => {
            let arc_data_crc = crc32fast::hash(&buf);
            let mut eflags = RAR4_EARC_DATACRC | RAR4_EARC_REVSPACE;
            if vol_number.is_some() {
                eflags |= RAR4_EARC_VOLNUMBER;
            }
            if has_next {
                eflags |= RAR4_EARC_NEXT_VOLUME;
            }
            let end_head_size: u16 = if vol_number.is_some() { 20 } else { 18 };
            let mut h = Vec::with_capacity(end_head_size as usize);
            h.extend_from_slice(&[0u8, 0u8, RAR4_HEAD_ENDARC]);
            h.extend_from_slice(&eflags.to_le_bytes());
            h.extend_from_slice(&end_head_size.to_le_bytes());
            h.extend_from_slice(&arc_data_crc.to_le_bytes());
            if let Some(vn) = vol_number {
                h.extend_from_slice(&vn.to_le_bytes());
            }
            h.extend_from_slice(&[0u8; 7]);
            h
        }
    };
    let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
    ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
    if let Some((salt, key, iv)) = end_crypt {
        buf.extend_from_slice(salt);
        buf.extend_from_slice(&aes_cbc_encrypt(key, iv, &ehdr));
    } else {
        buf.extend_from_slice(&ehdr);
    }

    buf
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

    struct PreparedFile<'a> {
        name: &'a str,
        unp_size: u32,
        file_crc: u32,
        method: u8,
        salt: Option<[u8; 8]>,
        payload: Vec<u8>,
    }

    let prepared: Vec<PreparedFile<'_>> = files
        .iter()
        .enumerate()
        .map(|(idx, &(fname, raw))| {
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
            PreparedFile {
                name: fname,
                unp_size: raw.len() as u32,
                file_crc,
                method,
                salt,
                payload,
            }
        })
        .collect();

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

        let mut entries = Vec::new();
        for pf in &prepared {
            let chunk_sz = pf.payload.len().div_ceil(num_vols).max(1);
            let start = vidx * chunk_sz;
            if start >= pf.payload.len() && !pf.payload.is_empty() {
                continue;
            }
            let end = ((vidx + 1) * chunk_sz).min(pf.payload.len());
            let slice = &pf.payload[start..end];
            let split_after = end < pf.payload.len();
            let crc = if split_after {
                crc32fast::hash(slice)
            } else {
                pf.file_crc
            };
            entries.push(
                Rar4RawEntry::stored(pf.name, slice, pf.unp_size, crc, vidx > 0, split_after)
                    .with_codec(29, pf.method)
                    .with_salt(pf.salt),
            );
        }

        let write_vol_number = is_multi && vidx <= u16::MAX as usize;
        let buf = encode_rar4_raw_volume(
            mflags,
            &entries,
            Rar4Endarc::DataCrc {
                has_next: vidx + 1 < num_vols,
                vol_number: write_vol_number.then_some(vidx as u16),
            },
            None,
            None,
        );

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }

    Ok(out_paths)
}

#[cfg(test)]
pub(in crate::archive) fn create_rar4_hp_volumes(
    filename: &str,
    plain: &[u8],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(output_dir)?;

    let file_crc = crc32fast::hash(plain);
    let file_salt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let (fkey, fiv) = rar4_derive_aes128_key_iv(password, Some(&file_salt));
    let encrypted_payload = aes_cbc_encrypt(&fkey, &fiv, plain);

    let num_vols = volume_names.len();
    let chunk_sz = if num_vols > 1 {
        let base = encrypted_payload.len() / num_vols;
        if base > 32 && base.is_multiple_of(16) {
            base - 5
        } else {
            base.max(1)
        }
    } else {
        encrypted_payload.len()
    };

    let hdr_salts: [[u8; 8]; 2] = [
        [0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x06, 0x17],
        [0xA1, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x06, 0x17],
    ];
    let end_salts: [[u8; 8]; 2] = [
        [0x50, 0x61, 0x72, 0x83, 0x94, 0xA5, 0xB6, 0xC7],
        [0x51, 0x61, 0x72, 0x83, 0x94, 0xA5, 0xB6, 0xC7],
    ];
    let hdr_keys = [
        rar4_derive_aes128_key_iv(password, Some(&hdr_salts[0])),
        rar4_derive_aes128_key_iv(password, Some(&hdr_salts[1])),
    ];
    let end_keys = [
        rar4_derive_aes128_key_iv(password, Some(&end_salts[0])),
        rar4_derive_aes128_key_iv(password, Some(&end_salts[1])),
    ];

    let mut out_paths = Vec::with_capacity(num_vols);
    for (vidx, vname) in volume_names.iter().enumerate() {
        let start = (vidx * chunk_sz).min(encrypted_payload.len());
        let end = if vidx + 1 == num_vols {
            encrypted_payload.len()
        } else {
            ((vidx + 1) * chunk_sz).min(encrypted_payload.len())
        };
        let slice = &encrypted_payload[start..end];
        let split_before = vidx > 0;
        let split_after = vidx + 1 < num_vols;

        let mut mflags = RAR4_MHD_PASSWORD;
        if num_vols > 1 {
            mflags |= RAR4_MHD_VOLUME;
            if vidx == 0 {
                mflags |= RAR4_MHD_FIRSTVOLUME;
            }
        }
        let chunk_crc = if split_after {
            crc32fast::hash(slice)
        } else {
            file_crc
        };
        let entry = Rar4RawEntry::stored(
            filename,
            slice,
            plain.len() as u32,
            chunk_crc,
            split_before,
            split_after,
        )
        .with_salt(Some(file_salt));

        let endarc = if num_vols > 1 {
            Rar4Endarc::DataCrc {
                has_next: split_after,
                vol_number: Some(vidx as u16),
            }
        } else {
            Rar4Endarc::Minimal(0)
        };
        let slot = vidx & 1;
        let buf = encode_rar4_raw_volume(
            mflags,
            &[entry],
            endarc,
            Some((&hdr_salts[slot], &hdr_keys[slot].0, &hdr_keys[slot].1)),
            Some((&end_salts[slot], &end_keys[slot].0, &end_keys[slot].1)),
        );
        let p = output_dir.join(vname);
        std::fs::write(&p, &buf)?;
        out_paths.push(p);
    }
    Ok(out_paths)
}
