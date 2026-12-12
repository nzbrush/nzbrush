use super::formats::extract_tar_with_creator;
use super::io_helpers::{
    copy_cancellable, copy_cancellable_tracked, create_unique_extract_file, CancellableWriter,
    CopySideError,
};
use super::*;
use std::io::{Read, Write};
use std::sync::atomic::Ordering;
use tempfile::tempdir;

mod extraction_and_keep_broken;
mod obfuscated_rar_multifile_and_dedup;
mod obfuscated_rar_ordering;
mod rar4_direct_unpack_stream;
mod rar_volumes_and_splits;
mod regression_audit;
mod sevenz_and_passwords;

/// Helper to build genuine RAR4 `-hp` (encrypted headers + encrypted file data) multi-volume archives
/// with arbitrary (including non-16-byte-aligned) split sizes for self-contained unit testing.
fn create_rar4_hp_test_volumes(
    filename: &str,
    plain: &[u8],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Vec<PathBuf> {
    use super::rar::{aes_cbc_encrypt, rar4_derive_aes128_key_iv, RAR4_SIGNATURE};
    std::fs::create_dir_all(output_dir).unwrap();

    let file_crc = crc32fast::hash(plain);
    let file_salt = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let (fkey, fiv) = rar4_derive_aes128_key_iv(password, Some(&file_salt));
    let encrypted_payload = aes_cbc_encrypt(&fkey, &fiv, plain);

    let num_vols = volume_names.len();
    // Deliberately pick a non-16-byte-aligned split boundary when > 1 volume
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

    let mut out_paths = Vec::new();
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

        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        // Main header with MHD_VOLUME (0x0001) | MHD_PASSWORD (0x0080) | optional MHD_FIRSTVOLUME (0x0100)
        let mut mflags: u16 = 0x0080;
        if num_vols > 1 {
            mflags |= 0x0001;
            if vidx == 0 {
                mflags |= 0x0100;
            }
        }
        let mut main_hdr = vec![0u8, 0, 0x73];
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        // File header (encrypted with header salt + AES-128-CBC)
        let nb = filename.as_bytes();
        let head_size = (32 + nb.len() + 8) as u16;
        let mut flags: u16 = 0x8000 | 0x0004 | 0x0400; // LONG_BLOCK | PASSWORD | SALT
        if split_before {
            flags |= 0x0001;
        }
        if split_after {
            flags |= 0x0002;
        }
        let chunk_crc = if split_after {
            crc32fast::hash(slice)
        } else {
            file_crc
        };
        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0u8, 0]);
        fhdr.push(0x74);
        fhdr.extend_from_slice(&flags.to_le_bytes());
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        fhdr.push(3);
        fhdr.extend_from_slice(&chunk_crc.to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(29);
        fhdr.push(0x30); // Stored
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        fhdr.extend_from_slice(&file_salt);
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

        let hdr_salt = [
            0xA0u8.wrapping_add(vidx as u8),
            0xB1,
            0xC2,
            0xD3,
            0xE4,
            0xF5,
            0x06,
            0x17,
        ];
        let (hkey, hiv) = rar4_derive_aes128_key_iv(password, Some(&hdr_salt));
        let enc_fhdr = aes_cbc_encrypt(&hkey, &hiv, &fhdr);
        buf.extend_from_slice(&hdr_salt);
        buf.extend_from_slice(&enc_fhdr);
        buf.extend_from_slice(slice);

        // Encrypted ENDARC header (with EARC_DATACRC | EARC_REVSPACE | EARC_VOLNUMBER for multi-volume)
        let mut ehdr = if num_vols > 1 {
            let arc_data_crc = crc32fast::hash(&buf);
            let mut eflags: u16 = 0x0002 | 0x0004 | 0x0008; // EARC_DATACRC | EARC_REVSPACE | EARC_VOLNUMBER
            if vidx + 1 < num_vols {
                eflags |= 0x0001; // EARC_NEXT_VOLUME
            }
            let mut h = Vec::with_capacity(20);
            h.extend_from_slice(&[0u8, 0u8, 0x7B]);
            h.extend_from_slice(&eflags.to_le_bytes());
            h.extend_from_slice(&20u16.to_le_bytes());
            h.extend_from_slice(&arc_data_crc.to_le_bytes());
            h.extend_from_slice(&(vidx as u16).to_le_bytes());
            h.extend_from_slice(&[0u8; 7]);
            h
        } else {
            vec![0u8, 0, 0x7B, 0, 0, 7, 0]
        };
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());
        let end_salt = [
            0x50u8.wrapping_add(vidx as u8),
            0x61,
            0x72,
            0x83,
            0x94,
            0xA5,
            0xB6,
            0xC7,
        ];
        let (ekey, eiv) = rar4_derive_aes128_key_iv(password, Some(&end_salt));
        buf.extend_from_slice(&end_salt);
        buf.extend_from_slice(&aes_cbc_encrypt(&ekey, &eiv, &ehdr));

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }
    out_paths
}

/// Helper to build genuine RAR5 `-hp` (encrypted headers via `RAR5_HEAD_CRYPT` + encrypted
/// file payloads) multi-volume archives for self-contained unit testing.
fn create_rar5_hp_test_volumes(
    files: &[(&str, &[u8])],
    output_dir: &Path,
    volume_names: &[String],
    password: &str,
) -> Vec<PathBuf> {
    use super::rar::{aes_cbc_encrypt, rar5_derive_keys, rar5_mac_crc32, RAR5_SIGNATURE};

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

    fn encrypt_rar5_block(hdr_key: &[u8; 32], iv: &[u8; 16], body: &[u8]) -> Vec<u8> {
        let plain = wrap_rar5_block(body);
        let ct = aes_cbc_encrypt(hdr_key, iv, &plain);
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(iv);
        out.extend_from_slice(&ct);
        out
    }

    std::fs::create_dir_all(output_dir).unwrap();
    let num_vols = volume_names.len().max(1);
    let is_multi = num_vols > 1;
    let lg2_count = 10u8;
    let hdr_salt = [
        0x41u8, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        0x58,
    ];
    let (hdr_aes_key, _, hdr_chk, hdr_csum) = rar5_derive_keys(password, &hdr_salt, lg2_count);

    struct EncodedFile {
        filename: String,
        unpacked_size: u64,
        stored_crc: u32,
        salt: [u8; 16],
        iv: [u8; 16],
        pw_check: ([u8; 8], [u8; 4]),
        payload: Vec<u8>,
    }

    let mut prepared = Vec::new();
    for (idx, &(fname, raw)) in files.iter().enumerate() {
        let file_crc32 = crc32fast::hash(raw);
        let mut salt = [0u8; 16];
        let mut iv = [0u8; 16];
        for i in 0..16 {
            salt[i] = ((idx * 37 + i * 19 + 11) & 0xFF) as u8;
            iv[i] = ((idx * 53 + i * 23 + 7) & 0xFF) as u8;
        }
        let (fkey, fhash_key, fchk, fcsum) = rar5_derive_keys(password, &salt, lg2_count);
        let payload = aes_cbc_encrypt(&fkey, &iv, raw);
        let stored_crc = rar5_mac_crc32(&fhash_key, file_crc32);
        prepared.push(EncodedFile {
            filename: fname.to_string(),
            unpacked_size: raw.len() as u64,
            stored_crc,
            salt,
            iv,
            pw_check: (fchk, fcsum),
            payload,
        });
    }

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

        // Plaintext RAR5_HEAD_CRYPT (type 4) with PSWCHECK
        let mut crypt_body = Vec::new();
        write_vint(4, &mut crypt_body); // RAR5_HEAD_CRYPT
        write_vint(0, &mut crypt_body); // head_flags
        write_vint(0, &mut crypt_body); // enc_ver = AES-256
        write_vint(0x0001, &mut crypt_body); // RAR5_FHCRYPT_PSWCHECK
        crypt_body.push(lg2_count);
        crypt_body.extend_from_slice(&hdr_salt);
        crypt_body.extend_from_slice(&hdr_chk);
        crypt_body.extend_from_slice(&hdr_csum);
        buf.extend_from_slice(&wrap_rar5_block(&crypt_body));

        // Encrypted RAR5_HEAD_MAIN (type 1)
        let mut main_body = Vec::new();
        write_vint(1, &mut main_body); // RAR5_HEAD_MAIN
        write_vint(0, &mut main_body); // head_flags
        let mut arch_flags = 0u64;
        if is_multi {
            arch_flags |= 0x0001; // RAR5_MHFL_VOLUME
            if vidx > 0 {
                arch_flags |= 0x0002; // RAR5_MHFL_VOLNUMBER
            }
        }
        write_vint(arch_flags, &mut main_body);
        if is_multi && vidx > 0 {
            write_vint(vidx as u64, &mut main_body);
        }
        let main_iv = [0x10u8.wrapping_add(vidx as u8); 16];
        buf.extend_from_slice(&encrypt_rar5_block(&hdr_aes_key, &main_iv, &main_body));

        // Encrypted RAR5_HEAD_FILE (type 2) + encrypted data slice
        for (fidx, &(ef, start, end, split_before, split_after)) in per_vol[vidx].iter().enumerate()
        {
            let slice = &ef.payload[start..end];
            let mut rec = Vec::new();
            write_vint(0x01, &mut rec); // RAR5_FHEXTRA_CRYPT
            write_vint(0, &mut rec); // AES-256
            write_vint(0x0001 | 0x0002, &mut rec); // PSWCHECK | CHKSUM
            rec.push(lg2_count);
            rec.extend_from_slice(&ef.salt);
            rec.extend_from_slice(&ef.iv);
            rec.extend_from_slice(&ef.pw_check.0);
            rec.extend_from_slice(&ef.pw_check.1);
            let mut extra_buf = Vec::new();
            write_vint(rec.len() as u64, &mut extra_buf);
            extra_buf.extend_from_slice(&rec);

            let mut hflags = 0x0001 | 0x0002; // HFL_EXTRA | HFL_DATA
            if split_before {
                hflags |= 0x0008; // HFL_SPLITBEFORE
            }
            if split_after {
                hflags |= 0x0010; // HFL_SPLITAFTER
            }
            let mut fbody = Vec::new();
            write_vint(2, &mut fbody); // RAR5_HEAD_FILE
            write_vint(hflags, &mut fbody);
            write_vint(extra_buf.len() as u64, &mut fbody);
            write_vint(slice.len() as u64, &mut fbody);
            let file_flags = if split_after { 0 } else { 0x0004 }; // FHFL_CRC32 on final chunk
            write_vint(file_flags, &mut fbody);
            write_vint(ef.unpacked_size, &mut fbody);
            write_vint(0o644, &mut fbody);
            if !split_after {
                fbody.extend_from_slice(&ef.stored_crc.to_le_bytes());
            }
            write_vint(1u64 << 10, &mut fbody); // method 0 (store), dict 256KiB
            write_vint(1, &mut fbody); // Unix
            let nb = ef.filename.as_bytes();
            write_vint(nb.len() as u64, &mut fbody);
            fbody.extend_from_slice(nb);
            fbody.extend_from_slice(&extra_buf);

            let file_iv = [0x40u8.wrapping_add((vidx * 7 + fidx) as u8); 16];
            buf.extend_from_slice(&encrypt_rar5_block(&hdr_aes_key, &file_iv, &fbody));
            buf.extend_from_slice(slice);
        }

        // Encrypted RAR5_HEAD_ENDARC (type 5)
        let mut ebody = Vec::new();
        write_vint(5, &mut ebody); // RAR5_HEAD_ENDARC
        write_vint(0, &mut ebody);
        write_vint(if vidx + 1 < num_vols { 1 } else { 0 }, &mut ebody);
        let end_iv = [0x90u8.wrapping_add(vidx as u8); 16];
        buf.extend_from_slice(&encrypt_rar5_block(&hdr_aes_key, &end_iv, &ebody));

        let p = output_dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }

    out_paths
}
