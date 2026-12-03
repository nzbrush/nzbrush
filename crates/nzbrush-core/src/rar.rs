//! Pure-Rust, MIT-licensed RAR4 and RAR5 parser, decompressor, real AES-CBC/PBKDF2 decryptor,
//! multi-volume assembler, Direct Unpack streamer, and spec-compliant archive writer.

use crate::error::{NzbError, Result};
use crate::rar4_lz::{
    compress_rar29_stream, decode_rar4_unicode_name, decompress_rar20_stream, Rar20Decoder,
    Rar29Decoder,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

// ============================================================================
// Pure-Rust Cryptographic Primitives: FIPS 197 AES-128/256 CBC,
// RFC 2104/2898 HMAC-SHA256 & PBKDF2-HMAC-SHA256 (RAR5), FIPS 180-4 SHA-1 (RAR4)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (if (x & 0x80) != 0 { 0x1b } else { 0 })
}

#[inline]
fn gmul_2(x: u8) -> u8 {
    xtime(x)
}

#[inline]
fn gmul_3(x: u8) -> u8 {
    xtime(x) ^ x
}

#[inline]
fn inv_mix_col(a0: u8, a1: u8, a2: u8, a3: u8) -> (u8, u8, u8, u8) {
    #[inline]
    fn powers(x: u8) -> (u8, u8, u8) {
        let x2 = xtime(x);
        let x4 = xtime(x2);
        let x8 = xtime(x4);
        (x2, x4, x8)
    }
    let (a0_2, a0_4, a0_8) = powers(a0);
    let (a1_2, a1_4, a1_8) = powers(a1);
    let (a2_2, a2_4, a2_8) = powers(a2);
    let (a3_2, a3_4, a3_8) = powers(a3);

    // 14 = 8^4^2, 11 = 8^2^1, 13 = 8^4^1, 9 = 8^1
    let r0 = (a0_8 ^ a0_4 ^ a0_2) ^ (a1_8 ^ a1_2 ^ a1) ^ (a2_8 ^ a2_4 ^ a2) ^ (a3_8 ^ a3);
    let r1 = (a0_8 ^ a0) ^ (a1_8 ^ a1_4 ^ a1_2) ^ (a2_8 ^ a2_2 ^ a2) ^ (a3_8 ^ a3_4 ^ a3);
    let r2 = (a0_8 ^ a0_4 ^ a0) ^ (a1_8 ^ a1) ^ (a2_8 ^ a2_4 ^ a2_2) ^ (a3_8 ^ a3_2 ^ a3);
    let r3 = (a0_8 ^ a0_2 ^ a0) ^ (a1_8 ^ a1_4 ^ a1) ^ (a2_8 ^ a2) ^ (a3_8 ^ a3_4 ^ a3_2);
    (r0, r1, r2, r3)
}

struct AesKeySchedule {
    round_keys: Vec<[u8; 16]>,
    rounds: usize,
}

impl AesKeySchedule {
    fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4; // 4 for AES-128, 8 for AES-256
        let rounds = nk + 6; // 10 or 14
        let total_words = 4 * (rounds + 1);
        let mut w = vec![[0u8; 4]; total_words];
        for i in 0..nk {
            w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = [
                    AES_SBOX[temp[1] as usize] ^ RCON[i / nk],
                    AES_SBOX[temp[2] as usize],
                    AES_SBOX[temp[3] as usize],
                    AES_SBOX[temp[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    AES_SBOX[temp[0] as usize],
                    AES_SBOX[temp[1] as usize],
                    AES_SBOX[temp[2] as usize],
                    AES_SBOX[temp[3] as usize],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }
        let mut round_keys = Vec::with_capacity(rounds + 1);
        for r in 0..=rounds {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
            round_keys.push(rk);
        }
        Self { round_keys, rounds }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        for rk in &self.round_keys[1..self.rounds] {
            for b in &mut s {
                *b = AES_SBOX[*b as usize];
            }
            // ShiftRows (column-major state: index = 4*col + row)
            s = [
                s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
                s[1], s[6], s[11],
            ];
            // MixColumns
            for c in 0..4 {
                let i = 4 * c;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gmul_2(a0) ^ gmul_3(a1) ^ a2 ^ a3;
                s[i + 1] = a0 ^ gmul_2(a1) ^ gmul_3(a2) ^ a3;
                s[i + 2] = a0 ^ a1 ^ gmul_2(a2) ^ gmul_3(a3);
                s[i + 3] = gmul_3(a0) ^ a1 ^ a2 ^ gmul_2(a3);
            }
            for i in 0..16 {
                s[i] ^= rk[i];
            }
        }
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        s = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        for i in 0..16 {
            s[i] ^= self.round_keys[self.rounds][i];
        }
        s
    }

    fn decrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut s = *input;
        for i in 0..16 {
            s[i] ^= self.round_keys[self.rounds][i];
        }
        for r in (1..self.rounds).rev() {
            // InvShiftRows
            s = [
                s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12],
                s[9], s[6], s[3],
            ];
            for b in &mut s {
                *b = AES_INV_SBOX[*b as usize];
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
            // InvMixColumns
            for c in 0..4 {
                let i = 4 * c;
                let (r0, r1, r2, r3) = inv_mix_col(s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = r0;
                s[i + 1] = r1;
                s[i + 2] = r2;
                s[i + 3] = r3;
            }
        }
        s = [
            s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12],
            s[9], s[6], s[3],
        ];
        for b in &mut s {
            *b = AES_INV_SBOX[*b as usize];
        }
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        s
    }
}

pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let sched = AesKeySchedule::new(key);
    let padded_len = plain.len().div_ceil(16) * 16;
    let mut padded = plain.to_vec();
    padded.resize(padded_len.max(16), 0);
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for chunk in padded.as_chunks::<16>().0 {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let ct = sched.encrypt_block(&blk);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    out
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], cipher: &[u8]) -> Vec<u8> {
    let sched = AesKeySchedule::new(key);
    let mut out = Vec::with_capacity(cipher.len());
    let mut prev = *iv;
    for chunk in cipher.as_chunks::<16>().0 {
        let pt = sched.decrypt_block(chunk);
        for i in 0..16 {
            out.push(pt[i] ^ prev[i]);
        }
        prev = *chunk;
    }
    out
}

/// Stateful streaming AES-128/256-CBC decryptor that maintains chaining state across
/// arbitrary chunk sizes (including non-16-byte-aligned multi-volume split boundaries).
pub struct AesCbcStreamDecryptor {
    sched: AesKeySchedule,
    prev: [u8; 16],
    pending: [u8; 16],
    pending_len: usize,
}

impl AesCbcStreamDecryptor {
    pub fn new(key: &[u8], iv: &[u8; 16]) -> Self {
        Self {
            sched: AesKeySchedule::new(key),
            prev: *iv,
            pending: [0u8; 16],
            pending_len: 0,
        }
    }

    /// Decrypt all complete 16-byte AES blocks available from `pending + input` into `out`,
    /// retaining any trailing `< 16` ciphertext bytes for the next call.
    pub fn decrypt_into(&mut self, mut input: &[u8], out: &mut Vec<u8>) {
        if self.pending_len > 0 {
            let need = 16 - self.pending_len;
            if input.len() < need {
                self.pending[self.pending_len..self.pending_len + input.len()]
                    .copy_from_slice(input);
                self.pending_len += input.len();
                return;
            }
            self.pending[self.pending_len..16].copy_from_slice(&input[..need]);
            let blk = self.pending;
            let pt = self.sched.decrypt_block(&blk);
            let mut plain = [0u8; 16];
            for i in 0..16 {
                plain[i] = pt[i] ^ self.prev[i];
            }
            out.extend_from_slice(&plain);
            self.prev = blk;
            self.pending_len = 0;
            input = &input[need..];
        }

        let (chunks, rem) = input.as_chunks::<16>();
        out.reserve(chunks.len() * 16);
        for chunk in chunks {
            let pt = self.sched.decrypt_block(chunk);
            let mut plain = [0u8; 16];
            for i in 0..16 {
                plain[i] = pt[i] ^ self.prev[i];
            }
            out.extend_from_slice(&plain);
            self.prev = *chunk;
        }
        if !rem.is_empty() {
            self.pending[..rem.len()].copy_from_slice(rem);
            self.pending_len = rem.len();
        }
    }
}

/// Streaming `std::io::Read` adapter performing AES-128/256-CBC decryption in 64 KiB chunks.
pub struct AesCbcStreamReader<R: Read> {
    inner: R,
    dec: AesCbcStreamDecryptor,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    eof: bool,
}

impl<R: Read> AesCbcStreamReader<R> {
    pub fn new(inner: R, key: &[u8], iv: &[u8; 16]) -> Self {
        Self {
            inner,
            dec: AesCbcStreamDecryptor::new(key, iv),
            in_buf: vec![0u8; 64 * 1024],
            out_buf: Vec::with_capacity(64 * 1024),
            out_pos: 0,
            eof: false,
        }
    }
}

impl<R: Read> Read for AesCbcStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.out_pos >= self.out_buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.out_buf.clear();
            self.out_pos = 0;
            let n = self.inner.read(&mut self.in_buf)?;
            if n == 0 {
                self.eof = true;
                return Ok(0);
            }
            self.dec.decrypt_into(&self.in_buf[..n], &mut self.out_buf);
        }
        let avail = self.out_buf.len() - self.out_pos;
        let take = avail.min(buf.len());
        buf[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// RAR5 key derivation using PBKDF2-HMAC-SHA256:
/// Returns `(aes256_key, hash_key, pw_check[8], pw_check_csum[4])`.
pub fn rar5_derive_keys(password: &str, salt: &[u8; 16], lg2_count: u8) -> ([u8; 32], [u8; 32], [u8; 8], [u8; 4]) {
    let count = 1u32.checked_shl(lg2_count.min(24) as u32).unwrap_or(32768);
    let pw = password.as_bytes();
    let mut msg = Vec::with_capacity(20);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(pw, &msg);
    let mut acc = u;
    let mut aes_key = [0u8; 32];
    let mut hash_key = [0u8; 32];
    let mut pw_check_full = [0u8; 32];

    let total_iters = count + 32;
    for iter in 1..=total_iters {
        if iter > 1 {
            u = hmac_sha256(pw, &u);
            for i in 0..32 {
                acc[i] ^= u[i];
            }
        }
        if iter == count {
            aes_key = acc;
        } else if iter == count + 16 {
            hash_key = acc;
        } else if iter == count + 32 {
            pw_check_full = acc;
        }
    }

    // Fold 32-byte pw_check_full into 8-byte RAR5 PswCheck
    let mut pw_check = [0u8; 8];
    for i in 0..32 {
        pw_check[i % 8] ^= pw_check_full[i];
    }
    let csum_hash = Sha256::digest(pw_check);
    let mut pw_check_csum = [0u8; 4];
    pw_check_csum.copy_from_slice(&csum_hash[..4]);

    (aes_key, hash_key, pw_check, pw_check_csum)
}

/// Convert a plain CRC32 into RAR5's HMAC-SHA256 MAC-CRC32 when `RAR5_FHCRYPT_CHKSUM` (0x0002) is set.
pub fn rar5_mac_crc32(hash_key: &[u8; 32], raw_crc32: u32) -> u32 {
    let digest = hmac_sha256(hash_key, &raw_crc32.to_le_bytes());
    let mut folded = [0u8; 4];
    for (i, &b) in digest.iter().enumerate() {
        folded[i & 3] ^= b;
    }
    u32::from_le_bytes(folded)
}

/// Pure-Rust FIPS 180-4 SHA-1 for RAR4 key derivation.
struct Sha1 {
    h: [u32; 5],
    buf: Vec<u8>,
    total_len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: Vec::with_capacity(128),
            total_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_len += data.len() as u64;
        self.buf.extend_from_slice(data);
        while self.buf.len() >= 64 {
            let block: [u8; 64] = self.buf[..64].try_into().unwrap();
            self.compress(&block);
            self.buf.drain(..64);
        }
    }

    fn update_rar29(&mut self, data: &mut [u8], rar350_mode: bool) {
        let j = (self.total_len as usize) & 63;
        let len = data.len();
        self.total_len += len as u64;
        if j + len > 63 {
            let first = 64 - j;
            self.buf.extend_from_slice(&data[..first]);
            let blk: [u8; 64] = self.buf[..64].try_into().unwrap();
            self.compress(&blk);
            self.buf.clear();
            let mut i = first;
            while i + 63 < len {
                let mut chunk: [u8; 64] = data[i..i + 64].try_into().unwrap();
                if rar350_mode {
                    self.compress_rar29_inplace(&mut chunk);
                    data[i..i + 64].copy_from_slice(&chunk);
                } else {
                    self.compress(&chunk);
                }
                i += 64;
            }
            self.buf.extend_from_slice(&data[i..]);
        } else {
            self.buf.extend_from_slice(data);
        }
    }

    /// RAR 2.9 / 3.x / 4.x `sha1_process_rar29` block transform: mirrors UnRAR's in-place
    /// message-schedule transformation (`RawPut4` writeback of the 16 workspace words into `block`).
    fn compress_rar29_inplace(&mut self, block: &mut [u8; 64]) {
        let mut w = [0u32; 16];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.h;
        for i in 0..80 {
            let wi = if i < 16 {
                w[i]
            } else {
                let v = (w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15])
                    .rotate_left(1);
                w[i & 15] = v;
                v
            };
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        for i in 0..16 {
            block[4 * i..4 * i + 4].copy_from_slice(&w[i].to_le_bytes());
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len * 8;
        self.buf.push(0x80);
        while (self.buf.len() % 64) != 56 {
            self.buf.push(0);
        }
        self.buf.extend_from_slice(&bit_len.to_be_bytes());
        while self.buf.len() >= 64 {
            let block: [u8; 64] = self.buf[..64].try_into().unwrap();
            self.compress(&block);
            self.buf.drain(..64);
        }
        let mut out = [0u8; 20];
        for i in 0..5 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

/// Real RAR3/RAR4 AES-128 key & IV derivation via 0x40000 rounds of SHA-1 over UTF-16LE password + salt.
/// Uses UnRAR's `sha1_process_rar29` (`rar350_mode = true`) by default and caps password at 127 UTF-16 units.
pub fn rar4_derive_aes128_key_iv(password: &str, salt: Option<&[u8; 8]>) -> ([u8; 16], [u8; 16]) {
    rar4_derive_aes128_key_iv_ex(password, salt, true)
}

/// Configurable RAR3/RAR4 AES-128 key & IV derivation (`rar350_mode = true` replicates UnRAR's
/// `sha1_process_rar29` in-place `RawPsw` transform for passwords > 28 chars; `false` uses clean SHA-1).
pub fn rar4_derive_aes128_key_iv_ex(
    password: &str,
    salt: Option<&[u8; 8]>,
    rar350_mode: bool,
) -> ([u8; 16], [u8; 16]) {
    let mut raw = Vec::new();
    for unit in password.encode_utf16().take(127) {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    if let Some(s) = salt {
        raw.extend_from_slice(s);
    }

    const ROUNDS: u32 = 0x40000;
    let mut sha = Sha1::new();
    let mut iv = [0u8; 16];

    for i in 0..ROUNDS {
        sha.update_rar29(&mut raw, rar350_mode);
        let p = [i as u8, (i >> 8) as u8, (i >> 16) as u8];
        sha.update(&p);
        if i % (ROUNDS / 16) == 0 {
            let snap = Sha1 {
                h: sha.h,
                buf: sha.buf.clone(),
                total_len: sha.total_len,
            };
            let dig = snap.finalize();
            // RAR4 takes byte 19 of intermediate digest for IV byte i/(ROUNDS/16)
            iv[(i / (ROUNDS / 16)) as usize] = dig[19];
        }
    }

    let digest = sha.finalize();
    let mut key = [0u8; 16];
    // RAR4 stores the 4 32-bit words of SHA-1 digest in little-endian order for the 128-bit AES key
    for i in 0..4 {
        let word = u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap());
        key[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    (key, iv)
}

// ============================================================================
// Pure-Rust Canonical Huffman & RAR5 Block LZ77 Decompressor / Compressor
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    #[inline]
    fn read_bits(&mut self, n: usize) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_pos + n > self.data.len() * 8 {
            return Err(NzbError::Archive("Unexpected EOF in RAR bitstream".into()));
        }
        let mut val = 0u32;
        for _ in 0..n {
            let byte = self.data[self.bit_pos >> 3];
            let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
            val = (val << 1) | (bit as u32);
            self.bit_pos += 1;
        }
        Ok(val)
    }
}

struct BitWriter {
    data: Vec<u8>,
    cur_byte: u8,
    bit_count: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            cur_byte: 0,
            bit_count: 0,
        }
    }

    fn write_bits(&mut self, val: u32, n: usize) {
        for i in (0..n).rev() {
            let bit = ((val >> i) & 1) as u8;
            self.cur_byte = (self.cur_byte << 1) | bit;
            self.bit_count += 1;
            if self.bit_count == 8 {
                self.data.push(self.cur_byte);
                self.cur_byte = 0;
                self.bit_count = 0;
            }
        }
    }

    fn finish(mut self) -> (Vec<u8>, u8) {
        let used_last_bits = if self.bit_count == 0 {
            8
        } else {
            let rem = self.bit_count;
            self.cur_byte <<= 8 - rem;
            self.data.push(self.cur_byte);
            rem
        };
        (self.data, used_last_bits)
    }
}

#[derive(Clone, Default)]
struct HuffTable {
    max_len: usize,
    /// Map (bit_len, code) -> symbol, indexed cleanly by length buckets
    by_len: Vec<HashMap<u32, u16>>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let max_len = lengths.iter().copied().max().unwrap_or(0) as usize;
        if max_len > 15 {
            return Err(NzbError::Archive("Huffman code length exceeds 15".into()));
        }
        let mut bl_count = vec![0u32; max_len + 1];
        for &l in lengths {
            if l > 0 {
                bl_count[l as usize] += 1;
            }
        }
        let mut next_code = vec![0u32; max_len + 1];
        let mut code = 0u32;
        for bits in 1..=max_len {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut by_len = vec![HashMap::new(); max_len + 1];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let c = next_code[l as usize];
                next_code[l as usize] += 1;
                by_len[l as usize].insert(c, sym as u16);
            }
        }
        Ok(Self { max_len, by_len })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16> {
        let mut code = 0u32;
        for map in self.by_len.iter().take(self.max_len + 1).skip(1) {
            code = (code << 1) | br.read_bits(1)?;
            if let Some(&sym) = map.get(&code) {
                return Ok(sym);
            }
        }
        Err(NzbError::Archive("Invalid Huffman code in RAR stream".into()))
    }
}

#[derive(Debug, Clone)]
struct Rar5Filter {
    block_start: usize,
    block_length: usize,
    filter_type: u8,
    channels: usize,
}

fn read_rar5_filter_vint(br: &mut BitReader<'_>) -> Result<usize> {
    let byte_count = (br.read_bits(2)? as usize) + 1;
    let mut val = 0usize;
    for i in 0..byte_count {
        val |= (br.read_bits(8)? as usize) << (i * 8);
    }
    Ok(val)
}

fn apply_rar5_filter(buf: &mut [u8], f: &Rar5Filter, file_offset: usize) {
    let data_size = buf.len();
    match f.filter_type {
        // FILTER_DELTA (0)
        0 => {
            let channels = f.channels.max(1);
            let mut dst = vec![0u8; data_size];
            let mut src_pos = 0usize;
            for cur_ch in 0..channels {
                let mut prev = 0u8;
                let mut dest_pos = cur_ch;
                while dest_pos < data_size && src_pos < data_size {
                    prev = prev.wrapping_sub(buf[src_pos]);
                    dst[dest_pos] = prev;
                    src_pos += 1;
                    dest_pos += channels;
                }
            }
            buf.copy_from_slice(&dst);
        }
        // FILTER_E8 (1) and FILTER_E8E9 (2)
        1 | 2 => {
            let file_size: i32 = 0x100_0000;
            let cmp_e9 = f.filter_type == 2;
            let mut cur = 0usize;
            while cur + 4 < data_size {
                let b = buf[cur];
                cur += 1;
                if b == 0xE8 || (cmp_e9 && b == 0xE9) {
                    let cur_pos = (file_offset + cur) as i32;
                    let addr = i32::from_le_bytes([buf[cur], buf[cur + 1], buf[cur + 2], buf[cur + 3]]);
                    let new_addr = if addr < 0 {
                        if addr + cur_pos >= 0 {
                            addr + file_size
                        } else {
                            addr
                        }
                    } else if addr < file_size {
                        addr - cur_pos
                    } else {
                        addr
                    };
                    buf[cur..cur + 4].copy_from_slice(&new_addr.to_le_bytes());
                    cur += 4;
                }
            }
        }
        // FILTER_ARM (3)
        3 => {
            let mut cur = 0usize;
            while cur + 4 <= data_size {
                if buf[cur + 3] == 0xEB {
                    let offset = (buf[cur] as u32)
                        | ((buf[cur + 1] as u32) << 8)
                        | ((buf[cur + 2] as u32) << 16);
                    let adj = offset.wrapping_sub(((file_offset + cur) as u32) / 4);
                    buf[cur] = (adj & 0xFF) as u8;
                    buf[cur + 1] = ((adj >> 8) & 0xFF) as u8;
                    buf[cur + 2] = ((adj >> 16) & 0xFF) as u8;
                }
                cur += 4;
            }
        }
        _ => {}
    }
}

/// Stateful streaming RAR5 block LZ77 + Canonical Huffman + Filter decompressor.
/// Supports incremental volume-by-volume Direct Unpack (writing decoded plaintext on Volume 1
/// as soon as each compressed block completes!) as well as solid archives across multiple files.
pub struct Rar5StreamDecoder {
    in_buf: Vec<u8>,
    in_byte_pos: usize,
    /// Sliding dictionary window (retains only the trailing dictionary window once emitted)
    window: Vec<u8>,
    /// Number of bytes already discarded from the front of `window` for the current file
    window_discarded: usize,
    /// Start offset in `window` for the current file
    file_start: usize,
    /// Number of bytes already emitted to caller for the current file (total logical file offset)
    emitted_in_file: usize,
    /// Expected unpacked size of current file (`None` when `FHFL_UNPUNKNOWN` is set)
    expected_unpacked: Option<usize>,
    /// Distance code count: 64 for RAR 5.0, 80 for RAR 7.0 large-dict
    dc: usize,
    main_tbl: HuffTable,
    dist_tbl: HuffTable,
    low_dist_tbl: HuffTable,
    rep_len_tbl: HuffTable,
    old_dist: [usize; 4],
    last_length: usize,
    filters: Vec<Rar5Filter>,
    finished: bool,
}

impl Rar5StreamDecoder {
    pub fn new(unpacked_size: Option<usize>, use_large_dc: bool) -> Self {
        Self {
            in_buf: Vec::new(),
            in_byte_pos: 0,
            window: Vec::with_capacity(unpacked_size.unwrap_or(0).min(4 * 1024 * 1024)),
            window_discarded: 0,
            file_start: 0,
            emitted_in_file: 0,
            expected_unpacked: unpacked_size,
            dc: if use_large_dc { 80 } else { 64 },
            main_tbl: HuffTable::default(),
            dist_tbl: HuffTable::default(),
            low_dist_tbl: HuffTable::default(),
            rep_len_tbl: HuffTable::default(),
            old_dist: [1usize; 4],
            last_length: 0,
            filters: Vec::new(),
            finished: false,
        }
    }

    /// Reset state for the next file in the archive (preserving sliding window when `solid == true`).
    pub fn start_next_file(&mut self, unpacked_size: Option<usize>, solid: bool, use_large_dc: bool) {
        self.in_buf.clear();
        self.in_byte_pos = 0;
        self.expected_unpacked = unpacked_size;
        self.dc = if use_large_dc { 80 } else { 64 };
        self.filters.clear();
        self.finished = false;
        if !solid {
            self.window.clear();
            self.window_discarded = 0;
            self.file_start = 0;
            self.old_dist = [1usize; 4];
            self.last_length = 0;
        } else {
            self.window_discarded = 0;
            self.file_start = self.window.len();
        }
        self.emitted_in_file = 0;
    }

    /// Append newly arrived compressed bytes (e.g., from a Direct Unpack volume).
    pub fn feed(&mut self, compressed_chunk: &[u8]) {
        self.in_buf.extend_from_slice(compressed_chunk);
    }

    /// Decode all complete RAR5 blocks currently buffered and return newly available plaintext bytes
    /// immediately (safe to flush to `_UNPACK_/` before subsequent volumes arrive!).
    pub fn decode_available(&mut self) -> Result<Vec<u8>> {
        const NC: usize = 306;
        const LDC: usize = 16;
        const RC: usize = 44;
        const BC: usize = 20;

        let target_win_len = self
            .expected_unpacked
            .map(|sz| self.file_start + sz.saturating_sub(self.window_discarded))
            .unwrap_or(usize::MAX);

        while !self.finished && self.window.len() < target_win_len {
            let avail = self.in_buf.len().saturating_sub(self.in_byte_pos);
            if avail < 2 {
                break;
            }
            let block_flags = self.in_buf[self.in_byte_pos];
            let block_bit_size = ((block_flags & 7) + 1) as usize;
            let byte_count = (((block_flags >> 3) & 3) + 1) as usize;
            if byte_count == 4 {
                return Err(NzbError::Archive("Invalid RAR5 block byte count".into()));
            }
            let hdr_len = 2 + byte_count;
            if avail < hdr_len {
                break;
            }
            let is_last = (block_flags & 0x40) != 0;
            let table_present = (block_flags & 0x80) != 0;
            let block_csum = self.in_buf[self.in_byte_pos + 1];

            let mut block_size = 0usize;
            let mut calc_csum = 0x5Au8 ^ block_flags;
            for i in 0..byte_count {
                let b = self.in_buf[self.in_byte_pos + 2 + i];
                calc_csum ^= b;
                block_size |= (b as usize) << (i * 8);
            }
            if calc_csum != block_csum {
                return Err(NzbError::Archive(
                    "RAR5 compressed block header checksum mismatch".into(),
                ));
            }
            if avail < hdr_len + block_size {
                // Wait for remaining bytes of this block from the next volume!
                break;
            }

            let body_start = self.in_byte_pos + hdr_len;
            let body_end = body_start + block_size;
            let mut br = BitReader::new(&self.in_buf[body_start..body_end]);
            let block_end_bit = if block_size == 0 {
                0
            } else {
                (block_size - 1) * 8 + block_bit_size
            };

            if table_present {
                let mut bit_lengths = [0u8; BC];
                let mut i = 0;
                while i < BC {
                    let len = br.read_bits(4)? as u8;
                    if len == 15 {
                        let zero_cnt = br.read_bits(4)? as usize;
                        if zero_cnt == 0 {
                            bit_lengths[i] = 15;
                            i += 1;
                        } else {
                            let rep = (zero_cnt + 2).min(BC - i);
                            for _ in 0..rep {
                                bit_lengths[i] = 0;
                                i += 1;
                            }
                        }
                    } else {
                        bit_lengths[i] = len;
                        i += 1;
                    }
                }
                let pre_tbl = HuffTable::from_lengths(&bit_lengths)?;
                let dc = self.dc;
                let total_syms = NC + dc + LDC + RC;
                let mut table = vec![0u8; total_syms];
                let mut idx = 0;
                while idx < total_syms {
                    let sym = pre_tbl.decode(&mut br)? as usize;
                    if sym < 16 {
                        table[idx] = sym as u8;
                        idx += 1;
                    } else if sym < 18 {
                        let rep = if sym == 16 {
                            br.read_bits(3)? as usize + 3
                        } else {
                            br.read_bits(7)? as usize + 11
                        };
                        if idx == 0 {
                            return Err(NzbError::Archive(
                                "Invalid RAR5 Huffman repeat at index 0".into(),
                            ));
                        }
                        let prev = table[idx - 1];
                        for _ in 0..rep.min(total_syms - idx) {
                            table[idx] = prev;
                            idx += 1;
                        }
                    } else {
                        let rep = if sym == 18 {
                            br.read_bits(3)? as usize + 3
                        } else {
                            br.read_bits(7)? as usize + 11
                        };
                        for _ in 0..rep.min(total_syms - idx) {
                            table[idx] = 0;
                            idx += 1;
                        }
                    }
                }
                self.main_tbl = HuffTable::from_lengths(&table[0..NC])?;
                self.dist_tbl = HuffTable::from_lengths(&table[NC..NC + dc])?;
                self.low_dist_tbl = HuffTable::from_lengths(&table[NC + dc..NC + dc + LDC])?;
                self.rep_len_tbl = HuffTable::from_lengths(&table[NC + dc + LDC..total_syms])?;
            }

            while br.bit_pos < block_end_bit && self.window.len() < target_win_len {
                let sym = self.main_tbl.decode(&mut br)? as usize;
                if sym < 256 {
                    self.window.push(sym as u8);
                } else if sym == 256 {
                    // RAR5 executable / structured filter descriptor
                    let rel_start = read_rar5_filter_vint(&mut br)?;
                    let block_length = read_rar5_filter_vint(&mut br)?;
                    let filter_type = br.read_bits(3)? as u8;
                    let channels = if filter_type == 0 {
                        (br.read_bits(5)? as usize) + 1
                    } else {
                        1
                    };
                    let cur_file_pos =
                        self.window_discarded + self.window.len().saturating_sub(self.file_start);
                    self.filters.push(Rar5Filter {
                        block_start: cur_file_pos + rel_start,
                        block_length,
                        filter_type,
                        channels,
                    });
                } else if sym == 257 {
                    if self.last_length > 0 {
                        copy_lz_match(
                            &mut self.window,
                            self.old_dist[0],
                            self.last_length,
                            target_win_len,
                        )?;
                    }
                } else if (258..262).contains(&sym) {
                    let idx = sym - 258;
                    let dist = self.old_dist[idx];
                    for j in (1..=idx).rev() {
                        self.old_dist[j] = self.old_dist[j - 1];
                    }
                    self.old_dist[0] = dist;
                    let len_slot = self.rep_len_tbl.decode(&mut br)? as usize;
                    let length = slot_to_length(len_slot, &mut br)?;
                    self.last_length = length;
                    copy_lz_match(&mut self.window, dist, length, target_win_len)?;
                } else {
                    let len_slot = sym - 262;
                    let mut length = slot_to_length(len_slot, &mut br)?;
                    let dist_slot = self.dist_tbl.decode(&mut br)? as usize;
                    let dist = if dist_slot < 4 {
                        dist_slot + 1
                    } else {
                        let extra_bits = (dist_slot / 2) - 1;
                        let base = (2 + (dist_slot & 1)) << extra_bits;
                        let extra = if extra_bits >= 4 {
                            let hi = if extra_bits > 4 {
                                (br.read_bits(extra_bits - 4)? as usize) << 4
                            } else {
                                0
                            };
                            let lo = self.low_dist_tbl.decode(&mut br)? as usize;
                            hi + lo
                        } else {
                            br.read_bits(extra_bits)? as usize
                        };
                        base + extra + 1
                    };
                    if dist > 0x100 {
                        length += 1;
                        if dist > 0x2000 {
                            length += 1;
                            if dist > 0x40000 {
                                length += 1;
                            }
                        }
                    }
                    self.old_dist[3] = self.old_dist[2];
                    self.old_dist[2] = self.old_dist[1];
                    self.old_dist[1] = self.old_dist[0];
                    self.old_dist[0] = dist;
                    self.last_length = length;
                    copy_lz_match(&mut self.window, dist, length, target_win_len)?;
                }
            }

            self.in_byte_pos = body_end;
            if is_last {
                self.finished = true;
                break;
            }
        }

        // Compact already-consumed input buffer
        if self.in_byte_pos > 0 {
            self.in_buf.drain(..self.in_byte_pos);
            self.in_byte_pos = 0;
        }

        // Apply any ready filters and emit safe decoded bytes immediately
        let produced_in_file =
            self.window_discarded + self.window.len().saturating_sub(self.file_start);
        // Apply completed filters whose range is fully decoded
        let mut safe_limit = produced_in_file;
        let mut idx = 0;
        while idx < self.filters.len() {
            let f = self.filters[idx].clone();
            let f_end = f.block_start.saturating_add(f.block_length);
            if f_end <= produced_in_file {
                let abs_start =
                    self.file_start + f.block_start.saturating_sub(self.window_discarded);
                let abs_end = self.file_start + f_end.saturating_sub(self.window_discarded);
                apply_rar5_filter(&mut self.window[abs_start..abs_end], &f, f.block_start);
                self.filters.remove(idx);
            } else {
                safe_limit = safe_limit.min(f.block_start);
                idx += 1;
            }
        }

        let out = if safe_limit > self.emitted_in_file {
            let rel_start =
                self.file_start + self.emitted_in_file.saturating_sub(self.window_discarded);
            let rel_end = self.file_start + safe_limit.saturating_sub(self.window_discarded);
            let slice = self.window[rel_start..rel_end].to_vec();
            self.emitted_in_file = safe_limit;
            slice
        } else {
            Vec::new()
        };

        // Bound peak memory for large streaming RAR5 files (including solid entries) by trimming
        // already-emitted bytes older than a 4 MiB sliding dictionary tail when no filters are pending.
        const STREAM_DICT_RETAIN: usize = 4 * 1024 * 1024;
        if self.filters.is_empty() {
            let abs_emitted =
                self.file_start + self.emitted_in_file.saturating_sub(self.window_discarded);
            if abs_emitted > STREAM_DICT_RETAIN * 2 {
                let drop_bytes = abs_emitted - STREAM_DICT_RETAIN;
                self.window.drain(..drop_bytes);
                if drop_bytes <= self.file_start {
                    self.file_start -= drop_bytes;
                } else {
                    self.window_discarded += drop_bytes - self.file_start;
                    self.file_start = 0;
                }
            }
        }

        Ok(out)
    }

    /// Finalize stream after final volume has been fed; returns remaining plaintext bytes.
    pub fn finish(&mut self) -> Result<Vec<u8>> {
        let mut tail = self.decode_available()?;
        let produced_in_file =
            self.window_discarded + self.window.len().saturating_sub(self.file_start);
        // Apply any remaining filters clipped to EOF
        for f in self.filters.drain(..) {
            if f.block_start < produced_in_file {
                let abs_start =
                    self.file_start + f.block_start.saturating_sub(self.window_discarded);
                let abs_end = self.file_start
                    + (f.block_start + f.block_length)
                        .min(produced_in_file)
                        .saturating_sub(self.window_discarded);
                apply_rar5_filter(&mut self.window[abs_start..abs_end], &f, f.block_start);
            }
        }
        if produced_in_file > self.emitted_in_file {
            let rel_start =
                self.file_start + self.emitted_in_file.saturating_sub(self.window_discarded);
            let rel_end =
                self.file_start + produced_in_file.saturating_sub(self.window_discarded);
            tail.extend_from_slice(&self.window[rel_start..rel_end]);
            self.emitted_in_file = produced_in_file;
        }
        if let Some(exp) = self.expected_unpacked {
            if produced_in_file != exp {
                return Err(NzbError::Archive(format!(
                    "RAR5 decompressed length mismatch: expected {exp}, got {produced_in_file}"
                )));
            }
        }
        Ok(tail)
    }
}

/// Decode a RAR5 compressed stream (methods 1..=5) per the RAR 5.0 block LZ77+Huffman+Filter format.
pub fn decompress_rar5_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    let mut dec = Rar5StreamDecoder::new(Some(unpacked_size), false);
    dec.feed(compressed);
    dec.finish()
}

fn slot_to_length(slot: usize, br: &mut BitReader<'_>) -> Result<usize> {
    if slot < 8 {
        Ok(2 + slot)
    } else {
        let lbits = (slot / 4) - 1;
        let base = 2 + ((4 + (slot & 3)) << lbits);
        let extra = br.read_bits(lbits)? as usize;
        Ok(base + extra)
    }
}

fn copy_lz_match(out: &mut Vec<u8>, dist: usize, length: usize, limit: usize) -> Result<()> {
    if dist == 0 || dist > out.len() {
        return Err(NzbError::Archive(format!(
            "Invalid RAR LZ distance {dist} at output pos {}",
            out.len()
        )));
    }
    for _ in 0..length {
        if out.len() >= limit {
            break;
        }
        let b = out[out.len() - dist];
        out.push(b);
    }
    Ok(())
}

/// Encode bytes into a valid multi-block RAR5 compressed stream (16 KiB per block so streaming
/// Direct Unpack can decode and flush early blocks immediately on Volume 1!).
pub fn compress_rar5_stream(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return compress_rar5_single_block(&[], true, true);
    }
    const BLOCK_CHUNK: usize = 16 * 1024;
    let total_blocks = data.len().div_ceil(BLOCK_CHUNK);
    let mut out = Vec::new();
    for (bidx, chunk) in data.chunks(BLOCK_CHUNK).enumerate() {
        let is_first = bidx == 0;
        let is_last = bidx + 1 == total_blocks;
        out.extend_from_slice(&compress_rar5_single_block(chunk, is_first, is_last));
    }
    out
}

fn compress_rar5_single_block(data: &[u8], table_present: bool, is_last: bool) -> Vec<u8> {
    const NC: usize = 306;
    const DC: usize = 64;
    const LDC: usize = 16;
    const RC: usize = 44;

    let mut bw = BitWriter::new();

    if table_present {
        let mut pre_lens = [0u8; 20];
        for &s in &[0usize, 3, 4, 8, 9, 16, 18, 19] {
            pre_lens[s] = 3;
        }
        for &l in &pre_lens {
            bw.write_bits(l as u32, 4);
        }
        let write_pre = |bw: &mut BitWriter, sym: usize| {
            let code = match sym {
                0 => 0,
                3 => 1,
                4 => 2,
                8 => 3,
                9 => 4,
                16 => 5,
                18 => 6,
                19 => 7,
                _ => unreachable!(),
            };
            bw.write_bits(code, 3);
        };
        let write_zeros = |bw: &mut BitWriter, mut count: usize| {
            while count >= 11 {
                let chunk = count.min(138);
                write_pre(bw, 19);
                bw.write_bits((chunk - 11) as u32, 7);
                count -= chunk;
            }
            while count >= 3 {
                let chunk = count.min(10);
                write_pre(bw, 18);
                bw.write_bits((chunk - 3) as u32, 3);
                count -= chunk;
            }
            for _ in 0..count {
                write_pre(bw, 0);
            }
        };

        // Main table (306) with EXACT Kraft sum 1.0:
        // 0..248 -> len 8 (0x00..=0xF7), 248..256 -> len 9 (0x1F0..=0x1F7), 262..270 -> len 9 (0x1F8..=0x1FF)
        for _ in 0..248 {
            write_pre(&mut bw, 8);
        }
        for _ in 0..8 {
            write_pre(&mut bw, 9);
        }
        write_zeros(&mut bw, 6);
        for _ in 0..8 {
            write_pre(&mut bw, 9);
        }
        write_zeros(&mut bw, NC - 270);

        for _ in 0..16 {
            write_pre(&mut bw, 4);
        }
        write_zeros(&mut bw, DC - 16);

        for _ in 0..LDC {
            write_pre(&mut bw, 4);
        }

        for _ in 0..8 {
            write_pre(&mut bw, 3);
        }
        write_zeros(&mut bw, RC - 8);
    }

    let mut pos = 0usize;
    while pos < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let max_dist = pos.min(256);
        let max_len = (data.len() - pos).min(9);
        if max_len >= 3 {
            for d in 1..=max_dist {
                let mut l = 0usize;
                while l < max_len && data[pos - d + l] == data[pos + l] {
                    l += 1;
                }
                if l >= 3 && l > best_len {
                    best_len = l;
                    best_dist = d;
                    if best_len == 9 {
                        break;
                    }
                }
            }
        }

        if best_len >= 3 {
            let len_slot = best_len - 2;
            bw.write_bits((0x1F8 + len_slot) as u32, 9);
            let d0 = best_dist - 1;
            if d0 < 4 {
                bw.write_bits(d0 as u32, 4);
            } else {
                let bits = (usize::BITS - d0.leading_zeros() - 1) as usize;
                let extra_bits = bits - 1;
                let second_bit = (d0 >> extra_bits) & 1;
                let dist_slot = (extra_bits + 1) * 2 + second_bit;
                let extra_mask = (1usize << extra_bits) - 1;
                let extra = d0 & extra_mask;
                bw.write_bits(dist_slot as u32, 4);
                if extra_bits >= 4 {
                    if extra_bits > 4 {
                        bw.write_bits((extra >> 4) as u32, extra_bits - 4);
                    }
                    bw.write_bits((extra & 0xF) as u32, 4);
                } else {
                    bw.write_bits(extra as u32, extra_bits);
                }
            }
            pos += best_len;
        } else {
            let b = data[pos];
            if b < 248 {
                bw.write_bits(b as u32, 8);
            } else {
                bw.write_bits((0x1F0 + (b as usize - 248)) as u32, 9);
            }
            pos += 1;
        }
    }

    let (payload, last_bits) = bw.finish();
    let block_size = payload.len();
    let byte_count: u8 = if block_size < 256 {
        1
    } else if block_size < 65536 {
        2
    } else {
        3
    };
    let mut flags: u8 = ((last_bits - 1) & 7) | ((byte_count - 1) << 3);
    if is_last {
        flags |= 0x40;
    }
    if table_present {
        flags |= 0x80;
    }
    let mut csum = 0x5Au8 ^ flags;
    let mut hdr = vec![flags, 0];
    for i in 0..byte_count as usize {
        let b = ((block_size >> (i * 8)) & 0xFF) as u8;
        csum ^= b;
        hdr.push(b);
    }
    hdr[1] = csum;
    hdr.extend_from_slice(&payload);
    hdr
}

/// Pure-Rust RAR4 compressed stream decoder dispatching by `unp_ver`:
/// - `unp_ver >= 29` (RAR 2.9 / 3.x / 4.x): genuine `Rar29Decoder` LZ77 + Canonical Huffman
/// - `unp_ver == 20 | 26` (RAR 2.0 / 2.6): genuine `decompress_rar20_stream` LZ77 + Canonical Huffman
pub fn decompress_rar4_stream_with_state(
    compressed: &[u8],
    unpacked_size: usize,
    unp_ver: u8,
    solid: bool,
    rar29_state: &mut Rar29Decoder,
) -> Result<Vec<u8>> {
    if unp_ver == 20 || unp_ver == 26 {
        return decompress_rar20_stream(compressed, unpacked_size);
    }
    if unp_ver < 20 {
        return Err(NzbError::Archive(format!(
            "Unsupported legacy RAR compression version {unp_ver}"
        )));
    }
    rar29_state.decode_file(compressed, unpacked_size, solid)
}

/// Streaming RAR4 compressed decoder writing directly into `out` with O(1) bounded memory
/// and solid state preservation for both RAR 2.0/2.6 and RAR 2.9/3.x/4.x.
pub fn decompress_rar4_stream_to_writer<R: Read, W: Write>(
    reader: R,
    unpacked_size: u64,
    unp_ver: u8,
    solid: bool,
    state: &mut RarArchiveDecoderState,
    out: &mut W,
) -> Result<u64> {
    if unp_ver == 20 || unp_ver == 26 {
        return state
            .rar20
            .decode_to_writer(reader, unpacked_size, solid, out);
    }
    if unp_ver < 20 {
        return Err(NzbError::Archive(format!(
            "Unsupported legacy RAR compression version {unp_ver}"
        )));
    }
    state
        .rar29
        .decode_to_writer(reader, unpacked_size, solid, out)
}

/// Convenience one-shot RAR4 compressed decoder (defaults to RAR 2.9 / 3.x / 4.x `UnpVer == 29`).
pub fn decompress_rar4_stream(compressed: &[u8], unpacked_size: usize) -> Result<Vec<u8>> {
    let mut dec = Rar29Decoder::new();
    dec.decode_file(compressed, unpacked_size, false)
}

// ============================================================================
// RAR5 Parser & Writer (Rar!\x1a\x07\x01\x00)
// ============================================================================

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
    /// Compression method: 0 = store (RAR5) / 0x30 = store (RAR4); >0 = compressed
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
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
                let dict_bits = ((comp_info >> 10) & 0x0F) as u32;
                // RAR 7.0 (unp_ver >= 1) uses DC=80 when dict > 4 GiB
                let use_large_dc = unp_ver >= 1 && dict_bits >= 15;
                let _host_os = read_vint(&hdr_slice, &mut cur)?;
                let name_len = read_vint(&hdr_slice, &mut cur)? as usize;
                if cur + name_len > head_end {
                    return Err(NzbError::Archive("RAR5 filename exceeds header".into()));
                }
                let filename = String::from_utf8_lossy(&hdr_slice[cur..cur + name_len])
                    .replace('\\', "/");
                cur += name_len;

                // Parse Extra Area for Encryption Record (0x01)
                let mut crypt_info = None;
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
                        method,
                        unp_ver,
                        is_solid,
                        use_large_dc,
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
const RAR4_MHD_PASSWORD: u16 = 0x0080;
const RAR4_MHD_FIRSTVOLUME: u16 = 0x0100;
const RAR4_MHD_ENCRYPTVER: u16 = 0x0200;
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
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut decrypt_headers = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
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
                let (aes_key, iv) = rar4_derive_aes128_key_iv_ex(pw, Some(&salt), mode);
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

        let mut add_size: u64 =
            if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 || head_type == RAR4_HEAD_FILE {
                if head_size < 11 {
                    return Err(NzbError::Archive("Truncated RAR4 ADD_SIZE".into()));
                }
                let lo = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
                if head_type == RAR4_HEAD_SUB
                    && (head_flags & RAR4_LHD_LARGE) != 0
                    && head_size >= 36
                {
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
                    method,
                    unp_ver,
                    is_solid: (head_flags & RAR4_LHD_SOLID) != 0,
                    use_large_dc: false,
                    split_before: (head_flags & RAR4_LHD_SPLIT_BEFORE) != 0,
                    split_after: (head_flags & RAR4_LHD_SPLIT_AFTER) != 0,
                    encrypted: (head_flags & RAR4_LHD_PASSWORD) != 0,
                    rar4_salt,
                    rar5_crypt: None,
                    data: data[data_start_abs..data_end].to_vec(),
                });
            }
        } else if head_type == RAR4_HEAD_ENDARC {
            break;
        }

        pos = data_start_abs.saturating_add(add_size as usize);
    }

    Ok(UnifiedRarVolume {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        volume_number: None,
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
                method,
                unp_ver: 29,
                is_solid: false,
                use_large_dc: false,
                split_before: v > 0,
                split_after,
                encrypted: password.is_some(),
                rar4_salt: salt,
                rar5_crypt: None,
                data: payload[start..end].to_vec(),
            });
        }
    }

    let mut out_paths = Vec::new();
    for (vidx, vname) in volume_names.iter().enumerate() {
        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        let mut mflags: u16 = 0;
        if is_multi {
            mflags |= RAR4_MHD_VOLUME;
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

        let mut ehdr = vec![0, 0, RAR4_HEAD_ENDARC, 0, 0, 7, 0];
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
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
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
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut sig = [0u8; 8];
    let n = f.read(&mut sig)?;
    if n >= 8 && &sig[..8] == RAR5_SIGNATURE {
        return parse_rar5_headers_from_file(&mut f, file_len, path, password);
    }
    if n >= 7 && &sig[..7] == RAR4_SIGNATURE {
        return parse_rar4_headers_from_file(&mut f, file_len, path, password);
    }
    Err(NzbError::Archive("Unrecognized RAR signature".into()))
}

fn parse_rar5_headers_from_file(
    f: &mut File,
    file_len: u64,
    path: &Path,
    password: Option<&str>,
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
                    let (aes_key, _, derived_chk, derived_csum) =
                        rar5_derive_keys(pw, &salt, lg2_count);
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
                let dict_bits = ((comp_info >> 10) & 0x0F) as u32;
                let use_large_dc = unp_ver >= 1 && dict_bits >= 15;
                let _host_os = read_vint(&hdr_slice, &mut cur)?;
                let name_len = read_vint(&hdr_slice, &mut cur)? as usize;
                if cur + name_len > head_end {
                    return Err(NzbError::Archive("RAR5 filename exceeds header".into()));
                }
                let filename = String::from_utf8_lossy(&hdr_slice[cur..cur + name_len])
                    .replace('\\', "/");
                cur += name_len;

                let mut crypt_info = None;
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
                        method,
                        unp_ver,
                        is_solid,
                        use_large_dc,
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
) -> Result<RarVolumeHeaderInfo> {
    let mut pos = 7u64;
    let mut is_multivolume = false;
    let mut is_first_volume = false;
    let mut header_encrypted = false;
    let mut header_decrypted_ok = false;
    let mut decrypt_headers = false;
    let mut main_encrypt_ver: u8 = 29;
    let mut confirmed_rar350_mode: Option<bool> = None;
    let mut chunks = Vec::new();

    while pos + 7 <= file_len {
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
                let (aes_key, iv) = rar4_derive_aes128_key_iv_ex(pw, Some(&salt), mode);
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

        let mut add_size: u64 =
            if (head_flags & RAR4_LHD_LONG_BLOCK) != 0 || head_type == RAR4_HEAD_FILE {
                if head_size < 11 {
                    return Err(NzbError::Archive("Truncated RAR4 ADD_SIZE".into()));
                }
                let lo = u32::from_le_bytes(hdr_buf[7..11].try_into().unwrap()) as u64;
                if head_type == RAR4_HEAD_SUB
                    && (head_flags & RAR4_LHD_LARGE) != 0
                    && head_size >= 36
                {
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
                    method,
                    unp_ver,
                    is_solid: (head_flags & RAR4_LHD_SOLID) != 0,
                    use_large_dc: false,
                    split_before: (head_flags & RAR4_LHD_SPLIT_BEFORE) != 0,
                    split_after: (head_flags & RAR4_LHD_SPLIT_AFTER) != 0,
                    encrypted: (head_flags & RAR4_LHD_PASSWORD) != 0,
                    rar4_salt,
                    rar5_crypt: None,
                });
            }
        } else if head_type == RAR4_HEAD_ENDARC {
            break;
        }

        pos = data_start_abs.saturating_add(add_size);
    }

    Ok(RarVolumeHeaderInfo {
        is_rar5: false,
        is_multivolume,
        is_first_volume,
        volume_number: None,
        header_encrypted,
        header_decrypted_ok,
        confirmed_rar350_mode,
        chunks,
    })
}

/// Persistent decoder state shared across files in solid RAR4 / RAR5 archives.
pub struct RarArchiveDecoderState {
    pub rar5: Rar5StreamDecoder,
    pub rar29: Rar29Decoder,
    pub rar20: Rar20Decoder,
}

impl Default for RarArchiveDecoderState {
    fn default() -> Self {
        Self::new()
    }
}

impl RarArchiveDecoderState {
    pub fn new() -> Self {
        Self {
            rar5: Rar5StreamDecoder::new(None, false),
            rar29: Rar29Decoder::new(),
            rar20: Rar20Decoder::new(),
        }
    }
}

/// Metadata required to stream-decode a reassembled RAR4 or RAR5 entry directly to disk.
pub struct RarFileStreamSpec<'a> {
    pub is_rar5: bool,
    pub unpacked_size: u64,
    pub unp_unknown: bool,
    pub expected_crc32: u32,
    pub has_crc32: bool,
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
    pub encrypted: bool,
    pub rar4_salt: Option<[u8; 8]>,
    pub rar5_crypt: Option<&'a Rar5EncryptionInfo>,
    pub confirmed_rar350_mode: Option<bool>,
}

struct CrcCountingWriter<W: Write> {
    inner: W,
    hasher: crc32fast::Hasher,
    written: u64,
}

impl<W: Write> CrcCountingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
            written: 0,
        }
    }

    fn finish(mut self) -> io::Result<(u64, u32)> {
        self.inner.flush()?;
        Ok((self.written, self.hasher.finalize()))
    }
}

impl<W: Write> Write for CrcCountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn stream_copy_stored<R: Read, W: Write>(
    reader: &mut R,
    unpacked_size: u64,
    unp_unknown: bool,
    encrypted: bool,
    out: &mut W,
) -> std::result::Result<(), RarDecodeFailure> {
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = unpacked_size;
    loop {
        if !unp_unknown && remaining == 0 {
            break;
        }
        let max_read = if unp_unknown {
            buf.len()
        } else {
            (buf.len() as u64).min(remaining) as usize
        };
        let n = reader.read(&mut buf[..max_read]).map_err(|e| {
            if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!("RAR stored read error: {e}"))
            }
        })?;
        if n == 0 {
            if !unp_unknown && remaining > 0 {
                return Err(if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt("Truncated stored RAR payload".into())
                });
            }
            break;
        }
        out.write_all(&buf[..n])
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Output write error: {e}")))?;
        if !unp_unknown {
            remaining -= n as u64;
        }
    }
    Ok(())
}

fn stream_decode_rar5<R: Read, W: Write>(
    reader: &mut R,
    spec: &RarFileStreamSpec<'_>,
    state: &mut RarArchiveDecoderState,
    out: &mut W,
) -> std::result::Result<(), RarDecodeFailure> {
    let expected_opt = if spec.unp_unknown {
        None
    } else {
        Some(spec.unpacked_size as usize)
    };
    state
        .rar5
        .start_next_file(expected_opt, spec.is_solid, spec.use_large_dc);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            if spec.encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!("RAR5 read error: {e}"))
            }
        })?;
        if n == 0 {
            break;
        }
        state.rar5.feed(&buf[..n]);
        let chunk = state.rar5.decode_available().map_err(|e| {
            if spec.encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(e.to_string())
            }
        })?;
        if !chunk.is_empty() {
            out.write_all(&chunk)
                .map_err(|e| RarDecodeFailure::Corrupt(format!("Output write error: {e}")))?;
        }
    }
    let tail = state.rar5.finish().map_err(|e| {
        if spec.encrypted {
            RarDecodeFailure::WrongPassword
        } else {
            RarDecodeFailure::Corrupt(e.to_string())
        }
    })?;
    if !tail.is_empty() {
        out.write_all(&tail)
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Output write error: {e}")))?;
    }
    Ok(())
}

/// Stream-decrypt and stream-decompress a RAR4 or RAR5 entry from multi-volume disk slices
/// directly into `target` with O(1) bounded memory (~64 KiB for stored, 1–8 MiB for compressed).
/// Removes `target` if decoding or CRC32 verification fails.
pub fn decode_rar_file_to_file(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
) -> std::result::Result<(), RarDecodeFailure> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Create parent dir error: {e}")))?;
    }

    let make_writer = || -> std::result::Result<CrcCountingWriter<BufWriter<File>>, RarDecodeFailure> {
        let f = File::create(target)
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Create output file error: {e}")))?;
        Ok(CrcCountingWriter::new(BufWriter::with_capacity(64 * 1024, f)))
    };

    if !spec.is_rar5 && spec.encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let pw_long = pw.encode_utf16().count() >= 28;
        let modes: &[bool] = if let Some(m) = spec.confirmed_rar350_mode {
            if m {
                &[true]
            } else {
                &[false]
            }
        } else if pw_long {
            &[true, false]
        } else {
            &[true]
        };

        let mut last_err = RarDecodeFailure::WrongPassword;
        for &mode in modes {
            let (aes_key, iv) = rar4_derive_aes128_key_iv_ex(pw, spec.rar4_salt.as_ref(), mode);
            let mut reader = AesCbcStreamReader::new(
                MultiVolumeChunkReader::new(slices.to_vec()),
                &aes_key,
                &iv,
            );
            let mut writer = make_writer()?;
            let decode_res = if spec.method == 0x30 {
                stream_copy_stored(&mut reader, spec.unpacked_size, spec.unp_unknown, true, &mut writer)
            } else {
                decompress_rar4_stream_to_writer(
                    reader,
                    spec.unpacked_size,
                    spec.unp_ver,
                    spec.is_solid,
                    state,
                    &mut writer,
                )
                .map(|_| ())
                .map_err(|_| RarDecodeFailure::WrongPassword)
            };

            match decode_res {
                Ok(()) => {
                    let (written, raw_crc) = match writer.finish() {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = std::fs::remove_file(target);
                            return Err(RarDecodeFailure::Corrupt(format!("Flush error: {e}")));
                        }
                    };
                    if !spec.unp_unknown && written != spec.unpacked_size {
                        let _ = std::fs::remove_file(target);
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    if spec.has_crc32 && raw_crc != spec.expected_crc32 {
                        let _ = std::fs::remove_file(target);
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    return Ok(());
                }
                Err(e) => {
                    drop(writer);
                    let _ = std::fs::remove_file(target);
                    last_err = e;
                }
            }
        }
        return Err(last_err);
    }

    let mut rar5_hash_key: Option<[u8; 32]> = None;
    let rar5_aes_key_iv: Option<([u8; 32], [u8; 16])> = if spec.encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let ci = spec.rar5_crypt.ok_or_else(|| {
            RarDecodeFailure::Corrupt("Encrypted RAR5 entry missing crypto extra record".into())
        })?;
        let (aes_key, hash_key, pw_check, pw_check_csum) =
            rar5_derive_keys(pw, &ci.salt, ci.lg2_count);
        if let Some((exp_chk, exp_csum)) = ci.pw_check {
            if pw_check != exp_chk || pw_check_csum != exp_csum {
                return Err(RarDecodeFailure::WrongPassword);
            }
        }
        if ci.use_hash_key {
            rar5_hash_key = Some(hash_key);
        }
        Some((aes_key, ci.iv))
    } else {
        None
    };

    let mut writer = make_writer()?;
    let decode_res = if let Some((ref key, ref iv)) = rar5_aes_key_iv {
        let mut reader =
            AesCbcStreamReader::new(MultiVolumeChunkReader::new(slices.to_vec()), key, iv);
        if spec.method == 0 {
            stream_copy_stored(&mut reader, spec.unpacked_size, spec.unp_unknown, true, &mut writer)
        } else {
            stream_decode_rar5(&mut reader, spec, state, &mut writer)
        }
    } else {
        let mut reader = MultiVolumeChunkReader::new(slices.to_vec());
        if spec.is_rar5 {
            if spec.method == 0 {
                stream_copy_stored(
                    &mut reader,
                    spec.unpacked_size,
                    spec.unp_unknown,
                    false,
                    &mut writer,
                )
            } else {
                stream_decode_rar5(&mut reader, spec, state, &mut writer)
            }
        } else if spec.method == 0x30 {
            stream_copy_stored(
                &mut reader,
                spec.unpacked_size,
                spec.unp_unknown,
                false,
                &mut writer,
            )
        } else {
            decompress_rar4_stream_to_writer(
                reader,
                spec.unpacked_size,
                spec.unp_ver,
                spec.is_solid,
                state,
                &mut writer,
            )
            .map(|_| ())
            .map_err(|e| RarDecodeFailure::Corrupt(e.to_string()))
        }
    };

    if let Err(e) = decode_res {
        drop(writer);
        let _ = std::fs::remove_file(target);
        return Err(e);
    }

    let (written, raw_crc) = match writer.finish() {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Corrupt(format!("Output flush error: {e}")));
        }
    };

    if !spec.unp_unknown && written != spec.unpacked_size {
        let _ = std::fs::remove_file(target);
        return Err(if spec.encrypted {
            RarDecodeFailure::WrongPassword
        } else {
            RarDecodeFailure::Corrupt(format!(
                "RAR unpacked length mismatch: expected {}, got {written}",
                spec.unpacked_size
            ))
        });
    }

    if spec.has_crc32 {
        let check_crc = match rar5_hash_key {
            Some(ref hk) => rar5_mac_crc32(hk, raw_crc),
            None => raw_crc,
        };
        if check_crc != spec.expected_crc32 {
            let _ = std::fs::remove_file(target);
            return Err(if spec.encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!(
                    "RAR CRC32 mismatch: expected {:08x}, got {check_crc:08x}",
                    spec.expected_crc32
                ))
            });
        }
    }

    Ok(())
}

/// Decrypt and decompress a reassembled RAR4 or RAR5 file stream with full support for
/// solid archives, `CHKSUM` HMAC-CRC32, RAR5 filters, and genuine RAR 2.9 / RAR 2.0 decompression.
#[allow(clippy::too_many_arguments)]
pub fn decode_rar_file_payload_ex(
    is_rar5: bool,
    raw_packed: &[u8],
    unpacked_size: u64,
    unp_unknown: bool,
    expected_crc32: u32,
    has_crc32: bool,
    method: u8,
    unp_ver: u8,
    is_solid: bool,
    use_large_dc: bool,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<&Rar5EncryptionInfo>,
    password: Option<&str>,
    state: &mut RarArchiveDecoderState,
) -> std::result::Result<Vec<u8>, RarDecodeFailure> {
    if !is_rar5 && encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let pw_long = pw.encode_utf16().count() >= 28;
        let modes: &[bool] = if pw_long { &[true, false] } else { &[true] };
        let mut last_err = RarDecodeFailure::WrongPassword;
        for &mode in modes {
            let (aes_key, iv) = rar4_derive_aes128_key_iv_ex(pw, rar4_salt.as_ref(), mode);
            let decrypted = aes_cbc_decrypt(&aes_key, &iv, raw_packed);
            let plain_res = if method == 0x30 {
                if decrypted.len() < unpacked_size as usize {
                    Err(RarDecodeFailure::WrongPassword)
                } else {
                    Ok(decrypted[..unpacked_size as usize].to_vec())
                }
            } else if unp_ver == 20 || unp_ver == 26 {
                state
                    .rar20
                    .decode_file(&decrypted, unpacked_size as usize, is_solid)
                    .map_err(|_| RarDecodeFailure::WrongPassword)
            } else {
                decompress_rar4_stream_with_state(
                    &decrypted,
                    unpacked_size as usize,
                    unp_ver,
                    is_solid,
                    &mut state.rar29,
                )
                .map_err(|_| RarDecodeFailure::WrongPassword)
            };
            match plain_res {
                Ok(plain) => {
                    if !unp_unknown && plain.len() as u64 != unpacked_size {
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    if has_crc32 && crc32fast::hash(&plain) != expected_crc32 {
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    return Ok(plain);
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        return Err(last_err);
    }

    let mut rar5_hash_key: Option<[u8; 32]> = None;
    let decrypted = if encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let ci = rar5_crypt.ok_or_else(|| {
            RarDecodeFailure::Corrupt("Encrypted RAR5 entry missing crypto extra record".into())
        })?;
        let (aes_key, hash_key, pw_check, pw_check_csum) =
            rar5_derive_keys(pw, &ci.salt, ci.lg2_count);
        if let Some((exp_chk, exp_csum)) = ci.pw_check {
            if pw_check != exp_chk || pw_check_csum != exp_csum {
                return Err(RarDecodeFailure::WrongPassword);
            }
        }
        if ci.use_hash_key {
            rar5_hash_key = Some(hash_key);
        }
        aes_cbc_decrypt(&aes_key, &ci.iv, raw_packed)
    } else {
        raw_packed.to_vec()
    };

    let expected_opt = if unp_unknown {
        None
    } else {
        Some(unpacked_size as usize)
    };

    let plain = if is_rar5 {
        if method == 0 {
            if !unp_unknown && decrypted.len() < unpacked_size as usize {
                return Err(if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt("Truncated stored RAR5 payload".into())
                });
            }
            if unp_unknown {
                decrypted
            } else {
                decrypted[..unpacked_size as usize].to_vec()
            }
        } else {
            state
                .rar5
                .start_next_file(expected_opt, is_solid, use_large_dc);
            state.rar5.feed(&decrypted);
            state.rar5.finish().map_err(|e| {
                if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt(e.to_string())
                }
            })?
        }
    } else if method == 0x30 {
        if decrypted.len() < unpacked_size as usize {
            return Err(if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt("Truncated stored RAR4 payload".into())
            });
        }
        decrypted[..unpacked_size as usize].to_vec()
    } else if unp_ver == 20 || unp_ver == 26 {
        state
            .rar20
            .decode_file(&decrypted, unpacked_size as usize, is_solid)
            .map_err(|e| {
                if encrypted {
                    RarDecodeFailure::WrongPassword
                } else {
                    RarDecodeFailure::Corrupt(e.to_string())
                }
            })?
    } else {
        decompress_rar4_stream_with_state(
            &decrypted,
            unpacked_size as usize,
            unp_ver,
            is_solid,
            &mut state.rar29,
        )
        .map_err(|e| {
            if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(e.to_string())
            }
        })?
    };

    if !unp_unknown && plain.len() as u64 != unpacked_size {
        return Err(if encrypted {
            RarDecodeFailure::WrongPassword
        } else {
            RarDecodeFailure::Corrupt(format!(
                "RAR unpacked length mismatch: expected {unpacked_size}, got {}",
                plain.len()
            ))
        });
    }

    if has_crc32 {
        let raw_crc = crc32fast::hash(&plain);
        let check_crc = match rar5_hash_key {
            Some(ref hk) => rar5_mac_crc32(hk, raw_crc),
            None => raw_crc,
        };
        if check_crc != expected_crc32 {
            return Err(if encrypted {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!(
                    "RAR CRC32 mismatch: expected {expected_crc32:08x}, got {check_crc:08x}"
                ))
            });
        }
    }

    Ok(plain)
}

/// Decrypt and decompress a single non-solid RAR4 or RAR5 file stream.
#[allow(clippy::too_many_arguments)]
pub fn decode_rar_file_payload(
    is_rar5: bool,
    raw_packed: &[u8],
    unpacked_size: u64,
    expected_crc32: u32,
    method: u8,
    encrypted: bool,
    rar4_salt: Option<[u8; 8]>,
    rar5_crypt: Option<&Rar5EncryptionInfo>,
    password: Option<&str>,
) -> std::result::Result<Vec<u8>, RarDecodeFailure> {
    let mut state = RarArchiveDecoderState::new();
    decode_rar_file_payload_ex(
        is_rar5,
        raw_packed,
        unpacked_size,
        false,
        expected_crc32,
        true,
        method,
        29,
        false,
        false,
        encrypted,
        rar4_salt,
        rar5_crypt,
        password,
        &mut state,
    )
}

#[derive(Debug, Clone)]
pub enum RarDecodeFailure {
    WrongPassword,
    Corrupt(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_rar5_compressed_and_aes256_pbkdf2_multivolume_roundtrip() {
        let dir = tempdir().unwrap();
        let payload = b"RAR5 real LZ77 Huffman compression and AES-256-CBC PBKDF2-HMAC-SHA256 encryption test! ".repeat(50);

        let vols = create_rar5_volumes(
            &[("movie_rar5.mkv", &payload)],
            dir.path(),
            &["r5.part1.rar".into(), "r5.part2.rar".into(), "r5.part3.rar".into()],
            true,
            Some("UltraSecretRar5!"),
        )
        .unwrap();

        let mut packed = Vec::new();
        let mut meta = None;
        let mut final_crc = 0u32;
        for v in &vols {
            let parsed = parse_any_rar_volume(&std::fs::read(v).unwrap()).unwrap();
            assert!(parsed.is_rar5);
            for ch in parsed.chunks {
                packed.extend_from_slice(&ch.data);
                if ch.has_crc32 || !ch.split_after {
                    final_crc = ch.file_crc32;
                }
                if meta.is_none() {
                    meta = Some((ch.unpacked_size, ch.method, ch.rar5_crypt));
                }
            }
        }
        let (unp, method, crypt) = meta.unwrap();
        let crc = final_crc;
        assert_eq!(method, 3);
        // Wrong password rejected cleanly by PswCheck!
        assert!(matches!(
            decode_rar_file_payload(true, &packed, unp, crc, method, true, None, crypt.as_ref(), Some("wrong")),
            Err(RarDecodeFailure::WrongPassword)
        ));
        // Real password decrypts AES-256-CBC + verifies CHKSUM HMAC-CRC32 + decompresses LZ77/Huffman identically!
        let decoded = decode_rar_file_payload(
            true,
            &packed,
            unp,
            crc,
            method,
            true,
            None,
            crypt.as_ref(),
            Some("UltraSecretRar5!"),
        )
        .unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_rar4_compressed_and_aes128_sha1_salted_roundtrip() {
        let dir = tempdir().unwrap();
        let payload = b"RAR4 real AES-128-CBC SHA-1 salted encryption and compressed payload data. ".repeat(40);
        let vols = create_rar4_volumes_real(
            &[("legacy_rar4.bin", &payload)],
            dir.path(),
            &["r4.part1.rar".into(), "r4.part2.rar".into()],
            true,
            Some("Rar4Pass#99"),
        )
        .unwrap();

        let mut packed = Vec::new();
        let mut meta = None;
        let mut final_crc = 0u32;
        for v in &vols {
            let parsed = parse_any_rar_volume(&std::fs::read(v).unwrap()).unwrap();
            assert!(!parsed.is_rar5);
            for ch in parsed.chunks {
                packed.extend_from_slice(&ch.data);
                if !ch.split_after {
                    final_crc = ch.file_crc32;
                }
                if meta.is_none() {
                    meta = Some((ch.unpacked_size, ch.method, ch.rar4_salt));
                }
            }
        }
        let (unp, method, salt) = meta.unwrap();
        let crc = final_crc;
        assert_eq!(method, 0x33);
        assert!(salt.is_some());
        assert!(matches!(
            decode_rar_file_payload(false, &packed, unp, crc, method, true, salt, None, Some("bad")),
            Err(RarDecodeFailure::WrongPassword)
        ));
        let decoded = decode_rar_file_payload(
            false,
            &packed,
            unp,
            crc,
            method,
            true,
            salt,
            None,
            Some("Rar4Pass#99"),
        )
        .unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_rar4_and_rar5_independent_bsdtar_interoperability_and_streaming_du() {
        let dir = tempdir().unwrap();
        // Large enough (> 32 KiB) so RAR5 produces multiple 16 KiB LZ77 blocks across 2 volumes
        let payload: Vec<u8> = (0..1200u32)
            .flat_map(|i| format!("Line {i:04}: Unicode-多卷-RAR4/RAR5-LZ77-Stream-Verify!\n").into_bytes())
            .collect();

        // 1. Compressed RAR5 multi-volume with Unicode filename -> verify streaming Direct Unpack writes plaintext on Vol 1!
        let r5_vols = create_rar5_volumes(
            &[("文档_測試_ü.txt", &payload)],
            &dir.path().join("r5"),
            &["uni.part1.rar".into(), "uni.part2.rar".into()],
            true,
            None,
        )
        .unwrap();

        let unpack_dir = dir.path().join("_UNPACK_r5");
        let mut du = crate::archive::DirectUnpacker::new(unpack_dir.clone(), false);
        assert!(du.feed_volume(&r5_vols[0]).unwrap());
        let partial_len = std::fs::metadata(unpack_dir.join("文档_測試_ü.txt"))
            .unwrap()
            .len();
        assert!(
            partial_len > 0 && (partial_len as usize) < payload.len(),
            "Compressed RAR5 Direct Unpack MUST decode and write early blocks on Vol 1 (got {partial_len} of {})!",
            payload.len()
        );
        assert!(du.feed_volume(&r5_vols[1]).unwrap());
        let rep = du.finish().unwrap();
        assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);

        // 2. Compressed RAR4 (UnpVer 29) single-volume + RAR5 single-volume cross-checked against independent bsdtar if available!
        let r4_single = create_rar4_volumes_real(
            &[("compat_rar29.txt", &payload)],
            &dir.path().join("r4_single"),
            &["compat_r4.rar".into()],
            true,
            None,
        )
        .unwrap();
        let r5_single = create_rar5_volumes(
            &[("compat_rar5.txt", &payload)],
            &dir.path().join("r5_single"),
            &["compat_r5.rar".into()],
            true,
            None,
        )
        .unwrap();

        if std::path::Path::new("/usr/bin/bsdtar").exists() {
            let out_r4 = dir.path().join("bsdtar_r4");
            let out_r5 = dir.path().join("bsdtar_r5");
            std::fs::create_dir_all(&out_r4).unwrap();
            std::fs::create_dir_all(&out_r5).unwrap();

            let st4 = std::process::Command::new("/usr/bin/bsdtar")
                .args(["-xf", r4_single[0].to_str().unwrap(), "-C", out_r4.to_str().unwrap()])
                .status()
                .unwrap();
            assert!(st4.success(), "Independent bsdtar/libarchive must extract NZBrush RAR 2.9 compressed archive!");
            assert_eq!(std::fs::read(out_r4.join("compat_rar29.txt")).unwrap(), payload);

            let st5 = std::process::Command::new("/usr/bin/bsdtar")
                .args(["-xf", r5_single[0].to_str().unwrap(), "-C", out_r5.to_str().unwrap()])
                .status()
                .unwrap();
            assert!(st5.success(), "Independent bsdtar/libarchive must extract NZBrush RAR 5.0 compressed archive!");
            assert_eq!(std::fs::read(out_r5.join("compat_rar5.txt")).unwrap(), payload);
        }
    }
}
