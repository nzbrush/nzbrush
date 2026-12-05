//! Pure-Rust, MIT-licensed RAR4 and RAR5 parser, decompressor, real AES-CBC/PBKDF2 decryptor,
//! multi-volume assembler, Direct Unpack streamer, and spec-compliant archive writer.

use crate::error::{NzbError, Result};
use crate::rar4_lz::{
    compress_rar29_stream, decode_rar4_unicode_name, decompress_rar20_stream, Rar20Decoder,
    Rar29Decoder,
};

use crate::rar4_lz::{BitSource, CanonHuff as HuffTable, MsbBitReader as BitReader};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use ring::{digest, hmac};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[inline]
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

struct CancellableReader<'a, R> {
    inner: R,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, R> CancellableReader<'a, R> {
    fn new(inner: R, cancel: Option<&'a AtomicBool>) -> Self {
        Self { inner, cancel }
    }
}

impl<R: Read> Read for CancellableReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.read(buf)
    }
}

// AES backends dispatch at runtime and support parallel decryption of independent
// ciphertext blocks. CBC's XOR with the previous ciphertext follows decryption.
enum AesKeySchedule {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl AesKeySchedule {
    fn new(key: &[u8]) -> Self {
        match key.len() {
            16 => Self::Aes128(aes::Aes128::new_from_slice(key).unwrap()),
            24 => Self::Aes192(aes::Aes192::new_from_slice(key).unwrap()),
            32 => Self::Aes256(aes::Aes256::new_from_slice(key).unwrap()),
            _ => panic!("invalid AES key length"),
        }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        let mut b = aes::cipher::Block::<aes::Aes128>::from(*input);
        match self {
            Self::Aes128(c) => c.encrypt_block(&mut b),
            Self::Aes192(c) => c.encrypt_block(&mut b),
            Self::Aes256(c) => c.encrypt_block(&mut b),
        }
        b.into()
    }

    fn decrypt_cbc(&self, input: &[[u8; 16]], prev: &mut [u8; 16], out: &mut Vec<u8>) {
        out.reserve(input.len() * 16);
        for group in input.chunks(8) {
            let mut scratch = [aes::cipher::Block::<aes::Aes128>::default(); 8];
            let blocks = &mut scratch[..group.len()];
            for (dst, src) in blocks.iter_mut().zip(group) {
                *dst = (*src).into();
            }
            match self {
                Self::Aes128(c) => c.decrypt_blocks(blocks),
                Self::Aes192(c) => c.decrypt_blocks(blocks),
                Self::Aes256(c) => c.decrypt_blocks(blocks),
            }
            for (plain, encrypted) in blocks.iter_mut().zip(group) {
                for (byte, iv) in plain.iter_mut().zip(&*prev) {
                    *byte ^= iv;
                }
                out.extend_from_slice(plain);
                *prev = *encrypted;
            }
        }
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
    let mut out = Vec::with_capacity(cipher.len());
    AesCbcStreamDecryptor::new(key, iv).decrypt_into(cipher, &mut out);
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
            let block = self.pending;
            self.sched
                .decrypt_cbc(std::slice::from_ref(&block), &mut self.prev, out);
            self.pending_len = 0;
            input = &input[need..];
        }

        let (chunks, rem) = input.as_chunks::<16>();
        self.sched.decrypt_cbc(chunks, &mut self.prev, out);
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

fn hmac_sha256(key: &hmac::Key, bytes: &[u8]) -> [u8; 32] {
    hmac::sign(key, bytes).as_ref().try_into().unwrap()
}

pub type Rar5DerivedKeys = ([u8; 32], [u8; 32], [u8; 8], [u8; 4]);

/// RAR5 key derivation using PBKDF2-HMAC-SHA256:
/// Returns `(aes256_key, hash_key, pw_check[8], pw_check_csum[4])`.
pub fn rar5_derive_keys(password: &str, salt: &[u8; 16], lg2_count: u8) -> Rar5DerivedKeys {
    rar5_derive_keys_cancellable(password, salt, lg2_count, None)
        .expect("uncancellable RAR5 key derivation cannot fail")
}

fn rar5_derive_keys_cancellable(
    password: &str,
    salt: &[u8; 16],
    lg2_count: u8,
    cancel: Option<&AtomicBool>,
) -> Result<Rar5DerivedKeys> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    let count = 1u32.checked_shl(lg2_count.min(24) as u32).unwrap_or(32768);
    let pw = hmac::Key::new(hmac::HMAC_SHA256, password.as_bytes());
    let mut msg = Vec::with_capacity(20);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(&pw, &msg);
    let mut acc = u;
    let mut aes_key = [0u8; 32];
    let mut hash_key = [0u8; 32];
    let mut pw_check_full = [0u8; 32];

    let total_iters = count + 32;
    for iter in 1..=total_iters {
        if (iter & 0x0FFF) == 0 && is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        if iter > 1 {
            u = hmac_sha256(&pw, &u);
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
    let csum_hash = digest::digest(&digest::SHA256, &pw_check);
    let mut pw_check_csum = [0u8; 4];
    pw_check_csum.copy_from_slice(&csum_hash.as_ref()[..4]);

    Ok((aes_key, hash_key, pw_check, pw_check_csum))
}

/// Convert a plain CRC32 into RAR5's HMAC-SHA256 MAC-CRC32 when `RAR5_FHCRYPT_CHKSUM` (0x0002) is set.
pub fn rar5_mac_crc32(hash_key: &[u8; 32], raw_crc32: u32) -> u32 {
    let digest = hmac_sha256(
        &hmac::Key::new(hmac::HMAC_SHA256, hash_key),
        &raw_crc32.to_le_bytes(),
    );
    let mut folded = [0u8; 4];
    for (i, &b) in digest.iter().enumerate() {
        folded[i & 3] ^= b;
    }
    u32::from_le_bytes(folded)
}

/// Convert a plain 32-byte BLAKE2sp digest into RAR5's HMAC-SHA256 MAC-BLAKE2 when
/// `RAR5_FHCRYPT_CHKSUM` (0x0002) is set.
pub fn rar5_mac_blake2(hash_key: &[u8; 32], raw_blake2: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(&hmac::Key::new(hmac::HMAC_SHA256, hash_key), raw_blake2)
}

// ============================================================================
// Pure-Rust RFC 7693 BLAKE2sp (8-way parallel BLAKE2s tree) for RAR5 `-htb`
// ============================================================================

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[derive(Clone)]
struct Blake2sNode {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buflen: usize,
    last_node: bool,
}

impl Blake2sNode {
    fn new(node_offset: u32, node_depth: u8, last_node: bool) -> Self {
        let mut h = BLAKE2S_IV;
        // Parameter block for BLAKE2sp (fanout=8, depth=2, digest_len=32, inner_len=32, leaf_len=0)
        h[0] ^= 0x0208_0020;
        h[2] ^= node_offset;
        h[3] ^= ((node_depth as u32) << 16) | (32u32 << 24);
        Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buflen: 0,
            last_node,
        }
    }

    #[inline(always)]
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    fn compress(&mut self, block: &[u8; 64], is_last: bool) {
        let mut m = [0u32; 16];
        for (slot, chunk) in m.iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_le_bytes(*chunk);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if is_last {
            v[14] = !v[14];
            if self.last_node {
                v[15] = !v[15];
            }
        }
        for s in &BLAKE2S_SIGMA {
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buflen == 64 {
                self.t = self.t.wrapping_add(64);
                let blk = self.buf;
                self.compress(&blk, false);
                self.buflen = 0;
            }
            let take = (64 - self.buflen).min(input.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
            self.buflen += take;
            input = &input[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.buflen as u64);
        self.buf[self.buflen..].fill(0);
        let blk = self.buf;
        self.compress(&blk, true);
        let mut out = [0u8; 32];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            *dst = word.to_le_bytes();
        }
        out
    }
}

/// Streaming pure-Rust BLAKE2sp hasher for RAR5 `-htb` file integrity verification.
#[derive(Clone)]
pub struct Blake2spHasher {
    leaves: [Blake2sNode; 8],
    buf: [u8; 512],
    buflen: usize,
}

impl Default for Blake2spHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2spHasher {
    pub fn new() -> Self {
        Self {
            leaves: std::array::from_fn(|i| Blake2sNode::new(i as u32, 0, i == 7)),
            buf: [0u8; 512],
            buflen: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        let mut left = self.buflen;
        let fill = 512 - left;
        if left > 0 && data.len() >= fill {
            self.buf[left..512].copy_from_slice(&data[..fill]);
            for (i, chunk) in self.buf.as_chunks::<64>().0.iter().enumerate() {
                self.leaves[i].update(chunk);
            }
            data = &data[fill..];
            left = 0;
        }
        while data.len() >= 512 {
            for (i, chunk) in data[..512].as_chunks::<64>().0.iter().enumerate() {
                self.leaves[i].update(chunk);
            }
            data = &data[512..];
        }
        if !data.is_empty() {
            self.buf[left..left + data.len()].copy_from_slice(data);
            left += data.len();
        }
        self.buflen = left;
    }

    pub fn finalize(mut self) -> [u8; 32] {
        for (i, chunk) in self.buf[..self.buflen].chunks(64).enumerate() {
            self.leaves[i].update(chunk);
        }
        let mut root = Blake2sNode::new(0, 1, true);
        for leaf in self.leaves {
            let digest = leaf.finalize();
            root.update(&digest);
        }
        root.finalize()
    }
}

// Legacy RAR 3.50+ rewrites complete interior SHA-1 blocks of password material
// with the last 16 schedule words, in little-endian order, for the next iteration.
fn rewrite_rar29_words(block: &mut [u8; 64]) {
    let mut words = std::array::from_fn::<_, 16, _>(|i| {
        u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap())
    });
    for i in 16..80 {
        words[i % 16] =
            (words[(i - 3) % 16] ^ words[(i - 8) % 16] ^ words[(i - 14) % 16] ^ words[i % 16])
                .rotate_left(1);
    }
    for (dst, word) in block.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *dst = word.to_le_bytes();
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
    rar4_derive_aes128_key_iv_cancellable(password, salt, rar350_mode, None)
        .expect("uncancellable RAR4 key derivation cannot fail")
}

fn rar4_derive_aes128_key_iv_cancellable(
    password: &str,
    salt: Option<&[u8; 8]>,
    rar350_mode: bool,
    cancel: Option<&AtomicBool>,
) -> Result<([u8; 16], [u8; 16])> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    let mut raw = Vec::new();
    for unit in password.encode_utf16().take(127) {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    if let Some(s) = salt {
        raw.extend_from_slice(s);
    }

    const ROUNDS: u32 = 0x40000;
    let mut sha = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    let mut iv = [0u8; 16];
    let stride = raw.len() + 3;
    for i in 0..ROUNDS {
        if (i & 0x0FFF) == 0 && is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        sha.update(&raw);
        if rar350_mode && raw.len() > 64 {
            let first = 64 - ((i as usize * stride) & 63);
            for block in raw[first..].as_chunks_mut::<64>().0 {
                rewrite_rar29_words(block);
            }
        }
        sha.update(&i.to_le_bytes()[..3]);
        if i % (ROUNDS / 16) == 0 {
            iv[(i / (ROUNDS / 16)) as usize] = sha.clone().finish().as_ref()[19];
        }
    }
    let digest = sha.finish();
    let digest = digest.as_ref();
    let mut key = [0u8; 16];
    // RAR4 stores the 4 32-bit words of SHA-1 digest in little-endian order for the 128-bit AES key
    for i in 0..4 {
        let word = u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap());
        key[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
    }
    Ok((key, iv))
}

// ============================================================================
// Pure-Rust Canonical Huffman & RAR5 Block LZ77 Decompressor / Compressor
// ============================================================================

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

// Decode 16 differential bytes with a vector prefix sum. The last byte carries
// into the next group, and each interleaved channel has its own carry.
fn undo_delta(bytes: &mut [u8]) {
    let mut carry = 0u8;
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))]
    let bytes = {
        let (groups, tail) = bytes.as_chunks_mut::<16>();
        for group in groups {
            // SAFETY: these architectures have baseline SSE2/NEON and group is exactly 16 bytes.
            unsafe {
                #[cfg(target_arch = "x86_64")]
                {
                    use std::arch::x86_64::*;
                    let mut sum = _mm_loadu_si128(group.as_ptr().cast());
                    sum = _mm_add_epi8(sum, _mm_slli_si128::<1>(sum));
                    sum = _mm_add_epi8(sum, _mm_slli_si128::<2>(sum));
                    sum = _mm_add_epi8(sum, _mm_slli_si128::<4>(sum));
                    sum = _mm_add_epi8(sum, _mm_slli_si128::<8>(sum));
                    _mm_storeu_si128(
                        group.as_mut_ptr().cast(),
                        _mm_sub_epi8(_mm_set1_epi8(carry as i8), sum),
                    );
                }
                #[cfg(target_arch = "aarch64")]
                {
                    use std::arch::aarch64::*;
                    let zero = vdupq_n_u8(0);
                    let mut sum = vld1q_u8(group.as_ptr());
                    sum = vaddq_u8(sum, vextq_u8::<15>(zero, sum));
                    sum = vaddq_u8(sum, vextq_u8::<14>(zero, sum));
                    sum = vaddq_u8(sum, vextq_u8::<12>(zero, sum));
                    sum = vaddq_u8(sum, vextq_u8::<8>(zero, sum));
                    vst1q_u8(group.as_mut_ptr(), vsubq_u8(vdupq_n_u8(carry), sum));
                }
            }
            carry = group[15];
        }
        tail
    };
    for byte in bytes {
        carry = carry.wrapping_sub(*byte);
        *byte = carry;
    }
}

fn apply_rar5_filter(buf: &mut [u8], f: &Rar5Filter, file_offset: usize) {
    let data_size = buf.len();
    match f.filter_type {
        // FILTER_DELTA (0)
        0 => {
            let channels = f.channels.max(1);
            if channels == 1 {
                undo_delta(buf);
                return;
            }
            let mut dst = vec![0u8; data_size];
            let mut rest = &mut *buf;
            for channel in 0..channels.min(data_size) {
                let len = (data_size - channel).div_ceil(channels);
                let (src, next) = rest.split_at_mut(len);
                undo_delta(src);
                for (slot, &value) in dst[channel..].iter_mut().step_by(channels).zip(src.iter()) {
                    *slot = value;
                }
                rest = next;
            }
            buf.copy_from_slice(&dst);
        }
        // FILTER_E8 (1) and FILTER_E8E9 (2)
        1 | 2 => {
            let file_size: i32 = 0x100_0000;
            let cmp_e9 = f.filter_type == 2;
            let mut cur = 0usize;
            while cur + 4 < data_size {
                let candidates = &buf[cur..data_size - 4];
                let hit = if cmp_e9 {
                    memchr::memchr2(0xe8, 0xe9, candidates)
                } else {
                    memchr::memchr(0xe8, candidates)
                };
                let Some(index) = hit else { break };
                cur += index + 1;
                let cur_pos = file_offset.wrapping_add(cur) as i32;
                let addr = i32::from_le_bytes(buf[cur..cur + 4].try_into().unwrap());
                let new_addr = if addr < 0 {
                    if addr.wrapping_add(cur_pos) >= 0 {
                        addr + file_size
                    } else {
                        addr
                    }
                } else if addr < file_size {
                    addr.wrapping_sub(cur_pos)
                } else {
                    addr
                };
                buf[cur..cur + 4].copy_from_slice(&new_addr.to_le_bytes());
                cur += 4;
            }
        }
        // FILTER_ARM (3)
        3 => {
            use wide::u32x4;
            let (chunks, tail) = buf.as_chunks_mut::<16>();
            let tag = u32x4::splat(0xeb000000);
            let mask = u32x4::splat(0x00ffffff);
            let mut address = (file_offset as u32) >> 2;
            for chunk in chunks {
                let words = u32x4::new(std::array::from_fn(|i| {
                    u32::from_le_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap())
                }));
                let pos =
                    (u32x4::splat(address) + u32x4::new([0, 1, 2, 3])) & u32x4::splat(0x3fffffff);
                let filtered = (words & !mask)
                    .cmp_eq(tag)
                    .blend(((words - pos) & mask) | tag, words);
                for (dst, value) in chunk.as_chunks_mut::<4>().0.iter_mut().zip(filtered.to_array()) {
                    *dst = value.to_le_bytes();
                }
                address = address.wrapping_add(4) & 0x3fffffff;
            }
            for word in tail.as_chunks_mut::<4>().0 {
                if word[3] == 0xeb {
                    let value = u32::from_le_bytes(*word).wrapping_sub(address);
                    word[..3].copy_from_slice(&value.to_le_bytes()[..3]);
                }
                address = address.wrapping_add(1) & 0x3fffffff;
            }
        }
        _ => {}
    }
}

/// RAR 1.5-2.9 dictionary maximum (4 MiB); also the minimum history the RAR5 stream decoder keeps.
pub const RAR4_DICT_SIZE: u64 = 4 * 1024 * 1024;
/// Dictionary size placeholder for callers that do not know the declared RAR5 dictionary:
/// the stream decoder then never discards history (always correct, unbounded memory).
pub const RAR5_DICT_UNKNOWN: u64 = u64::MAX;

/// Dictionary size (bytes) declared by a RAR5 file header's compression-information field.
///
/// Per the public RAR 5.0 / 7.0 archive format description: bits 10..=14 hold the exponent
/// `N` (size = 128 KiB << N); for algorithm version 1 (RAR 7.0) bits 15..=19 add `F`
/// thirty-seconds of that base (size += base / 32 * F), allowing non-power-of-two sizes.
pub fn rar5_dict_size(comp_info: u64) -> u64 {
    let version = comp_info & 0x3F;
    let n = (comp_info >> 10) & 0x1F;
    let base = (128u64 * 1024) << n;
    if version >= 1 {
        let frac = (comp_info >> 15) & 0x1F;
        base + (base / 32) * frac
    } else {
        base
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
    /// History (bytes) that must stay addressable behind the output position: the declared
    /// dictionary size, never below 4 MiB. Already-emitted bytes older than this may be dropped.
    dict_retain: usize,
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
    /// `dict_size` is the dictionary size declared in the file header (see [`rar5_dict_size`]);
    /// pass [`RAR5_DICT_UNKNOWN`] when it is not known.
    pub fn new(unpacked_size: Option<usize>, use_large_dc: bool, dict_size: u64) -> Self {
        Self {
            in_buf: Vec::new(),
            in_byte_pos: 0,
            window: Vec::with_capacity(unpacked_size.unwrap_or(0).min(4 * 1024 * 1024)),
            window_discarded: 0,
            file_start: 0,
            emitted_in_file: 0,
            expected_unpacked: unpacked_size,
            dc: if use_large_dc { 80 } else { 64 },
            dict_retain: Self::retain_for(dict_size),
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

    fn retain_for(dict_size: u64) -> usize {
        usize::try_from(dict_size.max(RAR4_DICT_SIZE)).unwrap_or(usize::MAX)
    }

    /// Reset state for the next file in the archive (preserving sliding window when `solid == true`).
    pub fn start_next_file(
        &mut self,
        unpacked_size: Option<usize>,
        solid: bool,
        use_large_dc: bool,
        dict_size: u64,
    ) {
        self.in_buf.clear();
        self.in_byte_pos = 0;
        self.expected_unpacked = unpacked_size;
        self.dc = if use_large_dc { 80 } else { 64 };
        let retain = Self::retain_for(dict_size);
        // A solid continuation may still reference history kept for an earlier file.
        self.dict_retain = if solid { self.dict_retain.max(retain) } else { retain };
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
        self.decode_available_cancellable(None)
    }

    /// Decode all complete RAR5 blocks currently buffered with cooperative cancellation.
    pub fn decode_available_cancellable(&mut self, cancel: Option<&AtomicBool>) -> Result<Vec<u8>> {
        const NC: usize = 306;
        const LDC: usize = 16;
        const RC: usize = 44;
        const BC: usize = 20;

        let target_win_len = self
            .expected_unpacked
            .map(|sz| self.file_start + sz.saturating_sub(self.window_discarded))
            .unwrap_or(usize::MAX);

        while !self.finished && self.window.len() < target_win_len {
            if is_cancelled(cancel) {
                return Err(NzbError::Cancelled);
            }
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

            let mut sym_iters = 0u32;
            while br.bit_pos < block_end_bit && self.window.len() < target_win_len {
                if (sym_iters & 0xFFFF) == 0 && is_cancelled(cancel) {
                    return Err(NzbError::Cancelled);
                }
                sym_iters = sym_iters.wrapping_add(1);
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

        // Emit safe decoded bytes and apply ready filters to the OUTPUT buffer only — NEVER
        // mutate `self.window` in-place, because RAR5 LZ77 back-references always read the
        // pre-filter dictionary bytes.
        let produced_in_file =
            self.window_discarded + self.window.len().saturating_sub(self.file_start);
        let mut safe_limit = produced_in_file;
        for f in &self.filters {
            let f_end = f.block_start.saturating_add(f.block_length);
            if f_end > produced_in_file {
                safe_limit = safe_limit.min(f.block_start);
            }
        }

        let emit_base = self.emitted_in_file;
        let mut out = if safe_limit > emit_base {
            let rel_start = self.file_start + emit_base.saturating_sub(self.window_discarded);
            let rel_end = self.file_start + safe_limit.saturating_sub(self.window_discarded);
            self.window[rel_start..rel_end].to_vec()
        } else {
            Vec::new()
        };

        let mut idx = 0;
        while idx < self.filters.len() {
            let f_end = self.filters[idx]
                .block_start
                .saturating_add(self.filters[idx].block_length);
            if f_end <= safe_limit {
                let f = self.filters.remove(idx);
                if f.block_start >= emit_base && f_end > f.block_start {
                    let o_start = f.block_start - emit_base;
                    let o_end = f_end - emit_base;
                    apply_rar5_filter(&mut out[o_start..o_end], &f, f.block_start);
                }
            } else {
                idx += 1;
            }
        }
        if safe_limit > self.emitted_in_file {
            self.emitted_in_file = safe_limit;
        }

        // Bound peak memory for large streaming RAR5 files (including solid entries) by trimming
        // already-emitted bytes older than the declared dictionary (at least 4 MiB) when no filters
        // are pending. LZ matches may reach back a full dictionary, so nothing newer than that may
        // go. Trimming only after `slack` extra bytes keeps the memmove cost amortised.
        if self.filters.is_empty() {
            let retain = self.dict_retain;
            let slack = (retain / 2).max(RAR4_DICT_SIZE as usize);
            let abs_emitted =
                self.file_start + self.emitted_in_file.saturating_sub(self.window_discarded);
            if abs_emitted > retain.saturating_add(slack) {
                let drop_bytes = abs_emitted - retain;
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
        self.finish_cancellable(None)
    }

    /// Finalize stream with cooperative cancellation.
    pub fn finish_cancellable(&mut self, cancel: Option<&AtomicBool>) -> Result<Vec<u8>> {
        let mut tail = self.decode_available_cancellable(cancel)?;
        if is_cancelled(cancel) {
            return Err(NzbError::Cancelled);
        }
        let produced_in_file =
            self.window_discarded + self.window.len().saturating_sub(self.file_start);
        if produced_in_file > self.emitted_in_file {
            let emit_base = self.emitted_in_file;
            let rel_start = self.file_start + emit_base.saturating_sub(self.window_discarded);
            let rel_end = self.file_start + produced_in_file.saturating_sub(self.window_discarded);
            let mut rem = self.window[rel_start..rel_end].to_vec();
            // Apply any remaining filters clipped to EOF onto the emitted copy (never `self.window`)
            for f in self.filters.drain(..) {
                if f.block_start >= emit_base && f.block_start < produced_in_file {
                    let o_start = f.block_start - emit_base;
                    let o_end = f
                        .block_start
                        .saturating_add(f.block_length)
                        .min(produced_in_file)
                        - emit_base;
                    apply_rar5_filter(&mut rem[o_start..o_end], &f, f.block_start);
                }
            }
            tail.extend_from_slice(&rem);
            self.emitted_in_file = produced_in_file;
        } else {
            self.filters.clear();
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
    let mut dec = Rar5StreamDecoder::new(Some(unpacked_size), false, RAR5_DICT_UNKNOWN);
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
    let count = length.min(limit.saturating_sub(out.len()));
    let start = out.len();
    let src = start - dist;
    if dist == 1 {
        out.resize(start + count, out[src]);
    } else {
        // Seed one period; double the initialized run using the platform bulk copy.
        // This preserves byte-at-a-time LZ overlap even when distance < vector width.
        out.reserve(count);
        let mut written = count.min(dist);
        out.extend_from_within(src..src + written);
        while written < count {
            let n = written.min(count - written);
            out.extend_from_within(start..start + n);
            written += n;
        }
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
                let filename = String::from_utf8_lossy(&hdr_slice[cur..cur + name_len])
                    .replace('\\', "/");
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
                                let digest: [u8; 32] =
                                    hdr_slice[ex..ex + 32].try_into().unwrap();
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
        let mut eflags: u16 = RAR4_EARC_DATACRC | RAR4_EARC_REVSPACE;
        if vidx + 1 < num_vols {
            eflags |= RAR4_EARC_NEXT_VOLUME;
        }
        let mut ehdr = Vec::with_capacity(18);
        ehdr.extend_from_slice(&[0u8, 0u8]);
        ehdr.push(RAR4_HEAD_ENDARC);
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&18u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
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
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut sig = [0u8; 8];
    let n = f.read(&mut sig)?;
    if n >= 8 && &sig[..8] == RAR5_SIGNATURE {
        return parse_rar5_headers_from_file(&mut f, file_len, path, password, cancel);
    }
    if n >= 7 && &sig[..7] == RAR4_SIGNATURE {
        return parse_rar4_headers_from_file(&mut f, file_len, path, password, cancel);
    }
    Err(NzbError::Archive("Unrecognized RAR signature".into()))
}

fn parse_rar5_headers_from_file(
    f: &mut File,
    file_len: u64,
    path: &Path,
    password: Option<&str>,
    cancel: Option<&AtomicBool>,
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
                    let (aes_key, _, derived_chk, derived_csum) =
                        rar5_derive_keys_cancellable(pw, &salt, lg2_count, cancel)?;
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
                let filename = String::from_utf8_lossy(&hdr_slice[cur..cur + name_len])
                    .replace('\\', "/");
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
                                let digest: [u8; 32] =
                                    hdr_slice[ex..ex + 32].try_into().unwrap();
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
                let (aes_key, iv) =
                    rar4_derive_aes128_key_iv_cancellable(pw, Some(&salt), mode, cancel)?;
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
            rar5: Rar5StreamDecoder::new(None, false, RAR5_DICT_UNKNOWN),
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
    pub expected_blake2sp: Option<[u8; 32]>,
    pub method: u8,
    pub unp_ver: u8,
    pub is_solid: bool,
    pub use_large_dc: bool,
    /// Dictionary size in bytes the archiver declared for this file (RAR4: 4 MiB format maximum).
    pub dict_size: u64,
    pub encrypted: bool,
    pub rar4_salt: Option<[u8; 8]>,
    pub rar5_crypt: Option<&'a Rar5EncryptionInfo>,
    pub confirmed_rar350_mode: Option<bool>,
}

struct CrcCountingWriter<'a, W: Write> {
    inner: W,
    hasher: crc32fast::Hasher,
    blake2sp: Option<Blake2spHasher>,
    written: u64,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, W: Write> CrcCountingWriter<'a, W> {
    fn new(inner: W, enable_blake2sp: bool, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
            blake2sp: if enable_blake2sp {
                Some(Blake2spHasher::new())
            } else {
                None
            },
            written: 0,
            cancel,
        }
    }

    fn finish(mut self) -> io::Result<(u64, u32, Option<[u8; 32]>)> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.flush()?;
        Ok((
            self.written,
            self.hasher.finalize(),
            self.blake2sp.map(|b| b.finalize()),
        ))
    }
}

impl<W: Write> Write for CrcCountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        if let Some(ref mut b2) = self.blake2sp {
            b2.update(&buf[..n]);
        }
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if is_cancelled(self.cancel) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.flush()
    }
}

fn stream_copy_stored<R: Read, W: Write>(
    reader: &mut R,
    unpacked_size: u64,
    unp_unknown: bool,
    encrypted: bool,
    out: &mut W,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = unpacked_size;
    loop {
        if is_cancelled(cancel) {
            return Err(RarDecodeFailure::Cancelled);
        }
        if !unp_unknown && remaining == 0 {
            break;
        }
        let max_read = if unp_unknown {
            buf.len()
        } else {
            (buf.len() as u64).min(remaining) as usize
        };
        let n = reader.read(&mut buf[..max_read]).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if encrypted {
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
        if is_cancelled(cancel) {
            return Err(RarDecodeFailure::Cancelled);
        }
        out.write_all(&buf[..n]).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else {
                RarDecodeFailure::Corrupt(format!("Output write error: {e}"))
            }
        })?;
        if !unp_unknown {
            remaining -= n as u64;
        }
    }
    Ok(())
}

fn stream_decode_rar5<R: Read, W: Write>(
    reader: &mut R,
    spec: &RarFileStreamSpec<'_>,
    treat_err_as_wrong_pw: bool,
    state: &mut RarArchiveDecoderState,
    out: &mut W,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    let expected_opt = if spec.unp_unknown {
        None
    } else {
        Some(spec.unpacked_size as usize)
    };
    state
        .rar5
        .start_next_file(
            expected_opt,
            spec.is_solid,
            spec.use_large_dc,
            spec.dict_size,
        );
    let mut buf = [0u8; 64 * 1024];
    loop {
        if is_cancelled(cancel) {
            return Err(RarDecodeFailure::Cancelled);
        }
        let n = reader.read(&mut buf).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if treat_err_as_wrong_pw {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(format!("RAR5 read error: {e}"))
            }
        })?;
        if n == 0 {
            break;
        }
        state.rar5.feed(&buf[..n]);
        let chunk = state.rar5.decode_available_cancellable(cancel).map_err(|e| {
            if matches!(e, NzbError::Cancelled) || is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else if treat_err_as_wrong_pw {
                RarDecodeFailure::WrongPassword
            } else {
                RarDecodeFailure::Corrupt(e.to_string())
            }
        })?;
        if !chunk.is_empty() {
            out.write_all(&chunk).map_err(|e| {
                if is_cancelled(cancel) {
                    RarDecodeFailure::Cancelled
                } else {
                    RarDecodeFailure::Corrupt(format!("Output write error: {e}"))
                }
            })?;
        }
    }
    let tail = state.rar5.finish_cancellable(cancel).map_err(|e| {
        if matches!(e, NzbError::Cancelled) || is_cancelled(cancel) {
            RarDecodeFailure::Cancelled
        } else if treat_err_as_wrong_pw {
            RarDecodeFailure::WrongPassword
        } else {
            RarDecodeFailure::Corrupt(e.to_string())
        }
    })?;
    if !tail.is_empty() {
        out.write_all(&tail).map_err(|e| {
            if is_cancelled(cancel) {
                RarDecodeFailure::Cancelled
            } else {
                RarDecodeFailure::Corrupt(format!("Output write error: {e}"))
            }
        })?;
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
    decode_rar_file_to_file_with_options(slices, spec, password, target, state, None, false)
}

/// Stream-decrypt and stream-decompress a RAR4 or RAR5 entry directly to disk with cooperative cancellation.
pub fn decode_rar_file_to_file_cancellable(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), RarDecodeFailure> {
    decode_rar_file_to_file_with_options(slices, spec, password, target, state, cancel, false)
}

/// Stream-decrypt and stream-decompress a RAR4 or RAR5 entry directly to disk with cooperative
/// cancellation and optional retention of partial/corrupt output (`keep_broken`).
///
/// When `keep_broken` is `true` and decoding encounters truncation, decompression failure, or a
/// CRC/size mismatch after writing `> 0` bytes, `target` is flushed and retained on disk and
/// `Err(RarDecodeFailure::PartialCorrupt(reason))` is returned. Cancellation and wrong-password
/// failures always remove partial output and return `Cancelled` / `WrongPassword`.
pub fn decode_rar_file_to_file_with_options(
    slices: &[RarChunkDiskSlice],
    spec: &RarFileStreamSpec<'_>,
    password: Option<&str>,
    target: &Path,
    state: &mut RarArchiveDecoderState,
    cancel: Option<&AtomicBool>,
    keep_broken: bool,
) -> std::result::Result<(), RarDecodeFailure> {
    if is_cancelled(cancel) {
        return Err(RarDecodeFailure::Cancelled);
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Create parent dir error: {e}")))?;
    }

    let enable_blake2sp = spec.expected_blake2sp.is_some();
    let make_writer = || -> std::result::Result<CrcCountingWriter<'_, BufWriter<File>>, RarDecodeFailure> {
        let f = File::create(target)
            .map_err(|e| RarDecodeFailure::Corrupt(format!("Create output file error: {e}")))?;
        Ok(CrcCountingWriter::new(
            BufWriter::with_capacity(64 * 1024, f),
            enable_blake2sp,
            cancel,
        ))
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
            if is_cancelled(cancel) {
                return Err(RarDecodeFailure::Cancelled);
            }
            let (aes_key, iv) =
                rar4_derive_aes128_key_iv_cancellable(pw, spec.rar4_salt.as_ref(), mode, cancel)
                    .map_err(|_| RarDecodeFailure::Cancelled)?;
            let mut reader = AesCbcStreamReader::new(
                CancellableReader::new(MultiVolumeChunkReader::new(slices.to_vec()), cancel),
                &aes_key,
                &iv,
            );
            let mut writer = make_writer()?;
            let decode_res = if spec.method == 0x30 {
                stream_copy_stored(
                    &mut reader,
                    spec.unpacked_size,
                    spec.unp_unknown,
                    true,
                    &mut writer,
                    cancel,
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
                .map_err(|_| {
                    if is_cancelled(cancel) {
                        RarDecodeFailure::Cancelled
                    } else {
                        RarDecodeFailure::WrongPassword
                    }
                })
            };

            match decode_res {
                Ok(()) => {
                    let (written, raw_crc, _) = match writer.finish() {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = std::fs::remove_file(target);
                            if is_cancelled(cancel) {
                                return Err(RarDecodeFailure::Cancelled);
                            }
                            return Err(RarDecodeFailure::Corrupt(format!("Flush error: {e}")));
                        }
                    };
                    if !spec.unp_unknown && written != spec.unpacked_size {
                        if keep_broken && spec.confirmed_rar350_mode.is_some() && written > 0 {
                            return Err(RarDecodeFailure::PartialCorrupt(format!(
                                "RAR unpacked length mismatch: expected {}, got {written}",
                                spec.unpacked_size
                            )));
                        }
                        let _ = std::fs::remove_file(target);
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    if spec.has_crc32 && raw_crc != spec.expected_crc32 {
                        if keep_broken && spec.confirmed_rar350_mode.is_some() && written > 0 {
                            return Err(RarDecodeFailure::PartialCorrupt(format!(
                                "RAR CRC32 mismatch: expected {:08x}, got {raw_crc:08x}",
                                spec.expected_crc32
                            )));
                        }
                        let _ = std::fs::remove_file(target);
                        last_err = RarDecodeFailure::WrongPassword;
                        continue;
                    }
                    return Ok(());
                }
                Err(RarDecodeFailure::Cancelled) => {
                    drop(writer);
                    let _ = std::fs::remove_file(target);
                    return Err(RarDecodeFailure::Cancelled);
                }
                Err(e) => {
                    if is_cancelled(cancel) {
                        drop(writer);
                        let _ = std::fs::remove_file(target);
                        return Err(RarDecodeFailure::Cancelled);
                    }
                    if keep_broken && spec.confirmed_rar350_mode.is_some() && writer.written > 0 {
                        let _ = writer.inner.flush();
                        drop(writer);
                        let msg = match e {
                            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => m,
                            _ => "RAR4 encrypted decode error".into(),
                        };
                        return Err(RarDecodeFailure::PartialCorrupt(msg));
                    }
                    drop(writer);
                    let _ = std::fs::remove_file(target);
                    last_err = e;
                }
            }
        }
        return Err(last_err);
    }

    let mut rar5_hash_key: Option<[u8; 32]> = None;
    let mut rar5_pw_verified = false;
    let rar5_aes_key_iv: Option<([u8; 32], [u8; 16])> = if spec.encrypted {
        let pw = password.ok_or(RarDecodeFailure::WrongPassword)?;
        let ci = spec.rar5_crypt.ok_or_else(|| {
            RarDecodeFailure::Corrupt("Encrypted RAR5 entry missing crypto extra record".into())
        })?;
        let (aes_key, hash_key, pw_check, pw_check_csum) =
            rar5_derive_keys_cancellable(pw, &ci.salt, ci.lg2_count, cancel)
                .map_err(|_| RarDecodeFailure::Cancelled)?;
        if let Some((exp_chk, exp_csum)) = ci.pw_check {
            if pw_check != exp_chk || pw_check_csum != exp_csum {
                return Err(RarDecodeFailure::WrongPassword);
            }
            rar5_pw_verified = true;
        }
        if ci.use_hash_key {
            rar5_hash_key = Some(hash_key);
        }
        Some((aes_key, ci.iv))
    } else {
        None
    };

    let mut writer = make_writer()?;
    let treat_rar5_err_as_wrong_pw = spec.encrypted && !rar5_pw_verified;
    let decode_res = if let Some((ref key, ref iv)) = rar5_aes_key_iv {
        let mut reader = AesCbcStreamReader::new(
            CancellableReader::new(MultiVolumeChunkReader::new(slices.to_vec()), cancel),
            key,
            iv,
        );
        if spec.method == 0 {
            stream_copy_stored(
                &mut reader,
                spec.unpacked_size,
                spec.unp_unknown,
                treat_rar5_err_as_wrong_pw,
                &mut writer,
                cancel,
            )
        } else {
            stream_decode_rar5(
                &mut reader,
                spec,
                treat_rar5_err_as_wrong_pw,
                state,
                &mut writer,
                cancel,
            )
        }
    } else {
        let mut reader = CancellableReader::new(MultiVolumeChunkReader::new(slices.to_vec()), cancel);
        if spec.is_rar5 {
            if spec.method == 0 {
                stream_copy_stored(
                    &mut reader,
                    spec.unpacked_size,
                    spec.unp_unknown,
                    false,
                    &mut writer,
                    cancel,
                )
            } else {
                stream_decode_rar5(&mut reader, spec, false, state, &mut writer, cancel)
            }
        } else if spec.method == 0x30 {
            stream_copy_stored(
                &mut reader,
                spec.unpacked_size,
                spec.unp_unknown,
                false,
                &mut writer,
                cancel,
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
            .map_err(|e| {
                if is_cancelled(cancel) {
                    RarDecodeFailure::Cancelled
                } else {
                    RarDecodeFailure::Corrupt(e.to_string())
                }
            })
        }
    };

    if let Err(e) = decode_res {
        if matches!(e, RarDecodeFailure::Cancelled) || is_cancelled(cancel) {
            drop(writer);
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Cancelled);
        }
        if matches!(e, RarDecodeFailure::WrongPassword) && !rar5_pw_verified {
            drop(writer);
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::WrongPassword);
        }
        let reason = match e {
            RarDecodeFailure::Corrupt(m) | RarDecodeFailure::PartialCorrupt(m) => m,
            RarDecodeFailure::WrongPassword => "RAR5 decode error on encrypted stream".into(),
            RarDecodeFailure::Cancelled => unreachable!(),
        };
        if keep_broken && writer.written > 0 {
            let _ = writer.inner.flush();
            drop(writer);
            return Err(RarDecodeFailure::PartialCorrupt(reason));
        }
        drop(writer);
        let _ = std::fs::remove_file(target);
        return Err(RarDecodeFailure::Corrupt(reason));
    }

    let (written, raw_crc, raw_blake2sp) = match writer.finish() {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(target);
            if is_cancelled(cancel) {
                return Err(RarDecodeFailure::Cancelled);
            }
            return Err(RarDecodeFailure::Corrupt(format!("Output flush error: {e}")));
        }
    };

    if !spec.unp_unknown && written != spec.unpacked_size {
        if spec.encrypted && !rar5_pw_verified {
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::WrongPassword);
        }
        let msg = format!(
            "RAR unpacked length mismatch: expected {}, got {written}",
            spec.unpacked_size
        );
        if keep_broken && written > 0 {
            return Err(RarDecodeFailure::PartialCorrupt(msg));
        }
        let _ = std::fs::remove_file(target);
        return Err(RarDecodeFailure::Corrupt(msg));
    }

    if spec.has_crc32 {
        let check_crc = match rar5_hash_key {
            Some(ref hk) => rar5_mac_crc32(hk, raw_crc),
            None => raw_crc,
        };
        if check_crc != spec.expected_crc32 {
            if spec.encrypted && !rar5_pw_verified {
                let _ = std::fs::remove_file(target);
                return Err(RarDecodeFailure::WrongPassword);
            }
            let msg = format!(
                "RAR CRC32 mismatch: expected {:08x}, got {check_crc:08x}",
                spec.expected_crc32
            );
            if keep_broken && written > 0 {
                return Err(RarDecodeFailure::PartialCorrupt(msg));
            }
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Corrupt(msg));
        }
    }

    if let Some(expected_b2) = spec.expected_blake2sp {
        let computed = raw_blake2sp.unwrap_or_else(|| Blake2spHasher::new().finalize());
        let check_b2 = match rar5_hash_key {
            Some(ref hk) => rar5_mac_blake2(hk, &computed),
            None => computed,
        };
        if check_b2 != expected_b2 {
            if spec.encrypted && !rar5_pw_verified {
                let _ = std::fs::remove_file(target);
                return Err(RarDecodeFailure::WrongPassword);
            }
            let msg = "RAR5 BLAKE2sp file hash mismatch".to_string();
            if keep_broken && written > 0 {
                return Err(RarDecodeFailure::PartialCorrupt(msg));
            }
            let _ = std::fs::remove_file(target);
            return Err(RarDecodeFailure::Corrupt(msg));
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
    dict_size: u64,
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
                .start_next_file(expected_opt, is_solid, use_large_dc, dict_size);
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
        RAR5_DICT_UNKNOWN,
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
    /// Decoding failed (CRC/size mismatch, truncation, or decompression error) after writing
    /// partial output to disk that was flushed and retained because `keep_broken` is enabled.
    PartialCorrupt(String),
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rar5_dict_size_decodes_exponent_and_rar7_fraction() {
        // RAR 5.0: 128 KiB << N, N in bits 10..=14 (bit 14 must not be masked off).
        assert_eq!(rar5_dict_size(0), 128 * 1024);
        assert_eq!(rar5_dict_size(5 << 10), 4 << 20);
        assert_eq!(rar5_dict_size(7 << 10), 16 << 20);
        assert_eq!(rar5_dict_size(15 << 10), 4u64 << 30);
        assert_eq!(rar5_dict_size(16 << 10), 8u64 << 30);
        // Method / solid bits do not leak into the size.
        assert_eq!(rar5_dict_size((7 << 10) | (3 << 7) | 0x40), 16 << 20);
        // RAR 7.0 (version 1): base + base/32 * F, F in bits 15..=19.
        assert_eq!(rar5_dict_size(1 | (15 << 10) | (16 << 15)), (4u64 << 30) * 3 / 2);
        // Version 0 ignores the fraction field.
        assert_eq!(rar5_dict_size((15 << 10) | (16 << 15)), 4u64 << 30);
    }

    #[test]
    fn rar4_key_schedule_matches_legacy_at_block_boundaries() {
        // Reference values from the original scalar implementation using UTF-16 "x".
        for (length, legacy, key, iv) in [
            (
                28,
                true,
                "dee6499a5e3b8ce1fd3246c16db5454c",
                "3248062a51bdea9c8a84c2ef732017a2",
            ),
            (
                29,
                false,
                "dc9b9a47c95f1a9890bdecb7d89012ae",
                "d525e79256048e091842ee31a757d301",
            ),
            (
                29,
                true,
                "3e80eecb09dc24aeb595ae7cbec4288d",
                "d5ff386583ceed3904719dd2741ad947",
            ),
            (
                61,
                true,
                "7f30334b1a2a3d86207483208e4ae792",
                "5677e8a73ef312ab31306e5078515aa0",
            ),
        ] {
            let got = rar4_derive_aes128_key_iv_ex(&"x".repeat(length), Some(b"12345678"), legacy);
            assert_eq!(hex::encode(got.0), key);
            assert_eq!(hex::encode(got.1), iv);
        }
    }

    #[test]
    fn nist_cbc_decryption_with_split_ciphertext() {
        let iv = std::array::from_fn(|i| i as u8);
        let plain = hex::decode(concat!(
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51"
        ))
        .unwrap();
        // NIST SP 800-38A F.2, first two blocks for each key size used by RAR.
        let cases = [
            (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
            ),
        ];
        for (key, ciphertext) in cases {
            let key = hex::decode(key).unwrap();
            let ciphertext = hex::decode(ciphertext).unwrap();
            assert_eq!(aes_cbc_decrypt(&key, &iv, &ciphertext), plain);
            for n in 1..=32 {
                let mut decoder = AesCbcStreamDecryptor::new(&key, &iv);
                let mut result = Vec::new();
                for group in ciphertext.chunks(n) {
                    decoder.decrypt_into(group, &mut result);
                }
                assert_eq!(result, plain);
            }
        }
    }

    #[test]
    fn delta_and_arm_filters_match_scalar_across_boundaries() {
        for len in [0, 1, 3, 4, 15, 16, 17, 31, 32, 65, 257] {
            let input: Vec<u8> = (0..len)
                .map(|i| if i % 8 == 3 { 0xeb } else { (i * 19) as u8 })
                .collect();
            for channels in [1, 2, 3, 7, 32] {
                let mut want = vec![0; len];
                let mut iter = input.iter();
                for ch in 0..channels {
                    let mut prev = 0u8;
                    for i in (ch..len).step_by(channels) {
                        prev = prev.wrapping_sub(*iter.next().unwrap());
                        want[i] = prev;
                    }
                }
                let mut got = input.clone();
                let f = Rar5Filter {
                    block_start: 0,
                    block_length: len,
                    filter_type: 0,
                    channels,
                };
                apply_rar5_filter(&mut got, &f, 0);
                assert_eq!(got, want);
            }
            let mut want = input.clone();
            let start = (u32::MAX - 9) as usize;
            for (i, w) in want.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                if w[3] == 0xeb {
                    let addr = u32::from_le_bytes(*w);
                    let n = addr.wrapping_sub((start as u32).wrapping_add(i as u32 * 4) / 4);
                    w[..3].copy_from_slice(&n.to_le_bytes()[..3]);
                }
            }
            let mut got = input;
            let f = Rar5Filter {
                block_start: 0,
                block_length: len,
                filter_type: 3,
                channels: 1,
            };
            apply_rar5_filter(&mut got, &f, start);
            assert_eq!(got, want);
        }
    }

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
