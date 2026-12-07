use crate::error::{NzbError, Result};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use ring::{digest, hmac};
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};

#[inline]
pub(super) fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

pub(super) struct CancellableReader<'a, R> {
    inner: R,
    cancel: Option<&'a AtomicBool>,
}

impl<'a, R> CancellableReader<'a, R> {
    pub(super) fn new(inner: R, cancel: Option<&'a AtomicBool>) -> Self {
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
    pub(super) fn new(key: &[u8]) -> Self {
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

const MAX_RAR_KEY_CACHE_SLOTS: usize = 8;

#[inline]
fn zeroize_slice(buf: &mut [u8]) {
    for b in buf {
        // SAFETY: `b` is a valid mutable `u8` reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[inline]
fn zeroize_string(s: &mut String) {
    // SAFETY: overwriting every byte with 0x00 preserves valid UTF-8 before clearing length.
    unsafe { zeroize_slice(s.as_bytes_mut()) };
    s.clear();
}

struct Rar5KeyCacheEntry {
    password: String,
    salt: [u8; 16],
    lg2_count: u8,
    derived: Rar5DerivedKeys,
}

impl Rar5KeyCacheEntry {
    fn zeroize(&mut self) {
        zeroize_string(&mut self.password);
        zeroize_slice(&mut self.salt);
        self.lg2_count = 0;
        zeroize_slice(&mut self.derived.0);
        zeroize_slice(&mut self.derived.1);
        zeroize_slice(&mut self.derived.2);
        zeroize_slice(&mut self.derived.3);
    }
}

impl Drop for Rar5KeyCacheEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct Rar4KeyCacheEntry {
    password: String,
    salt: Option<[u8; 8]>,
    rar350_mode: bool,
    key: [u8; 16],
    iv: [u8; 16],
}

impl Rar4KeyCacheEntry {
    fn zeroize(&mut self) {
        zeroize_string(&mut self.password);
        if let Some(ref mut s) = self.salt {
            zeroize_slice(s);
        }
        self.salt = None;
        self.rar350_mode = false;
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.iv);
    }
}

impl Drop for Rar4KeyCacheEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Session-scoped bounded KDF cache for RAR4 (262,144-round SHA-1) and RAR5 (PBKDF2-HMAC-SHA256).
/// Explicitly zeroizes all cached password and derived key material on eviction and `Drop`.
#[derive(Default)]
pub(crate) struct RarKeyCache {
    rar5: Vec<Rar5KeyCacheEntry>,
    rar5_next: usize,
    rar4: Vec<Rar4KeyCacheEntry>,
    rar4_next: usize,
}

impl RarKeyCache {
    fn get_rar5(&self, password: &str, salt: &[u8; 16], lg2_count: u8) -> Option<Rar5DerivedKeys> {
        self.rar5
            .iter()
            .find(|e| e.lg2_count == lg2_count && e.salt == *salt && e.password == password)
            .map(|e| e.derived)
    }

    fn insert_rar5(
        &mut self,
        password: &str,
        salt: &[u8; 16],
        lg2_count: u8,
        derived: Rar5DerivedKeys,
    ) {
        if self.get_rar5(password, salt, lg2_count).is_some() {
            return;
        }
        let entry = Rar5KeyCacheEntry {
            password: password.to_owned(),
            salt: *salt,
            lg2_count,
            derived,
        };
        if self.rar5.len() < MAX_RAR_KEY_CACHE_SLOTS {
            self.rar5.push(entry);
        } else {
            let idx = self.rar5_next % MAX_RAR_KEY_CACHE_SLOTS;
            self.rar5[idx].zeroize();
            self.rar5[idx] = entry;
            self.rar5_next = self.rar5_next.wrapping_add(1);
        }
    }

    fn get_rar4(
        &self,
        password: &str,
        salt: Option<&[u8; 8]>,
        rar350_mode: bool,
    ) -> Option<([u8; 16], [u8; 16])> {
        let salt_val = salt.copied();
        self.rar4
            .iter()
            .find(|e| e.rar350_mode == rar350_mode && e.salt == salt_val && e.password == password)
            .map(|e| (e.key, e.iv))
    }

    fn insert_rar4(
        &mut self,
        password: &str,
        salt: Option<&[u8; 8]>,
        rar350_mode: bool,
        key: [u8; 16],
        iv: [u8; 16],
    ) {
        if self.get_rar4(password, salt, rar350_mode).is_some() {
            return;
        }
        let entry = Rar4KeyCacheEntry {
            password: password.to_owned(),
            salt: salt.copied(),
            rar350_mode,
            key,
            iv,
        };
        if self.rar4.len() < MAX_RAR_KEY_CACHE_SLOTS {
            self.rar4.push(entry);
        } else {
            let idx = self.rar4_next % MAX_RAR_KEY_CACHE_SLOTS;
            self.rar4[idx].zeroize();
            self.rar4[idx] = entry;
            self.rar4_next = self.rar4_next.wrapping_add(1);
        }
    }
}

pub type Rar5DerivedKeys = ([u8; 32], [u8; 32], [u8; 8], [u8; 4]);

/// RAR5 key derivation using PBKDF2-HMAC-SHA256:
/// Returns `(aes256_key, hash_key, pw_check[8], pw_check_csum[4])`.
pub fn rar5_derive_keys(password: &str, salt: &[u8; 16], lg2_count: u8) -> Rar5DerivedKeys {
    rar5_derive_keys_cancellable(password, salt, lg2_count, None)
        .expect("uncancellable RAR5 key derivation cannot fail")
}

pub(crate) fn rar5_derive_keys_cached(
    password: &str,
    salt: &[u8; 16],
    lg2_count: u8,
    cancel: Option<&AtomicBool>,
    cache: Option<&mut RarKeyCache>,
) -> Result<Rar5DerivedKeys> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    if let Some(ref c) = cache {
        if let Some(hit) = c.get_rar5(password, salt, lg2_count) {
            return Ok(hit);
        }
    }
    let derived = rar5_derive_keys_cancellable(password, salt, lg2_count, cancel)?;
    if let Some(c) = cache {
        c.insert_rar5(password, salt, lg2_count, derived);
    }
    Ok(derived)
}

pub(super) fn rar5_derive_keys_cancellable(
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
    let mut msg = [0u8; 20];
    msg[..16].copy_from_slice(salt);
    msg[16..20].copy_from_slice(&1u32.to_be_bytes());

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

pub(crate) fn rar4_derive_aes128_key_iv_cached(
    password: &str,
    salt: Option<&[u8; 8]>,
    rar350_mode: bool,
    cancel: Option<&AtomicBool>,
    cache: Option<&mut RarKeyCache>,
) -> Result<([u8; 16], [u8; 16])> {
    if is_cancelled(cancel) {
        return Err(NzbError::Cancelled);
    }
    if let Some(ref c) = cache {
        if let Some(hit) = c.get_rar4(password, salt, rar350_mode) {
            return Ok(hit);
        }
    }
    let (key, iv) = rar4_derive_aes128_key_iv_cancellable(password, salt, rar350_mode, cancel)?;
    if let Some(c) = cache {
        c.insert_rar4(password, salt, rar350_mode, key, iv);
    }
    Ok((key, iv))
}

pub(super) fn rar4_derive_aes128_key_iv_cancellable(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rar_key_cache_hits_isolates_inputs_and_evicts_ring() {
        let mut cache = RarKeyCache::default();
        let salt_a = [0x11u8; 16];
        let salt_b = [0x22u8; 16];

        // Use low iteration count (lg2_count = 4 -> 16+32 rounds) for fast unit test
        let expected_a = rar5_derive_keys("pw-alpha", &salt_a, 4);
        let miss_a =
            rar5_derive_keys_cached("pw-alpha", &salt_a, 4, None, Some(&mut cache)).unwrap();
        let hit_a =
            rar5_derive_keys_cached("pw-alpha", &salt_a, 4, None, Some(&mut cache)).unwrap();
        assert_eq!(miss_a, expected_a);
        assert_eq!(hit_a, expected_a);

        // Wrong password and distinct salt must never collide with cached entry
        let wrong_pw =
            rar5_derive_keys_cached("pw-beta", &salt_a, 4, None, Some(&mut cache)).unwrap();
        assert_ne!(wrong_pw.0, expected_a.0);
        let other_salt =
            rar5_derive_keys_cached("pw-alpha", &salt_b, 4, None, Some(&mut cache)).unwrap();
        assert_ne!(other_salt.0, expected_a.0);

        // Overflow 8-slot ring buffer cleanly
        for i in 0..12u8 {
            let s = [i; 16];
            let k1 = rar5_derive_keys_cached("ring-pw", &s, 4, None, Some(&mut cache)).unwrap();
            let k2 = rar5_derive_keys("ring-pw", &s, 4);
            assert_eq!(k1, k2);
        }
        assert_eq!(cache.rar5.len(), MAX_RAR_KEY_CACHE_SLOTS);

        // RAR4 cache hit & mode isolation
        let s4 = [0x5Au8; 8];
        let long_pw = "abcdefghijklmnopqrstuvwxyz012345"; // >= 28 UTF-16 code units
        let exp_350 = rar4_derive_aes128_key_iv_ex(long_pw, Some(&s4), true);
        let exp_raw = rar4_derive_aes128_key_iv_ex(long_pw, Some(&s4), false);
        assert_ne!(exp_350, exp_raw);

        let c_350 =
            rar4_derive_aes128_key_iv_cached(long_pw, Some(&s4), true, None, Some(&mut cache))
                .unwrap();
        let c_350_hit =
            rar4_derive_aes128_key_iv_cached(long_pw, Some(&s4), true, None, Some(&mut cache))
                .unwrap();
        let c_raw =
            rar4_derive_aes128_key_iv_cached(long_pw, Some(&s4), false, None, Some(&mut cache))
                .unwrap();
        assert_eq!(c_350, exp_350);
        assert_eq!(c_350_hit, exp_350);
        assert_eq!(c_raw, exp_raw);
    }
}

