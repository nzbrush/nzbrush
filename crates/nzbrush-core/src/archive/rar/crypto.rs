mod legacy;
use crate::error::{NzbError, Result};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
pub(super) use legacy::Legacy;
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
// On little-endian aarch64, we use a native ARMv8 AES backend backed by
// `std::arch::is_aarch64_feature_detected!("aes")` so Windows ARM64, BSD, macOS,
// and Linux all get hardware AES without requiring `--cfg aes_armv8`.
enum AesKeySchedule {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    Armv8(armv8_aes::Armv8Aes),
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl AesKeySchedule {
    pub(super) fn new(key: &[u8]) -> Self {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if crate::simd::aarch64_aes() {
            // SAFETY: ARMv8 AES feature verified at runtime by `crate::simd::aarch64_aes()`.
            return Self::Armv8(unsafe { armv8_aes::Armv8Aes::new(key) });
        }
        match key.len() {
            16 => Self::Aes128(aes::Aes128::new_from_slice(key).unwrap()),
            24 => Self::Aes192(aes::Aes192::new_from_slice(key).unwrap()),
            32 => Self::Aes256(aes::Aes256::new_from_slice(key).unwrap()),
            _ => panic!("invalid AES key length"),
        }
    }

    fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let Self::Armv8(hw) = self {
            // SAFETY: `Self::Armv8` is only constructed after `crate::simd::aarch64_aes()`.
            return unsafe { hw.encrypt_block(input) };
        }
        let mut b = aes::cipher::Block::<aes::Aes128>::from(*input);
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            Self::Armv8(_) => unreachable!(),
            Self::Aes128(c) => c.encrypt_block(&mut b),
            Self::Aes192(c) => c.encrypt_block(&mut b),
            Self::Aes256(c) => c.encrypt_block(&mut b),
        }
        b.into()
    }

    fn decrypt_cbc(&self, input: &[[u8; 16]], prev: &mut [u8; 16], out: &mut Vec<u8>) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let Self::Armv8(hw) = self {
            // SAFETY: `Self::Armv8` is only constructed after `crate::simd::aarch64_aes()`.
            unsafe { hw.decrypt_cbc(input, prev, out) };
            return;
        }
        out.reserve(input.len() * 16);
        for group in input.chunks(8) {
            let mut scratch = [aes::cipher::Block::<aes::Aes128>::default(); 8];
            let blocks = &mut scratch[..group.len()];
            for (dst, src) in blocks.iter_mut().zip(group) {
                *dst = (*src).into();
            }
            match self {
                #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                Self::Armv8(_) => unreachable!(),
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

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod armv8_aes {
    use super::zeroize_slice;
    use std::arch::aarch64::*;

    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];

    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

    #[inline]
    fn sub_word(w: [u8; 4]) -> [u8; 4] {
        [
            SBOX[w[0] as usize],
            SBOX[w[1] as usize],
            SBOX[w[2] as usize],
            SBOX[w[3] as usize],
        ]
    }

    #[inline]
    fn xor4(a: [u8; 4], b: [u8; 4]) -> [u8; 4] {
        [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
    }

    /// FIPS 197 key expansion for AES-128 (10 rounds), AES-192 (12), and AES-256 (14).
    fn expand_enc_keys(key: &[u8]) -> ([[u8; 16]; 15], usize) {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6, 12),
            32 => (8, 14),
            _ => panic!("invalid AES key length"),
        };
        let total_words = 4 * (nr + 1);
        let mut w = [[0u8; 4]; 60];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = sub_word([temp[1], temp[2], temp[3], temp[0]]);
                temp[0] ^= RCON[i / nk - 1];
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            w[i] = xor4(w[i - nk], temp);
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..=nr {
            for j in 0..4 {
                rk[r][4 * j..4 * j + 4].copy_from_slice(&w[4 * r + j]);
            }
        }
        for word in &mut w {
            zeroize_slice(word);
        }
        (rk, nr)
    }

    pub(super) struct Armv8Aes {
        enc_rk: [[u8; 16]; 15],
        dec_rk: [[u8; 16]; 15],
        rounds: usize,
    }

    impl Drop for Armv8Aes {
        fn drop(&mut self) {
            for rk in &mut self.enc_rk {
                zeroize_slice(rk);
            }
            for rk in &mut self.dec_rk {
                zeroize_slice(rk);
            }
        }
    }

    impl Armv8Aes {
        #[target_feature(enable = "aes")]
        pub(super) unsafe fn new(key: &[u8]) -> Self {
            let (enc_rk, rounds) = expand_enc_keys(key);
            let mut dec_rk = [[0u8; 16]; 15];
            dec_rk[0] = enc_rk[rounds];
            for r in 1..rounds {
                let k = vld1q_u8(enc_rk[rounds - r].as_ptr());
                vst1q_u8(dec_rk[r].as_mut_ptr(), vaesimcq_u8(k));
            }
            dec_rk[rounds] = enc_rk[0];
            Self {
                enc_rk,
                dec_rk,
                rounds,
            }
        }

        #[target_feature(enable = "aes")]
        pub(super) unsafe fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
            let mut s = vld1q_u8(input.as_ptr());
            let nr = self.rounds;
            for rk in &self.enc_rk[..nr - 1] {
                s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk.as_ptr())));
            }
            s = vaeseq_u8(s, vld1q_u8(self.enc_rk[nr - 1].as_ptr()));
            s = veorq_u8(s, vld1q_u8(self.enc_rk[nr].as_ptr()));
            let mut out = [0u8; 16];
            vst1q_u8(out.as_mut_ptr(), s);
            out
        }

        #[target_feature(enable = "aes")]
        pub(super) unsafe fn decrypt_cbc(
            &self,
            input: &[[u8; 16]],
            prev: &mut [u8; 16],
            out: &mut Vec<u8>,
        ) {
            if input.is_empty() {
                return;
            }
            let nr = self.rounds;
            let mut dk = [vdupq_n_u8(0); 15];
            for r in 0..=nr {
                dk[r] = vld1q_u8(self.dec_rk[r].as_ptr());
            }
            let start = out.len();
            let add_bytes = input.len() * 16;
            out.reserve(add_bytes);
            let mut dst = out.as_mut_ptr().add(start);
            let mut prev_v = vld1q_u8(prev.as_ptr());

            let (chunks8, rem) = input.as_chunks::<8>();
            for group in chunks8 {
                let orig: [uint8x16_t; 8] = std::array::from_fn(|j| vld1q_u8(group[j].as_ptr()));
                let mut b = orig;
                for &rk in &dk[..nr - 1] {
                    for s in &mut b {
                        *s = vaesimcq_u8(vaesdq_u8(*s, rk));
                    }
                }
                let rk_penult = dk[nr - 1];
                let rk_last = dk[nr];
                for s in &mut b {
                    *s = vaesdq_u8(*s, rk_penult);
                }
                let mut iv = prev_v;
                for j in 0..8 {
                    let plain = veorq_u8(b[j], veorq_u8(rk_last, iv));
                    vst1q_u8(dst.add(j * 16), plain);
                    iv = orig[j];
                }
                prev_v = orig[7];
                dst = dst.add(8 * 16);
            }

            for blk in rem {
                let ct = vld1q_u8(blk.as_ptr());
                let mut s = ct;
                for &rk in &dk[..nr - 1] {
                    s = vaesimcq_u8(vaesdq_u8(s, rk));
                }
                s = vaesdq_u8(s, dk[nr - 1]);
                let plain = veorq_u8(s, veorq_u8(dk[nr], prev_v));
                vst1q_u8(dst, plain);
                prev_v = ct;
                dst = dst.add(16);
            }

            vst1q_u8(prev.as_mut_ptr(), prev_v);
            out.set_len(start + add_bytes);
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

    #[test]
    fn test_aes_cbc_nist_kat_and_simd_differential() {
        // FIPS 197 Appendix C.1 / C.2 / C.3 single-block KAT vectors (IV = 0 => CBC == ECB).
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let zero_iv = [0u8; 16];
        let cases: &[(&[u8], [u8; 16])] = &[
            (
                &[
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
                    0x0d, 0x0e, 0x0f,
                ],
                [
                    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                    0xb4, 0xc5, 0x5a,
                ],
            ),
            (
                &[
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
                    0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                ],
                [
                    0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec,
                    0x0d, 0x71, 0x91,
                ],
            ),
            (
                &[
                    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
                    0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                    0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                ],
                [
                    0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b,
                    0x49, 0x60, 0x89,
                ],
            ),
        ];

        for caps in crate::simd::all_supported() {
            crate::simd::with_caps(caps, || {
                for &(key, expected_ct) in cases {
                    let ct = aes_cbc_encrypt(key, &zero_iv, &pt);
                    assert_eq!(
                        ct.as_slice(),
                        &expected_ct,
                        "key_len={} {}",
                        key.len(),
                        caps.describe()
                    );
                    let dec = aes_cbc_decrypt(key, &zero_iv, &ct);
                    assert_eq!(
                        dec.as_slice(),
                        &pt,
                        "key_len={} {}",
                        key.len(),
                        caps.describe()
                    );
                }
            });
        }

        // Differential multi-block + unaligned streaming CBC test across all supported caps.
        let iv = [0x37u8; 16];
        let payload: Vec<u8> = (0..16 * 37).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        for &(key, _) in cases {
            let ref_ct = crate::simd::with_caps(crate::simd::SimdCaps::SCALAR, || {
                aes_cbc_encrypt(key, &iv, &payload)
            });
            for caps in crate::simd::all_supported() {
                crate::simd::with_caps(caps, || {
                    let ct = aes_cbc_encrypt(key, &iv, &payload);
                    assert_eq!(
                        ct,
                        ref_ct,
                        "encrypt mismatch key_len={} {}",
                        key.len(),
                        caps.describe()
                    );

                    // Feed arbitrary non-16-aligned chunk sizes covering both 8-block and tail paths.
                    for chunk in [1usize, 7, 16, 127, 128, 129, 255] {
                        let mut dec = AesCbcStreamDecryptor::new(key, &iv);
                        let mut out = Vec::new();
                        for part in ct.chunks(chunk) {
                            dec.decrypt_into(part, &mut out);
                        }
                        assert_eq!(
                            out,
                            payload,
                            "stream decrypt mismatch key_len={} chunk={chunk} {}",
                            key.len(),
                            caps.describe()
                        );
                    }
                });
            }
        }
    }
}
