//! Pure-Rust RAR 2.9 / RAR 3.x / RAR 4.x (`UnpVer == 29`) and RAR 2.0 / RAR 2.6 (`UnpVer == 20/26`)
//! streaming LZ77 + Canonical Huffman decompressors, RAR4 `LHD_UNICODE` filename decoder, and RAR 2.9 encoder.

mod huffman;
mod rar15;
mod rar20;
mod rar29;
mod stream_rar4;
mod window;

#[cfg(test)]
use super::bitstream::StreamingBitReader;
pub(crate) use super::bitstream::{BitSource, MsbBitReader};
pub(crate) use huffman::CanonHuff;
pub use rar20::{decompress_rar20_stream, Rar20Decoder};
pub use rar29::{compress_rar29_stream, Rar29Decoder};
pub use stream_rar4::{Rar4StreamDecoder, Rar4StreamStatus};

#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use super::ppmd::{ModelPpm, PpmTestEncoder};
#[cfg(test)]
#[allow(unused_imports)]
use super::vm::{RarVmEngine, VM_MEMSIZE};
#[cfg(test)]
#[allow(unused_imports)]
use crate::error::{NzbError, Result};
#[cfg(test)]
#[allow(unused_imports)]
use huffman::{LBITS, LDECODE, SDBITS, SDDECODE};
#[cfg(test)]
#[allow(unused_imports)]
use rar29::RAR29_DIST_TABLES;
#[cfg(test)]
#[allow(unused_imports)]
use std::io::{Cursor, Read, Write};
#[cfg(test)]
#[allow(unused_imports)]
use window::{SlidingWindow, WINDOW_FLUSH_THRESHOLD};

/// Decode a legacy non-Unicode RAR4 filename: accept valid UTF-8 directly, otherwise decode
/// single-byte Windows-1252 / Latin-1 without U+FFFD replacement corruption.
fn decode_rar4_legacy_name(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.replace('\\', "/");
    }
    const CP1252_80_9F: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        let ch = match b {
            b'\\' => '/',
            0x80..=0x9F => CP1252_80_9F[(b - 0x80) as usize],
            _ => b as char,
        };
        out.push(ch);
    }
    out
}

/// Decode RAR4 `LHD_UNICODE` (flag `0x0200`) packed filename (`ascii\0encoded`).
pub fn decode_rar4_unicode_name(raw_name: &[u8], is_unicode_flag: bool) -> String {
    if !is_unicode_flag {
        return decode_rar4_legacy_name(raw_name);
    }
    let Some(nul_pos) = raw_name.iter().position(|&b| b == 0) else {
        return decode_rar4_legacy_name(raw_name);
    };
    let ascii = &raw_name[..nul_pos];
    let enc = &raw_name[nul_pos + 1..];
    if enc.is_empty() {
        return decode_rar4_legacy_name(ascii);
    }

    let high_byte = (enc[0] as u16) << 8;
    let mut enc_pos = 1usize;
    let mut name_pos = 0usize;
    let mut flag_bits = 0u8;
    let mut flags = 0u8;
    let mut utf16: Vec<u16> = Vec::with_capacity(ascii.len() + 16);

    while enc_pos < enc.len() {
        if flag_bits == 0 {
            flags = enc[enc_pos];
            enc_pos += 1;
            flag_bits = 8;
        }
        match flags >> 6 {
            0 => {
                if enc_pos >= enc.len() {
                    break;
                }
                utf16.push(enc[enc_pos] as u16);
                enc_pos += 1;
            }
            1 => {
                if enc_pos >= enc.len() {
                    break;
                }
                utf16.push(high_byte | (enc[enc_pos] as u16));
                enc_pos += 1;
            }
            2 => {
                if enc_pos + 1 >= enc.len() {
                    break;
                }
                let lo = enc[enc_pos] as u16;
                let hi = enc[enc_pos + 1] as u16;
                utf16.push((hi << 8) | lo);
                enc_pos += 2;
            }
            _ => {
                if enc_pos >= enc.len() {
                    break;
                }
                let mut length = enc[enc_pos] as usize;
                enc_pos += 1;
                if (length & 0x80) != 0 {
                    if enc_pos >= enc.len() {
                        break;
                    }
                    let correction = enc[enc_pos];
                    enc_pos += 1;
                    let cnt = (length & 0x7F) + 2;
                    for _ in 0..cnt {
                        if name_pos >= ascii.len() {
                            break;
                        }
                        let lo = ascii[name_pos].wrapping_add(correction) as u16;
                        utf16.push(high_byte | lo);
                        name_pos += 1;
                    }
                } else {
                    length += 2;
                    for _ in 0..length {
                        if name_pos >= ascii.len() {
                            break;
                        }
                        utf16.push(ascii[name_pos] as u16);
                        name_pos += 1;
                    }
                }
            }
        }
        flags <<= 2;
        flag_bits -= 2;
    }

    if utf16.is_empty() {
        decode_rar4_legacy_name(ascii)
    } else {
        String::from_utf16_lossy(&utf16).replace('\\', "/")
    }
}

#[cfg(test)]
#[path = "../tests_lz.rs"]
pub(crate) mod tests;
