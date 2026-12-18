//! Known-password readers for pre-AES file data. Format references:
//! bitplane/rar-research RAR13 section 7 and RAR15_40 section 14.
use std::io::{self, Read};

const CRC: [u32; 256] = {
    let mut tab = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut x = i as u32;
        let mut bits = 8;
        while bits > 0 {
            x = (x >> 1) ^ if x & 1 != 0 { 0xedb88320 } else { 0 };
            bits -= 1;
        }
        tab[i] = x;
        i += 1;
    }
    tab
};

pub(crate) enum Legacy {
    V20(Box<Blocks>),
    Old([u8; 3]),
    V15([u16; 4]),
}

impl Legacy {
    pub(crate) fn new(version: u8, pw: &str) -> Self {
        if matches!(version, 20 | 26) {
            return Self::V20(Box::new(Blocks::new(pw.as_bytes())));
        }
        if version == 13 {
            let mut key = [0u8; 3];
            for b in pw.bytes() {
                key[0] = key[0].wrapping_add(b);
                key[1] ^= b;
                key[2] = key[2].wrapping_add(b).rotate_left(1);
            }
            return Self::Old(key);
        }
        let crc = !crc32fast::hash(pw.as_bytes());
        let mut key = [crc as u16, (crc >> 16) as u16, 0, 0];
        for b in pw.bytes() {
            let entry = CRC[b as usize];
            key[2] ^= u16::from(b) ^ entry as u16;
            key[3] = key[3]
                .wrapping_add(u16::from(b))
                .wrapping_add((entry >> 16) as u16);
        }
        Self::V15(key)
    }
    pub(crate) fn reader<R: Read>(self, inner: R) -> impl Read {
        LegacyReader {
            keys: self,
            inner: io::BufReader::with_capacity(64 * 1024, inner),
        }
    }
}

struct LegacyReader<R> {
    keys: Legacy,
    inner: R,
}
impl<R: Read> Read for LegacyReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match &mut self.keys {
            Legacy::V20(cipher) => cipher.read(&mut self.inner, out),
            Legacy::Old([a, b, c]) => {
                let n = self.inner.read(out)?;
                for byte in &mut out[..n] {
                    *b = b.wrapping_add(*c);
                    *a = a.wrapping_add(*b);
                    *byte = byte.wrapping_sub(*a);
                }
                Ok(n)
            }
            Legacy::V15([a, b, c, d]) => {
                let n = self.inner.read(out)?;
                for byte in &mut out[..n] {
                    *a = a.wrapping_add(0x1234);
                    let mix = CRC[usize::from((*a >> 1) & 255)];
                    *b ^= mix as u16;
                    *c = c.wrapping_sub((mix >> 16) as u16);
                    *d = (d.rotate_right(1) ^ *b).rotate_right(1);
                    *a ^= *c ^ *d;
                    *byte ^= (*a >> 8) as u8;
                }
                Ok(n)
            }
        }
    }
}

// Fixed RAR 2.0 wire-format permutation (section 14.4).
const INITIAL: [u8; 256] = [
    215, 19, 149, 35, 73, 197, 192, 205, 249, 28, 16, 119, 48, 221, 2, 42, 232, 1, 177, 233, 14,
    88, 219, 25, 223, 195, 244, 90, 87, 239, 153, 137, 255, 199, 147, 70, 92, 66, 246, 13, 216, 40,
    62, 29, 217, 230, 86, 6, 71, 24, 171, 196, 101, 113, 218, 123, 93, 91, 163, 178, 202, 67, 44,
    235, 107, 250, 75, 234, 49, 167, 125, 211, 83, 114, 157, 144, 32, 193, 143, 36, 158, 124, 247,
    187, 89, 214, 141, 47, 121, 228, 61, 130, 213, 194, 174, 251, 97, 110, 54, 229, 115, 57, 152,
    94, 105, 243, 212, 55, 209, 245, 63, 11, 164, 200, 31, 156, 81, 176, 227, 21, 76, 99, 139, 188,
    127, 17, 248, 51, 207, 120, 189, 210, 8, 226, 41, 72, 183, 203, 135, 165, 166, 60, 98, 7, 122,
    38, 155, 170, 69, 172, 252, 238, 39, 134, 59, 128, 236, 27, 240, 80, 131, 3, 85, 206, 145, 79,
    154, 142, 159, 220, 201, 133, 74, 64, 20, 129, 224, 185, 138, 103, 173, 182, 43, 34, 254, 82,
    198, 151, 231, 180, 58, 10, 118, 26, 102, 12, 50, 132, 22, 191, 136, 111, 162, 179, 45, 4, 148,
    108, 161, 56, 78, 126, 242, 222, 15, 175, 146, 23, 33, 241, 181, 190, 77, 225, 0, 46, 169, 186,
    68, 95, 237, 65, 53, 208, 253, 168, 9, 18, 100, 52, 116, 184, 160, 96, 109, 37, 30, 106, 140,
    104, 150, 5, 204, 117, 112, 84,
];

pub(crate) struct Blocks {
    substitution: [u8; 256],
    keys: [u32; 4],
    pending: [u8; 16],
    index: usize,
}
impl Blocks {
    fn new(pw: &[u8]) -> Self {
        let mut table = INITIAL;
        for step in 0..=u8::MAX {
            for (pair, bytes) in pw.chunks(2).enumerate() {
                let left = bytes[0].wrapping_sub(step);
                let right = bytes.get(1).copied().unwrap_or_default().wrapping_add(step);
                let start = CRC[left as usize] as u8;
                let end = CRC[right as usize] as u8;
                for offset in 0..end.wrapping_sub(start) {
                    let index = usize::from(start.wrapping_add(offset));
                    table.swap(index, (index + pair * 2 + usize::from(offset) + 1) & 255);
                }
            }
        }
        let mut cipher = Self {
            substitution: table,
            keys: [0xd3a3b879, 0x3f6d12f7, 0x7515a235, 0xa4e7f123],
            pending: [0; 16],
            index: 16,
        };
        for bytes in pw.chunks(16) {
            let mut block = [0; 16];
            block[..bytes.len()].copy_from_slice(bytes);
            let encrypted = cipher.transform(block, false);
            cipher.feedback(encrypted);
        }
        cipher
    }

    fn transform(&self, block: [u8; 16], decrypt: bool) -> [u8; 16] {
        let sub =
            |v: u32| u32::from_le_bytes(v.to_le_bytes().map(|b| self.substitution[b as usize]));
        let mut words = [0u32; 4];
        for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
            words[i] = u32::from_le_bytes(*word) ^ self.keys[i];
        }
        for round in 0..32 {
            let k = self.keys[if decrypt { 3 - round % 4 } else { round % 4 }];
            let [a, b, c, d] = words;
            let x = sub(c.wrapping_add(d.rotate_left(11)) ^ k);
            let y = sub((d ^ c.rotate_left(17)).wrapping_add(k));
            words = [c, d, a ^ x, b ^ y];
        }
        let mut out = [0; 16];
        for (i, bytes) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *bytes = (words[i ^ 2] ^ self.keys[i]).to_le_bytes();
        }
        out
    }

    fn feedback(&mut self, ciphertext: [u8; 16]) {
        for (i, b) in ciphertext.into_iter().enumerate() {
            self.keys[i % 4] ^= CRC[b as usize];
        }
    }

    fn read(&mut self, reader: &mut impl Read, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.index == 16 {
            let mut block = [0; 16];
            let n = reader.read(&mut block)?;
            if n == 0 {
                return Ok(0);
            }
            reader.read_exact(&mut block[n..])?;
            self.pending = self.transform(block, true);
            self.feedback(block);
            self.index = 0;
        }
        let n = out.len().min(16 - self.index);
        out[..n].copy_from_slice(&self.pending[self.index..self.index + n]);
        self.index += n;
        Ok(n)
    }
}
