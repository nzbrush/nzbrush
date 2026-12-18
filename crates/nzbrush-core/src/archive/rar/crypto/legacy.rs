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
    Old([u8; 3]),
    V15([u16; 4]),
}

impl Legacy {
    pub(crate) fn new(version: u8, pw: &str) -> Self {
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
        LegacyReader { keys: self, inner }
    }
}

struct LegacyReader<R> {
    keys: Legacy,
    inner: R,
}
impl<R: Read> Read for LegacyReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        let data = &mut out[..n];
        match &mut self.keys {
            Legacy::Old([a, b, c]) => {
                for byte in data {
                    *b = b.wrapping_add(*c);
                    *a = a.wrapping_add(*b);
                    *byte = byte.wrapping_sub(*a);
                }
            }
            Legacy::V15([a, b, c, d]) => {
                for byte in data {
                    *a = a.wrapping_add(0x1234);
                    let mix = CRC[usize::from((*a >> 1) & 255)];
                    *b ^= mix as u16;
                    *c = c.wrapping_sub((mix >> 16) as u16);
                    *d = (d.rotate_right(1) ^ *b).rotate_right(1);
                    *a ^= *c ^ *d;
                    *byte ^= (*a >> 8) as u8;
                }
            }
        }
        Ok(n)
    }
}
