//! Four independent PAR2 MD5 streams in SSE2 or NEON lanes (RFC 1321).
use wide::u32x4;

type Lanes = u32x4;

#[inline]
fn compress(state: &mut [Lanes; 4], blocks: [&[u8]; 4]) {
    let x: [Lanes; 16] = std::array::from_fn(|i| {
        Lanes::new(blocks.map(|b| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap())))
    });
    let [mut a, mut b, mut c, mut d] = *state;
    macro_rules! step {
        ($a:ident, $b:ident, $f:expr, $word:literal, $shift:literal, $k:literal) => {{
            let t = $a + $f + x[$word] + Lanes::splat($k);
            $a = $b + ((t << $shift) | (t >> (32 - $shift)));
        }};
    }

    // Round 1
    step!(a, b, d ^ (b & (c ^ d)), 0, 7, 0xd76aa478);
    step!(d, a, c ^ (a & (b ^ c)), 1, 12, 0xe8c7b756);
    step!(c, d, b ^ (d & (a ^ b)), 2, 17, 0x242070db);
    step!(b, c, a ^ (c & (d ^ a)), 3, 22, 0xc1bdceee);
    step!(a, b, d ^ (b & (c ^ d)), 4, 7, 0xf57c0faf);
    step!(d, a, c ^ (a & (b ^ c)), 5, 12, 0x4787c62a);
    step!(c, d, b ^ (d & (a ^ b)), 6, 17, 0xa8304613);
    step!(b, c, a ^ (c & (d ^ a)), 7, 22, 0xfd469501);
    step!(a, b, d ^ (b & (c ^ d)), 8, 7, 0x698098d8);
    step!(d, a, c ^ (a & (b ^ c)), 9, 12, 0x8b44f7af);
    step!(c, d, b ^ (d & (a ^ b)), 10, 17, 0xffff5bb1);
    step!(b, c, a ^ (c & (d ^ a)), 11, 22, 0x895cd7be);
    step!(a, b, d ^ (b & (c ^ d)), 12, 7, 0x6b901122);
    step!(d, a, c ^ (a & (b ^ c)), 13, 12, 0xfd987193);
    step!(c, d, b ^ (d & (a ^ b)), 14, 17, 0xa679438e);
    step!(b, c, a ^ (c & (d ^ a)), 15, 22, 0x49b40821);

    // Round 2
    step!(a, b, c ^ (d & (b ^ c)), 1, 5, 0xf61e2562);
    step!(d, a, b ^ (c & (a ^ b)), 6, 9, 0xc040b340);
    step!(c, d, a ^ (b & (d ^ a)), 11, 14, 0x265e5a51);
    step!(b, c, d ^ (a & (c ^ d)), 0, 20, 0xe9b6c7aa);
    step!(a, b, c ^ (d & (b ^ c)), 5, 5, 0xd62f105d);
    step!(d, a, b ^ (c & (a ^ b)), 10, 9, 0x02441453);
    step!(c, d, a ^ (b & (d ^ a)), 15, 14, 0xd8a1e681);
    step!(b, c, d ^ (a & (c ^ d)), 4, 20, 0xe7d3fbc8);
    step!(a, b, c ^ (d & (b ^ c)), 9, 5, 0x21e1cde6);
    step!(d, a, b ^ (c & (a ^ b)), 14, 9, 0xc33707d6);
    step!(c, d, a ^ (b & (d ^ a)), 3, 14, 0xf4d50d87);
    step!(b, c, d ^ (a & (c ^ d)), 8, 20, 0x455a14ed);
    step!(a, b, c ^ (d & (b ^ c)), 13, 5, 0xa9e3e905);
    step!(d, a, b ^ (c & (a ^ b)), 2, 9, 0xfcefa3f8);
    step!(c, d, a ^ (b & (d ^ a)), 7, 14, 0x676f02d9);
    step!(b, c, d ^ (a & (c ^ d)), 12, 20, 0x8d2a4c8a);

    // Round 3
    step!(a, b, b ^ c ^ d, 5, 4, 0xfffa3942);
    step!(d, a, a ^ b ^ c, 8, 11, 0x8771f681);
    step!(c, d, d ^ a ^ b, 11, 16, 0x6d9d6122);
    step!(b, c, c ^ d ^ a, 14, 23, 0xfde5380c);
    step!(a, b, b ^ c ^ d, 1, 4, 0xa4beea44);
    step!(d, a, a ^ b ^ c, 4, 11, 0x4bdecfa9);
    step!(c, d, d ^ a ^ b, 7, 16, 0xf6bb4b60);
    step!(b, c, c ^ d ^ a, 10, 23, 0xbebfbc70);
    step!(a, b, b ^ c ^ d, 13, 4, 0x289b7ec6);
    step!(d, a, a ^ b ^ c, 0, 11, 0xeaa127fa);
    step!(c, d, d ^ a ^ b, 3, 16, 0xd4ef3085);
    step!(b, c, c ^ d ^ a, 6, 23, 0x04881d05);
    step!(a, b, b ^ c ^ d, 9, 4, 0xd9d4d039);
    step!(d, a, a ^ b ^ c, 12, 11, 0xe6db99e5);
    step!(c, d, d ^ a ^ b, 15, 16, 0x1fa27cf8);
    step!(b, c, c ^ d ^ a, 2, 23, 0xc4ac5665);

    // Round 4
    step!(a, b, c ^ (b | !d), 0, 6, 0xf4292244);
    step!(d, a, b ^ (a | !c), 7, 10, 0x432aff97);
    step!(c, d, a ^ (d | !b), 14, 15, 0xab9423a7);
    step!(b, c, d ^ (c | !a), 5, 21, 0xfc93a039);
    step!(a, b, c ^ (b | !d), 12, 6, 0x655b59c3);
    step!(d, a, b ^ (a | !c), 3, 10, 0x8f0ccc92);
    step!(c, d, a ^ (d | !b), 10, 15, 0xffeff47d);
    step!(b, c, d ^ (c | !a), 1, 21, 0x85845dd1);
    step!(a, b, c ^ (b | !d), 8, 6, 0x6fa87e4f);
    step!(d, a, b ^ (a | !c), 15, 10, 0xfe2ce6e0);
    step!(c, d, a ^ (d | !b), 6, 15, 0xa3014314);
    step!(b, c, d ^ (c | !a), 13, 21, 0x4e0811a1);
    step!(a, b, c ^ (b | !d), 4, 6, 0xf7537e82);
    step!(d, a, b ^ (a | !c), 11, 10, 0xbd3af235);
    step!(c, d, a ^ (d | !b), 2, 15, 0x2ad7d2bb);
    step!(b, c, d ^ (c | !a), 9, 21, 0xeb86d391);

    for (word, result) in state.iter_mut().zip([a, b, c, d]) {
        *word += result;
    }
}

pub(super) struct FourMd5 {
    state: [Lanes; 4],
    pending: [[u8; 64]; 4],
    len: u64,
}

impl FourMd5 {
    pub(super) fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476].map(Lanes::splat),
            pending: [[0; 64]; 4],
            len: 0,
        }
    }

    pub(super) fn update(&mut self, mut inputs: [&[u8]; 4]) {
        let len = inputs[0].len();
        assert!(inputs.iter().all(|v| v.len() == len));
        let used = self.len as usize % 64;
        self.len = self.len.wrapping_add(len as u64);
        if used != 0 {
            let take = (64 - used).min(len);
            for (dst, src) in self.pending.iter_mut().zip(inputs) {
                dst[used..used + take].copy_from_slice(&src[..take]);
            }
            if used + take != 64 {
                return;
            }
            compress(
                &mut self.state,
                self.pending.each_ref().map(|p| p.as_slice()),
            );
            inputs = inputs.map(|s| &s[take..]);
        }
        let full = inputs[0].len() / 64 * 64;
        for offset in (0..full).step_by(64) {
            compress(&mut self.state, inputs.map(|b| &b[offset..offset + 64]));
        }
        for (dst, src) in self.pending.iter_mut().zip(inputs) {
            dst[..src.len() - full].copy_from_slice(&src[full..]);
        }
    }

    pub(super) fn finish(mut self) -> [[u8; 16]; 4] {
        let rem = self.len as usize % 64;
        let final_len = if rem < 56 { 64 } else { 128 };
        let mut tails = [[0u8; 128]; 4];
        for (tail, input) in tails.iter_mut().zip(self.pending) {
            tail[..rem].copy_from_slice(&input[..rem]);
            tail[rem] = 0x80;
            tail[final_len - 8..final_len].copy_from_slice(&self.len.wrapping_mul(8).to_le_bytes());
        }
        for offset in (0..final_len).step_by(64) {
            compress(
                &mut self.state,
                tails.each_ref().map(|t| &t[offset..offset + 64]),
            );
        }
        let mut output = [[0; 16]; 4];
        for (index, word) in self.state.iter().enumerate() {
            for (hash, lane) in output.iter_mut().zip(word.to_array()) {
                hash[4 * index..4 * index + 4].copy_from_slice(&lane.to_le_bytes());
            }
        }
        output
    }
}

pub(super) fn digest4(inputs: [&[u8]; 4]) -> [[u8; 16]; 4] {
    let mut state = FourMd5::new();
    state.update(inputs);
    state.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::{Digest, Md5};

    #[test]
    fn lanes_match_reference_including_padding_boundaries() {
        for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 32777] {
            let data: [Vec<u8>; 4] =
                std::array::from_fn(|i| (0..len).map(|j| (i * 71 + j * 3) as u8).collect());
            let inputs = data.each_ref().map(Vec::as_slice);
            let expected = inputs.map(|s| <[u8; 16]>::from(Md5::digest(s)));
            assert_eq!(digest4(inputs), expected);
            for step in [1, 9, 32, 63, 64, 137] {
                let mut h = FourMd5::new();
                for pos in (0..len).step_by(step) {
                    h.update(inputs.map(|s| &s[pos..(pos + step).min(len)]));
                }
                assert_eq!(h.finish(), expected);
            }
        }
    }
}
