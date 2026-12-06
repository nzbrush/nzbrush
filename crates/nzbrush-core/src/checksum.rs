//! IEEE 802.3 CRC32 algebraic helpers (combine and zero-padding in GF(2)).

/// Mathematical GF(2) matrix-vector multiply (IEEE 802.3 polynomial 0xEDB88320).
const fn gf2_matrix_times_const(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

const fn gf2_matrix_square_const(mat: &[u32; 32]) -> [u32; 32] {
    let mut square = [0u32; 32];
    let mut n = 0usize;
    while n < 32 {
        square[n] = gf2_matrix_times_const(mat, mat[n]);
        n += 1;
    }
    square
}

/// Precomputed GF(2) CRC32 zero-extension operator matrices:
/// `CRC32_ZERO_MATS[k]` advances a CRC32 state by `2^k` zero bytes.
const CRC32_ZERO_MATS: [[u32; 32]; 64] = {
    let mut odd = [0u32; 32];
    odd[0] = 0xEDB8_8320;
    let mut row = 1u32;
    let mut i = 1usize;
    while i < 32 {
        odd[i] = row;
        row <<= 1;
        i += 1;
    }
    let m2 = gf2_matrix_square_const(&odd); // 2 bits
    let m4 = gf2_matrix_square_const(&m2); // 4 bits
    let mut mats = [[0u32; 32]; 64];
    mats[0] = gf2_matrix_square_const(&m4); // 8 bits = 1 byte
    let mut k = 1usize;
    while k < 64 {
        mats[k] = gf2_matrix_square_const(&mats[k - 1]);
        k += 1;
    }
    mats
};

/// Combine two IEEE 802.3 CRC32 values: given `crc1 = crc32(A)` and `crc2 = crc32(B)`
/// with `len2 = B.len()`, returns `crc32(A || B)` in O(log(len2)).
pub fn crc32_combine(mut crc1: u32, crc2: u32, mut len2: u64) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    let mut bit = 0usize;
    while len2 != 0 {
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(&CRC32_ZERO_MATS[bit], crc1);
        }
        len2 >>= 1;
        bit += 1;
    }
    crc1 ^ crc2
}

/// Extend an IEEE 802.3 CRC32 over `pad_len` trailing zero bytes in O(log(pad_len))
/// with zero heap allocation.
#[inline]
pub fn crc32_pad_zeros(crc: u32, pad_len: u64) -> u32 {
    if pad_len == 0 {
        return crc;
    }
    // IEEE 802.3 CRC32 uses init = !0 and xorout = !0, so appending `pad_len` zero bytes
    // advances the un-finalized state `!crc` by `pad_len` zero bytes and re-finalizes with `^ !0`.
    crc32_combine(!crc, !0u32, pad_len)
}

#[inline(always)]
fn gf2_matrix_times(mat: &[u32; 32], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}
