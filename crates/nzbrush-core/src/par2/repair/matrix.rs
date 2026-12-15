use super::xor_fast::xor_bytes_in_place;
use super::super::gf16::{
    build_nibble_table, deinterleave_slice, gf_div, gf_mul, gf_mul_add_bytes_1out,
    gf_mul_add_bytes_2out, gf_mul_add_bytes_4out, gf_mul_add_planar_1out, gf_mul_add_planar_2out,
    gf_pow, interleave_slice, split_interleaved_to_nibbles, split_planar_to_nibbles,
    Gf16NibbleTable,
};
use super::super::md5_lanes;
use super::super::streaming::RepairMd5;
use crate::error::{NzbError, Result};
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) struct InverseMatrix {
    tables: Vec<Vec<Gf16NibbleTable>>,
    coeffs: Vec<Vec<u16>>,
}

pub(super) struct BatchScratch {
    nib_n0: Vec<Vec<u8>>,
    nib_n1: Vec<Vec<u8>>,
    nib_n2: Vec<Vec<u8>>,
    nib_n3: Vec<Vec<u8>>,
}

pub(super) struct InverseScratch {
    rec_lo: Vec<Vec<u8>>,
    rec_hi: Vec<Vec<u8>>,
    r_n0: Vec<u8>,
    r_n1: Vec<u8>,
    r_n2: Vec<u8>,
    r_n3: Vec<u8>,
}

impl BatchScratch {
    pub(super) fn new(batch_cap: usize, tile_words: usize, use_gfni_bytes: bool) -> Self {
        Self {
            nib_n0: (0..batch_cap).map(|_| vec![0u8; tile_words]).collect(),
            nib_n1: (0..batch_cap).map(|_| vec![0u8; tile_words]).collect(),
            nib_n2: if use_gfni_bytes {
                Vec::new()
            } else {
                (0..batch_cap).map(|_| vec![0u8; tile_words]).collect()
            },
            nib_n3: if use_gfni_bytes {
                Vec::new()
            } else {
                (0..batch_cap).map(|_| vec![0u8; tile_words]).collect()
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn accumulate_chunk(
        &mut self,
        rhs_lo: &mut [Vec<u8>],
        rhs_hi: &mut [Vec<u8>],
        w_start: usize,
        my_words: usize,
        tile_words: usize,
        bufs: &[Vec<u8>],
        n_in: usize,
        tables: &[Gf16NibbleTable],
        coeffs: &[u16],
        use_gfni_bytes: bool,
        use_4out: bool,
        cancel: Option<&AtomicBool>,
    ) -> bool {
        let m = rhs_lo.len();
        let mut aborted = false;
        let mut tw0 = 0usize;
        while tw0 < my_words {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                aborted = true;
                break;
            }
            let tw_len = (my_words - tw0).min(tile_words);
            let abs_b0 = (w_start + tw0) * 2;
            let abs_b1 = abs_b0 + tw_len * 2;

            if use_gfni_bytes {
                for sl in 0..n_in {
                    deinterleave_slice(
                        &bufs[sl][abs_b0..abs_b1],
                        &mut self.nib_n0[sl][..tw_len],
                        &mut self.nib_n1[sl][..tw_len],
                    );
                }
                let mut r = 0usize;
                if use_4out {
                    while r + 3 < m {
                        let (l0, l123) = rhs_lo.split_at_mut(r + 1);
                        let (l1, l23) = l123.split_at_mut(1);
                        let (l2, l3) = l23.split_at_mut(1);
                        let (h0, h123) = rhs_hi.split_at_mut(r + 1);
                        let (h1, h23) = h123.split_at_mut(1);
                        let (h2, h3) = h23.split_at_mut(1);
                        let d0_lo = &mut l0[r][tw0..tw0 + tw_len];
                        let d0_hi = &mut h0[r][tw0..tw0 + tw_len];
                        let d1_lo = &mut l1[0][tw0..tw0 + tw_len];
                        let d1_hi = &mut h1[0][tw0..tw0 + tw_len];
                        let d2_lo = &mut l2[0][tw0..tw0 + tw_len];
                        let d2_hi = &mut h2[0][tw0..tw0 + tw_len];
                        let d3_lo = &mut l3[0][tw0..tw0 + tw_len];
                        let d3_hi = &mut h3[0][tw0..tw0 + tw_len];
                        for sl in 0..n_in {
                            let b = sl * m + r;
                            let s_lo = &self.nib_n0[sl][..tw_len];
                            let s_hi = &self.nib_n1[sl][..tw_len];
                            if coeffs[b] != 0
                                && coeffs[b + 1] != 0
                                && coeffs[b + 2] != 0
                                && coeffs[b + 3] != 0
                            {
                                gf_mul_add_bytes_4out(
                                    [d0_lo, d0_hi, d1_lo, d1_hi, d2_lo, d2_hi, d3_lo, d3_hi],
                                    s_lo,
                                    s_hi,
                                    [&tables[b], &tables[b + 1], &tables[b + 2], &tables[b + 3]],
                                );
                            } else {
                                if coeffs[b] != 0 && coeffs[b + 1] != 0 {
                                    gf_mul_add_bytes_2out(
                                        [d0_lo, d0_hi, d1_lo, d1_hi],
                                        s_lo,
                                        s_hi,
                                        [&tables[b], &tables[b + 1]],
                                    );
                                } else if coeffs[b] != 0 {
                                    gf_mul_add_bytes_1out(d0_lo, d0_hi, s_lo, s_hi, &tables[b]);
                                } else if coeffs[b + 1] != 0 {
                                    gf_mul_add_bytes_1out(d1_lo, d1_hi, s_lo, s_hi, &tables[b + 1]);
                                }
                                if coeffs[b + 2] != 0 && coeffs[b + 3] != 0 {
                                    gf_mul_add_bytes_2out(
                                        [d2_lo, d2_hi, d3_lo, d3_hi],
                                        s_lo,
                                        s_hi,
                                        [&tables[b + 2], &tables[b + 3]],
                                    );
                                } else if coeffs[b + 2] != 0 {
                                    gf_mul_add_bytes_1out(d2_lo, d2_hi, s_lo, s_hi, &tables[b + 2]);
                                } else if coeffs[b + 3] != 0 {
                                    gf_mul_add_bytes_1out(d3_lo, d3_hi, s_lo, s_hi, &tables[b + 3]);
                                }
                            }
                        }
                        r += 4;
                    }
                }
                while r + 1 < m {
                    let (lo_left, lo_right) = rhs_lo.split_at_mut(r + 1);
                    let (hi_left, hi_right) = rhs_hi.split_at_mut(r + 1);
                    let d0_lo = &mut lo_left[r][tw0..tw0 + tw_len];
                    let d0_hi = &mut hi_left[r][tw0..tw0 + tw_len];
                    let d1_lo = &mut lo_right[0][tw0..tw0 + tw_len];
                    let d1_hi = &mut hi_right[0][tw0..tw0 + tw_len];
                    for sl in 0..n_in {
                        let base_idx = sl * m + r;
                        let c0 = coeffs[base_idx];
                        let c1 = coeffs[base_idx + 1];
                        let s_lo = &self.nib_n0[sl][..tw_len];
                        let s_hi = &self.nib_n1[sl][..tw_len];
                        if c0 != 0 && c1 != 0 {
                            gf_mul_add_bytes_2out(
                                [d0_lo, d0_hi, d1_lo, d1_hi],
                                s_lo,
                                s_hi,
                                [&tables[base_idx], &tables[base_idx + 1]],
                            );
                        } else if c0 != 0 {
                            gf_mul_add_bytes_1out(d0_lo, d0_hi, s_lo, s_hi, &tables[base_idx]);
                        } else if c1 != 0 {
                            gf_mul_add_bytes_1out(d1_lo, d1_hi, s_lo, s_hi, &tables[base_idx + 1]);
                        }
                    }
                    r += 2;
                }
                if r < m {
                    let d0_lo = &mut rhs_lo[r][tw0..tw0 + tw_len];
                    let d0_hi = &mut rhs_hi[r][tw0..tw0 + tw_len];
                    for sl in 0..n_in {
                        let base_idx = sl * m + r;
                        let coeff = coeffs[base_idx];
                        if coeff == 1 {
                            xor_bytes_in_place(d0_lo, &self.nib_n0[sl][..tw_len]);
                            xor_bytes_in_place(d0_hi, &self.nib_n1[sl][..tw_len]);
                        } else if coeff != 0 {
                            gf_mul_add_bytes_1out(
                                d0_lo,
                                d0_hi,
                                &self.nib_n0[sl][..tw_len],
                                &self.nib_n1[sl][..tw_len],
                                &tables[base_idx],
                            );
                        }
                    }
                }
            } else {
                for sl in 0..n_in {
                    split_interleaved_to_nibbles(
                        &bufs[sl][abs_b0..abs_b1],
                        &mut self.nib_n0[sl][..tw_len],
                        &mut self.nib_n1[sl][..tw_len],
                        &mut self.nib_n2[sl][..tw_len],
                        &mut self.nib_n3[sl][..tw_len],
                    );
                }

                let mut r = 0usize;
                while r + 1 < m {
                    let (lo_left, lo_right) = rhs_lo.split_at_mut(r + 1);
                    let (hi_left, hi_right) = rhs_hi.split_at_mut(r + 1);
                    let d0_lo = &mut lo_left[r][tw0..tw0 + tw_len];
                    let d0_hi = &mut hi_left[r][tw0..tw0 + tw_len];
                    let d1_lo = &mut lo_right[0][tw0..tw0 + tw_len];
                    let d1_hi = &mut hi_right[0][tw0..tw0 + tw_len];

                    for sl in 0..n_in {
                        let base_idx = sl * m + r;
                        let c0 = coeffs[base_idx];
                        let c1 = coeffs[base_idx + 1];
                        let n0 = &self.nib_n0[sl][..tw_len];
                        let n1 = &self.nib_n1[sl][..tw_len];
                        let n2 = &self.nib_n2[sl][..tw_len];
                        let n3 = &self.nib_n3[sl][..tw_len];
                        if c0 != 0 && c1 != 0 {
                            gf_mul_add_planar_2out(
                                d0_lo,
                                d0_hi,
                                d1_lo,
                                d1_hi,
                                n0,
                                n1,
                                n2,
                                n3,
                                &tables[base_idx],
                                &tables[base_idx + 1],
                            );
                        } else if c0 != 0 {
                            gf_mul_add_planar_1out(d0_lo, d0_hi, n0, n1, n2, n3, &tables[base_idx]);
                        } else if c1 != 0 {
                            gf_mul_add_planar_1out(
                                d1_lo,
                                d1_hi,
                                n0,
                                n1,
                                n2,
                                n3,
                                &tables[base_idx + 1],
                            );
                        }
                    }
                    r += 2;
                }
                if r < m {
                    let d0_lo = &mut rhs_lo[r][tw0..tw0 + tw_len];
                    let d0_hi = &mut rhs_hi[r][tw0..tw0 + tw_len];
                    for sl in 0..n_in {
                        let base_idx = sl * m + r;
                        if coeffs[base_idx] != 0 {
                            gf_mul_add_planar_1out(
                                d0_lo,
                                d0_hi,
                                &self.nib_n0[sl][..tw_len],
                                &self.nib_n1[sl][..tw_len],
                                &self.nib_n2[sl][..tw_len],
                                &self.nib_n3[sl][..tw_len],
                                &tables[base_idx],
                            );
                        }
                    }
                }
            }

            tw0 += tw_len;
        }
        aborted
    }
}

impl InverseScratch {
    pub(super) fn new(m: usize, tile_words: usize, use_gfni_bytes: bool) -> Self {
        Self {
            rec_lo: vec![vec![0u8; tile_words]; m],
            rec_hi: vec![vec![0u8; tile_words]; m],
            r_n0: if use_gfni_bytes {
                Vec::new()
            } else {
                vec![0u8; tile_words]
            },
            r_n1: if use_gfni_bytes {
                Vec::new()
            } else {
                vec![0u8; tile_words]
            },
            r_n2: if use_gfni_bytes {
                Vec::new()
            } else {
                vec![0u8; tile_words]
            },
            r_n3: if use_gfni_bytes {
                Vec::new()
            } else {
                vec![0u8; tile_words]
            },
        }
    }
}

impl InverseMatrix {
    /// Build and invert the `m x m` Vandermonde matrix over GF(2^16), precomputing nibble tables.
    pub(super) fn invert(
        constants: &[u16],
        missing_indices: &[usize],
        recovery_exponents: &[u32],
    ) -> Result<Self> {
        let m = missing_indices.len();
        let mut mat = vec![vec![0u16; 2 * m]; m];
        for r in 0..m {
            let exp = recovery_exponents[r];
            for c in 0..m {
                mat[r][c] = gf_pow(constants[missing_indices[c]], exp);
            }
            mat[r][m + r] = 1;
        }

        for col in 0..m {
            let pivot_row = (col..m)
                .find(|&r| mat[r][col] != 0)
                .ok_or_else(|| NzbError::Par2("Singular Reed-Solomon recovery matrix".into()))?;
            if pivot_row != col {
                mat.swap(col, pivot_row);
            }
            let inv_pivot = gf_div(1, mat[col][col]);
            for cell in mat[col].iter_mut().take(2 * m) {
                *cell = gf_mul(*cell, inv_pivot);
            }
            for r in 0..m {
                if r != col && mat[r][col] != 0 {
                    let factor = mat[r][col];
                    for j in 0..2 * m {
                        let sub = gf_mul(factor, mat[col][j]);
                        mat[r][j] ^= sub;
                    }
                }
            }
        }

        let tables: Vec<Vec<Gf16NibbleTable>> = (0..m)
            .map(|c| (0..m).map(|r| build_nibble_table(mat[c][m + r])).collect())
            .collect();
        let coeffs: Vec<Vec<u16>> = (0..m)
            .map(|c| (0..m).map(|r| mat[c][m + r]).collect())
            .collect();
        Ok(Self { tables, coeffs })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn multiply_chunk(
        &self,
        rhs_lo: &[Vec<u8>],
        rhs_hi: &[Vec<u8>],
        my_words: usize,
        tile_words: usize,
        scratch: &mut InverseScratch,
        use_gfni_bytes: bool,
        use_4out: bool,
        cancel: Option<&AtomicBool>,
    ) -> Option<Vec<Vec<u8>>> {
        let m = self.coeffs.len();
        let mut out_interleaved: Vec<Vec<u8>> = (0..m).map(|_| vec![0u8; my_words * 2]).collect();

        let mut tw0 = 0usize;
        while tw0 < my_words {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return None;
            }
            let tw_len = (my_words - tw0).min(tile_words);
            for c in 0..m {
                scratch.rec_lo[c][..tw_len].fill(0);
                scratch.rec_hi[c][..tw_len].fill(0);
            }
            if use_gfni_bytes {
                for r in 0..m {
                    let s_lo = &rhs_lo[r][tw0..tw0 + tw_len];
                    let s_hi = &rhs_hi[r][tw0..tw0 + tw_len];
                    let mut c = 0usize;
                    if use_4out {
                        while c + 3 < m {
                            let (l0, l123) = scratch.rec_lo.split_at_mut(c + 1);
                            let (l1, l23) = l123.split_at_mut(1);
                            let (l2, l3) = l23.split_at_mut(1);
                            let (h0, h123) = scratch.rec_hi.split_at_mut(c + 1);
                            let (h1, h23) = h123.split_at_mut(1);
                            let (h2, h3) = h23.split_at_mut(1);
                            let d0_lo = &mut l0[c][..tw_len];
                            let d0_hi = &mut h0[c][..tw_len];
                            let d1_lo = &mut l1[0][..tw_len];
                            let d1_hi = &mut h1[0][..tw_len];
                            let d2_lo = &mut l2[0][..tw_len];
                            let d2_hi = &mut h2[0][..tw_len];
                            let d3_lo = &mut l3[0][..tw_len];
                            let d3_hi = &mut h3[0][..tw_len];
                            if self.coeffs[c][r] != 0
                                && self.coeffs[c + 1][r] != 0
                                && self.coeffs[c + 2][r] != 0
                                && self.coeffs[c + 3][r] != 0
                            {
                                gf_mul_add_bytes_4out(
                                    [d0_lo, d0_hi, d1_lo, d1_hi, d2_lo, d2_hi, d3_lo, d3_hi],
                                    s_lo,
                                    s_hi,
                                    [
                                        &self.tables[c][r],
                                        &self.tables[c + 1][r],
                                        &self.tables[c + 2][r],
                                        &self.tables[c + 3][r],
                                    ],
                                );
                            } else {
                                if self.coeffs[c][r] != 0 && self.coeffs[c + 1][r] != 0 {
                                    gf_mul_add_bytes_2out(
                                        [d0_lo, d0_hi, d1_lo, d1_hi],
                                        s_lo,
                                        s_hi,
                                        [&self.tables[c][r], &self.tables[c + 1][r]],
                                    );
                                } else if self.coeffs[c][r] != 0 {
                                    gf_mul_add_bytes_1out(
                                        d0_lo,
                                        d0_hi,
                                        s_lo,
                                        s_hi,
                                        &self.tables[c][r],
                                    );
                                } else if self.coeffs[c + 1][r] != 0 {
                                    gf_mul_add_bytes_1out(
                                        d1_lo,
                                        d1_hi,
                                        s_lo,
                                        s_hi,
                                        &self.tables[c + 1][r],
                                    );
                                }
                                if self.coeffs[c + 2][r] != 0 && self.coeffs[c + 3][r] != 0 {
                                    gf_mul_add_bytes_2out(
                                        [d2_lo, d2_hi, d3_lo, d3_hi],
                                        s_lo,
                                        s_hi,
                                        [&self.tables[c + 2][r], &self.tables[c + 3][r]],
                                    );
                                } else if self.coeffs[c + 2][r] != 0 {
                                    gf_mul_add_bytes_1out(
                                        d2_lo,
                                        d2_hi,
                                        s_lo,
                                        s_hi,
                                        &self.tables[c + 2][r],
                                    );
                                } else if self.coeffs[c + 3][r] != 0 {
                                    gf_mul_add_bytes_1out(
                                        d3_lo,
                                        d3_hi,
                                        s_lo,
                                        s_hi,
                                        &self.tables[c + 3][r],
                                    );
                                }
                            }
                            c += 4;
                        }
                    }
                    while c + 1 < m {
                        let (lo_left, lo_right) = scratch.rec_lo.split_at_mut(c + 1);
                        let (hi_left, hi_right) = scratch.rec_hi.split_at_mut(c + 1);
                        let d0_lo = &mut lo_left[c][..tw_len];
                        let d0_hi = &mut hi_left[c][..tw_len];
                        let d1_lo = &mut lo_right[0][..tw_len];
                        let d1_hi = &mut hi_right[0][..tw_len];
                        let k0 = self.coeffs[c][r];
                        let k1 = self.coeffs[c + 1][r];
                        if k0 != 0 && k1 != 0 {
                            gf_mul_add_bytes_2out(
                                [d0_lo, d0_hi, d1_lo, d1_hi],
                                s_lo,
                                s_hi,
                                [&self.tables[c][r], &self.tables[c + 1][r]],
                            );
                        } else if k0 != 0 {
                            gf_mul_add_bytes_1out(d0_lo, d0_hi, s_lo, s_hi, &self.tables[c][r]);
                        } else if k1 != 0 {
                            gf_mul_add_bytes_1out(d1_lo, d1_hi, s_lo, s_hi, &self.tables[c + 1][r]);
                        }
                        c += 2;
                    }
                    if c < m && self.coeffs[c][r] != 0 {
                        gf_mul_add_bytes_1out(
                            &mut scratch.rec_lo[c][..tw_len],
                            &mut scratch.rec_hi[c][..tw_len],
                            s_lo,
                            s_hi,
                            &self.tables[c][r],
                        );
                    }
                }
            } else {
                for r in 0..m {
                    split_planar_to_nibbles(
                        &rhs_lo[r][tw0..tw0 + tw_len],
                        &rhs_hi[r][tw0..tw0 + tw_len],
                        &mut scratch.r_n0[..tw_len],
                        &mut scratch.r_n1[..tw_len],
                        &mut scratch.r_n2[..tw_len],
                        &mut scratch.r_n3[..tw_len],
                    );
                    let mut c = 0usize;
                    while c + 1 < m {
                        let (lo_left, lo_right) = scratch.rec_lo.split_at_mut(c + 1);
                        let (hi_left, hi_right) = scratch.rec_hi.split_at_mut(c + 1);
                        let d0_lo = &mut lo_left[c][..tw_len];
                        let d0_hi = &mut hi_left[c][..tw_len];
                        let d1_lo = &mut lo_right[0][..tw_len];
                        let d1_hi = &mut hi_right[0][..tw_len];
                        let k0 = self.coeffs[c][r];
                        let k1 = self.coeffs[c + 1][r];
                        if k0 != 0 && k1 != 0 {
                            gf_mul_add_planar_2out(
                                d0_lo,
                                d0_hi,
                                d1_lo,
                                d1_hi,
                                &scratch.r_n0[..tw_len],
                                &scratch.r_n1[..tw_len],
                                &scratch.r_n2[..tw_len],
                                &scratch.r_n3[..tw_len],
                                &self.tables[c][r],
                                &self.tables[c + 1][r],
                            );
                        } else if k0 != 0 {
                            gf_mul_add_planar_1out(
                                d0_lo,
                                d0_hi,
                                &scratch.r_n0[..tw_len],
                                &scratch.r_n1[..tw_len],
                                &scratch.r_n2[..tw_len],
                                &scratch.r_n3[..tw_len],
                                &self.tables[c][r],
                            );
                        } else if k1 != 0 {
                            gf_mul_add_planar_1out(
                                d1_lo,
                                d1_hi,
                                &scratch.r_n0[..tw_len],
                                &scratch.r_n1[..tw_len],
                                &scratch.r_n2[..tw_len],
                                &scratch.r_n3[..tw_len],
                                &self.tables[c + 1][r],
                            );
                        }
                        c += 2;
                    }
                    if c < m && self.coeffs[c][r] != 0 {
                        gf_mul_add_planar_1out(
                            &mut scratch.rec_lo[c][..tw_len],
                            &mut scratch.rec_hi[c][..tw_len],
                            &scratch.r_n0[..tw_len],
                            &scratch.r_n1[..tw_len],
                            &scratch.r_n2[..tw_len],
                            &scratch.r_n3[..tw_len],
                            &self.tables[c][r],
                        );
                    }
                }
            }
            let b0 = tw0 * 2;
            let b1 = b0 + tw_len * 2;
            for c in 0..m {
                interleave_slice(
                    &scratch.rec_lo[c][..tw_len],
                    &scratch.rec_hi[c][..tw_len],
                    &mut out_interleaved[c][b0..b1],
                );
            }
            tw0 += tw_len;
        }
        Some(out_interleaved)
    }
}

pub(super) fn hash_stripe_chunks(
    chunk_outs: &[&[Vec<u8>]],
    m: usize,
    active_workers: usize,
    md5_group: usize,
    crc_hashers: &mut [crc32fast::Hasher],
    md5_groups: &mut [RepairMd5],
) {
    let hash_workers = active_workers.min(md5_groups.len()).max(1);
    let groups_per_worker = md5_groups.len().div_ceil(hash_workers);
    let per_worker = groups_per_worker * md5_group;
    if hash_workers <= 1 {
        for (column, crc) in crc_hashers.iter_mut().enumerate() {
            for ch_out in chunk_outs {
                crc.update(&ch_out[column]);
            }
        }
        for (g_idx, group) in md5_groups.iter_mut().enumerate() {
            let col0 = g_idx * md5_group;
            let count = (m - col0).min(md5_group);
            let mut lane_slices: [&[u8]; md5_lanes::MAX_LANES] = [&[]; md5_lanes::MAX_LANES];
            for ch_out in chunk_outs {
                for (j, slot) in lane_slices.iter_mut().take(count).enumerate() {
                    *slot = ch_out[col0 + j].as_slice();
                }
                group.update(&lane_slices[..count]);
            }
        }
    } else {
        std::thread::scope(|s| {
            let chunks_ro = chunk_outs;
            for (worker, (crcs, hashers)) in crc_hashers
                .chunks_mut(per_worker)
                .zip(md5_groups.chunks_mut(groups_per_worker))
                .enumerate()
            {
                s.spawn(move || {
                    let base_col = worker * per_worker;
                    for (i, crc) in crcs.iter_mut().enumerate() {
                        let column = base_col + i;
                        for ch_out in chunks_ro {
                            crc.update(&ch_out[column]);
                        }
                    }
                    for (g_idx, group) in hashers.iter_mut().enumerate() {
                        let col0 = base_col + g_idx * md5_group;
                        let count = (m - col0).min(md5_group);
                        let mut lane_slices: [&[u8]; md5_lanes::MAX_LANES] =
                            [&[]; md5_lanes::MAX_LANES];
                        for ch_out in chunks_ro {
                            for (j, slot) in lane_slices.iter_mut().take(count).enumerate() {
                                *slot = ch_out[col0 + j].as_slice();
                            }
                            group.update(&lane_slices[..count]);
                        }
                    }
                });
            }
        });
    }
}
