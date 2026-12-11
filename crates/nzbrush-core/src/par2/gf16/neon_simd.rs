use super::Gf16NibbleTable;
use std::arch::aarch64::*;

#[target_feature(enable = "neon")]
pub(super) unsafe fn deinterleave(src: &[u8], lo: &mut [u8], hi: &mut [u8], words: usize) -> usize {
    let simd_words = words & !15usize;
    let mut sp = src.as_ptr();
    let mut lp = lo.as_mut_ptr();
    let mut hp = hi.as_mut_ptr();
    let end = lp.add(simd_words);
    while lp < end {
        let s = vld2q_u8(sp);
        vst1q_u8(lp, s.0);
        vst1q_u8(hp, s.1);
        sp = sp.add(32);
        lp = lp.add(16);
        hp = hp.add(16);
    }
    simd_words
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn interleave(lo: &[u8], hi: &[u8], dst: &mut [u8], words: usize) -> usize {
    let simd_words = words & !15usize;
    let mut lp = lo.as_ptr();
    let mut hp = hi.as_ptr();
    let mut dp = dst.as_mut_ptr();
    let end = lp.add(simd_words);
    while lp < end {
        let pair = uint8x16x2_t(vld1q_u8(lp), vld1q_u8(hp));
        vst2q_u8(dp, pair);
        lp = lp.add(16);
        hp = hp.add(16);
        dp = dp.add(32);
    }
    simd_words
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn split_interleaved(
    src: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let mask_0f = vdupq_n_u8(0x0F);
    let mut sp = src.as_ptr();
    let mut p0 = n0.as_mut_ptr();
    let mut p1 = n1.as_mut_ptr();
    let mut p2 = n2.as_mut_ptr();
    let mut p3 = n3.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let s = vld2q_u8(sp);
        vst1q_u8(p0, vandq_u8(s.0, mask_0f));
        vst1q_u8(p1, vshrq_n_u8::<4>(s.0));
        vst1q_u8(p2, vandq_u8(s.1, mask_0f));
        vst1q_u8(p3, vshrq_n_u8::<4>(s.1));
        sp = sp.add(32);
        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
    }
    simd_words
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn split_planar(
    lo: &[u8],
    hi: &[u8],
    n0: &mut [u8],
    n1: &mut [u8],
    n2: &mut [u8],
    n3: &mut [u8],
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let mask_0f = vdupq_n_u8(0x0F);
    let mut lp = lo.as_ptr();
    let mut hp = hi.as_ptr();
    let mut p0 = n0.as_mut_ptr();
    let mut p1 = n1.as_mut_ptr();
    let mut p2 = n2.as_mut_ptr();
    let mut p3 = n3.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let vl = vld1q_u8(lp);
        let vh = vld1q_u8(hp);
        vst1q_u8(p0, vandq_u8(vl, mask_0f));
        vst1q_u8(p1, vshrq_n_u8::<4>(vl));
        vst1q_u8(p2, vandq_u8(vh, mask_0f));
        vst1q_u8(p3, vshrq_n_u8::<4>(vh));
        lp = lp.add(16);
        hp = hp.add(16);
        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
    }
    simd_words
}

#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "neon")]
pub(super) unsafe fn gf_mul_add_planar_1out(
    dst_lo: &mut [u8],
    dst_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let t0_lo = vld1q_u8(tbl.lo[0].as_ptr());
    let t1_lo = vld1q_u8(tbl.lo[1].as_ptr());
    let t2_lo = vld1q_u8(tbl.lo[2].as_ptr());
    let t3_lo = vld1q_u8(tbl.lo[3].as_ptr());
    let t0_hi = vld1q_u8(tbl.hi[0].as_ptr());
    let t1_hi = vld1q_u8(tbl.hi[1].as_ptr());
    let t2_hi = vld1q_u8(tbl.hi[2].as_ptr());
    let t3_hi = vld1q_u8(tbl.hi[3].as_ptr());

    let mut p0 = n0.as_ptr();
    let mut p1 = n1.as_ptr();
    let mut p2 = n2.as_ptr();
    let mut p3 = n3.as_ptr();
    let mut dl = dst_lo.as_mut_ptr();
    let mut dh = dst_hi.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let v0 = vld1q_u8(p0);
        let v1 = vld1q_u8(p1);
        let v2 = vld1q_u8(p2);
        let v3 = vld1q_u8(p3);
        let cur_lo = vld1q_u8(dl);
        let cur_hi = vld1q_u8(dh);
        let acc_lo = veorq_u8(
            veorq_u8(vqtbl1q_u8(t0_lo, v0), vqtbl1q_u8(t1_lo, v1)),
            veorq_u8(vqtbl1q_u8(t2_lo, v2), vqtbl1q_u8(t3_lo, v3)),
        );
        let acc_hi = veorq_u8(
            veorq_u8(vqtbl1q_u8(t0_hi, v0), vqtbl1q_u8(t1_hi, v1)),
            veorq_u8(vqtbl1q_u8(t2_hi, v2), vqtbl1q_u8(t3_hi, v3)),
        );
        vst1q_u8(dl, veorq_u8(cur_lo, acc_lo));
        vst1q_u8(dh, veorq_u8(cur_hi, acc_hi));
        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
        dl = dl.add(16);
        dh = dh.add(16);
    }
    simd_words
}

#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "neon")]
pub(super) unsafe fn gf_mul_add_planar_2out(
    dst0_lo: &mut [u8],
    dst0_hi: &mut [u8],
    dst1_lo: &mut [u8],
    dst1_hi: &mut [u8],
    n0: &[u8],
    n1: &[u8],
    n2: &[u8],
    n3: &[u8],
    tbl0: &Gf16NibbleTable,
    tbl1: &Gf16NibbleTable,
    words: usize,
) -> usize {
    let simd_words = words & !15usize;
    let a0_lo = vld1q_u8(tbl0.lo[0].as_ptr());
    let a1_lo = vld1q_u8(tbl0.lo[1].as_ptr());
    let a2_lo = vld1q_u8(tbl0.lo[2].as_ptr());
    let a3_lo = vld1q_u8(tbl0.lo[3].as_ptr());
    let a0_hi = vld1q_u8(tbl0.hi[0].as_ptr());
    let a1_hi = vld1q_u8(tbl0.hi[1].as_ptr());
    let a2_hi = vld1q_u8(tbl0.hi[2].as_ptr());
    let a3_hi = vld1q_u8(tbl0.hi[3].as_ptr());

    let b0_lo = vld1q_u8(tbl1.lo[0].as_ptr());
    let b1_lo = vld1q_u8(tbl1.lo[1].as_ptr());
    let b2_lo = vld1q_u8(tbl1.lo[2].as_ptr());
    let b3_lo = vld1q_u8(tbl1.lo[3].as_ptr());
    let b0_hi = vld1q_u8(tbl1.hi[0].as_ptr());
    let b1_hi = vld1q_u8(tbl1.hi[1].as_ptr());
    let b2_hi = vld1q_u8(tbl1.hi[2].as_ptr());
    let b3_hi = vld1q_u8(tbl1.hi[3].as_ptr());

    let mut p0 = n0.as_ptr();
    let mut p1 = n1.as_ptr();
    let mut p2 = n2.as_ptr();
    let mut p3 = n3.as_ptr();
    let mut d0l = dst0_lo.as_mut_ptr();
    let mut d0h = dst0_hi.as_mut_ptr();
    let mut d1l = dst1_lo.as_mut_ptr();
    let mut d1h = dst1_hi.as_mut_ptr();
    let end = p0.add(simd_words);
    while p0 < end {
        let v0 = vld1q_u8(p0);
        let v1 = vld1q_u8(p1);
        let v2 = vld1q_u8(p2);
        let v3 = vld1q_u8(p3);

        let c0l = vld1q_u8(d0l);
        let c0h = vld1q_u8(d0h);
        let c1l = vld1q_u8(d1l);
        let c1h = vld1q_u8(d1h);

        let p0_lo = veorq_u8(
            veorq_u8(vqtbl1q_u8(a0_lo, v0), vqtbl1q_u8(a1_lo, v1)),
            veorq_u8(vqtbl1q_u8(a2_lo, v2), vqtbl1q_u8(a3_lo, v3)),
        );
        let p0_hi = veorq_u8(
            veorq_u8(vqtbl1q_u8(a0_hi, v0), vqtbl1q_u8(a1_hi, v1)),
            veorq_u8(vqtbl1q_u8(a2_hi, v2), vqtbl1q_u8(a3_hi, v3)),
        );
        let p1_lo = veorq_u8(
            veorq_u8(vqtbl1q_u8(b0_lo, v0), vqtbl1q_u8(b1_lo, v1)),
            veorq_u8(vqtbl1q_u8(b2_lo, v2), vqtbl1q_u8(b3_lo, v3)),
        );
        let p1_hi = veorq_u8(
            veorq_u8(vqtbl1q_u8(b0_hi, v0), vqtbl1q_u8(b1_hi, v1)),
            veorq_u8(vqtbl1q_u8(b2_hi, v2), vqtbl1q_u8(b3_hi, v3)),
        );

        vst1q_u8(d0l, veorq_u8(c0l, p0_lo));
        vst1q_u8(d0h, veorq_u8(c0h, p0_hi));
        vst1q_u8(d1l, veorq_u8(c1l, p1_lo));
        vst1q_u8(d1h, veorq_u8(c1h, p1_hi));

        p0 = p0.add(16);
        p1 = p1.add(16);
        p2 = p2.add(16);
        p3 = p3.add(16);
        d0l = d0l.add(16);
        d0h = d0h.add(16);
        d1l = d1l.add(16);
        d1h = d1h.add(16);
    }
    simd_words
}
