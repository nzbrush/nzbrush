use super::super::rar::{create_rar4_volumes_real, create_rar5_volumes, parse_any_rar_volume};
use super::super::rar::{RAR4_SIGNATURE, RAR5_SIGNATURE};
use super::galois::*;
use super::records::*;
use super::rev::*;
use crate::error::NzbError;
use std::fs::{self, File};
use std::sync::atomic::AtomicBool;
use tempfile::TempDir;

#[test]
fn rows_mul_acc_threaded_column_split_matches_naive() {
    let len = 262_142usize; // even, not a multiple of the column block
    let srcs_owned: Vec<Vec<u8>> = (0..5u32)
        .map(|k| {
            (0..len as u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> (k + 5)) as u8)
                .collect()
        })
        .collect();
    let srcs: Vec<&[u8]> = srcs_owned.iter().map(|v| v.as_slice()).collect();
    let init: Vec<Vec<u8>> = (0..4u32)
        .map(|r| {
            (0..len as u32 + 10)
                .map(|i| (i ^ r.wrapping_mul(77)) as u8)
                .collect()
        })
        .collect();
    let c8 = |i: usize, k: usize| (3 + 17 * i + 29 * k) as u8;
    let c16 = |i: usize, k: usize| (0x1001 + 4099 * i + 257 * k) as u16;

    let mut want8 = init.clone();
    let mut want16 = init.clone();
    for i in 0..4 {
        for (k, src) in srcs.iter().enumerate() {
            for b in 0..len {
                want8[i][b] ^= gf256().mul(c8(i, k), src[b]);
            }
            for w in (0..len).step_by(2) {
                let p = gf65536().mul(c16(i, k), u16::from_le_bytes([src[w], src[w + 1]]));
                let d = u16::from_le_bytes([want16[i][w], want16[i][w + 1]]) ^ p;
                want16[i][w..w + 2].copy_from_slice(&d.to_le_bytes());
            }
        }
    }
    let mut got8 = init.clone();
    rows_mul_acc(&mut got8, len, &srcs, &c8, gf256_mul_acc);
    assert_eq!(got8, want8);
    let mut got16 = init;
    rows_mul_acc(&mut got16, len, &srcs, &c16, gf65536_mul_acc);
    assert_eq!(got16, want16);
}

#[test]
fn gf65536_mul_acc_matches_log_exp_product_at_every_simd_level() {
    let gf = gf65536();
    let src: Vec<u8> = (0..4102u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let base: Vec<u8> = (0..4102u32)
        .map(|i| (i.wrapping_mul(40_503) >> 3) as u8)
        .collect();
    for caps in crate::simd::all_supported() {
        for &coeff in &[0u16, 1, 2, 0x100B, 0x8000, 0xFFFF, 0x1234] {
            for &len in &[0usize, 2, 30, 32, 34, 510, 4102] {
                let mut want = base[..len].to_vec();
                for (w, s) in want
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(src.as_chunks::<2>().0)
                {
                    let d = u16::from_le_bytes(*w) ^ gf.mul(coeff, u16::from_le_bytes(*s));
                    *w = d.to_le_bytes();
                }
                let mut got = base[..len].to_vec();
                crate::simd::with_caps(caps, || gf65536_mul_acc(&mut got, &src[..len], coeff));
                assert_eq!(got, want, "{} coeff={coeff:#x} len={len}", caps.describe());
            }
        }
    }
}

fn make_synthetic_rar4(payload_len: usize, seed: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(payload_len + 96);
    buf.extend_from_slice(RAR4_SIGNATURE);
    // Valid RAR4 MAIN_HEAD (0x73, 13 bytes)
    let mut main = [0u8; 13];
    main[2] = RAR4_HEAD_MAIN;
    main[5..7].copy_from_slice(&13u16.to_le_bytes());
    let mcrc = (crc32fast::hash(&main[2..]) & 0xFFFF) as u16;
    main[0..2].copy_from_slice(&mcrc.to_le_bytes());
    buf.extend_from_slice(&main);

    // Deterministic stored file payload wrapped in a valid RAR4 HEAD_FILE (0x74)
    let mut payload = Vec::with_capacity(payload_len);
    for i in 0..payload_len {
        payload.push(seed.wrapping_add((i.wrapping_mul(37) ^ (i >> 5)) as u8));
    }
    let name = b"data.bin";
    let fhead_size = (32 + name.len()) as u16;
    let mut fhdr = Vec::with_capacity(fhead_size as usize);
    fhdr.extend_from_slice(&[0u8, 0u8]);
    fhdr.push(RAR4_HEAD_FILE);
    fhdr.extend_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
    fhdr.extend_from_slice(&fhead_size.to_le_bytes());
    fhdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    fhdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    fhdr.push(3); // Unix
    fhdr.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
    fhdr.extend_from_slice(&0u32.to_le_bytes());
    fhdr.push(29); // UnpVer
    fhdr.push(0x30); // Store
    fhdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
    fhdr.extend_from_slice(name);
    let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
    fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());
    buf.extend_from_slice(&fhdr);
    buf.extend_from_slice(&payload);

    // Valid RAR4 HEAD_ENDARC (0x7B, 18 bytes) with EARC_DATACRC | EARC_REVSPACE
    let arc_data_crc = crc32fast::hash(&buf);
    let eflags: u16 = RAR4_EARC_DATACRC | 0x0004;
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
    buf
}

fn make_synthetic_rar5(payload_len: usize, seed: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(payload_len + 64);
    buf.extend_from_slice(RAR5_SIGNATURE);
    let mut mbody = Vec::new();
    write_vint(RAR5_HEAD_MAIN, &mut mbody);
    write_vint(0, &mut mbody);
    write_vint(0, &mut mbody);
    buf.extend_from_slice(&wrap_rar5_block(&mbody));
    let mut payload = Vec::with_capacity(payload_len);
    for i in 0..payload_len {
        payload.push(seed.wrapping_add((i.wrapping_mul(53) ^ (i >> 3)) as u8));
    }
    let mut fbody = Vec::new();
    write_vint(2, &mut fbody); // HEAD_FILE
    write_vint(RAR5_HFL_DATA, &mut fbody);
    write_vint(payload.len() as u64, &mut fbody);
    write_vint(RAR5_FHFL_CRC32, &mut fbody);
    write_vint(payload.len() as u64, &mut fbody);
    write_vint(0o644, &mut fbody);
    fbody.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
    write_vint(0, &mut fbody);
    write_vint(1, &mut fbody);
    write_vint(8, &mut fbody);
    fbody.extend_from_slice(b"data.bin");
    buf.extend_from_slice(&wrap_rar5_block(&fbody));
    buf.extend_from_slice(&payload);
    let mut ebody = Vec::new();
    write_vint(RAR5_HEAD_ENDARC, &mut ebody);
    write_vint(0, &mut ebody);
    write_vint(0, &mut ebody);
    buf.extend_from_slice(&wrap_rar5_block(&ebody));
    buf
}

#[test]
fn test_rar4_bch_syndrome_zero_and_all_erasure_patterns() {
    let gf = gf256();
    let data_count = 5usize;
    let rec_count = 3usize;
    let n = data_count + rec_count;
    let gx = build_rar4_bch_gx_gf256(rec_count);
    let rec_indices: Vec<usize> = (0..rec_count).collect();
    let rows = build_rar4_bch_rows_gf256(data_count, rec_count, &rec_indices).unwrap();

    let data: [u8; 5] = [0x12, 0xA7, 0x00, 0xFF, 0x5D];

    // Reference LFSR encoder
    let mut reg = vec![0u8; rec_count];
    for &b in &data {
        let fb = b ^ reg[rec_count - 1];
        for j in (1..rec_count).rev() {
            reg[j] = reg[j - 1] ^ gf.mul(gx[j], fb);
        }
        reg[0] = gf.mul(gx[0], fb);
    }
    let lfsr_rec: Vec<u8> = (0..rec_count).map(|i| reg[rec_count - 1 - i]).collect();

    // Matrix encoder must be bit-identical to LFSR
    let mut mat_rec = vec![0u8; rec_count];
    for r in 0..rec_count {
        let mut acc = 0u8;
        for d in 0..data_count {
            acc ^= gf.mul(rows[r][d], data[d]);
        }
        mat_rec[r] = acc;
    }
    assert_eq!(mat_rec, lfsr_rec);

    // Verify all BCH syndromes C(alpha^i) == 0 for i = 1..=rec_count
    let mut codeword = data.to_vec();
    codeword.extend_from_slice(&mat_rec);
    for i in 1..=rec_count {
        let alpha_i = gf.exp_at(i);
        let mut eval = 0u8;
        for &sym in &codeword {
            eval = gf.mul(eval, alpha_i) ^ sym;
        }
        assert_eq!(eval, 0, "BCH syndrome {i} must be zero (N={n})");
    }

    // Verify every 3-data-erasure pattern recovers exact data using the 3 rec symbols
    for a in 0..data_count {
        for b in (a + 1)..data_count {
            for c in (b + 1)..data_count {
                let bad = [a, b, c];
                let mut sub = vec![vec![0u8; 3]; 3];
                for r in 0..3 {
                    for (j, &bd) in bad.iter().enumerate() {
                        sub[r][j] = rows[r][bd];
                    }
                }
                let inv = invert_matrix_gf256(sub, None).unwrap();
                let mut rhs = mat_rec.clone();
                for d in 0..data_count {
                    if !bad.contains(&d) {
                        for r in 0..3 {
                            rhs[r] ^= gf.mul(rows[r][d], data[d]);
                        }
                    }
                }
                for (j, &bd) in bad.iter().enumerate() {
                    let mut val = 0u8;
                    for r in 0..3 {
                        val ^= gf.mul(inv[j][r], rhs[r]);
                    }
                    assert_eq!(val, data[bd]);
                }
            }
        }
    }
}

#[test]
fn test_rar4_recovery_record_repairs_contiguous_burst_and_rejects_unrepairable() {
    let tmp = TempDir::new().unwrap();
    let archive_path = tmp.path().join("sample.rar");

    // Non-512-aligned size so final partial sector padding is also exercised.
    let orig_archive = make_synthetic_rar4(32_123, 0x41);
    fs::write(&archive_path, &orig_archive).unwrap();
    append_rar4_recovery_record(&archive_path, 8).unwrap();

    let intact_with_rr = fs::read(&archive_path).unwrap();
    // Verify MHD_PROTECT flag (0x0040) is set in HEAD_MAIN and HEAD_ENDARC validates cleanly.
    let main_flags = u16::from_le_bytes([intact_with_rr[10], intact_with_rr[11]]);
    assert_ne!(main_flags & RAR4_MHD_PROTECT, 0, "MHD_PROTECT must be set");
    {
        let mut f = File::open(&archive_path).unwrap();
        let st = inspect_rar4_archive(&mut f, intact_with_rr.len() as u64, true, None)
            .unwrap()
            .expect("RAR4 archive with RR must validate cleanly including HEAD_ENDARC CRC");
        assert!(st.endarc.is_some());
    }
    assert!(parse_any_rar_volume(&intact_with_rr).is_ok());
    assert_eq!(repair_rar4_recovery_record(&archive_path, None).unwrap(), 0);

    // Locate protected_end (right before 0x7A "RR" subblock).
    let protected_end = {
        let mut f = File::open(&archive_path).unwrap();
        find_rar4_protect_record(&mut f, intact_with_rr.len() as u64, None)
            .unwrap()
            .unwrap()
            .protected_end as usize
    };

    // Corrupt a contiguous 8-sector (4096-byte) burst spanning sectors 5..13.
    let mut burst_corrupt = intact_with_rr.clone();
    for b in &mut burst_corrupt[5 * 512..13 * 512] {
        *b ^= 0xA5;
    }
    fs::write(&archive_path, &burst_corrupt).unwrap();

    let repaired = repair_rar4_recovery_record(&archive_path, None).unwrap();
    assert_eq!(repaired, 8);
    assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

    // Corrupt sector 0 (including signature) + final partial protected sector (distinct stripes).
    let last_sector = (protected_end - 1) / 512;
    assert_ne!(last_sector % 8, 0);
    let mut edge_corrupt = intact_with_rr.clone();
    edge_corrupt[0] ^= 0xFF;
    edge_corrupt[protected_end - 1] ^= 0x7E;
    fs::write(&archive_path, &edge_corrupt).unwrap();

    let report =
        attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), None).unwrap();
    assert!(report.did_repair());
    assert_eq!(report.repaired_sectors, 2);
    assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

    // Corrupt 2 sectors in the SAME stripe (sector 2 and sector 10, both % 8 == 2) PLUS
    // 1 sector in a distinct stripe (sector 3): atomic RR repair must reject partial
    // unrepairable damage and leave the original file untouched!
    let mut unrepairable = intact_with_rr.clone();
    unrepairable[2 * 512 + 10] ^= 0x33;
    unrepairable[10 * 512 + 20] ^= 0x44;
    unrepairable[3 * 512 + 5] ^= 0x55;
    fs::write(&archive_path, &unrepairable).unwrap();

    let repaired_unrep = repair_rar4_recovery_record(&archive_path, None).unwrap();
    assert_eq!(repaired_unrep, 0);
    assert_eq!(fs::read(&archive_path).unwrap(), unrepairable);

    // Also verify HEAD_ENDARC corruption prevents atomic commit when archive remains corrupt.
    let mut endarc_bad = intact_with_rr.clone();
    endarc_bad[512 + 7] ^= 0xAA; // repairable data sector
    let elen = endarc_bad.len();
    endarc_bad[elen - 10] ^= 0xFF; // corrupt HEAD_ENDARC (outside protected range!)
    fs::write(&archive_path, &endarc_bad).unwrap();
    assert_eq!(repair_rar4_recovery_record(&archive_path, None).unwrap(), 0);
    assert_eq!(fs::read(&archive_path).unwrap(), endarc_bad);

    // Also test legacy 0x78 PROTECT_HEAD format.
    let legacy_path = tmp.path().join("legacy78.rar");
    let legacy_orig = make_synthetic_rar4(4096, 0x22);
    let total_blocks = (legacy_orig.len() as u64).div_ceil(512) as u32;
    let rec_sectors = 2u16;
    let mut crc_tbl = Vec::new();
    let mut recs = vec![[0u8; 512]; rec_sectors as usize];
    for s in 0..total_blocks as usize {
        let mut sec = [0u8; 512];
        let start = s * 512;
        let len = (legacy_orig.len() - start).min(512);
        sec[..len].copy_from_slice(&legacy_orig[start..start + len]);
        let c16 = (crc32fast::hash(&sec) & 0xFFFF) as u16;
        crc_tbl.extend_from_slice(&c16.to_le_bytes());
        for (d, &b) in recs[s % rec_sectors as usize].iter_mut().zip(&sec) {
            *d ^= b;
        }
    }
    let data_size = (crc_tbl.len() + recs.len() * 512) as u32;
    let mut hdr78 = [0u8; 26];
    hdr78[2] = RAR4_HEAD_PROTECT;
    hdr78[3..5].copy_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
    hdr78[5..7].copy_from_slice(&26u16.to_le_bytes());
    hdr78[7..11].copy_from_slice(&data_size.to_le_bytes());
    hdr78[12..14].copy_from_slice(&rec_sectors.to_le_bytes());
    hdr78[14..18].copy_from_slice(&total_blocks.to_le_bytes());
    hdr78[18..26].copy_from_slice(RAR4_PROTECT_MARK);
    let hcrc78 = (crc32fast::hash(&hdr78[2..]) & 0xFFFF) as u16;
    hdr78[0..2].copy_from_slice(&hcrc78.to_le_bytes());
    let mut legacy_full = legacy_orig.clone();
    legacy_full.extend_from_slice(&hdr78);
    legacy_full.extend_from_slice(&crc_tbl);
    for rb in &recs {
        legacy_full.extend_from_slice(rb);
    }
    let mut legacy_bad = legacy_full.clone();
    legacy_bad[512 + 33] ^= 0x99;
    legacy_bad[2 * 512 + 44] ^= 0x88;
    fs::write(&legacy_path, &legacy_bad).unwrap();
    assert_eq!(repair_rar4_recovery_record(&legacy_path, None).unwrap(), 2);
    assert_eq!(fs::read(&legacy_path).unwrap(), legacy_full);
}

#[test]
fn test_rar5_recovery_record_gf256_repairs_multiple_damaged_sectors() {
    let tmp = TempDir::new().unwrap();
    let archive_path = tmp.path().join("archive_v5.rar");

    // ~65 KiB (non-4096-aligned) RAR5 archive -> 17 sectors in 1 RS group.
    let orig_archive = make_synthetic_rar5(66_013, 0x19);
    fs::write(&archive_path, &orig_archive).unwrap();
    append_rar5_recovery_record(&archive_path, 4).unwrap();

    let intact_with_rr = fs::read(&archive_path).unwrap();
    // Verify HEAD_MAIN has MHFL_PROTECT (0x0008) set and RAR5 parses cleanly.
    assert!(parse_any_rar_volume(&intact_with_rr).is_ok());
    {
        let mut pos = 12usize; // skip 8-byte sig + 4-byte block CRC
        let _hsz = read_vint(&intact_with_rr, &mut pos).unwrap();
        let htype = read_vint(&intact_with_rr, &mut pos).unwrap();
        let _hflags = read_vint(&intact_with_rr, &mut pos).unwrap();
        let arch_flags = read_vint(&intact_with_rr, &mut pos).unwrap();
        assert_eq!(htype, RAR5_HEAD_MAIN);
        assert_ne!(
            arch_flags & RAR5_MHFL_PROTECT,
            0,
            "MHFL_PROTECT must be set"
        );
    }
    assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);

    let protected_bytes = {
        let mut f = File::open(&archive_path).unwrap();
        find_rar5_rr_record(&mut f, intact_with_rr.len() as u64, None)
            .unwrap()
            .unwrap()
            .protected_bytes as usize
    };

    // Corrupt 4 sectors (including sector 0 with the RAR5 signature and the final partial
    // protected sector!) — full RS capacity of 4 recovery sectors.
    let last_sector = (protected_bytes - 1) / 4096;
    let mut damaged = intact_with_rr.clone();
    for &s in &[0usize, 3, 9, last_sector] {
        let start = s * 4096;
        let end = (start + 128).min(protected_bytes);
        for b in &mut damaged[start..end] {
            *b ^= 0xCC;
        }
    }
    fs::write(&archive_path, &damaged).unwrap();

    let report =
        attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), None).unwrap();
    assert!(report.did_repair());
    assert_eq!(report.repaired_sectors, 4);
    assert_eq!(fs::read(&archive_path).unwrap(), intact_with_rr);

    // Now corrupt 3 data sectors AND 1 recovery sector (leaving 3 intact recovery sectors):
    // systematic Vandermonde RS must still recover all 3 damaged data sectors!
    let mut mixed = intact_with_rr.clone();
    for &s in &[1usize, 5, 11] {
        mixed[s * 4096 + 77] ^= 0x5A;
    }
    let rec0_approx = intact_with_rr.len() - 4 * 4096 + 16;
    mixed[rec0_approx] ^= 0xFF;
    fs::write(&archive_path, &mixed).unwrap();

    let repaired_mixed = repair_rar5_recovery_record(&archive_path, None).unwrap();
    assert_eq!(repaired_mixed, 3);
    let after = fs::read(&archive_path).unwrap();
    assert_eq!(
        &after[..protected_bytes],
        &intact_with_rr[..protected_bytes]
    );

    // Unrepairable (5 damaged data sectors > 4 capacity): must leave file untouched.
    let mut too_many = intact_with_rr.clone();
    for &s in &[1usize, 2, 4, 6, 8] {
        too_many[s * 4096 + 33] ^= 0xEE;
    }
    fs::write(&archive_path, &too_many).unwrap();
    assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);
    assert_eq!(fs::read(&archive_path).unwrap(), too_many);

    // Also exercise multi-group RS partitioning (> 255 - rec_per_group sectors -> 2 groups).
    let big_path = tmp.path().join("multigroup_v5.rar");
    let big_orig = make_synthetic_rar5(260 * 4096 + 123, 0x77);
    fs::write(&big_path, &big_orig).unwrap();
    append_rar5_recovery_record(&big_path, 3).unwrap();
    let big_intact = fs::read(&big_path).unwrap();
    let mut big_bad = big_intact.clone();
    // Corrupt 2 sectors in group 0 and 2 sectors in group 1 (past sector 252).
    for &s in &[2usize, 100, 253, 259] {
        big_bad[s * 4096 + 19] ^= 0xAA;
    }
    fs::write(&big_path, &big_bad).unwrap();
    assert_eq!(repair_rar5_recovery_record(&big_path, None).unwrap(), 4);
    assert_eq!(fs::read(&big_path).unwrap(), big_intact);
}

#[test]
fn test_rar4_rev_volumes_gf256_wire_format_and_reconstruction() {
    let tmp = TempDir::new().unwrap();
    // Real multi-volume RAR4 set created via create_rar4_volumes_real (with MHD_NEWNUMBERING
    // and HEAD_ENDARC EARC_DATACRC | EARC_REVSPACE), with shorter final volume!
    let payload: Vec<u8> = (0..1_323_457usize)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let vol_names: Vec<String> = (1..=5).map(|i| format!("release.part{i:02}.rar")).collect();
    let vols = create_rar4_volumes_real(
        &[("movie.bin", payload.as_slice())],
        tmp.path(),
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let orig_bytes: Vec<Vec<u8>> = vols.iter().map(|p| fs::read(p).unwrap()).collect();
    let max_vol_size = orig_bytes.iter().map(Vec::len).max().unwrap();
    assert!(orig_bytes[4].len() < max_vol_size);

    // Verify MHD_NEWNUMBERING (0x0010) is set on multi-volume .partNN.rar
    for vb in &orig_bytes {
        let mflags = u16::from_le_bytes([vb[10], vb[11]]);
        assert_ne!(mflags & 0x0010, 0, "MHD_NEWNUMBERING must be set");
        // Verify last 7 bytes are EARC_REVSPACE zeros
        assert_eq!(&vb[vb.len() - 7..], &[0u8; 7]);
    }

    let revs = create_rar4_rev_volumes(&vols, 2).unwrap();
    assert_eq!(revs.len(), 2);
    assert!(revs.iter().all(|p| is_rar_rev_file(p)));

    // Verify exact official RAR4 RecVol3 wire layout on every `.rev` file
    let rev0_bytes = fs::read(&revs[0]).unwrap();
    let rev1_bytes = fs::read(&revs[1]).unwrap();
    for (idx, rb) in [&rev0_bytes, &rev1_bytes].into_iter().enumerate() {
        assert_eq!(
            rb.len(),
            max_vol_size,
            "RAR4 .rev length must equal max vol size"
        );
        let flen = rb.len();
        assert_eq!(rb[flen - 7], 4, "data_count - 1");
        assert_eq!(rb[flen - 6], 1, "rec_count - 1");
        assert_eq!(rb[flen - 5], idx as u8, "rev_idx");
        let stored_crc = u32::from_le_bytes(rb[flen - 4..].try_into().unwrap());
        assert_eq!(stored_crc, crc32fast::hash(&rb[..flen - 4]));
    }

    // Verify GF(2^8) BCH syndromes == 0 at sample offsets across the RS-coded range `0..max_vol_size - 7`
    let gf = gf256();
    for &off in &[
        0usize,
        7,
        100,
        12345,
        orig_bytes[4].len() - 18,
        max_vol_size - 8,
    ] {
        let mut cw = Vec::with_capacity(7);
        for vb in &orig_bytes {
            cw.push(vb.get(off).copied().unwrap_or(0));
        }
        cw.push(rev0_bytes[off]);
        cw.push(rev1_bytes[off]);
        for i in 1..=2usize {
            let alpha_i = gf.exp_at(i);
            let mut eval = 0u8;
            for &sym in &cw {
                eval = gf.mul(eval, alpha_i) ^ sym;
            }
            assert_eq!(eval, 0, "BCH syndrome {i} failed at byte offset {off}");
        }
    }

    // Case 1: Delete volume 0 (missing first) AND corrupt volume 4 (3-byte shorter final volume).
    fs::remove_file(&vols[0]).unwrap();
    let mut bad4 = orig_bytes[4].clone();
    bad4[1000] ^= 0xEE;
    fs::write(&vols[4], &bad4).unwrap();

    let report = repair_rar_rev_volumes(tmp.path(), &vols[1..], None).unwrap();
    assert!(report.did_repair());
    assert_eq!(report.reconstructed_volumes, vec![vols[0].clone()]);
    assert_eq!(report.repaired_volumes, vec![vols[4].clone()]);
    assert_eq!(fs::read(&vols[0]).unwrap(), orig_bytes[0]);
    assert_eq!(fs::read(&vols[4]).unwrap(), orig_bytes[4]);

    // Case 2: Delete middle volume 2 AND corrupt volume 3 -> reconstruct both bit-exact!
    fs::remove_file(&vols[2]).unwrap();
    let mut bad3 = orig_bytes[3].clone();
    bad3[50_000] ^= 0x77;
    fs::write(&vols[3], &bad3).unwrap();
    let report2 = repair_rar_rev_volumes(tmp.path(), &vols, None).unwrap();
    assert!(report2.did_repair());
    assert_eq!(fs::read(&vols[2]).unwrap(), orig_bytes[2]);
    assert_eq!(fs::read(&vols[3]).unwrap(), orig_bytes[3]);

    // Case 3: Dramatically shorter final volume (123 KiB vs 400 KiB) missing -> reconstructed & truncated bit-exact!
    let short_dir = TempDir::new().unwrap();
    let short_sizes = [400_000usize, 400_000, 400_000, 123_457];
    let mut short_vols = Vec::new();
    let mut short_orig = Vec::new();
    for (i, &sz) in short_sizes.iter().enumerate() {
        let p = short_dir.path().join(format!("short.part{:02}.rar", i + 1));
        let data = make_synthetic_rar4(sz, (i as u8).wrapping_mul(29));
        fs::write(&p, &data).unwrap();
        short_vols.push(p);
        short_orig.push(data);
    }
    create_rar4_rev_volumes(&short_vols, 2).unwrap();
    fs::remove_file(&short_vols[0]).unwrap();
    fs::remove_file(&short_vols[3]).unwrap();
    let report3 = repair_rar_rev_volumes(short_dir.path(), &short_vols[1..3], None).unwrap();
    assert!(report3.did_repair());
    assert_eq!(fs::read(&short_vols[0]).unwrap(), short_orig[0]);
    assert_eq!(fs::read(&short_vols[3]).unwrap(), short_orig[3]);
}

#[test]
fn test_rar5_rev_volumes_gf65536_wire_format_and_reconstruction() {
    let tmp = TempDir::new().unwrap();
    // Odd sizes > 256 KiB to exercise multi-stripe streaming AND odd-byte GF(2^16) padding!
    let payload: Vec<u8> = (0..1_277_777usize)
        .map(|i| ((i.wrapping_mul(43) ^ (i >> 3)) & 0xFF) as u8)
        .collect();
    let vol_names: Vec<String> = (1..=5).map(|i| format!("movie.part{i:02}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("movie.mkv", payload.as_slice())],
        tmp.path(),
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let orig_bytes: Vec<Vec<u8>> = vols.iter().map(|p| fs::read(p).unwrap()).collect();
    let max_vol_size = orig_bytes.iter().map(Vec::len).max().unwrap();
    let padded_vol_size = (max_vol_size + 1) & !1;

    let revs = create_rar5_rev_volumes(&vols, 3).unwrap();
    assert_eq!(revs.len(), 3);

    // Verify exact official RAR5 RecVol5 (`Rar!\x1aRev`) wire layout!
    for (r, rp) in revs.iter().enumerate() {
        let rb = fs::read(rp).unwrap();
        assert_eq!(&rb[0..8], RAR5_REV_SIGN);
        let block_crc = u32::from_le_bytes(rb[8..12].try_into().unwrap());
        let header_size = u32::from_le_bytes(rb[12..16].try_into().unwrap()) as usize;
        assert_eq!(header_size, 11 + 12 * 5);
        assert_eq!(block_crc, crc32fast::hash(&rb[12..16 + header_size]));

        let hbody = &rb[16..16 + header_size];
        assert_eq!(hbody[0], 1, "version == 1");
        assert_eq!(u16::from_le_bytes(hbody[1..3].try_into().unwrap()), 5);
        assert_eq!(u16::from_le_bytes(hbody[3..5].try_into().unwrap()), 3);
        assert_eq!(
            u16::from_le_bytes(hbody[5..7].try_into().unwrap()),
            (5 + r) as u16,
            "rec_num must be data_count + r"
        );
        let rev_crc = u32::from_le_bytes(hbody[7..11].try_into().unwrap());
        let payload_slice = &rb[16 + header_size..];
        assert_eq!(payload_slice.len(), padded_vol_size);
        assert_eq!(rev_crc, crc32fast::hash(payload_slice));
        for (i, ob) in orig_bytes.iter().enumerate().take(5) {
            let off = 11 + i * 12;
            let sz = u64::from_le_bytes(hbody[off..off + 8].try_into().unwrap()) as usize;
            let crc = u32::from_le_bytes(hbody[off + 8..off + 12].try_into().unwrap());
            assert_eq!(sz, ob.len());
            assert_eq!(crc, crc32fast::hash(ob));
        }
    }

    // Delete volumes 1 & 4 (missing) AND corrupt volume 2 (length-truncated/damaged).
    fs::remove_file(&vols[1]).unwrap();
    fs::remove_file(&vols[4]).unwrap();
    fs::write(&vols[2], &orig_bytes[2][..1024]).unwrap();

    let report = attempt_rar_recovery(tmp.path(), &vols, None).unwrap();
    assert!(report.did_repair());
    assert_eq!(report.reconstructed_volumes.len(), 2);
    assert_eq!(report.repaired_volumes, vec![vols[2].clone()]);
    for i in 0..vols.len() {
        assert_eq!(fs::read(&vols[i]).unwrap(), orig_bytes[i]);
    }
}

#[test]
fn test_malformed_and_oob_rev_headers_rejected_safely() {
    let tmp = TempDir::new().unwrap();

    // Create a valid 2-volume RAR4 + 1 .rev set as baseline.
    let v1 = tmp.path().join("badset.part01.rar");
    let v2 = tmp.path().join("badset.part02.rar");
    let d1 = make_synthetic_rar4(4096, 1);
    let d2 = make_synthetic_rar4(4096, 2);
    fs::write(&v1, &d1).unwrap();
    fs::write(&v2, &d2).unwrap();
    let revs = create_rar4_rev_volumes(&[v1.clone(), v2.clone()], 1).unwrap();
    let valid_rar4_rev = fs::read(&revs[0]).unwrap();

    // Case 1: CVE-2023-40477 style OOB `rev_idx >= rec_count` in RAR4 .rev footer
    let mut oob_rev = valid_rar4_rev.clone();
    let flen = oob_rev.len();
    oob_rev[flen - 5] = 5; // rev_idx = 5 >= rec_count = 1
    let new_crc = crc32fast::hash(&oob_rev[..flen - 4]);
    oob_rev[flen - 4..].copy_from_slice(&new_crc.to_le_bytes());
    let p_oob = tmp.path().join("oob.part01.rev");
    fs::write(&p_oob, &oob_rev).unwrap();
    assert!(parse_rar4_rev_volume(&p_oob, None).is_err());

    // Case 2: data_count + rec_count > 255 overflow in RAR4 .rev footer
    let mut over_rev = valid_rar4_rev.clone();
    over_rev[flen - 7] = 199; // data_count = 200
    over_rev[flen - 6] = 99; // rec_count = 100 -> 300 > 255
    over_rev[flen - 5] = 0;
    let over_crc = crc32fast::hash(&over_rev[..flen - 4]);
    over_rev[flen - 4..].copy_from_slice(&over_crc.to_le_bytes());
    let p_over = tmp.path().join("overflow.part01.rev");
    fs::write(&p_over, &over_rev).unwrap();
    assert!(parse_rar4_rev_volume(&p_over, None).is_err());

    // Case 3: Legacy RAR 3.0 filename with OOB rev_1based > rec_count or sum > 255
    let p_leg_oob = tmp.path().join("legacy_200_100_1.rev");
    fs::write(&p_leg_oob, vec![0u8; 64]).unwrap();
    assert!(parse_rar4_rev_volume(&p_leg_oob, None).is_err());

    // Case 4: RAR5 .rev with flipped payload byte -> CRC32 must reject it
    let r5_v1 = tmp.path().join("r5bad.part01.rar");
    let r5_v2 = tmp.path().join("r5bad.part02.rar");
    fs::write(&r5_v1, make_synthetic_rar5(4096, 11)).unwrap();
    fs::write(&r5_v2, make_synthetic_rar5(4096, 12)).unwrap();
    let r5_revs = create_rar5_rev_volumes(&[r5_v1, r5_v2], 1).unwrap();
    let mut r5_bytes = fs::read(&r5_revs[0]).unwrap();
    let mid = r5_bytes.len() / 2;
    r5_bytes[mid] ^= 0xFF;
    fs::write(&r5_revs[0], &r5_bytes).unwrap();
    assert!(parse_rar5_rev_volume(&r5_revs[0], None).is_err());

    // Case 5: CVE-2026-14191 crafted RAR5 `Rar!\x1aRev` with OOB rec_num < data_count and overflow
    let mut hbody = Vec::new();
    hbody.push(1u8); // version
    hbody.extend_from_slice(&40000u16.to_le_bytes()); // data_count
    hbody.extend_from_slice(&40000u16.to_le_bytes()); // rec_count -> 80000 > 65535
    hbody.extend_from_slice(&0u16.to_le_bytes()); // OOB rec_num < data_count
    hbody.extend_from_slice(&0u32.to_le_bytes()); // rev_crc
    let hsz = hbody.len() as u32;
    let mut hhash = crc32fast::Hasher::new();
    hhash.update(&hsz.to_le_bytes());
    hhash.update(&hbody);
    let bcrc = hhash.finalize();
    let mut crafted_r5 = Vec::new();
    crafted_r5.extend_from_slice(RAR5_REV_SIGN);
    crafted_r5.extend_from_slice(&bcrc.to_le_bytes());
    crafted_r5.extend_from_slice(&hsz.to_le_bytes());
    crafted_r5.extend_from_slice(&hbody);
    let p_crafted_r5 = tmp.path().join("crafted5.part01.rev");
    fs::write(&p_crafted_r5, &crafted_r5).unwrap();
    assert!(parse_rar5_rev_volume(&p_crafted_r5, None).is_err());

    // Case 6: Crafted RAR4 Protect+ header with overflowing total_blocks / rec_sectors
    let p_bad_rr = tmp.path().join("bad_rr.rar");
    let mut bad_rr = make_synthetic_rar4(2048, 7);
    let mut hdr = [0u8; 26];
    hdr[2] = RAR4_HEAD_PROTECT;
    hdr[3..5].copy_from_slice(&RAR4_LHD_LONG_BLOCK.to_le_bytes());
    hdr[5..7].copy_from_slice(&26u16.to_le_bytes());
    hdr[7..11].copy_from_slice(&u32::MAX.to_le_bytes());
    hdr[12..14].copy_from_slice(&u16::MAX.to_le_bytes());
    hdr[14..18].copy_from_slice(&u32::MAX.to_le_bytes());
    hdr[18..26].copy_from_slice(RAR4_PROTECT_MARK);
    let hcrc = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
    hdr[0..2].copy_from_slice(&hcrc.to_le_bytes());
    bad_rr.extend_from_slice(&hdr);
    fs::write(&p_bad_rr, &bad_rr).unwrap();
    assert_eq!(repair_rar4_recovery_record(&p_bad_rr, None).unwrap(), 0);

    // High-level repair must skip all malformed `.rev` files safely without panic or damage.
    let bad_dir = TempDir::new().unwrap();
    fs::write(bad_dir.path().join("x.part01.rar"), &d1).unwrap();
    fs::write(bad_dir.path().join("x.part01.rev"), &oob_rev).unwrap();
    fs::write(bad_dir.path().join("x.part02.rev"), &crafted_r5).unwrap();
    let rep = repair_rar_rev_volumes(bad_dir.path(), &[], None).unwrap();
    assert!(!rep.did_repair());
    assert_eq!(fs::read(bad_dir.path().join("x.part01.rar")).unwrap(), d1);
}

#[test]
fn test_rar_recovery_respects_cancellation_and_gf65536_inversion_cancel() {
    let tmp = TempDir::new().unwrap();
    let archive_path = tmp.path().join("cancel_test.rar");
    let orig = make_synthetic_rar4(16_384, 0x55);
    fs::write(&archive_path, &orig).unwrap();
    append_rar4_recovery_record(&archive_path, 4).unwrap();

    let cancel = AtomicBool::new(true);

    let err1 = repair_rar4_recovery_record(&archive_path, Some(&cancel)).unwrap_err();
    assert!(matches!(err1, NzbError::Cancelled));

    let err2 = repair_rar5_recovery_record(&archive_path, Some(&cancel)).unwrap_err();
    assert!(matches!(err2, NzbError::Cancelled));

    let err3 = repair_rar_rev_volumes(tmp.path(), &[], Some(&cancel)).unwrap_err();
    assert!(matches!(err3, NzbError::Cancelled));

    let err4 = attempt_rar_recovery(
        tmp.path(),
        std::slice::from_ref(&archive_path),
        Some(&cancel),
    )
    .unwrap_err();
    assert!(matches!(err4, NzbError::Cancelled));

    // Direct cancellation test during GF(2^16) Cauchy matrix inversion
    let rev_indices: Vec<usize> = (0..64).collect();
    let rows = build_cauchy_rows_gf65536(64, 64, &rev_indices, None).unwrap();
    let inv_err = invert_matrix_gf65536(rows, Some(&cancel)).unwrap_err();
    assert!(matches!(inv_err, NzbError::Cancelled));

    // Verify bounded stripe size stays within memory budget for large rev counts
    assert_eq!(bounded_rev_stripe_size(1), 256 * 1024);
    let large_stripe = bounded_rev_stripe_size(2000);
    assert!((4096..=8192).contains(&large_stripe));
    assert!(large_stripe.is_multiple_of(2));
    assert!(large_stripe * 2000 <= 16 * 1024 * 1024);
}

#[test]
fn test_rar4_legacy_30_rev_filename_reconstructs_missing_volume() {
    let tmp = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..18_000usize)
        .map(|i| (i.wrapping_mul(23)) as u8)
        .collect();
    let vol_names = vec![
        "oldset.rar".to_string(),
        "oldset.r00".to_string(),
        "oldset.r01".to_string(),
    ];
    let vols = create_rar4_volumes_real(
        &[("clip.dat", payload.as_slice())],
        tmp.path(),
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let orig_bytes: Vec<Vec<u8>> = vols.iter().map(|p| fs::read(p).unwrap()).collect();
    let max_vol_size = orig_bytes.iter().map(Vec::len).max().unwrap();

    // Build legacy RAR 3.0 `oldset_3_1_1.rev` (full-length BCH RS, no 7-byte footer).
    let rows = build_rar4_bch_rows_gf256(3, 1, &[0]).unwrap();
    let mut rev_data = vec![0u8; max_vol_size];
    for (d, vb) in orig_bytes.iter().enumerate() {
        let mut padded = vb.clone();
        padded.resize(max_vol_size, 0);
        gf256_mul_acc(&mut rev_data, &padded, rows[0][d]);
    }
    fs::write(tmp.path().join("oldset_3_1_1.rev"), &rev_data).unwrap();

    // Remove the shorter final volume `oldset.r01` and reconstruct bit-exact!
    fs::remove_file(&vols[2]).unwrap();
    let rep = repair_rar_rev_volumes(tmp.path(), &vols[..2], None).unwrap();
    assert!(rep.did_repair());
    assert_eq!(rep.reconstructed_volumes, vec![vols[2].clone()]);
    assert_eq!(fs::read(&vols[2]).unwrap(), orig_bytes[2]);
}

#[test]
fn test_crc64_ecma_vectors() {
    // Standard CRC-64/XZ (ECMA-182 reflected, init = !0, xorout = !0) check value.
    assert_eq!(crc64_ecma_std(b""), 0);
    assert_eq!(crc64_ecma_std(b"123456789"), 0x995D_C9BB_DF19_39FA);

    // Uninverted ECMA-182 reflected CRC-64 (init = 0, xorout = 0) used by RAR5 {RB} data hashes.
    assert_eq!(crc64_ecma_uninit(b""), 0);
    assert_eq!(crc64_ecma_uninit(b"123456789"), 0x2B9C_7EE4_E278_0C8A);

    // Incremental update must match one-shot computation across arbitrary split boundaries.
    let sample: Vec<u8> = (0..1024usize)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 2)) & 0xFF) as u8)
        .collect();
    let mut state_std = !0u64;
    let mut state_uninit = 0u64;
    for chunk in sample.chunks(37) {
        state_std = crc64_ecma_update(state_std, chunk);
        state_uninit = crc64_ecma_update(state_uninit, chunk);
    }
    assert_eq!(!state_std, crc64_ecma_std(&sample));
    assert_eq!(state_uninit, crc64_ecma_uninit(&sample));
}

/// Builds a synthetic RAR5 protected prefix (without `HEAD_ENDARC`) suitable for attaching an
/// official `{RB}` recovery record.
fn make_synthetic_rar5_prefix(payload_len: usize, seed: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(payload_len + 64);
    buf.extend_from_slice(RAR5_SIGNATURE);
    let mut mbody = Vec::new();
    write_vint(RAR5_HEAD_MAIN, &mut mbody);
    write_vint(0, &mut mbody);
    write_vint(RAR5_MHFL_PROTECT, &mut mbody);
    buf.extend_from_slice(&wrap_rar5_block(&mbody));

    let mut payload = Vec::with_capacity(payload_len);
    for i in 0..payload_len {
        payload.push(seed.wrapping_add((i.wrapping_mul(53) ^ (i >> 3)) as u8));
    }
    let mut fbody = Vec::new();
    write_vint(2, &mut fbody); // HEAD_FILE
    write_vint(RAR5_HFL_DATA, &mut fbody);
    write_vint(payload.len() as u64, &mut fbody);
    write_vint(RAR5_FHFL_CRC32, &mut fbody);
    write_vint(payload.len() as u64, &mut fbody);
    write_vint(0o644, &mut fbody);
    fbody.extend_from_slice(&crc32fast::hash(&payload).to_le_bytes());
    write_vint(0, &mut fbody);
    write_vint(1, &mut fbody);
    write_vint(8, &mut fbody);
    fbody.extend_from_slice(b"data.bin");
    buf.extend_from_slice(&wrap_rar5_block(&fbody));
    buf.extend_from_slice(&payload);
    buf
}

#[derive(Debug, Clone, Copy)]
struct RbBlockLayout {
    rel_off: usize,
    slice_offset: u64,
    rec_idx: usize,
}

struct WrappedRbArchive {
    bytes: Vec<u8>,
    rr_hdr_off: usize,
    rb_payload_off: usize,
    layout: Vec<RbBlockLayout>,
}

/// Builds spec-exact official RAR5 `{RB}` recovery blocks covering `protected_prefix`.
/// Returns `(rb_payload, block_layouts)`.
fn build_rar5_rb_payload(
    protected_prefix: &[u8],
    sector_size: usize,
    max_slice_len: usize,
    n_rec: usize,
    rr_id: [u8; 8],
) -> (Vec<u8>, Vec<RbBlockLayout>) {
    assert!(sector_size >= 2 && sector_size.is_multiple_of(2));
    assert!(max_slice_len >= 2 && max_slice_len.is_multiple_of(2));
    let protected_size = protected_prefix.len() as u64;
    let n_data = protected_size.div_ceil(sector_size as u64) as usize;
    let rec_indices: Vec<usize> = (0..n_rec).collect();
    let rs_rows = build_cauchy_rows_gf65536(n_data, n_rec, &rec_indices, None).unwrap();

    let mut stripes: Vec<(u64, usize)> = Vec::new();
    let mut soff = 0usize;
    while soff < sector_size {
        let slen = (sector_size - soff).min(max_slice_len);
        stripes.push((soff as u64, slen));
        soff += slen;
    }

    let header_size = (RAR5_RB_FIXED_HEADER_LEN + (n_data + 1) * 8) as u32;
    let total_rec_slice_bytes: u64 = stripes
        .iter()
        .map(|&(_, slen)| (header_size as u64) + (slen as u64))
        .sum();

    // Precompute per-stripe hashes and Cauchy GF(2^16) parity slices.
    let mut stripe_data: Vec<(Vec<u64>, Vec<Vec<u8>>, u32)> = Vec::with_capacity(stripes.len());
    for &(slice_offset, slice_len) in &stripes {
        let mut hashes = Vec::with_capacity(n_data);
        let mut parities = vec![vec![0u8; slice_len]; n_rec];
        let mut padded = vec![0u8; slice_len];
        let mut last_slice_len = 0u32;

        for s in 0..n_data {
            let off = (s as u64) * (sector_size as u64) + slice_offset;
            if off >= protected_size {
                hashes.push(0u64);
                if s + 1 == n_data {
                    last_slice_len = 0;
                }
                continue;
            }
            let actual_len = (protected_size - off).min(slice_len as u64) as usize;
            let raw = &protected_prefix[off as usize..off as usize + actual_len];
            hashes.push(crc64_ecma_uninit(raw));
            if s + 1 == n_data {
                last_slice_len = actual_len as u32;
            }
            padded[..actual_len].copy_from_slice(raw);
            if actual_len < slice_len {
                padded[actual_len..].fill(0);
            }
            for (parity, rs_row) in parities.iter_mut().zip(&rs_rows) {
                gf65536_mul_acc(parity, &padded, rs_row[s]);
            }
        }
        stripe_data.push((hashes, parities, last_slice_len));
    }

    let mut payload = Vec::new();
    let mut layout = Vec::new();
    for r in 0..n_rec {
        for (si, &(slice_offset, slice_len)) in stripes.iter().enumerate() {
            let (ref hashes, ref parities, last_slice_len) = stripe_data[si];
            let rec_block_size = header_size + (slice_len as u32);
            let mut blk = Vec::with_capacity(rec_block_size as usize);
            blk.extend_from_slice(RAR5_RB_MAGIC);
            blk.extend_from_slice(&0u64.to_le_bytes()); // block_crc64 placeholder
            blk.extend_from_slice(&rec_block_size.to_le_bytes());
            blk.extend_from_slice(&header_size.to_le_bytes());
            blk.push(1); // version
            blk.push(1); // subtype
            blk.extend_from_slice(&slice_offset.to_le_bytes());
            blk.extend_from_slice(&last_slice_len.to_le_bytes());
            blk.extend_from_slice(&protected_size.to_le_bytes());
            blk.extend_from_slice(&(sector_size as u64).to_le_bytes());
            blk.extend_from_slice(&total_rec_slice_bytes.to_le_bytes());
            blk.extend_from_slice(&(n_data as u16).to_le_bytes());
            blk.extend_from_slice(&(n_rec as u16).to_le_bytes());
            blk.extend_from_slice(&(r as u16).to_le_bytes());
            for &h in hashes {
                blk.extend_from_slice(&h.to_le_bytes());
            }
            blk.extend_from_slice(&rr_id);
            blk.extend_from_slice(&parities[r]);
            assert_eq!(blk.len(), rec_block_size as usize);
            let crc = crc64_ecma_std(&blk[12..]);
            blk[4..12].copy_from_slice(&crc.to_le_bytes());

            let blk_off = payload.len();
            payload.extend_from_slice(&blk);
            layout.push(RbBlockLayout {
                rel_off: blk_off,
                slice_offset,
                rec_idx: r,
            });
        }
    }

    (payload, layout)
}

/// Wraps `protected_prefix` + `{RB}` payload into a full plain RAR5 archive with `HEAD_SERVICE "RR"`
/// and `HEAD_ENDARC`.
fn wrap_rar5_with_rb(
    protected_prefix: &[u8],
    sector_size: usize,
    max_slice_len: usize,
    n_rec: usize,
    rr_id: [u8; 8],
) -> WrappedRbArchive {
    let (rb_payload, layout) =
        build_rar5_rb_payload(protected_prefix, sector_size, max_slice_len, n_rec, rr_id);

    let mut subdata_rec = Vec::new();
    write_vint(RAR5_FHEXTRA_SUBDATA, &mut subdata_rec);
    write_vint(10, &mut subdata_rec);
    let mut extra_buf = Vec::new();
    write_vint(subdata_rec.len() as u64, &mut extra_buf);
    extra_buf.extend_from_slice(&subdata_rec);

    let mut sbody = Vec::new();
    write_vint(RAR5_HEAD_SERVICE, &mut sbody);
    write_vint(RAR5_HFL_EXTRA | RAR5_HFL_DATA, &mut sbody);
    write_vint(extra_buf.len() as u64, &mut sbody);
    write_vint(rb_payload.len() as u64, &mut sbody);
    write_vint(0, &mut sbody); // file_flags (real rar5 RR omits FHFL_CRC32)
    write_vint(rb_payload.len() as u64, &mut sbody);
    write_vint(0, &mut sbody); // attrs
    write_vint(0, &mut sbody); // store
    write_vint(1, &mut sbody); // Unix
    write_vint(2, &mut sbody);
    sbody.extend_from_slice(b"RR");
    sbody.extend_from_slice(&extra_buf);
    let svc_hdr = wrap_rar5_block(&sbody);

    let mut ebody = Vec::new();
    write_vint(RAR5_HEAD_ENDARC, &mut ebody);
    write_vint(0, &mut ebody);
    write_vint(0, &mut ebody);
    let endarc = wrap_rar5_block(&ebody);

    let rr_hdr_off = protected_prefix.len();
    let rb_payload_off = rr_hdr_off + svc_hdr.len();

    let mut out = Vec::with_capacity(rb_payload_off + rb_payload.len() + endarc.len());
    out.extend_from_slice(protected_prefix);
    out.extend_from_slice(&svc_hdr);
    out.extend_from_slice(&rb_payload);
    out.extend_from_slice(&endarc);
    WrappedRbArchive {
        bytes: out,
        rr_hdr_off,
        rb_payload_off,
        layout,
    }
}

#[test]
fn test_rar5_rb_single_stripe_burst_header_and_mixed_damage() {
    let tmp = TempDir::new().unwrap();
    let archive_path = tmp.path().join("single_stripe_rb.rar");

    // Non-sector-aligned archive (~66 KiB) with 1014-byte sectors and 6 recovery blocks.
    let prefix = make_synthetic_rar5_prefix(66_013, 0x3A);
    let protected_size = prefix.len();
    let sector_size = 1014usize;
    assert_ne!(
        protected_size % sector_size,
        0,
        "final sector must be unpadded/partial"
    );
    let WrappedRbArchive {
        bytes: intact,
        rr_hdr_off,
        rb_payload_off,
        layout,
    } = wrap_rar5_with_rb(&prefix, sector_size, 65_536, 6, *b"TESTRR01");
    fs::write(&archive_path, &intact).unwrap();

    // Intact archive reports 0 repaired sectors and discovers 1 stripe.
    assert!(parse_any_rar_volume(&intact).is_ok());
    assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);
    {
        let mut f = File::open(&archive_path).unwrap();
        let rec = find_rar5_rb_record(&mut f, intact.len() as u64, None)
            .unwrap()
            .expect("must discover {RB} record");
        assert_eq!(rec.protected_size, protected_size as u64);
        assert_eq!(rec.stripes.len(), 1);
        assert_eq!(rec.stripes[0].slice_offset, 0);
        assert_eq!(rec.stripes[0].slice_len, sector_size);
    }

    // Case 1: 2500-byte contiguous burst starting at offset 0 (destroying RAR5 signature +
    // HEAD_MAIN across 3 sectors) PLUS final unpadded partial sector -> 4 damaged sectors <= 6.
    let mut burst = intact.clone();
    for b in &mut burst[0..2500] {
        *b ^= 0xD5;
    }
    burst[protected_size - 1] ^= 0x7F;
    burst[protected_size - 17] ^= 0x3C;
    fs::write(&archive_path, &burst).unwrap();

    let report =
        attempt_rar_recovery(tmp.path(), std::slice::from_ref(&archive_path), None).unwrap();
    assert!(report.did_repair());
    assert_eq!(report.repaired_sectors, 4);
    assert_eq!(fs::read(&archive_path).unwrap(), intact);

    // Case 2: Simultaneous data sector corruption (3 sectors) + {RB} block corruption (2 blocks:
    // rec_idx 0 bad CRC64 and rec_idx 2 bad rec_block_size) + HEAD_SERVICE "RR" header corruption.
    let mut mixed = intact.clone();
    for &s in &[0usize, 12, 40] {
        mixed[s * sector_size + 33] ^= 0xAB;
    }
    // Corrupt HEAD_SERVICE "RR" header (outside protected range).
    mixed[rr_hdr_off + 2] ^= 0xFF;
    // Corrupt rec_idx 0 parity byte (breaks CRC-64) and rec_idx 2 header rec_block_size.
    mixed[rb_payload_off + layout[0].rel_off + 100] ^= 0xEE;
    mixed[rb_payload_off + layout[2].rel_off + 12] ^= 0xFF;
    fs::write(&archive_path, &mixed).unwrap();

    let repaired_mixed = repair_rar5_recovery_record(&archive_path, None).unwrap();
    assert_eq!(repaired_mixed, 3);
    let after = fs::read(&archive_path).unwrap();
    assert_eq!(&after[..protected_size], &intact[..protected_size]);
    assert!(verify_rar5_archive_structure(&archive_path, None).unwrap());
    assert!(parse_any_rar_volume(&after).is_ok());

    // Case 3: Unrepairable damage (7 damaged data sectors > 6 recovery blocks):
    // original file must remain byte-identical and return Ok(0).
    let mut unrep = intact.clone();
    for s in 0..7usize {
        unrep[s * sector_size + 5] ^= 0x99;
    }
    fs::write(&archive_path, &unrep).unwrap();
    assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);
    assert_eq!(fs::read(&archive_path).unwrap(), unrep);

    // Case 4: Unrepairable mixed damage (4 damaged data sectors + 3 corrupted {RB} blocks ->
    // only 3 intact {RB} blocks < 4 needed): must leave file byte-identical.
    let mut mixed_unrep = intact.clone();
    for s in 1..5usize {
        mixed_unrep[s * sector_size + 9] ^= 0x42;
    }
    for blk in &layout[0..3] {
        mixed_unrep[rb_payload_off + blk.rel_off + 25] ^= 0xFF;
    }
    fs::write(&archive_path, &mixed_unrep).unwrap();
    assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);
    assert_eq!(fs::read(&archive_path).unwrap(), mixed_unrep);
}

#[test]
fn test_rar5_rb_multi_stripe_repair_and_short_final_sector() {
    let tmp = TempDir::new().unwrap();

    // Case A: Multi-stripe (`slice_offset = 0` of 65536B + `slice_offset = 65536` of 13110B,
    // total `sector_size = 78646`) where the final sector has a partial slice in stripe 1.
    let sector_size = 78_646usize;
    let max_slice = 65_536usize;
    // 4 full sectors + 70_000 bytes in sector 4 (reaches into stripe 1 by 4464 bytes).
    let prefix_a = make_synthetic_rar5_prefix(4 * sector_size + 70_000, 0x61);
    let WrappedRbArchive {
        bytes: intact_a,
        rb_payload_off: rb_off_a,
        layout: layout_a,
        ..
    } = wrap_rar5_with_rb(&prefix_a, sector_size, max_slice, 3, *b"MULTIST1");
    let path_a = tmp.path().join("multi_stripe_a.rar");
    fs::write(&path_a, &intact_a).unwrap();

    {
        let mut f = File::open(&path_a).unwrap();
        let rec = find_rar5_rb_record(&mut f, intact_a.len() as u64, None)
            .unwrap()
            .expect("must discover 2-stripe {RB} record");
        assert_eq!(rec.stripes.len(), 2);
        assert_eq!(
            (rec.stripes[0].slice_offset, rec.stripes[0].slice_len),
            (0, 65_536)
        );
        assert_eq!(
            (rec.stripes[1].slice_offset, rec.stripes[1].slice_len),
            (65_536, sector_size - 65_536)
        );
    }

    // Corrupt a burst spanning the 65536 stripe boundary in sector 0, offset 0 (signature),
    // sector 2 across both stripes, AND the partial final sector in stripe 1, while also
    // corrupting rec_idx 0 of stripe 0 and rec_idx 1 of stripe 1 (leaving 2 intact recs per stripe
    // for 2 damaged sectors in stripe 0 and 2 damaged sectors in stripe 1!).
    let mut bad_a = intact_a.clone();
    for b in &mut bad_a[0..256] {
        *b ^= 0xAA; // sector 0, stripe 0
    }
    for b in &mut bad_a[65_000..66_000] {
        *b ^= 0x55; // sector 0, straddling stripe 0 & stripe 1
    }
    bad_a[2 * sector_size + 1234] ^= 0x77; // sector 2, stripe 0 (2 damaged in stripe 0: s=0,2)
    bad_a[prefix_a.len() - 5] ^= 0x88; // last sector (s=4), stripe 1 (2 damaged in stripe 1: s=0,4)
    for blk in &layout_a {
        if (blk.slice_offset == 0 && blk.rec_idx == 0)
            || (blk.slice_offset == 65_536 && blk.rec_idx == 1)
        {
            bad_a[rb_off_a + blk.rel_off + 40] ^= 0xFF;
        }
    }
    fs::write(&path_a, &bad_a).unwrap();

    let repaired_a = repair_rar5_recovery_record(&path_a, None).unwrap();
    assert_eq!(repaired_a, 4); // 2 in stripe 0 + 2 in stripe 1
    let after_a = fs::read(&path_a).unwrap();
    assert_eq!(&after_a[..prefix_a.len()], &intact_a[..prefix_a.len()]);

    // Destroy ALL {RB} blocks of stripe 1 -> incomplete `[0..sector_size)` coverage must abort
    // cleanly without touching the file!
    let mut missing_stripe = intact_a.clone();
    missing_stripe[10] ^= 0xFF; // repairable if coverage were complete
    for blk in &layout_a {
        if blk.slice_offset == 65_536 {
            missing_stripe[rb_off_a + blk.rel_off + 16] ^= 0xFF;
        }
    }
    fs::write(&path_a, &missing_stripe).unwrap();
    assert_eq!(repair_rar5_recovery_record(&path_a, None).unwrap(), 0);
    assert_eq!(fs::read(&path_a).unwrap(), missing_stripe);

    // Case B: Final sector ends BEFORE `slice_offset = 65536`, so in stripe 1 the final sector has
    // `off >= protected_size` (0 actual bytes, hash == 0u64).
    let prefix_b = make_synthetic_rar5_prefix(3 * sector_size + 12_345, 0x29);
    assert!(prefix_b.len() % sector_size < 65_536);
    let intact_b = wrap_rar5_with_rb(&prefix_b, sector_size, max_slice, 2, *b"SHORTFN2").bytes;
    let path_b = tmp.path().join("multi_stripe_short_last.rar");
    let mut bad_b = intact_b.clone();
    bad_b[0] ^= 0xFF; // sector 0 stripe 0
    bad_b[sector_size + 70_000] ^= 0xEE; // sector 1 stripe 1
    bad_b[prefix_b.len() - 1] ^= 0xCC; // last sector stripe 0 (does not exist in stripe 1)
    fs::write(&path_b, &bad_b).unwrap();

    let repaired_b = repair_rar5_recovery_record(&path_b, None).unwrap();
    assert_eq!(repaired_b, 3);
    assert_eq!(fs::read(&path_b).unwrap(), intact_b);

    // Case C: Large single-stripe `slice_len = 160_000` (> 128 KiB scratch buffer) to exercise
    // the streaming CRC-64 verification path in `validate_rb_block_at`, PLUS a spoofed valid
    // `{RB}` block embedded inside the archive payload before the real RR record.
    let large_sector = 160_000usize;
    let mut prefix_c = make_synthetic_rar5_prefix(2 * large_sector + 12_345, 0x4D);
    // Embed a smaller CRC-valid spoofed {RB} block inside payload bytes (not overlapping headers).
    let spoof_prefix = prefix_c[..2048].to_vec();
    let (spoof_rb, _) = build_rar5_rb_payload(&spoof_prefix, 1024, 65_536, 1, *b"SPOOFBLK");
    assert!(2048 + spoof_rb.len() < prefix_c.len());
    prefix_c[4096..4096 + spoof_rb.len()].copy_from_slice(&spoof_rb);
    let intact_c = wrap_rar5_with_rb(&prefix_c, large_sector, large_sector, 2, *b"BIGSLICE").bytes;
    let path_c = tmp.path().join("large_slice_and_spoof.rar");
    let mut bad_c = intact_c.clone();
    bad_c[0] ^= 0xFF; // forces full-file fallback scan (which encounters the spoofed {RB} block!)
    bad_c[large_sector + 90_000] ^= 0xAA;
    fs::write(&path_c, &bad_c).unwrap();
    let repaired_c = repair_rar5_recovery_record(&path_c, None).unwrap();
    assert_eq!(repaired_c, 2);
    assert_eq!(fs::read(&path_c).unwrap(), intact_c);
}

#[test]
fn test_rar5_rb_encrypted_header_hp_repair() {
    let tmp = TempDir::new().unwrap();
    let archive_path = tmp.path().join("encrypted_hp_rb.rar");

    // Build a synthetic `-hp` RAR5 archive: RAR5_SIGNATURE + valid CRC32-verified HEAD_CRYPT at
    // offset 8 + opaque AES-encrypted headers/data + 48-byte encrypted RR header + plaintext {RB}.
    let mut hp_prefix = Vec::new();
    hp_prefix.extend_from_slice(RAR5_SIGNATURE);
    let mut cbody = Vec::new();
    write_vint(RAR5_HEAD_CRYPT, &mut cbody);
    write_vint(0, &mut cbody); // head_flags
    write_vint(0, &mut cbody); // enc_version = 0 (AES-256)
    write_vint(0, &mut cbody); // enc_flags
    cbody.push(15); // lg2_count
    cbody.extend_from_slice(&[0x11u8; 16]); // salt
    hp_prefix.extend_from_slice(&wrap_rar5_block(&cbody));
    for i in 0..32_768usize {
        hp_prefix.push(((i.wrapping_mul(73) ^ (i >> 4)) & 0xFF) as u8);
    }

    let (rb_payload, _) = build_rar5_rb_payload(&hp_prefix, 1024, 65_536, 4, *b"HPRR5BLK");
    let mut intact_hp = hp_prefix.clone();
    intact_hp.extend_from_slice(&[0xA5u8; 48]); // opaque AES-encrypted HEAD_SERVICE "RR"
    intact_hp.extend_from_slice(&rb_payload);
    intact_hp.extend_from_slice(&[0x5Au8; 32]); // opaque AES-encrypted HEAD_ENDARC

    fs::write(&archive_path, &intact_hp).unwrap();
    assert!(
        verify_rar5_archive_structure(&archive_path, None).unwrap(),
        "-hp archive must pass verify_rar5_archive_structure"
    );
    assert_eq!(repair_rar5_recovery_record(&archive_path, None).unwrap(), 0);

    // Destroy offset 0..1024 (wiping RAR5_SIGNATURE + HEAD_CRYPT!) AND mid-archive sector 10.
    let mut damaged_hp = intact_hp.clone();
    for b in &mut damaged_hp[0..1024] {
        *b ^= 0xFF;
    }
    for b in &mut damaged_hp[10 * 1024..10 * 1024 + 512] {
        *b ^= 0x33;
    }
    fs::write(&archive_path, &damaged_hp).unwrap();

    let repaired = repair_rar5_recovery_record(&archive_path, None).unwrap();
    assert_eq!(repaired, 2);
    assert_eq!(fs::read(&archive_path).unwrap(), intact_hp);
    assert!(verify_rar5_archive_structure(&archive_path, None).unwrap());
}

fn find_external_tool(name: &str) -> Option<std::path::PathBuf> {
    for dir in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        let cand = std::path::Path::new(dir).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|p| p.join(name))
            .find(|cand| cand.is_file())
    })
}

#[test]
fn test_rar5_rb_real_rar_cli_interop() {
    use std::process::Command;

    let (Some(rar_bin), Some(unrar_bin)) = (find_external_tool("rar"), find_external_tool("unrar"))
    else {
        // Gracefully skip on environments without external `rar`/`unrar` binaries.
        return;
    };

    let tmp = TempDir::new().unwrap();

    // Deterministic high-entropy payload helper (incompressible so -m3 keeps realistic size).
    let make_payload = |len: usize, mut state: u64| -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            out.push((state >> 56) as u8);
        }
        out
    };

    // ------------------------------------------------------------------------
    // 1. Real 64 KiB `-ma5 -m3 -rr10%`: 2048B burst at offset 0 + mid-archive burst
    // ------------------------------------------------------------------------
    {
        let payload = make_payload(64 * 1024, 0xCAFE_BABE_1234_5678);
        let src_file = tmp.path().join("payload64k.bin");
        let arc_path = tmp.path().join("real64k.rar");
        fs::write(&src_file, &payload).unwrap();

        let status = Command::new(&rar_bin)
            .args(["a", "-ep", "-idq", "-ma5", "-m3", "-rr10%"])
            .arg(&arc_path)
            .arg(&src_file)
            .status()
            .unwrap();
        assert!(status.success(), "rar a -ma5 -m3 -rr10% failed");

        let orig = fs::read(&arc_path).unwrap();
        assert_eq!(repair_rar5_recovery_record(&arc_path, None).unwrap(), 0);

        // Corrupt 2048-byte burst at offset 0 (destroying signature + headers) + 1024-byte burst mid-archive.
        let mut damaged = orig.clone();
        for b in &mut damaged[0..2048] {
            *b ^= 0xA5;
        }
        for b in &mut damaged[32_768..33_792] {
            *b ^= 0x5A;
        }
        fs::write(&arc_path, &damaged).unwrap();

        let repaired = repair_rar5_recovery_record(&arc_path, None).unwrap();
        assert!(
            repaired >= 4,
            "expected >= 4 repaired sectors, got {repaired}"
        );
        assert_eq!(fs::read(&arc_path).unwrap(), orig);

        let unrar_status = Command::new(&unrar_bin)
            .args(["t", "-idq"])
            .arg(&arc_path)
            .status()
            .unwrap();
        assert!(unrar_status.success(), "unrar t failed after {{RB}} repair");

        let extract_dir = tmp.path().join("extract_64k");
        let outcome = crate::archive::extract_archive_set(
            &arc_path,
            std::slice::from_ref(&arc_path),
            &extract_dir,
            false,
            &[],
        )
        .unwrap();
        assert!(
            matches!(outcome, crate::archive::ExtractOutcome::Success(_)),
            "expected clean extraction, got {outcome:?}"
        );
        assert_eq!(
            fs::read(extract_dir.join("payload64k.bin")).unwrap(),
            payload
        );
    }

    // ------------------------------------------------------------------------
    // 2. Real 14 MiB `-ma5 -m0 -rr5%` (multi-stripe: sector_size > 65536, 2 stripes!)
    // ------------------------------------------------------------------------
    {
        let payload = make_payload(14 * 1024 * 1024, 0x0123_4567_89AB_CDEF);
        let src_file = tmp.path().join("payload14m.bin");
        let arc_path = tmp.path().join("real14m.rar");
        fs::write(&src_file, &payload).unwrap();

        let status = Command::new(&rar_bin)
            .args(["a", "-ep", "-idq", "-ma5", "-m0", "-rr5%"])
            .arg(&arc_path)
            .arg(&src_file)
            .status()
            .unwrap();
        assert!(status.success(), "rar a -ma5 -m0 -rr5% failed");

        let orig = fs::read(&arc_path).unwrap();
        let (sector_size, protected_size) = {
            let mut f = File::open(&arc_path).unwrap();
            let rec = find_rar5_rb_record(&mut f, orig.len() as u64, None)
                .unwrap()
                .expect("14 MiB archive must have multi-stripe {RB} record");
            assert!(
                rec.stripes.len() >= 2,
                "expected multi-stripe (>65536 sector_size), got {} stripe(s)",
                rec.stripes.len()
            );
            assert_eq!(rec.stripes[0].slice_offset, 0);
            assert_eq!(rec.stripes[1].slice_offset, 65_536);
            (rec.sector_size as usize, rec.protected_size as usize)
        };

        // Corrupt bytes spanning BOTH stripes: offset 0 (stripe 0), across the 65536 boundary in
        // sector 1 (both stripes), and inside stripe 1 of sector 50, plus the final protected byte.
        let mut damaged = orig.clone();
        for b in &mut damaged[0..1024] {
            *b ^= 0xFF;
        }
        let s1_boundary = sector_size + 65_536;
        for b in &mut damaged[s1_boundary - 512..s1_boundary + 512] {
            *b ^= 0xC3;
        }
        damaged[50 * sector_size + 65_536 + 100] ^= 0x7E;
        damaged[protected_size - 1] ^= 0x3C;
        fs::write(&arc_path, &damaged).unwrap();

        let repaired = repair_rar5_recovery_record(&arc_path, None).unwrap();
        assert!(
            repaired >= 4,
            "expected repairs across both stripes, got {repaired}"
        );
        assert_eq!(fs::read(&arc_path).unwrap(), orig);

        let unrar_status = Command::new(&unrar_bin)
            .args(["t", "-idq"])
            .arg(&arc_path)
            .status()
            .unwrap();
        assert!(
            unrar_status.success(),
            "unrar t failed on repaired 14 MiB multi-stripe archive"
        );
    }

    // ------------------------------------------------------------------------
    // 3. Real 64 KiB `-ma5 -hpSecret123 -rr10%`: 1024B burst at offset 0
    // ------------------------------------------------------------------------
    {
        let payload = make_payload(64 * 1024, 0xDEAD_BEEF_F00D_FACE);
        let src_file = tmp.path().join("secret64k.bin");
        let arc_path = tmp.path().join("real_hp.rar");
        fs::write(&src_file, &payload).unwrap();

        let status = Command::new(&rar_bin)
            .args(["a", "-ep", "-idq", "-ma5", "-hpSecret123", "-rr10%"])
            .arg(&arc_path)
            .arg(&src_file)
            .status()
            .unwrap();
        assert!(status.success(), "rar a -ma5 -hpSecret123 -rr10% failed");

        let orig = fs::read(&arc_path).unwrap();
        assert!(verify_rar5_archive_structure(&arc_path, None).unwrap());

        // Corrupt 1024-byte contiguous burst at offset 0 (destroying signature + HEAD_CRYPT).
        let mut damaged = orig.clone();
        for b in &mut damaged[0..1024] {
            *b ^= 0xEE;
        }
        fs::write(&arc_path, &damaged).unwrap();

        let repaired = repair_rar5_recovery_record(&arc_path, None).unwrap();
        assert!(repaired >= 1, "expected repaired sectors on -hp archive");
        assert_eq!(fs::read(&arc_path).unwrap(), orig);

        let unrar_status = Command::new(&unrar_bin)
            .args(["t", "-idq", "-pSecret123"])
            .arg(&arc_path)
            .status()
            .unwrap();
        assert!(
            unrar_status.success(),
            "unrar t -pSecret123 failed after -hp {{RB}} repair"
        );

        let extract_dir = tmp.path().join("extract_hp");
        let passwords = vec![crate::archive::PasswordCandidate {
            source: "manual".to_string(),
            value: "Secret123".to_string(),
        }];
        let outcome = crate::archive::extract_archive_set(
            &arc_path,
            std::slice::from_ref(&arc_path),
            &extract_dir,
            false,
            &passwords,
        )
        .unwrap();
        assert!(
            matches!(outcome, crate::archive::ExtractOutcome::Success(_)),
            "expected clean -hp extraction, got {outcome:?}"
        );
        assert_eq!(
            fs::read(extract_dir.join("secret64k.bin")).unwrap(),
            payload
        );
    }

    // ------------------------------------------------------------------------
    // 4. Real 64 KiB `-ma5 -m3 -rr10%`: simultaneous data + `{RB}` + `HEAD_SERVICE "RR"` header
    //    corruption -> repaired prefix passes BOTH `unrar t` AND `extract_archive_set`!
    // ------------------------------------------------------------------------
    {
        let payload = make_payload(64 * 1024, 0x1122_3344_5566_7788);
        let src_file = tmp.path().join("mixed_real.bin");
        let arc_path = tmp.path().join("real_mixed_rr_hdr.rar");
        fs::write(&src_file, &payload).unwrap();

        let status = Command::new(&rar_bin)
            .args(["a", "-ep", "-idq", "-ma5", "-m3", "-rr10%"])
            .arg(&arc_path)
            .arg(&src_file)
            .status()
            .unwrap();
        assert!(status.success(), "rar a failed for mixed RR header test");

        let orig = fs::read(&arc_path).unwrap();
        let rb_pos = orig
            .windows(4)
            .position(|w| w == RAR5_RB_MAGIC)
            .expect("must locate {RB} in real rar5 archive");
        let mut damaged = orig.clone();
        // Corrupt data at offset 0 (signature) + mid-archive, corrupt HEAD_SERVICE "RR" header
        // right before the first `{RB}` block, and corrupt the first `{RB}` block itself.
        for b in &mut damaged[0..512] {
            *b ^= 0xAA;
        }
        damaged[20_000] ^= 0x55;
        damaged[rb_pos - 10] ^= 0xFF; // HEAD_SERVICE "RR" header
        damaged[rb_pos + 30] ^= 0xFF; // first {RB} block
        fs::write(&arc_path, &damaged).unwrap();

        let repaired = repair_rar5_recovery_record(&arc_path, None).unwrap();
        assert!(repaired >= 2);

        let unrar_status = Command::new(&unrar_bin)
            .args(["t", "-idq"])
            .arg(&arc_path)
            .status()
            .unwrap();
        assert!(
            unrar_status.success(),
            "unrar t failed after mixed data+RR-header+{{RB}} repair"
        );

        let extract_dir = tmp.path().join("extract_mixed_real");
        let outcome = crate::archive::extract_archive_set(
            &arc_path,
            std::slice::from_ref(&arc_path),
            &extract_dir,
            false,
            &[],
        )
        .unwrap();
        assert!(
            matches!(outcome, crate::archive::ExtractOutcome::Success(_)),
            "expected clean extraction after mixed RR header repair, got {outcome:?}"
        );
        assert_eq!(
            fs::read(extract_dir.join("mixed_real.bin")).unwrap(),
            payload
        );
    }

    // ------------------------------------------------------------------------
    // 5. Real multi-volume `-ma5 -m0 -v50k -rr10%`: corrupt volume 1 + volume 2
    // ------------------------------------------------------------------------
    {
        let mv_dir = tmp.path().join("mv_test");
        fs::create_dir_all(&mv_dir).unwrap();
        let payload = make_payload(120_000, 0x9988_7766_5544_3322);
        let src_file = mv_dir.join("mv_data.bin");
        let arc_base = mv_dir.join("mvset.rar");
        fs::write(&src_file, &payload).unwrap();

        let status = Command::new(&rar_bin)
            .args(["a", "-ep", "-idq", "-ma5", "-m0", "-v50k", "-rr10%"])
            .arg(&arc_base)
            .arg(&src_file)
            .status()
            .unwrap();
        assert!(status.success(), "rar a -v50k -rr10% failed");

        let mut vols: Vec<std::path::PathBuf> = fs::read_dir(&mv_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "rar"))
            .collect();
        vols.sort();
        assert!(vols.len() >= 3, "expected >=3 volumes, got {}", vols.len());

        let orig_v0 = fs::read(&vols[0]).unwrap();
        let orig_v1 = fs::read(&vols[1]).unwrap();

        let mut bad_v0 = orig_v0.clone();
        for b in &mut bad_v0[0..1024] {
            *b ^= 0xBB;
        }
        fs::write(&vols[0], &bad_v0).unwrap();

        let mut bad_v1 = orig_v1.clone();
        for b in &mut bad_v1[10_000..11_024] {
            *b ^= 0xCC;
        }
        fs::write(&vols[1], &bad_v1).unwrap();

        let report = attempt_rar_recovery(&mv_dir, &vols, None).unwrap();
        assert!(report.did_repair());
        assert_eq!(report.repaired_volumes.len(), 2);
        assert_eq!(fs::read(&vols[0]).unwrap(), orig_v0);
        assert_eq!(fs::read(&vols[1]).unwrap(), orig_v1);

        let extract_dir = tmp.path().join("extract_mv");
        let outcome =
            crate::archive::extract_archive_set(&vols[0], &vols, &extract_dir, false, &[]).unwrap();
        assert!(
            matches!(outcome, crate::archive::ExtractOutcome::Success(_)),
            "expected clean multi-volume extraction, got {outcome:?}"
        );
        assert_eq!(fs::read(extract_dir.join("mv_data.bin")).unwrap(), payload);
    }
}

#[test]
fn test_rev_reconstructs_rev_only_set_alongside_other_rar_set_and_dedup_rar_names() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. `.rev`-only set `setB.part1.rev`, `setB.part2.rev` (0 `.rar` volumes of `setB` on disk!)
    //    alongside an intact `setA.part1.rar`, `setA.part2.rar` passed in `archive_files` MUST
    //    reconstruct `setB.part1.rar` and `setB.part2.rar`!
    let dir1 = tmp.path().join("rev_only_with_sibling_set");
    fs::create_dir_all(&dir1).unwrap();
    let payload_a: Vec<u8> = (0..4096).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
    let payload_b: Vec<u8> = (0..4096).map(|i| ((i * 71 + 11) & 0xFF) as u8).collect();

    let set_a_names = vec!["setA.part1.rar".to_string(), "setA.part2.rar".to_string()];
    let set_a = create_rar5_volumes(&[("a.bin", &payload_a)], &dir1, &set_a_names, false, None)
        .unwrap();

    let set_b_names = vec!["setB.part1.rar".to_string(), "setB.part2.rar".to_string()];
    let set_b = create_rar5_volumes(&[("b.bin", &payload_b)], &dir1, &set_b_names, false, None)
        .unwrap();
    let orig_b0 = fs::read(&set_b[0]).unwrap();
    let orig_b1 = fs::read(&set_b[1]).unwrap();
    let revs_b = create_rar5_rev_volumes(&set_b, 2).unwrap();
    assert_eq!(revs_b.len(), 2);
    fs::remove_file(&set_b[0]).unwrap();
    fs::remove_file(&set_b[1]).unwrap();

    // Caller only knows about existing `.rar` files on disk (`set_a`)!
    let rep1 = repair_rar_rev_volumes(&dir1, &set_a, None).unwrap();
    assert_eq!(
        rep1.reconstructed_volumes.len(),
        2,
        "setB must be reconstructed from .rev-only files even when caller_stems={set_a:?}: {rep1:?}"
    );
    assert_eq!(fs::read(&set_b[0]).unwrap(), orig_b0);
    assert_eq!(fs::read(&set_b[1]).unwrap(), orig_b1);

    // 2. Dedup-suffixed surviving RAR volume `movie.part2.1.rar` (with `movie.part2.rar` absent
    //    and `movie.part3.rar` missing) + 1 `.rev` file `movie.part1.rev` MUST strip `.1` so
    //    `movie.part2.1.rar` is recognized as slot 1 of `"movie"` and `movie.part3.rar` reconstructs!
    let dir2 = tmp.path().join("rev_with_dedup_rar_volume");
    fs::create_dir_all(&dir2).unwrap();
    let movie_names = vec![
        "movie.part1.rar".to_string(),
        "movie.part2.rar".to_string(),
        "movie.part3.rar".to_string(),
    ];
    let movie_vols =
        create_rar5_volumes(&[("movie.bin", &payload_b)], &dir2, &movie_names, false, None)
            .unwrap();
    let orig_m3 = fs::read(&movie_vols[2]).unwrap();
    let _movie_revs = create_rar5_rev_volumes(&movie_vols, 1).unwrap();

    // Rename `movie.part2.rar` -> `movie.part2.1.rar` and delete `movie.part3.rar`
    let dedup_p2 = dir2.join("movie.part2.1.rar");
    fs::rename(&movie_vols[1], &dedup_p2).unwrap();
    fs::remove_file(&movie_vols[2]).unwrap();

    let caller_files = vec![movie_vols[0].clone(), dedup_p2];
    let rep2 = repair_rar_rev_volumes(&dir2, &caller_files, None).unwrap();
    assert_eq!(
        rep2.reconstructed_volumes,
        vec![movie_vols[2].clone()],
        "movie.part2.1.rar must count as slot 1 so 1 .rev reconstructs movie.part3.rar: {rep2:?}"
    );
    assert_eq!(fs::read(&movie_vols[2]).unwrap(), orig_m3);
}
