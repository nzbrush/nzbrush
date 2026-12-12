use super::rar::lz::{
    compress_rar29_stream, decompress_rar20_stream, PpmTestEncoder, Rar29Decoder,
    Rar4StreamDecoder, Rar4StreamStatus,
};
use super::rar::{
    aes_cbc_encrypt, create_rar4_volumes_real, rar4_derive_aes128_key_iv,
    rar4_derive_aes128_key_iv_ex, RAR4_SIGNATURE,
};
use super::*;
use ring::digest::{digest, SHA256};

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data).as_ref().try_into().unwrap()
}

/// Write a multi-volume RAR4 archive with explicit per-volume byte split boundaries and arbitrary
/// `unp_ver`, `method`, `is_solid`, and optional encryption header flags.
#[allow(clippy::too_many_arguments)]
fn write_custom_rar4_volumes(
    dir: &Path,
    vol_names: &[String],
    inner_name: &str,
    packed_stream: &[u8],
    split_sizes: &[usize],
    unpacked_len: u64,
    file_crc32: u32,
    unp_ver: u8,
    method: u8,
    is_solid: bool,
    rar4_salt: Option<[u8; 8]>,
    hp_password: Option<&str>,
) -> Vec<PathBuf> {
    std::fs::create_dir_all(dir).unwrap();
    assert_eq!(vol_names.len(), split_sizes.len());
    assert_eq!(split_sizes.iter().sum::<usize>(), packed_stream.len());

    let num_vols = vol_names.len();
    let is_multi = num_vols > 1;
    let mut cursor = 0usize;
    let mut out_paths = Vec::with_capacity(num_vols);

    for (vidx, (vname, &chunk_len)) in vol_names.iter().zip(split_sizes.iter()).enumerate() {
        let slice = &packed_stream[cursor..cursor + chunk_len];
        cursor += chunk_len;
        let split_before = vidx > 0;
        let split_after = vidx + 1 < num_vols;

        let mut buf = Vec::new();
        buf.extend_from_slice(RAR4_SIGNATURE);

        // Main header (0x73)
        let mut mflags: u16 = 0;
        if is_multi {
            mflags |= 0x0001 | 0x0010; // MHD_VOLUME | MHD_NEWNUMBERING
            if vidx == 0 {
                mflags |= 0x0100; // MHD_FIRSTVOLUME
            }
        }
        if hp_password.is_some() {
            mflags |= 0x0080; // MHD_PASSWORD
        }
        let mut main_hdr = vec![0u8, 0, 0x73];
        main_hdr.extend_from_slice(&mflags.to_le_bytes());
        main_hdr.extend_from_slice(&13u16.to_le_bytes());
        main_hdr.extend_from_slice(&[0u8; 6]);
        let mcrc = (crc32fast::hash(&main_hdr[2..]) & 0xFFFF) as u16;
        main_hdr[0..2].copy_from_slice(&mcrc.to_le_bytes());
        buf.extend_from_slice(&main_hdr);

        // File header (0x74)
        let nb = inner_name.as_bytes();
        let salt_bytes = if rar4_salt.is_some() { 8 } else { 0 };
        let head_size = (32 + nb.len() + salt_bytes) as u16;
        let mut fflags: u16 = 0x8000 | 0x00C0; // LHD_LONG_BLOCK | 4 MiB dict (0x00C0; 0x00E0 is LHD_DIRECTORY)
        if split_before {
            fflags |= 0x0001;
        }
        if split_after {
            fflags |= 0x0002;
        }
        if rar4_salt.is_some() {
            fflags |= 0x0004 | 0x0400; // LHD_PASSWORD | LHD_SALT
        }
        if is_solid {
            fflags |= 0x0010; // LHD_SOLID
        }
        let hdr_crc_field = if split_after {
            crc32fast::hash(slice)
        } else {
            file_crc32
        };

        let mut fhdr = Vec::with_capacity(head_size as usize);
        fhdr.extend_from_slice(&[0u8, 0, 0x74]);
        fhdr.extend_from_slice(&fflags.to_le_bytes());
        fhdr.extend_from_slice(&head_size.to_le_bytes());
        fhdr.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        fhdr.extend_from_slice(&(unpacked_len as u32).to_le_bytes());
        fhdr.push(3); // Unix
        fhdr.extend_from_slice(&hdr_crc_field.to_le_bytes());
        fhdr.extend_from_slice(&0u32.to_le_bytes());
        fhdr.push(unp_ver);
        fhdr.push(method);
        fhdr.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        fhdr.extend_from_slice(&0o100644u32.to_le_bytes());
        fhdr.extend_from_slice(nb);
        if let Some(s) = rar4_salt {
            fhdr.extend_from_slice(&s);
        }
        let fcrc = (crc32fast::hash(&fhdr[2..]) & 0xFFFF) as u16;
        fhdr[0..2].copy_from_slice(&fcrc.to_le_bytes());

        if let Some(pw) = hp_password {
            let hdr_salt = [
                0xA1u8.wrapping_add(vidx as u8),
                0xB2,
                0xC3,
                0xD4,
                0xE5,
                0xF6,
                0x17,
                0x28,
            ];
            let (hkey, hiv) = rar4_derive_aes128_key_iv(pw, Some(&hdr_salt));
            buf.extend_from_slice(&hdr_salt);
            buf.extend_from_slice(&aes_cbc_encrypt(&hkey, &hiv, &fhdr));
        } else {
            buf.extend_from_slice(&fhdr);
        }
        buf.extend_from_slice(slice);

        // ENDARC header (0x7B) with volume number and next-volume flag
        let arc_data_crc = crc32fast::hash(&buf);
        let mut eflags: u16 = 0x0002 | 0x0004 | 0x0008; // DATACRC | REVSPACE | VOLNUMBER
        if split_after {
            eflags |= 0x0001; // NEXT_VOLUME
        }
        let mut ehdr = Vec::with_capacity(20);
        ehdr.extend_from_slice(&[0u8, 0, 0x7B]);
        ehdr.extend_from_slice(&eflags.to_le_bytes());
        ehdr.extend_from_slice(&20u16.to_le_bytes());
        ehdr.extend_from_slice(&arc_data_crc.to_le_bytes());
        ehdr.extend_from_slice(&(vidx as u16).to_le_bytes());
        ehdr.extend_from_slice(&[0u8; 7]);
        let ecrc = (crc32fast::hash(&ehdr[2..]) & 0xFFFF) as u16;
        ehdr[0..2].copy_from_slice(&ecrc.to_le_bytes());

        if let Some(pw) = hp_password {
            let end_salt = [
                0x51u8.wrapping_add(vidx as u8),
                0x62,
                0x73,
                0x84,
                0x95,
                0xA6,
                0xB7,
                0xC8,
            ];
            let (ekey, eiv) = rar4_derive_aes128_key_iv(pw, Some(&end_salt));
            buf.extend_from_slice(&end_salt);
            buf.extend_from_slice(&aes_cbc_encrypt(&ekey, &eiv, &ehdr));
        } else {
            buf.extend_from_slice(&ehdr);
        }

        let p = dir.join(vname);
        std::fs::write(&p, &buf).unwrap();
        out_paths.push(p);
    }

    out_paths
}

fn even_non16_splits(total_len: usize, num_vols: usize) -> Vec<usize> {
    assert!(num_vols >= 2 && total_len >= num_vols);
    let mut splits = Vec::with_capacity(num_vols);
    let mut rem = total_len;
    for i in 0..num_vols - 1 {
        let vols_left = num_vols - i;
        let mut sz = (rem / vols_left).max(1);
        if sz > 20 && sz.is_multiple_of(16) {
            sz -= 3;
        }
        splits.push(sz);
        rem -= sz;
    }
    splits.push(rem);
    splits
}

/// Build a rich RAR 2.9 (`UnpVer == 29`) compressed stream exercising:
/// - Initial Huffman table header
/// - RarVM `VMSF_DELTA` (3-channel) standard filter block (`sym 257`)
/// - Mid-stream Huffman table reload (`sym 256, bit0 = 1`) with `keep_old = 1`
/// - `sym 258` (repeat last), `sym 259..=261` (`old_dist` rotation), `sym 263` (short-dist),
///   and `sym 274` with `dist_slot = 10` & `low_dist = 16` repeat counter
/// - RarVM `VMSF_UPCASE` size-shrinking filter block (`sym 257`)!
fn build_rar29_tables_matches_and_vm_filters_stream() -> (Vec<u8>, Vec<u8>) {
    struct BitPacker {
        out: Vec<u8>,
        cur: u8,
        bits_in: u8,
    }
    impl BitPacker {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                cur: 0,
                bits_in: 0,
            }
        }
        fn wb(&mut self, val: u32, n: usize) {
            for i in (0..n).rev() {
                self.cur = (self.cur << 1) | (((val >> i) & 1) as u8);
                self.bits_in += 1;
                if self.bits_in == 8 {
                    self.out.push(self.cur);
                    self.cur = 0;
                    self.bits_in = 0;
                }
            }
        }
        fn align_byte(&mut self) {
            if self.bits_in > 0 {
                self.out.push(self.cur << (8 - self.bits_in));
                self.cur = 0;
                self.bits_in = 0;
            }
        }
        fn write_lit(&mut self, b: u8) {
            if b < 248 {
                self.wb(b as u32, 8);
            } else {
                self.wb((0x1F0 + (b as usize - 248)) as u32, 9);
            }
        }
        fn write_vm_block(&mut self, first_byte_hi: u8, vm_desc: &[u8]) {
            self.wb(0x1F9, 9); // sym 257
            let len = vm_desc.len();
            if len <= 6 {
                self.wb(((first_byte_hi & 0xF8) | ((len - 1) as u8)) as u32, 8);
            } else if len < 256 + 7 {
                self.wb(((first_byte_hi & 0xF8) | 6) as u32, 8);
                self.wb((len - 7) as u32, 8);
            } else {
                self.wb(((first_byte_hi & 0xF8) | 7) as u32, 8);
                self.wb(len as u32, 16);
            }
            for &b in vm_desc {
                self.wb(b as u32, 8);
            }
        }
    }

    fn push_vm_bits(bits: &mut Vec<bool>, val: u32, n: usize) {
        for i in (0..n).rev() {
            bits.push(((val >> i) & 1) != 0);
        }
    }
    fn push_vm_data(bits: &mut Vec<bool>, val: u32) {
        if val < 16 {
            push_vm_bits(bits, 0, 2);
            push_vm_bits(bits, val, 4);
        } else if val < 256 {
            push_vm_bits(bits, 1, 2);
            push_vm_bits(bits, val, 8);
        } else if val < 65536 {
            push_vm_bits(bits, 2, 2);
            push_vm_bits(bits, val, 16);
        } else {
            push_vm_bits(bits, 3, 2);
            push_vm_bits(bits, val, 32);
        }
    }
    fn pack_vm_bits(bits: &[bool]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bits.len().div_ceil(8));
        for chunk in bits.chunks(8) {
            let mut b = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit {
                    b |= 1 << (7 - i);
                }
            }
            out.push(b);
        }
        out
    }
    fn build_vm_desc(
        filt_pos: u32,
        rel_start: u32,
        block_len: u32,
        init_r0: Option<u32>,
        vm_code: &[u8],
    ) -> (u8, Vec<u8>) {
        let mut fb = 0x80u8 | 0x20; // filt_pos + block_length
        let mut bits = Vec::new();
        push_vm_data(&mut bits, filt_pos);
        push_vm_data(&mut bits, rel_start);
        push_vm_data(&mut bits, block_len);
        if let Some(r0) = init_r0 {
            fb |= 0x10;
            push_vm_bits(&mut bits, 0b000_0001, 7);
            push_vm_data(&mut bits, r0);
        }
        push_vm_data(&mut bits, vm_code.len() as u32);
        for &b in vm_code {
            push_vm_bits(&mut bits, b as u32, 8);
        }
        (fb, pack_vm_bits(&bits))
    }

    let mut bp = BitPacker::new();

    // Block 1 Huffman table:
    // Main (299):
    //   0..248 -> len 8 (codes 0x00..=0xF7)
    //   248..258 -> len 9 (10 syms: 248..=255 literals, 256 EOB, 257 VM -> 0x1F0..=0x1F9)
    //   258..264 -> len 10 (6 syms: 258 rep-last, 259..=262 old_dist[0..3], 263 SD0 -> 0x3F4..=0x3F9)
    //   264..271 -> len 0 (7 zeros)
    //   271..274 -> len 10 (3 syms: match len 3,4,5 -> 0x3FA..=0x3FC)
    //   274..280 -> len 11 (6 syms: match len 6..=11 -> 0x7FA..=0x7FF)
    //   280..299 -> len 0 (19 zeros)
    // Verify Kraft sum: 248/256 + 10/512 + 9/1024 + 6/2048 = (1984 + 40 + 18 + 6)/2048 = 2048/2048 = 1.0!
    bp.wb(0, 1); // is_ppmd = 0
    bp.wb(0, 1); // keep_old = 0
                 // Pre-table with 9 symbols: 0,3,4,8,9,10,19 at len 3 (7/8) + 5,11 at len 4 (2/16 = 1/8) -> Kraft = 1.0!
    let mut pre = [0u8; 20];
    for &s in &[0usize, 3, 4, 8, 9, 10, 19] {
        pre[s] = 3;
    }
    pre[5] = 4;
    pre[11] = 4;
    for &l in &pre {
        bp.wb(l as u32, 4);
    }
    let wpre = |p: &mut BitPacker, sym: usize| match sym {
        0 => p.wb(0b000, 3),
        3 => p.wb(0b001, 3),
        4 => p.wb(0b010, 3),
        8 => p.wb(0b011, 3),
        9 => p.wb(0b100, 3),
        10 => p.wb(0b101, 3),
        19 => p.wb(0b110, 3),
        5 => p.wb(0b1110, 4),
        11 => p.wb(0b1111, 4),
        _ => unreachable!(),
    };
    let wzeros = |p: &mut BitPacker, mut cnt: usize| {
        while cnt >= 11 {
            let c = cnt.min(138);
            wpre(p, 19);
            p.wb((c - 11) as u32, 7);
            cnt -= c;
        }
        for _ in 0..cnt {
            wpre(p, 0);
        }
    };
    for _ in 0..248 {
        wpre(&mut bp, 8);
    }
    for _ in 0..10 {
        wpre(&mut bp, 9);
    }
    for _ in 0..6 {
        wpre(&mut bp, 10);
    }
    wzeros(&mut bp, 7);
    for _ in 0..3 {
        wpre(&mut bp, 10);
    }
    for _ in 0..6 {
        wpre(&mut bp, 11);
    }
    wzeros(&mut bp, 299 - 280);
    // Dist (60): 0..16 -> 4, rest 0
    for _ in 0..16 {
        wpre(&mut bp, 4);
    }
    wzeros(&mut bp, 60 - 16);
    // Low-dist (17): 0..15 -> 4, 15..17 -> 5
    for _ in 0..15 {
        wpre(&mut bp, 4);
    }
    wpre(&mut bp, 5);
    wpre(&mut bp, 5);
    // Rep-len (28): 0..8 -> 3, rest 0
    for _ in 0..8 {
        wpre(&mut bp, 3);
    }
    wzeros(&mut bp, 28 - 8);

    let mut expected = Vec::new();

    // 1) 36 raw literals including high bytes 248..=255
    for i in 0..36usize {
        let b = if i >= 28 {
            (248 + (i - 28)) as u8
        } else {
            b'A' + (i as u8 % 26)
        };
        bp.write_lit(b);
        expected.push(b);
    }

    // 2) RarVM VMSF_DELTA (3-channel, 45 bytes) filter block at rel_start = 0!
    let mut delta_stub = vec![0u8; 29];
    delta_stub[..6].copy_from_slice(&[0x44, 0x53, 0x42, 0xee, 0xbb, 0x00]);
    let delta_orig: Vec<u8> = (0u8..45)
        .map(|i| i.wrapping_mul(19).wrapping_add(7))
        .collect();
    let mut delta_enc = Vec::with_capacity(45);
    for ch in 0..3usize {
        let mut prev = 0u8;
        let mut idx = ch;
        while idx < delta_orig.len() {
            delta_enc.push(prev.wrapping_sub(delta_orig[idx]));
            prev = delta_orig[idx];
            idx += 3;
        }
    }
    let (fb_delta, desc_delta) = build_vm_desc(1, 0, 45, Some(3), &delta_stub);
    bp.write_vm_block(fb_delta, &desc_delta);
    for &b in &delta_enc {
        bp.write_lit(b);
    }
    expected.extend_from_slice(&delta_orig);

    // 3) Emit 4 distinct LZ matches to populate old_dist[0..4], then exercise:
    //    - sym 260 (old_dist[1] rotation, code 0x3F6, 10 bits) + rep_len slot 3 (len 5)
    //    - sym 258 (repeat last, code 0x3F4, 10 bits)
    //    - sym 263 (SD0 dist 1..=4, code 0x3F9, 10 bits + 2 extra bits)
    //    - sym 274 (len 6, code 0x7FA, 11 bits) + dist_slot 10 (base 33) + low_dist = 9 -> dist = 42
    // First emit 48 fresh literals so window after filter has clean back-referenceable bytes
    let window_tail_start = expected.len();
    for i in 0..48u8 {
        let b = b'0' + (i % 10);
        bp.write_lit(b);
        expected.push(b);
    }
    let _ = window_tail_start;
    // Match A: sym 271 (len 3, code 0x3FA, 10b), dist_slot 3 (dist = 4) -> old_dist = [4, 0, 0, 0]
    bp.wb(0x3FA, 10);
    bp.wb(3, 4);
    for _ in 0..3 {
        let b = expected[expected.len() - 4];
        expected.push(b);
    }
    // Match B: sym 272 (len 4, code 0x3FB, 10b), dist_slot 4 (base 4+1=5, 1 extra bit = 1 -> dist = 6) -> old_dist = [6, 4, 0, 0]
    bp.wb(0x3FB, 10);
    bp.wb(4, 4);
    bp.wb(1, 1);
    for _ in 0..4 {
        let b = expected[expected.len() - 6];
        expected.push(b);
    }
    // Match C (old_dist[1] == 4!): sym 260 (code 0x3F6, 10b), rep_len slot 3 (code 011, 3b -> len = 3+2 = 5)
    // Must rotate old_dist to [4, 6, 0, 0] ONLY after rep_len is read!
    bp.wb(0x3F6, 10);
    bp.wb(3, 3);
    for _ in 0..5 {
        let b = expected[expected.len() - 4];
        expected.push(b);
    }
    // Match D (sym 258 repeat last: dist=4, len=5, code 0x3F4, 10b)
    bp.wb(0x3F4, 10);
    for _ in 0..5 {
        let b = expected[expected.len() - 4];
        expected.push(b);
    }
    // Match E (sym 263 short-dist: code 0x3F9, 10b + 2-bit extra = 2 -> dist = 3, len = 2) -> old_dist = [3, 4, 6, 0]
    bp.wb(0x3F9, 10);
    bp.wb(2, 2);
    for _ in 0..2 {
        let b = expected[expected.len() - 3];
        expected.push(b);
    }
    // Match F (sym 274: len 6, code 0x7FA, 11b), dist_slot = 10 (base 33), low_dist = 9 (4b) -> dist = 42, prev_low_dist = 9
    bp.wb(0x7FA, 11);
    bp.wb(10, 4);
    bp.wb(9, 4);
    for _ in 0..6 {
        let b = expected[expected.len() - 42];
        expected.push(b);
    }

    // 4) Mid-stream table reload (`sym 256` = 0x1F8, `bit0 = 1`) with `keep_old = 1` (404 delta-0s)!
    bp.wb(0x1F8, 9);
    bp.wb(1, 1);
    bp.align_byte();
    bp.wb(0, 1); // is_ppmd = 0
    bp.wb(1, 1); // keep_old = 1
    let mut pre2 = [0u8; 20];
    pre2[0] = 1;
    pre2[1] = 1;
    for &l in &pre2 {
        bp.wb(l as u32, 4);
    }
    for _ in 0..404 {
        bp.wb(0, 1);
    }
    // Verify `prev_low_dist` reset to 0 via `low_dist = 16` (code 11111, 5b) -> dist = 33 (NOT 42!)
    bp.wb(0x7FA, 11); // sym 274 -> len 6
    bp.wb(10, 4); // dist_slot 10 -> base 33
    bp.wb(0b11111, 5); // low_dist = 16 -> rep_count = 15, dist = 33 + 0 = 33
    for _ in 0..6 {
        let b = expected[expected.len() - 33];
        expected.push(b);
    }
    // Next `dist_slot > 9` consumes `low_dist_rep_count` (0 bits read for low_dist!) -> dist = 33
    bp.wb(0x7FA, 11);
    bp.wb(10, 4);
    for _ in 0..6 {
        let b = expected[expected.len() - 33];
        expected.push(b);
    }

    // 5) RarVM VMSF_UPCASE size-shrinking filter block (`23` raw bytes -> `19` output bytes)!
    let mut upcase_stub = vec![0u8; 40];
    upcase_stub[..6].copy_from_slice(&[0x41, 0x87, 0x46, 0xe2, 0x62, 0x00]);
    let upcase_raw = b"\x02stream \x02rar4\x02\x02 \x02ok!";
    let upcase_out = b"Stream Rar4\x02 Ok!";
    let (fb_up, desc_up) = build_vm_desc(2, 0, upcase_raw.len() as u32, None, &upcase_stub);
    bp.write_vm_block(fb_up, &desc_up);
    for &b in upcase_raw {
        bp.write_lit(b);
    }
    expected.extend_from_slice(upcase_out);

    // 6) Final 15 trailing literals + explicit EOF marker (`sym 256, bit0 = 0, bit1 = 1`)
    for &b in b"::FINAL-TAIL-OK" {
        bp.write_lit(b);
        expected.push(b);
    }
    bp.wb(0x1F8, 9);
    bp.wb(0, 1);
    bp.wb(1, 1);
    bp.align_byte();

    // Sanity-check against reference one-shot Rar29Decoder first!
    let mut ref_dec = Rar29Decoder::new();
    let ref_out = ref_dec.decode_file(&bp.out, expected.len(), false).unwrap();
    assert_eq!(ref_out, expected);

    (bp.out, expected)
}

#[test]
fn test_rar4_compressed_multivolume_direct_unpack_incremental_progress_and_sha256() {
    let dir = tempdir().unwrap();
    // ~290 KiB structured payload crossing multiple 64 KiB circular window flushes
    let mut expected = Vec::with_capacity(295_000);
    for row in 0..4_600u32 {
        expected.extend_from_slice(
            format!(
                "Frame-{row:05}: Incremental cross-volume RAR4 DirectUnpack streaming verification! [{}]\n",
                row.wrapping_mul(73) & 0xFF
            )
            .as_bytes(),
        );
        expected.push((248 + (row % 8)) as u8);
    }
    let expected_sha = sha256_bytes(&expected);

    let vol_names: Vec<String> = (1..=5).map(|i| format!("release.part{i}.rar")).collect();
    let vols = create_rar4_volumes_real(
        &[("video/feature.mkv", &expected)],
        dir.path(),
        &vol_names,
        true, // genuine RAR 2.9 LZ77 + Canonical Huffman compression (method 0x33)
        None,
    )
    .unwrap();
    assert_eq!(vols.len(), 5);

    let unpack_dir = dir.path().join("_UNPACK_rar4_inc");
    let target_path = unpack_dir.join("video/feature.mkv");
    let mut du = DirectUnpacker::new(unpack_dir.clone(), false);

    let mut prev_on_disk = 0usize;
    for (idx, vol) in vols[..4].iter().enumerate() {
        assert!(
            du.feed_volume(vol).unwrap(),
            "volume {} should succeed",
            idx + 1
        );
        assert!(
            target_path.exists(),
            "output file must exist immediately after volume {}",
            idx + 1
        );
        let partial = std::fs::read(&target_path).unwrap();
        assert!(
            partial.len() > prev_on_disk,
            "volume {} must advance decompressed bytes on disk before final volume (prev={}, now={})",
            idx + 1,
            prev_on_disk,
            partial.len()
        );
        assert!(
            partial.len() < expected.len(),
            "intermediate volume {} must not have full unpacked size yet",
            idx + 1
        );
        assert_eq!(
            &partial[..],
            &expected[..partial.len()],
            "incrementally flushed prefix after volume {} must match exact output bytes",
            idx + 1
        );
        prev_on_disk = partial.len();
    }

    // Feed final volume 5 and verify SHA-256 + byte-for-byte equality
    assert!(du.feed_volume(&vols[4]).unwrap());
    let rep = du.finish().unwrap();
    assert_eq!(rep.format, ArchiveFormat::Rar4);
    assert_eq!(rep.extracted_files, vec![target_path.clone()]);
    let final_bytes = std::fs::read(&target_path).unwrap();
    assert_eq!(final_bytes.len(), expected.len());
    assert_eq!(sha256_bytes(&final_bytes), expected_sha);
    assert_eq!(final_bytes, expected);
}

#[test]
fn test_rar4_compressed_tiny_split_boundaries_across_huffman_tables_lz_matches_and_rarvm_filters() {
    let (stream, expected) = build_rar29_tables_matches_and_vm_filters_stream();
    let expected_crc = crc32fast::hash(&expected);
    let expected_sha = sha256_bytes(&expected);

    // 1. Sub-symbol / 1-byte, 3-byte, and 7-byte feed stress directly on `Rar4StreamDecoder`:
    //    splits every single Huffman table header, `keep_old` table reload, `old_dist` repeat
    //    match, `low_dist == 16` run, and RarVM Delta + Upcase bytecode descriptor!
    for step_sz in [1usize, 2, 3, 5, 7, 13] {
        let mut dec = Rar4StreamDecoder::new(expected.len() as u64, 29).unwrap();
        let mut out = Vec::new();
        for chunk in stream.chunks(step_sz) {
            dec.feed(chunk);
            let (status, piece) = dec.decode_available().unwrap();
            assert_eq!(status, Rar4StreamStatus::Ok);
            out.extend_from_slice(&piece);
        }
        let (fin_status, tail) = dec.finish().unwrap();
        assert_eq!(fin_status, Rar4StreamStatus::Ok);
        out.extend_from_slice(&tail);
        assert_eq!(
            out, expected,
            "bit-exact mismatch for chunk step_sz={step_sz}"
        );
    }

    // 2. End-to-end `DirectUnpacker::feed_volume` across 30 tiny RAR4 volumes (~8-15 bytes each,
    //    slicing right across the initial Huffman table, Delta VM filter, mid-stream table reload,
    //    and Upcase VM filter!).
    let num_vols = 30usize;
    assert!(stream.len() > num_vols * 4);
    let splits = even_non16_splits(stream.len(), num_vols);
    let vol_names: Vec<String> = (1..=num_vols)
        .map(|i| format!("tiny_vm.part{i:02}.rar"))
        .collect();

    let dir = tempdir().unwrap();
    let vol_dir = dir.path().join("vols");
    let vols = write_custom_rar4_volumes(
        &vol_dir,
        &vol_names,
        "filtered.bin",
        &stream,
        &splits,
        expected.len() as u64,
        expected_crc,
        29,
        0x33,
        false,
        None,
        None,
    );

    let unpack_dir = dir.path().join("_UNPACK_tiny_vm");
    let out_file = unpack_dir.join("filtered.bin");
    let mut du = DirectUnpacker::new(unpack_dir, false);
    let mut saw_midstream_bytes_on_disk = false;
    for (idx, vol) in vols.iter().enumerate() {
        assert!(du.feed_volume(vol).unwrap(), "tiny volume {idx} failed");
        if idx + 1 < vols.len() {
            let len = std::fs::metadata(&out_file).map(|m| m.len()).unwrap_or(0) as usize;
            if len > 0 {
                saw_midstream_bytes_on_disk = true;
                let cur = std::fs::read(&out_file).unwrap();
                assert_eq!(&cur[..], &expected[..cur.len()]);
            }
        }
    }
    assert!(
        saw_midstream_bytes_on_disk,
        "must flush completed blocks/filters to disk before the final tiny volume arrives"
    );
    let rep = du.finish().unwrap();
    let final_data = std::fs::read(&rep.extracted_files[0]).unwrap();
    assert_eq!(sha256_bytes(&final_data), expected_sha);
    assert_eq!(final_data, expected);
}

#[test]
fn test_rar4_compressed_aes128_cbc_encrypted_p_and_hp_incremental_direct_unpack() {
    let dir = tempdir().unwrap();
    let expected: Vec<u8> = (0..2_400u32)
        .flat_map(|i| {
            format!("Encrypted-RAR4-Row-{i:04}: AES-128-CBC across non-16B volume splits!\n")
                .into_bytes()
        })
        .collect();
    let expected_crc = crc32fast::hash(&expected);
    let expected_sha = sha256_bytes(&expected);
    let compressed = compress_rar29_stream(&expected);

    // 1. `-p` (plaintext headers, encrypted compressed stream with non-16-byte-aligned splits!)
    let pw = "Rar4Stream#Key99";
    let file_salt = [0x19, 0x2A, 0x3B, 0x4C, 0x5D, 0x6E, 0x7F, 0x80];
    let (key, iv) = rar4_derive_aes128_key_iv(pw, Some(&file_salt));
    let encrypted_stream = aes_cbc_encrypt(&key, &iv, &compressed);
    let p_splits = even_non16_splits(encrypted_stream.len(), 5);
    assert!(
        p_splits[..4].iter().any(|&s| !s.is_multiple_of(16)),
        "splits must exercise non-16-byte-aligned AES-128-CBC volume boundaries"
    );
    let p_names: Vec<String> = (1..=5).map(|i| format!("enc_p.part{i}.rar")).collect();
    let p_vols = write_custom_rar4_volumes(
        &dir.path().join("p_vols"),
        &p_names,
        "secret_p.dat",
        &encrypted_stream,
        &p_splits,
        expected.len() as u64,
        expected_crc,
        29,
        0x33,
        false,
        Some(file_salt),
        None,
    );

    // Wrong password must abort cleanly and delete `_UNPACK`
    let bad_unpack = dir.path().join("_UNPACK_bad_p");
    let mut du_bad =
        DirectUnpacker::with_password_strings(bad_unpack.clone(), false, vec!["wrong-pass".into()]);
    let mut aborted = false;
    for vol in &p_vols {
        if !du_bad.feed_volume(vol).unwrap() {
            aborted = true;
            break;
        }
    }
    assert!(aborted && du_bad.is_aborted());
    assert!(!bad_unpack.exists());
    assert!(du_bad.finish().is_none());

    // Correct password streams incrementally on Volume 1..4 before Volume 5 arrives!
    let ok_unpack = dir.path().join("_UNPACK_ok_p");
    let ok_target = ok_unpack.join("secret_p.dat");
    let mut du_ok =
        DirectUnpacker::with_password_strings(ok_unpack.clone(), false, vec![pw.to_string()]);
    let mut prev_len = 0usize;
    for (idx, vol) in p_vols[..4].iter().enumerate() {
        assert!(du_ok.feed_volume(vol).unwrap());
        let partial = std::fs::read(&ok_target).unwrap();
        assert!(
            partial.len() > prev_len,
            "encrypted -p volume {} must incrementally decrypt & decompress to disk",
            idx + 1
        );
        assert_eq!(&partial[..], &expected[..partial.len()]);
        prev_len = partial.len();
    }
    assert!(du_ok.feed_volume(&p_vols[4]).unwrap());
    let rep_p = du_ok.finish().unwrap();
    assert!(rep_p.encrypted);
    assert_eq!(
        sha256_bytes(&std::fs::read(&rep_p.extracted_files[0]).unwrap()),
        expected_sha
    );

    // 2. `-hp` (encrypted headers + encrypted compressed stream, multiple password candidates)
    let hp_pw = "HeaderAndPayload!2026";
    let hp_salt = [0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28];
    let (hp_key, hp_iv) = rar4_derive_aes128_key_iv(hp_pw, Some(&hp_salt));
    let hp_cipher = aes_cbc_encrypt(&hp_key, &hp_iv, &compressed);
    let hp_splits = even_non16_splits(hp_cipher.len(), 4);
    let hp_names: Vec<String> = (1..=4).map(|i| format!("enc_hp.part{i}.rar")).collect();
    let hp_vols = write_custom_rar4_volumes(
        &dir.path().join("hp_vols"),
        &hp_names,
        "nested/secret_hp.dat",
        &hp_cipher,
        &hp_splits,
        expected.len() as u64,
        expected_crc,
        29,
        0x35,
        false,
        Some(hp_salt),
        Some(hp_pw),
    );

    let hp_unpack = dir.path().join("_UNPACK_ok_hp");
    let hp_target = hp_unpack.join("nested/secret_hp.dat");
    let cands = vec![
        PasswordCandidate {
            source: "pw_list:1".into(),
            value: "incorrect-candidate".into(),
        },
        PasswordCandidate {
            source: "nzb_meta".into(),
            value: hp_pw.into(),
        },
    ];
    let mut du_hp = DirectUnpacker::with_passwords(hp_unpack, false, cands);
    let mut hp_prev = 0usize;
    for vol in &hp_vols[..3] {
        assert!(du_hp.feed_volume(vol).unwrap());
        let partial = std::fs::read(&hp_target).unwrap();
        assert!(partial.len() > hp_prev);
        assert_eq!(&partial[..], &expected[..partial.len()]);
        hp_prev = partial.len();
    }
    assert!(du_hp.feed_volume(&hp_vols[3]).unwrap());
    let rep_hp = du_hp.finish().unwrap();
    assert!(rep_hp.encrypted);
    assert_eq!(rep_hp.used_password_source.as_deref(), Some("nzb_meta"));
    assert_eq!(
        sha256_bytes(&std::fs::read(&rep_hp.extracted_files[0]).unwrap()),
        expected_sha
    );
}

#[test]
fn test_rar4_encrypted_long_password_rar350_fallback_and_ppmd_fallback_safety_net() {
    let dir = tempdir().unwrap();

    // 1. Ambiguous RAR 3.50 key-derivation fallback (`>= 28` UTF-16 chars, `rar350_mode = false`
    //    with plaintext headers so `confirmed_rar350_mode` starts `None`).
    let long_pw = "LongCleanSha1Password_ExceedingTwentyEightUtf16Units_2026!";
    assert!(long_pw.encode_utf16().count() >= 28);
    let plain_long: Vec<u8> = (0..900u32)
        .flat_map(|i| format!("Clean-SHA1-Fallback-Line-{i:04}\n").into_bytes())
        .collect();
    let crc_long = crc32fast::hash(&plain_long);
    let comp_long = compress_rar29_stream(&plain_long);
    let salt_long = [0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA];
    let (clean_key, clean_iv) = rar4_derive_aes128_key_iv_ex(long_pw, Some(&salt_long), false);
    let cipher_long = aes_cbc_encrypt(&clean_key, &clean_iv, &comp_long);
    let long_splits = even_non16_splits(cipher_long.len(), 3);
    let long_names: Vec<String> = (1..=3).map(|i| format!("clean350.part{i}.rar")).collect();
    let long_vols = write_custom_rar4_volumes(
        &dir.path().join("clean350_vols"),
        &long_names,
        "clean_sha1.txt",
        &cipher_long,
        &long_splits,
        plain_long.len() as u64,
        crc_long,
        29,
        0x33,
        false,
        Some(salt_long),
        None,
    );

    let unpack_long = dir.path().join("_UNPACK_clean350");
    let mut du_long =
        DirectUnpacker::with_password_strings(unpack_long, false, vec![long_pw.to_string()]);
    for vol in &long_vols {
        assert!(
            du_long.feed_volume(vol).unwrap(),
            "long password clean-SHA1 fallback must not abort DirectUnpack"
        );
    }
    let rep_long = du_long.finish().unwrap();
    assert_eq!(
        std::fs::read(&rep_long.extracted_files[0]).unwrap(),
        plain_long
    );

    // 2. PPMd-H (`is_ppmd == true`) 4-volume RAR4 archive -> triggers `FallbackPpmd` seamlessly!
    let plain_ppm: Vec<u8> = (0..1_200u32)
        .flat_map(|i| {
            format!("PPMd-H multi-volume DirectUnpack fallback row {i:04}!\n").into_bytes()
        })
        .collect();
    let mut ppm_enc = PpmTestEncoder::new();
    ppm_enc.start_block(true, 5, 3, Some(0xFF)); // order 6, 4 MiB suballocator, esc = 0xFF
    for &b in &plain_ppm {
        assert_ne!(b, 0xFF);
        ppm_enc.encode_char(b);
    }
    ppm_enc.encode_char(0xFF);
    ppm_enc.encode_char(2); // PPMd EOF escape
    ppm_enc.flush_range_coder();
    let ppm_stream = ppm_enc.take_bytes();

    let ppm_splits = even_non16_splits(ppm_stream.len(), 4);
    let ppm_names: Vec<String> = (1..=4).map(|i| format!("ppmd_rel.part{i}.rar")).collect();
    let ppm_vols = write_custom_rar4_volumes(
        &dir.path().join("ppmd_vols"),
        &ppm_names,
        "ppmd_doc.txt",
        &ppm_stream,
        &ppm_splits,
        plain_ppm.len() as u64,
        crc32fast::hash(&plain_ppm),
        29,
        0x35,
        false,
        None,
        None,
    );

    let unpack_ppm = dir.path().join("_UNPACK_ppmd");
    let mut du_ppm = DirectUnpacker::new(unpack_ppm, false);
    for vol in &ppm_vols {
        assert!(du_ppm.feed_volume(vol).unwrap());
    }
    let rep_ppm = du_ppm.finish().unwrap();
    assert_eq!(
        std::fs::read(&rep_ppm.extracted_files[0]).unwrap(),
        plain_ppm
    );

    // 3. Mid-file LZ -> PPMd-H mode switch (`sym == 256, bit0 = 1, is_ppmd = 1`) after Volume 1
    //    has already incrementally written LZ bytes to disk: verifies partial output is reset
    //    and final output is reconstructed bit-exactly via `decode_rar_file_to_file`!
    let mut hybrid_lz = Vec::new();
    {
        let mut cur = 0u8;
        let mut bits_in = 0u8;
        let mut wb = |val: u32, n: usize| {
            for i in (0..n).rev() {
                cur = (cur << 1) | (((val >> i) & 1) as u8);
                bits_in += 1;
                if bits_in == 8 {
                    hybrid_lz.push(cur);
                    cur = 0;
                    bits_in = 0;
                }
            }
        };
        wb(0, 1); // is_ppmd = 0
        wb(0, 1); // keep_old = 0
        let mut pre = [0u8; 20];
        for &s in &[0usize, 3, 4, 8, 9, 16, 18, 19] {
            pre[s] = 3;
        }
        for &l in &pre {
            wb(l as u32, 4);
        }
        let wpre = |w: &mut dyn FnMut(u32, usize), sym: usize| {
            let c = match sym {
                0 => 0,
                3 => 1,
                4 => 2,
                8 => 3,
                9 => 4,
                16 => 5,
                18 => 6,
                19 => 7,
                _ => unreachable!(),
            };
            w(c, 3);
        };
        let wzeros = |w: &mut dyn FnMut(u32, usize), mut cnt: usize| {
            while cnt >= 11 {
                let c = cnt.min(138);
                wpre(w, 19);
                w((c - 11) as u32, 7);
                cnt -= c;
            }
            while cnt >= 3 {
                let c = cnt.min(10);
                wpre(w, 18);
                w((c - 3) as u32, 3);
                cnt -= c;
            }
            for _ in 0..cnt {
                wpre(w, 0);
            }
        };
        for _ in 0..248 {
            wpre(&mut wb, 8);
        }
        for _ in 0..9 {
            wpre(&mut wb, 9);
        }
        wzeros(&mut wb, 14);
        for _ in 0..7 {
            wpre(&mut wb, 9);
        }
        wzeros(&mut wb, 299 - 278);
        for _ in 0..16 {
            wpre(&mut wb, 4);
        }
        wzeros(&mut wb, 60 - 16);
        for _ in 0..16 {
            wpre(&mut wb, 4);
        }
        wzeros(&mut wb, 1);
        for _ in 0..8 {
            wpre(&mut wb, 3);
        }
        wzeros(&mut wb, 28 - 8);

        for &b in b"LZ-PREFIX-BEFORE-MIDFILE-PPMD-SWITCH::"
            .repeat(16)
            .as_slice()
        {
            wb(b as u32, 8);
        }
        // Emit `sym == 256` (0x1F8, 9 bits), `bit0 = 1` (table switch), then byte-align for PPMd header!
        wb(0x1F8, 9);
        wb(1, 1);
        if bits_in > 0 {
            hybrid_lz.push(cur << (8 - bits_in));
        }
    }
    let lz_prefix = b"LZ-PREFIX-BEFORE-MIDFILE-PPMD-SWITCH::".repeat(16);
    let ppm_suffix = b"PPMD-SUFFIX-AFTER-MIDFILE-SWITCH-OK!\n".repeat(20);
    let mut hybrid_ppm = PpmTestEncoder::new();
    hybrid_ppm.start_block(true, 4, 1, Some(0xFE));
    for &b in &ppm_suffix {
        hybrid_ppm.encode_char(b);
    }
    hybrid_ppm.encode_char(0xFE);
    hybrid_ppm.encode_char(2);
    hybrid_ppm.flush_range_coder();

    let lz_part_len = hybrid_lz.len();
    let mut hybrid_stream = hybrid_lz;
    hybrid_stream.extend_from_slice(&hybrid_ppm.take_bytes());
    let mut hybrid_expected = lz_prefix.clone();
    hybrid_expected.extend_from_slice(&ppm_suffix);

    // Split so Volume 1 is purely inside the LZ prefix, Volume 2 hits the PPMd switch, Volume 3 finishes!
    let v1_len = lz_part_len - 12;
    let v2_len = (hybrid_stream.len() - v1_len) / 2;
    let v3_len = hybrid_stream.len() - v1_len - v2_len;
    let hybrid_vols = write_custom_rar4_volumes(
        &dir.path().join("hybrid_vols"),
        &[
            "hybrid.part1.rar".into(),
            "hybrid.part2.rar".into(),
            "hybrid.part3.rar".into(),
        ],
        "hybrid_lz_ppmd.txt",
        &hybrid_stream,
        &[v1_len, v2_len, v3_len],
        hybrid_expected.len() as u64,
        crc32fast::hash(&hybrid_expected),
        29,
        0x33,
        false,
        None,
        None,
    );
    let unpack_hybrid = dir.path().join("_UNPACK_hybrid");
    let target_hybrid = unpack_hybrid.join("hybrid_lz_ppmd.txt");
    let mut du_hybrid = DirectUnpacker::new(unpack_hybrid, false);
    assert!(du_hybrid.feed_volume(&hybrid_vols[0]).unwrap());
    let after_v1 = std::fs::read(&target_hybrid).unwrap();
    assert!(
        !after_v1.is_empty(),
        "Volume 1 LZ prefix must stream incrementally before Volume 2 PPMd switch"
    );
    assert_eq!(&after_v1[..], &hybrid_expected[..after_v1.len()]);
    assert!(du_hybrid.feed_volume(&hybrid_vols[1]).unwrap());
    // After mid-file FallbackPpmd on Volume 2, partial file is truncated back to 0 awaiting Volume 3 fallback
    assert_eq!(std::fs::metadata(&target_hybrid).unwrap().len(), 0);
    assert!(du_hybrid.feed_volume(&hybrid_vols[2]).unwrap());
    let rep_hybrid = du_hybrid.finish().unwrap();
    assert_eq!(
        std::fs::read(&rep_hybrid.extracted_files[0]).unwrap(),
        hybrid_expected
    );
}

#[test]
fn test_rar20_and_rar26_multivolume_lz_and_audio_incremental_direct_unpack() {
    let pack_bits = |bits: &[bool]| -> Vec<u8> {
        let mut out = Vec::with_capacity(bits.len().div_ceil(8));
        for chunk in bits.chunks(8) {
            let mut b = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit {
                    b |= 1 << (7 - i);
                }
            }
            out.push(b);
        }
        out
    };
    let push_bits = |bits: &mut Vec<bool>, val: u32, n: usize| {
        for i in (0..n).rev() {
            bits.push(((val >> i) & 1) != 0);
        }
    };

    // 1. Build a multi-kilobyte RAR 2.0 (`UnpVer == 20`) LZ77 + mid-stream `sym 269` table reload stream.
    let mut lz20_bits = Vec::new();
    let emit_rar20_lz_tables = |bits: &mut Vec<bool>, syms_len3: &[usize; 8]| {
        push_bits(bits, 0, 1); // is_audio = 0
        push_bits(bits, 0, 1); // keep_old = 0
        let mut bc = [0u8; 19];
        bc[1] = 2; // 00 -> len 1
        bc[3] = 2; // 01 -> len 3
        bc[17] = 2; // 10 -> zero run 3..10
        bc[18] = 2; // 11 -> zero run 11..138
        for &l in &bc {
            push_bits(bits, l as u32, 4);
        }
        let write_zeros = |b: &mut Vec<bool>, mut cnt: usize| {
            while cnt >= 11 {
                let c = cnt.min(138);
                push_bits(b, 3, 2);
                push_bits(b, (c - 11) as u32, 7);
                cnt -= c;
            }
            while cnt >= 3 {
                let c = cnt.min(10);
                push_bits(b, 2, 2);
                push_bits(b, (c - 3) as u32, 3);
                cnt -= c;
            }
            assert_eq!(cnt, 0);
        };
        let mut pos = 0usize;
        for &s in syms_len3 {
            if s > pos {
                write_zeros(bits, s - pos);
            }
            push_bits(bits, 1, 2);
            pos = s + 1;
        }
        if pos < 298 {
            write_zeros(bits, 298 - pos);
        }
        // Dist (48): 0 -> len 1 (dist 1), 4 -> len 1 (dist 5..6, 1 extra bit)
        push_bits(bits, 0, 2);
        write_zeros(bits, 3);
        push_bits(bits, 0, 2);
        write_zeros(bits, 43);
        // Rep (28): 0 -> len 1 (len 2), 6 -> len 1 (len 8)
        push_bits(bits, 0, 2);
        write_zeros(bits, 5);
        push_bits(bits, 0, 2);
        write_zeros(bits, 21);
    };

    // Table 1 symbols (3 bits each -> codes 000..111): 'A'(65), 'E'(69), 'I'(73), 'O'(79), 256, 257, 269, 270
    emit_rar20_lz_tables(&mut lz20_bits, &[65, 69, 73, 79, 256, 257, 269, 270]);
    let mut expected20 = Vec::new();
    for round in 0..400usize {
        if round == 200 {
            // Mid-stream sym 269 (110) reloads Huffman table!
            push_bits(&mut lz20_bits, 0b110, 3);
            emit_rar20_lz_tables(&mut lz20_bits, &[65, 69, 73, 79, 256, 257, 269, 270]);
        }
        // 4 literals: "AEIO"
        for (code, ch) in [(0b000, b'A'), (0b001, b'E'), (0b010, b'I'), (0b011, b'O')] {
            push_bits(&mut lz20_bits, code, 3);
            expected20.push(ch);
        }
        // sym 270 (111, len 3) + dist_slot 4 (code 1, base 4+1=5, extra1=0 => dist 5, or dist 1 on round 0)
        if round == 0 {
            push_bits(&mut lz20_bits, 0b111, 3);
            push_bits(&mut lz20_bits, 0, 1); // dist = 1
            for _ in 0..3 {
                let b = expected20[expected20.len() - 1];
                expected20.push(b);
            }
        } else {
            push_bits(&mut lz20_bits, 0b111, 3);
            push_bits(&mut lz20_bits, 1, 1); // dist_slot 4
            push_bits(&mut lz20_bits, 1, 1); // dist = 6
            for _ in 0..3 {
                let b = expected20[expected20.len() - 6];
                expected20.push(b);
            }
            // sym 257 (101, most recent old_dist = 6) + rep slot 6 (code 1 -> len 8)
            push_bits(&mut lz20_bits, 0b101, 3);
            push_bits(&mut lz20_bits, 1, 1);
            for _ in 0..8 {
                let b = expected20[expected20.len() - 6];
                expected20.push(b);
            }
            // sym 256 (100, repeat last match: dist = 6, len = 8)
            push_bits(&mut lz20_bits, 0b100, 3);
            for _ in 0..8 {
                let b = expected20[expected20.len() - 6];
                expected20.push(b);
            }
        }
    }
    let lz20_stream = pack_bits(&lz20_bits);
    assert_eq!(
        decompress_rar20_stream(&lz20_stream, expected20.len()).unwrap(),
        expected20
    );

    let dir = tempdir().unwrap();
    let splits20 = even_non16_splits(lz20_stream.len(), 4);
    let names20: Vec<String> = (1..=4).map(|i| format!("legacy20.part{i}.rar")).collect();
    let vols20 = write_custom_rar4_volumes(
        &dir.path().join("vols20"),
        &names20,
        "archive20.bin",
        &lz20_stream,
        &splits20,
        expected20.len() as u64,
        crc32fast::hash(&expected20),
        20,
        0x33,
        false,
        None,
        None,
    );

    let unpack20 = dir.path().join("_UNPACK_rar20");
    let target20 = unpack20.join("archive20.bin");
    let mut du20 = DirectUnpacker::new(unpack20, false);
    let mut prev20 = 0usize;
    for vol in &vols20[..3] {
        assert!(du20.feed_volume(vol).unwrap());
        let partial = std::fs::read(&target20).unwrap();
        assert!(partial.len() > prev20);
        assert_eq!(&partial[..], &expected20[..partial.len()]);
        prev20 = partial.len();
    }
    assert!(du20.feed_volume(&vols20[3]).unwrap());
    let rep20 = du20.finish().unwrap();
    assert_eq!(
        std::fs::read(&rep20.extracted_files[0]).unwrap(),
        expected20
    );

    // 2. RAR 2.6 (`UnpVer == 26`) 2-channel Audio block (`is_audio = 1`, `channels = 2`,
    //    400 samples triggering adaptive 5-weight predictor updates every 32 samples per channel!)
    let mut aud_bits = Vec::new();
    push_bits(&mut aud_bits, 1, 1); // is_audio = 1
    push_bits(&mut aud_bits, 0, 1); // keep_old = 0
    push_bits(&mut aud_bits, 1, 2); // channels - 1 = 1 -> 2 stereo channels (2 * 257 = 514 table entries)
    let mut bc_aud = [0u8; 19];
    bc_aud[2] = 1; // code 0 -> delta/len 2 (4 symbols per channel of len 2 -> Kraft = 4/4 = 1.0!)
    bc_aud[18] = 1; // code 1 -> zero run 11..138
    for &l in &bc_aud {
        push_bits(&mut aud_bits, l as u32, 4);
    }
    for _ch in 0..2 {
        // 4 delta symbols (0, 15, 241, 255) get len 2; remaining entries get 0
        // idx 0: len 2
        push_bits(&mut aud_bits, 0, 1);
        // idx 1..15: 14 zeros
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 14 - 11, 7);
        // idx 15: len 2
        push_bits(&mut aud_bits, 0, 1);
        // idx 16..241: 225 zeros = 138 + 87
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 138 - 11, 7);
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 87 - 11, 7);
        // idx 241: len 2
        push_bits(&mut aud_bits, 0, 1);
        // idx 242..255: 13 zeros
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 13 - 11, 7);
        // idx 255: len 2, idx 256: 0 ->Wait: 1 zero left; instead put 4th symbol at idx 256 (table reload) so 242..256 is 14 zeros!
        push_bits(&mut aud_bits, 0, 1); // idx 255 -> len 2
                                        // Wait: idx 256 needs 0! Let's check: 1 + 14 + 1 + 225 + 1 + 13 + 1 = 256! Still 1 entry (idx 256) left!
                                        // Wait: if we put 3rd symbol at 240 (16..240 = 224 zeros = 138 + 86) and 4th symbol at 256 (241..256 = 15 zeros),
                                        // then 1 + 14 + 1 + 224 + 1 + 15 + 1 = 257 exact entries! Let's verify above!
    }
    // Rebuild `aud_bits` cleanly with exact 257 entries per channel:
    aud_bits.clear();
    push_bits(&mut aud_bits, 1, 1); // is_audio = 1
    push_bits(&mut aud_bits, 0, 1); // keep_old = 0
    push_bits(&mut aud_bits, 1, 2); // 2 channels
    for &l in &bc_aud {
        push_bits(&mut aud_bits, l as u32, 4);
    }
    for _ch in 0..2 {
        // Symbols 0 (code 00), 15 (code 01), 240 (code 10), 255 (code 11) -> wait: idx 256 needs 0;
        // put 4th symbol at 256 (code 11): 0 (1) + 14 zeros + 15 (1) + 224 zeros + 240 (1) + 15 zeros + 256 (1) = 257!
        push_bits(&mut aud_bits, 0, 1); // idx 0: len 2
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 14 - 11, 7); // idx 1..15
        push_bits(&mut aud_bits, 0, 1); // idx 15: len 2
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 138 - 11, 7); // 138 zeros
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 86 - 11, 7); // 86 zeros (total 224: idx 16..240)
        push_bits(&mut aud_bits, 0, 1); // idx 240: len 2
        push_bits(&mut aud_bits, 1, 1);
        push_bits(&mut aud_bits, 15 - 11, 7); // 15 zeros (idx 241..256)
        push_bits(&mut aud_bits, 0, 1); // idx 256: len 2
    }
    // Emit 400 stereo audio delta samples using codes 00 (delta 0), 01 (delta +15), 10 (delta -16)
    let aud_unpacked_len = 400usize;
    for i in 0..aud_unpacked_len {
        let code = match i % 5 {
            0 => 0b01,
            1 | 3 => 0b10,
            _ => 0b00,
        };
        push_bits(&mut aud_bits, code, 2);
    }
    let aud_stream = pack_bits(&aud_bits);
    let expected_aud = decompress_rar20_stream(&aud_stream, aud_unpacked_len).unwrap();
    assert_eq!(expected_aud.len(), aud_unpacked_len);
    assert!(expected_aud.iter().any(|&b| b != 0));

    let splits_aud = even_non16_splits(aud_stream.len(), 4);
    let names_aud: Vec<String> = (1..=4).map(|i| format!("audio26.part{i}.rar")).collect();
    let vols_aud = write_custom_rar4_volumes(
        &dir.path().join("vols_aud26"),
        &names_aud,
        "stereo.wav",
        &aud_stream,
        &splits_aud,
        expected_aud.len() as u64,
        crc32fast::hash(&expected_aud),
        26,
        0x33,
        false,
        None,
        None,
    );

    let unpack_aud = dir.path().join("_UNPACK_aud26");
    let target_aud = unpack_aud.join("stereo.wav");
    let mut du_aud = DirectUnpacker::new(unpack_aud, false);
    let mut saw_partial_aud = false;
    for vol in &vols_aud[..3] {
        assert!(du_aud.feed_volume(vol).unwrap());
        let cur = std::fs::read(&target_aud).unwrap();
        if !cur.is_empty() {
            saw_partial_aud = true;
            assert_eq!(&cur[..], &expected_aud[..cur.len()]);
        }
    }
    assert!(saw_partial_aud);
    assert!(du_aud.feed_volume(&vols_aud[3]).unwrap());
    let rep_aud = du_aud.finish().unwrap();
    assert_eq!(
        std::fs::read(&rep_aud.extracted_files[0]).unwrap(),
        expected_aud
    );
}

#[test]
fn test_rar4_compressed_mid_member_pause_flush_active_files_and_resume() {
    let dir = tempdir().unwrap();
    let expected: Vec<u8> = (0..3_000u32)
        .flat_map(|i| {
            format!("Pause-Resume-RAR4-Stream-Line-{i:05}: durable flush_active_files!\n")
                .into_bytes()
        })
        .collect();
    let vol_names: Vec<String> = (1..=5).map(|i| format!("pause_set.part{i}.rar")).collect();
    let vols = create_rar4_volumes_real(
        &[("episode01.mkv", &expected)],
        dir.path(),
        &vol_names,
        true,
        None,
    )
    .unwrap();

    let unpack_dir = dir.path().join("_UNPACK_pause_rar4");
    let target = unpack_dir.join("episode01.mkv");
    let mut du = DirectUnpacker::new(unpack_dir.clone(), false);

    // Feed Volumes 1 and 2, then simulate pausing the download mid-member
    assert!(du.feed_volume(&vols[0]).unwrap());
    assert!(du.feed_volume(&vols[1]).unwrap());
    du.flush_active_files();

    let paused_snapshot = std::fs::read(&target).unwrap();
    assert!(
        !paused_snapshot.is_empty() && paused_snapshot.len() < expected.len(),
        "paused file must hold non-zero durable decompressed prefix"
    );
    assert_eq!(&paused_snapshot[..], &expected[..paused_snapshot.len()]);

    // Simulate job resume validation and feed remaining Volumes 3, 4, and 5
    assert!(du.prepare_for_resume(&unpack_dir, false, Vec::new()));
    assert!(du.feed_volume(&vols[2]).unwrap());
    assert!(du.feed_volume(&vols[3]).unwrap());
    assert!(du.feed_volume(&vols[4]).unwrap());

    let rep = du.finish().unwrap();
    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), expected);
}

#[test]
fn test_rar4_compressed_corrupt_middle_volume_and_solid_deferral_cleanup() {
    let dir = tempdir().unwrap();
    let expected: Vec<u8> = (0..2_500u32)
        .flat_map(|i| format!("Corrupt-Test-Row-{i:05}: clean abort without panic!\n").into_bytes())
        .collect();
    let compressed = compress_rar29_stream(&expected);
    let crc = crc32fast::hash(&expected);
    let splits = even_non16_splits(compressed.len(), 4);
    let names: Vec<String> = (1..=4)
        .map(|i| format!("corrupt_set.part{i}.rar"))
        .collect();

    // 1. Corrupt compressed payload in Volume 2 (zero/garble interior compressed bitstream)
    let mut bad_stream = compressed.clone();
    let v2_start = splits[0];
    let v2_end = splits[0] + splits[1];
    for b in &mut bad_stream[v2_start..v2_end] {
        *b ^= 0xFF;
    }
    let bad_vols = write_custom_rar4_volumes(
        &dir.path().join("bad_v2"),
        &names,
        "broken.mkv",
        &bad_stream,
        &splits,
        expected.len() as u64,
        crc,
        29,
        0x33,
        false,
        None,
        None,
    );

    let unpack_bad = dir.path().join("_UNPACK_bad_v2");
    let mut du_bad = DirectUnpacker::new(unpack_bad.clone(), false);
    assert!(du_bad.feed_volume(&bad_vols[0]).unwrap());
    assert!(unpack_bad.exists());
    let mut saw_abort = false;
    for vol in &bad_vols[1..] {
        if !du_bad.feed_volume(vol).unwrap() {
            saw_abort = true;
            break;
        }
    }
    assert!(
        saw_abort && du_bad.is_aborted(),
        "corrupted compressed payload in volume 2 must abort DirectUnpack cleanly"
    );
    assert!(
        !unpack_bad.exists(),
        "_UNPACK staging directory must be removed immediately on abort"
    );
    assert!(du_bad.finish().is_none());

    // 2. Valid compressed stream with wrong authoritative CRC32 on final volume 4
    let bad_crc_vols = write_custom_rar4_volumes(
        &dir.path().join("bad_crc"),
        &names,
        "bad_crc.mkv",
        &compressed,
        &splits,
        expected.len() as u64,
        crc ^ 0xDEAD_BEEF,
        29,
        0x33,
        false,
        None,
        None,
    );
    let unpack_crc = dir.path().join("_UNPACK_bad_crc");
    let mut du_crc = DirectUnpacker::new(unpack_crc.clone(), false);
    for vol in &bad_crc_vols[..3] {
        assert!(du_crc.feed_volume(vol).unwrap());
    }
    assert!(!du_crc.feed_volume(&bad_crc_vols[3]).unwrap());
    assert!(du_crc.is_aborted());
    assert!(!unpack_crc.exists());
    assert!(du_crc.finish().is_none());

    // 3. Solid RAR4 (`is_solid = true`) continues to defer cleanly to post-processing unpack
    let solid_vols = write_custom_rar4_volumes(
        &dir.path().join("solid_rar4"),
        &names,
        "solid.mkv",
        &compressed,
        &splits,
        expected.len() as u64,
        crc,
        29,
        0x33,
        true,
        None,
        None,
    );
    let unpack_solid = dir.path().join("_UNPACK_solid_rar4");
    let mut du_solid = DirectUnpacker::new(unpack_solid.clone(), false);
    assert!(!du_solid.feed_volume(&solid_vols[0]).unwrap());
    assert!(du_solid.is_aborted());
    assert!(
        du_solid
            .abort_reason()
            .unwrap_or_default()
            .contains("Solid RAR archive deferred"),
        "unexpected abort reason: {:?}",
        du_solid.abort_reason()
    );
    assert!(!unpack_solid.exists());
    assert!(du_solid.finish().is_none());
}

#[test]
fn test_late_par2_backfill_buffer_o1_caps_overwrite_and_fifo_backfill() {
    use super::rar_extract::{
        LatePar2BackfillBuffer, RetainedDirectUnpackFile, MAX_DU_LATE_PAR2_RETENTION_BYTES,
        MAX_DU_LATE_PAR2_RETENTION_ENTRIES,
    };
    use crate::par2::{
        create_par2_set, load_par2_files, normalize_lexical_path, verify_par2_set_with_mode,
        NestedPar2Cache, VerifiedDiskFileGuard,
    };
    use md5::{Digest, Md5};

    let dir = tempdir().unwrap();
    let dummy_file = dir.path().join("guard_seed.bin");
    std::fs::write(&dummy_file, b"guard-seed-bytes").unwrap();
    let seed_guard = VerifiedDiskFileGuard::capture_from_disk(&dummy_file).unwrap();

    let make_retained = |p: PathBuf, bytes: Vec<u8>, guard: VerifiedDiskFileGuard| {
        let prefix_len = bytes.len().min(16_384);
        let prefix_16k_md5: [u8; 16] = Md5::digest(&bytes[..prefix_len]).into();
        let norm = normalize_lexical_path(&p);
        (
            norm.clone(),
            RetainedDirectUnpackFile {
                actual_path: p,
                logical_path: norm,
                prefix_16k_md5,
                guard,
                bytes,
            },
        )
    };

    // 1. Entry cap (MAX_DU_LATE_PAR2_RETENTION_ENTRIES = 256) when total bytes << 8 MiB.
    let mut buf = LatePar2BackfillBuffer::default();
    for i in 0..300usize {
        let p = dir.path().join(format!("entry_{i:04}.bin"));
        let (norm, item) = make_retained(p, vec![(i & 0xFF) as u8; 128], seed_guard);
        buf.retain_file(norm, item);
    }
    assert_eq!(buf.len(), MAX_DU_LATE_PAR2_RETENTION_ENTRIES);
    assert_eq!(buf.total_bytes(), MAX_DU_LATE_PAR2_RETENTION_ENTRIES * 128);
    for evicted_idx in 0..44usize {
        assert!(
            !buf.contains_actual_path(&dir.path().join(format!("entry_{evicted_idx:04}.bin"))),
            "entry {evicted_idx} should have been FIFO-evicted by 256-entry cap"
        );
    }
    for live_idx in 44..300usize {
        assert!(
            buf.contains_actual_path(&dir.path().join(format!("entry_{live_idx:04}.bin"))),
            "entry {live_idx} must remain live"
        );
    }

    // 2. Duplicate-path overwrite updates generation, refreshes FIFO position, maintains exact
    //    O(1) total_bytes without evicting neighbors, and triggers periodic fifo compaction.
    let promoted_path = dir.path().join("entry_0044.bin");
    for round in 0..400usize {
        let len = 200 + (round % 57);
        let (norm, item) = make_retained(promoted_path.clone(), vec![0xA5; len], seed_guard);
        buf.retain_file(norm, item);
        assert_eq!(buf.len(), MAX_DU_LATE_PAR2_RETENTION_ENTRIES);
        assert_eq!(
            buf.total_bytes(),
            (MAX_DU_LATE_PAR2_RETENTION_ENTRIES - 1) * 128 + len
        );
        assert!(
            buf.fifo_len() <= buf.len() * 2 + 64,
            "stale fifo generations must compact dynamically, got fifo_len={}",
            buf.fifo_len()
        );
    }
    // Inserting 1 brand-new file must evict entry_0045 (now oldest), NOT promoted entry_0044!
    {
        let p300 = dir.path().join("entry_0300.bin");
        let (norm, item) = make_retained(p300.clone(), vec![0x77; 128], seed_guard);
        buf.retain_file(norm, item);
        assert!(
            buf.contains_actual_path(&promoted_path),
            "overwritten entry_0044 must have newest generation and survive FIFO eviction"
        );
        assert!(
            !buf.contains_actual_path(&dir.path().join("entry_0045.bin")),
            "entry_0045 must be evicted as oldest live entry"
        );
        assert!(buf.contains_actual_path(&p300));
    }

    // 3. O(1) remove_actual_path normalizes `./` lexically and updates total_bytes accurately.
    let before_remove_bytes = buf.total_bytes();
    let dotted_46 = dir.path().join(".").join("entry_0046.bin");
    buf.remove_actual_path(&dotted_46);
    assert_eq!(buf.len(), MAX_DU_LATE_PAR2_RETENTION_ENTRIES - 1);
    assert_eq!(buf.total_bytes(), before_remove_bytes - 128);
    assert!(!buf.contains_actual_path(&dir.path().join("entry_0046.bin")));

    // 4. Byte cap (MAX_DU_LATE_PAR2_RETENTION_BYTES = 8 MiB) evicts oldest live entries, and
    //    oversized (> 8 MiB) single file drops any stale prior entry at that path without retaining.
    let three_mib = 3 * 1024 * 1024;
    for bidx in 0..4usize {
        let p = dir.path().join(format!("big_{bidx}.bin"));
        let (norm, item) = make_retained(p, vec![bidx as u8; three_mib], seed_guard);
        buf.retain_file(norm, item);
    }
    assert_eq!(buf.len(), 2);
    assert_eq!(buf.total_bytes(), 2 * three_mib);
    assert!(!buf.contains_actual_path(&dir.path().join("big_0.bin")));
    assert!(!buf.contains_actual_path(&dir.path().join("big_1.bin")));
    assert!(buf.contains_actual_path(&dir.path().join("big_2.bin")));
    assert!(buf.contains_actual_path(&dir.path().join("big_3.bin")));

    {
        let p_over = dir.path().join("big_2.bin");
        let (norm, item) = make_retained(
            p_over.clone(),
            vec![0xEE; MAX_DU_LATE_PAR2_RETENTION_BYTES + 1],
            seed_guard,
        );
        buf.retain_file(norm, item);
        assert!(!buf.contains_actual_path(&p_over));
        assert_eq!(buf.len(), 1);
        assert_eq!(buf.total_bytes(), three_mib);
    }

    // 5. FIFO backfill_against_cache commits matched files (using latest overwritten generation)
    //    and preserves unmatched files in FIFO order.
    buf.clear();
    assert_eq!(buf.len(), 0);
    assert_eq!(buf.total_bytes(), 0);

    let bf_dir = dir.path().join("backfill");
    std::fs::create_dir_all(&bf_dir).unwrap();
    let fa = bf_dir.join("a.bin");
    let fb = bf_dir.join("b.bin");
    let fc = bf_dir.join("c_unmatched.bin");

    let a_v1 = b"stale-version-of-a-before-overwrite".to_vec();
    std::fs::write(&fa, &a_v1).unwrap();
    let ga_v1 = VerifiedDiskFileGuard::capture_from_disk(&fa).unwrap();
    let (na1, ia1) = make_retained(fa.clone(), a_v1, ga_v1);
    buf.retain_file(na1, ia1);

    let b_bytes: Vec<u8> = (0..2048u32).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    std::fs::write(&fb, &b_bytes).unwrap();
    let gb = VerifiedDiskFileGuard::capture_from_disk(&fb).unwrap();
    let (nb, ib) = make_retained(fb.clone(), b_bytes, gb);
    buf.retain_file(nb, ib);

    let c_bytes = b"unmatched-extra-notes-stays-retained".to_vec();
    std::fs::write(&fc, &c_bytes).unwrap();
    let gc = VerifiedDiskFileGuard::capture_from_disk(&fc).unwrap();
    let (nc, ic) = make_retained(fc.clone(), c_bytes.clone(), gc);
    buf.retain_file(nc, ic);

    // Overwrite `a.bin` on disk and re-retain v2 so stale gen 0 in fifo is skipped during backfill!
    let a_v2: Vec<u8> = (0..4096u32).map(|i| ((i * 13 + 9) & 0xFF) as u8).collect();
    std::fs::write(&fa, &a_v2).unwrap();
    let ga_v2 = VerifiedDiskFileGuard::capture_from_disk(&fa).unwrap();
    let (na2, ia2) = make_retained(fa.clone(), a_v2, ga_v2);
    buf.retain_file(na2, ia2);
    assert_eq!(buf.len(), 3);

    let par2_paths = create_par2_set(&[fa.clone(), fb.clone()], &bf_dir, "set", 512, &[]).unwrap();
    let par2_index_bytes = std::fs::read(&par2_paths[0]).unwrap();
    let mut cache = NestedPar2Cache::new();
    assert_eq!(
        cache.register_par2_index_bytes(&bf_dir, &par2_index_bytes),
        1
    );
    buf.backfill_against_cache(&mut cache);

    // `a.bin` (v2) and `b.bin` matched & committed; `c_unmatched.bin` stays retained!
    assert_eq!(buf.len(), 1);
    assert_eq!(buf.total_bytes(), c_bytes.len());
    assert!(buf.contains_actual_path(&fc));
    assert!(cache.guard_for_path(&fa).is_some());
    assert!(cache.guard_for_path(&fb).is_some());

    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();
    let verifier = cache.checkout_verifier_for_set(&bf_dir, set);
    let vrep = verify_par2_set_with_mode(set, &bf_dir, Some(&verifier), true).unwrap();
    assert!(!vrep.needs_repair && vrep.missing_or_damaged_slices == 0);
    assert_eq!(vrep.disk_reread_bytes, 0);
    assert!(
        vrep.files.iter().all(|f| f.verified_without_reread),
        "backfilled files must verify with 0 disk rereads: {:?}",
        vrep.files
    );
}

#[test]
fn test_direct_unpack_4096_small_1kib_files_rar4_and_rar5_linear_scaling() {
    use std::time::{Duration, Instant};

    const FILE_LEN: usize = 1024;
    const COUNTS: [usize; 4] = [512, 1024, 2048, 4096];

    let max_n = *COUNTS.last().unwrap();
    let names: Vec<String> = (0..max_n)
        .map(|i| format!("batch_{:02}/item_{i:04}.dat", i / 64))
        .collect();
    let payloads: Vec<Vec<u8>> = (0..max_n)
        .map(|i| {
            let mut v = vec![0u8; FILE_LEN];
            v[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            for (j, b) in v[4..].iter_mut().enumerate() {
                *b = ((i.wrapping_mul(37).wrapping_add(j * 13).wrapping_add(5)) & 0xFF) as u8;
            }
            v
        })
        .collect();

    let measure_format = |is_rar5: bool| -> Vec<(usize, Duration)> {
        let label = if is_rar5 { "RAR5" } else { "RAR4" };
        // Pre-build the 512..4096 single-volume stored archives once so timing isolates DirectUnpacker.
        let build_tmp = tempdir().unwrap();
        let mut built_vols: Vec<(usize, PathBuf)> = Vec::with_capacity(COUNTS.len());
        for &n in &COUNTS {
            let entries: Vec<(&str, &[u8])> = (0..n)
                .map(|i| (names[i].as_str(), payloads[i].as_slice()))
                .collect();
            let vdir = build_tmp.path().join(format!("{label}_{n}"));
            let vnames = vec![format!("pack_{n}.rar")];
            let vols = if is_rar5 {
                create_rar5_volumes(&entries, &vdir, &vnames, false, None).unwrap()
            } else {
                create_rar4_volumes_real(&entries, &vdir, &vnames, false, None).unwrap()
            };
            built_vols.push((n, vols.into_iter().next().unwrap()));
        }

        // Brief warm-up on 512 files to fault in allocator / filesystem caches.
        {
            let warm_tmp = tempdir().unwrap();
            let mut warm_du = DirectUnpacker::new(warm_tmp.path().join("warm"), false);
            assert!(warm_du.feed_volume(&built_vols[0].1).unwrap());
            assert_eq!(warm_du.finish().unwrap().extracted_files.len(), COUNTS[0]);
        }

        let mut best_timings = Vec::new();
        for attempt in 0..2 {
            let run_tmp = tempdir().unwrap();
            let mut timings = Vec::with_capacity(COUNTS.len());
            for &(n, ref vol_path) in &built_vols {
                let unpack_dir = run_tmp.path().join(format!("unpack_{n}"));
                let t0 = Instant::now();
                let mut du = DirectUnpacker::new(unpack_dir.clone(), false);
                assert!(du.feed_volume(vol_path).unwrap());
                let rep = du.finish().expect("DirectUnpacker must finish cleanly");
                let elapsed = t0.elapsed();
                assert_eq!(rep.extracted_files.len(), n);

                if n == max_n && attempt == 0 {
                    // Verify all 4,096 extracted files match their exact 1 KiB payloads.
                    for check_idx in 0..max_n {
                        let out_p = unpack_dir.join(&names[check_idx]);
                        assert_eq!(
                            std::fs::read(&out_p).unwrap(),
                            payloads[check_idx],
                            "{label} mismatch at file {check_idx}"
                        );
                    }
                }
                timings.push((n, elapsed));
            }
            let ratio = timings[3].1.as_secs_f64() / timings[0].1.as_secs_f64().max(1e-6);
            best_timings = timings;
            if ratio < 14.0 {
                break;
            }
        }
        let summary: Vec<String> = best_timings
            .iter()
            .map(|(n, d)| format!("{n}={:.2}ms", d.as_secs_f64() * 1000.0))
            .collect();
        let ratio_4096_512 =
            best_timings[3].1.as_secs_f64() / best_timings[0].1.as_secs_f64().max(1e-6);
        eprintln!(
            "[P2-03 DirectUnpacker {label} 1KiB scaling] {} (4096/512 = {:.2}x)",
            summary.join(", "),
            ratio_4096_512
        );
        assert!(
            ratio_4096_512 < 14.0,
            "{label} DirectUnpacker 4096 vs 512 1KiB scaling regressed quadratically: {} (ratio {:.2}x >= 14.0x)",
            summary.join(", "),
            ratio_4096_512
        );
        best_timings
    };

    let _rar4_timings = measure_format(false);
    let _rar5_timings = measure_format(true);
}
