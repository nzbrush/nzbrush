use super::*;

#[test]
fn huffman_prefix_long_code_and_truncated_tail() {
    // Codes 0 (1 bit), 10 (2 bits) and 1100000000 (10 bits).
    let table = CanonHuff::from_lengths(&[1, 2, 10]).unwrap();
    let input = [0b01011000, 0, 0];
    let check = |reader: &mut MsbBitReader<'_>| {
        assert_eq!(table.decode(reader).unwrap(), 0);
        assert_eq!(table.decode(reader).unwrap(), 1);
        assert_eq!(table.decode(reader).unwrap(), 2);
    };
    check(&mut MsbBitReader::new(&input));
    let mut stream = StreamingBitReader::new(&input[..]);
    for symbol in [0, 1, 2] {
        assert_eq!(table.decode(&mut stream).unwrap(), symbol);
    }
    let mut short = MsbBitReader::new(&[0b11000000]);
    assert!(table.decode(&mut short).is_err());
    let mut tail = MsbBitReader::new(&[0]);
    tail.read_bits(7).unwrap();
    assert_eq!(table.decode(&mut tail).unwrap(), 0);
    assert!(table.decode(&mut tail).is_err());
}

#[test]
fn test_rar20_old_dist_ring_buffer_and_sym256_repeat() {
    // Construct a synthetic RAR 2.0 bitstream that exercises:
    // 1) literal bytes
    // 2) sym 297 (max length 257, dist 1)
    // 3) repeated sym 256 (repeat last match, populating all 4 slots of circular old_dist)
    // 4) sym 260 (4th slot of circular old_dist with rep_tbl length 112)
    // matching real-world RAR 2.0 -m3 output for 102,400 zero bytes.
    let mut bits = Vec::<bool>::new();
    let mut push_bits = |val: u32, n: usize| {
        for i in (0..n).rev() {
            bits.push(((val >> i) & 1) != 0);
        }
    };

    // is_audio = 0, keep_old = 0
    push_bits(0, 1);
    push_bits(0, 1);

    // BC19 bit lengths: syms 1, 3, 17, 18 get length 2 (canonical codes: 1->00, 3->01, 17->10, 18->11)
    let mut bc = [0u8; 19];
    bc[1] = 2;
    bc[3] = 2;
    bc[17] = 2;
    bc[18] = 2;
    for &l in &bc {
        push_bits(l as u32, 4);
    }

    let write_zeros = |pb: &mut dyn FnMut(u32, usize), mut cnt: usize| {
        while cnt >= 11 {
            let c = cnt.min(138);
            pb(3, 2); // sym 18
            pb((c - 11) as u32, 7);
            cnt -= c;
        }
        while cnt >= 3 {
            let c = cnt.min(10);
            pb(2, 2); // sym 17
            pb((c - 3) as u32, 3);
            cnt -= c;
        }
        assert_eq!(cnt, 0, "helper expects zero runs >= 3");
    };

    // Main table (298): 0->len 3, 256->len 1, 260->len 3, 269->len 3, 297->len 3
    push_bits(1, 2); // idx 0: len 3
    write_zeros(&mut push_bits, 255); // idx 1..256
    push_bits(0, 2); // idx 256: len 1
    write_zeros(&mut push_bits, 3); // idx 257..260
    push_bits(1, 2); // idx 260: len 3
    write_zeros(&mut push_bits, 8); // idx 261..269
    push_bits(1, 2); // idx 269: len 3
    write_zeros(&mut push_bits, 27); // idx 270..297
    push_bits(1, 2); // idx 297: len 3

    // Dist table (48): 0->len 1, 1->len 1, 2..48->0
    push_bits(0, 2);
    push_bits(0, 2);
    write_zeros(&mut push_bits, 46);

    // Rep table (28): 0->len 1, 1..22->0, 22->len 1, 23..28->0
    push_bits(0, 2);
    write_zeros(&mut push_bits, 21);
    push_bits(0, 2);
    write_zeros(&mut push_bits, 5);

    // Canonical codes in main_tbl: 256->0(1b), 0->100(3b), 260->101(3b), 269->110(3b), 297->111(3b)
    push_bits(0b100, 3); // literal 0x00
    push_bits(0b100, 3); // literal 0x00
    push_bits(0b111, 3); // sym 297 (len = 224 + 3 + extra5)
    push_bits(30, 5); // len = 257
    push_bits(0, 1); // dist_slot 0 -> dist = 1
    for _ in 0..397 {
        push_bits(0, 1); // sym 256 -> repeat (dist=1, len=257)
    }
    push_bits(0b101, 3); // sym 260 -> old_dist[(ptr - 4) & 3] == 1
    push_bits(1, 1); // rep_tbl slot 22 -> base 96 + 2 = 98, 4 extra bits
    push_bits(14, 4); // total len = 112 -> 2 + 398*257 + 112 = 102,400

    let mut payload = Vec::new();
    for chunk in bits.chunks(8) {
        let mut b = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit {
                b |= 1 << (7 - i);
            }
        }
        payload.push(b);
    }

    let decoded = decompress_rar20_stream(&payload, 102_400).unwrap();
    assert_eq!(decoded.len(), 102_400);
    assert!(decoded.iter().all(|&b| b == 0));
}

#[test]
fn test_rar20_solid_multifile_history_and_midstream_table_reload() {
    // Helper to pack MSB-first bits into bytes.
    let pack_bits = |bits: &[bool]| -> Vec<u8> {
        let mut out = Vec::new();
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
    // Write a RAR 2.0 table block where pre-table uses 4 symbols (1, 3, 17, 18) of len 2:
    // canonical codes: 1 -> 00, 3 -> 01, 17 -> 10, 18 -> 11.
    // `lit_a` and `lit_b` get main_tbl len 3 along with 257, 269, 270 (and 256 gets len 1):
    // Kraft sum = 1/2 + 4*(1/8) = 1.0 (if 4 syms at len 3) -> let's use 8 syms at len 3 (Kraft = 8/8 = 1.0)!
    let write_table_block = |bits: &mut Vec<bool>, keep_old: bool, main_syms_len3: &[usize]| {
        assert_eq!(main_syms_len3.len(), 8);
        push_bits(bits, 0, 1); // is_audio = 0
        push_bits(bits, u32::from(keep_old), 1);

        let mut bc = [0u8; 19];
        bc[1] = 2; // code 00 -> len/delta 1
        bc[3] = 2; // code 01 -> len/delta 3
        bc[17] = 2; // code 10 -> zero run 3..10
        bc[18] = 2; // code 11 -> zero run 11..138
        for &l in &bc {
            push_bits(bits, l as u32, 4);
        }

        let write_zeros = |b: &mut Vec<bool>, mut cnt: usize| {
            while cnt >= 11 {
                let c = cnt.min(138);
                push_bits(b, 3, 2); // sym 18
                push_bits(b, (c - 11) as u32, 7);
                cnt -= c;
            }
            while cnt >= 3 {
                let c = cnt.min(10);
                push_bits(b, 2, 2); // sym 17
                push_bits(b, (c - 3) as u32, 3);
                cnt -= c;
            }
            assert_eq!(cnt, 0, "helper expects zero runs >= 3");
        };

        // Emit 298 main_tbl entries
        let mut pos = 0usize;
        for &sym in main_syms_len3 {
            assert!(sym >= pos);
            let gap = sym - pos;
            if gap > 0 {
                write_zeros(bits, gap);
            }
            push_bits(bits, 1, 2); // pre-sym 3 -> len 3
            pos = sym + 1;
        }
        if pos < 298 {
            write_zeros(bits, 298 - pos);
        }

        // Dist table (48): 0 -> len 1 (dist 1), 6 -> len 1 (dist 9..12, 2 extra bits), rest 0
        push_bits(bits, 0, 2); // idx 0: len 1
        write_zeros(bits, 5); // idx 1..6
        push_bits(bits, 0, 2); // idx 6: len 1
        write_zeros(bits, 41); // idx 7..48

        // Rep table (28): 0 -> len 1 (len 2), 4 -> len 1 (len 6), rest 0
        push_bits(bits, 0, 2); // idx 0: len 1
        write_zeros(bits, 3); // idx 1..4
        push_bits(bits, 0, 2); // idx 4: len 1
        write_zeros(bits, 23); // idx 5..28
    };

    // Table 1 (8 symbols of len 3, canonical codes 000..111 in sorted symbol order):
    //   000: b'A' (65)
    //   001: b'E' (69)
    //   010: b'I' (73)
    //   011: b'O' (79)
    //   100: sym 256 (repeat last match)
    //   101: sym 257 (most recent old_dist + rep_tbl len)
    //   110: sym 269 (reload tables mid-stream)
    //   111: sym 270 (match len 3 + dist_tbl)
    let tbl1_syms = [65, 69, 73, 79, 256, 257, 269, 270];
    let mut f1_bits = Vec::new();
    write_table_block(&mut f1_bits, false, &tbl1_syms);
    // File 1 emits: "AEIO" + match(dist=1, len=3 => "OOO") + "AE" -> "AEIOOOOAE" (9 bytes)
    push_bits(&mut f1_bits, 0b000, 3); // 'A'
    push_bits(&mut f1_bits, 0b001, 3); // 'E'
    push_bits(&mut f1_bits, 0b010, 3); // 'I'
    push_bits(&mut f1_bits, 0b011, 3); // 'O'
    push_bits(&mut f1_bits, 0b111, 3); // sym 270 -> len 3
    push_bits(&mut f1_bits, 0, 1); // dist_slot 0 -> dist = 1 ('O' repeated 3x); old_dist[0]=1, last=(1,3)
    push_bits(&mut f1_bits, 0b000, 3); // 'A'
    push_bits(&mut f1_bits, 0b001, 3); // 'E'
    let f1_packed = pack_bits(&f1_bits);

    // File 2 (SOLID = true):
    // Starts WITHOUT a table header! Immediately reuses File 1's Huffman tables and window history:
    // 1) sym 270 (len 3) + dist_slot 6 (base 8+1=9, extra2=0 => dist=9) copies "AEI" from start of File 1!
    //    (Now last_dist = 9, last_length = 3, most recent old_dist = 9)
    // 2) sym 257 (most recent old_dist = 9) + rep_tbl slot 4 (len = 4+2 = 6) copies "OOOOAE" from File 1!
    // 3) sym 256 (repeat last match: dist=9, len=6) copies "AEIOOO"!
    // 4) sym 269 (mid-stream table reload with keep_old = false) switches literals to X, Y, Z, W:
    //    8 symbols of len 3: b'W'(87), b'X'(88), b'Y'(89), b'Z'(90), 256, 257, 269, 270 -> Wait: gap between 87,88,89,90 is 0!
    //    Use spaced literals (gap >= 3) so helper works cleanly: b'P'(80), b'T'(84), b'X'(88), b'\\'(92)
    // 5) Emit "PTX\\" using the reloaded table!
    let tbl2_syms = [80, 84, 88, 92, 256, 257, 269, 270];
    let mut f2_bits = Vec::new();
    push_bits(&mut f2_bits, 0b111, 3); // sym 270 (len 3)
    push_bits(&mut f2_bits, 1, 1); // dist_slot 6 -> DDECODE20[6]+1 = 9, 2 extra bits
    push_bits(&mut f2_bits, 0, 2); // extra = 0 -> dist = 9 -> copies "AEI"
    push_bits(&mut f2_bits, 0b101, 3); // sym 257 -> most recent old_dist (9)
    push_bits(&mut f2_bits, 1, 1); // rep_tbl slot 4 -> len = LDECODE[4]+2 = 6 -> copies "OOOOAE"
    push_bits(&mut f2_bits, 0b100, 3); // sym 256 -> repeat (dist=9, len=6) -> copies "AEIOOO"
    push_bits(&mut f2_bits, 0b110, 3); // sym 269 -> mid-stream ReadTables20()!
    write_table_block(&mut f2_bits, false, &tbl2_syms);
    push_bits(&mut f2_bits, 0b000, 3); // 'P'
    push_bits(&mut f2_bits, 0b001, 3); // 'T'
    push_bits(&mut f2_bits, 0b010, 3); // 'X'
    push_bits(&mut f2_bits, 0b011, 3); // '\\'
    let f2_packed = pack_bits(&f2_bits);

    let mut dec = Rar20Decoder::new();
    let out1 = dec.decode_file(&f1_packed, 9, false).unwrap();
    assert_eq!(out1, b"AEIOOOOAE");

    let out2 = dec.decode_file(&f2_packed, 3 + 6 + 6 + 4, true).unwrap();
    assert_eq!(
        out2,
        b"AEIOOOOAEAEIOOOPT X\\"
            .iter()
            .copied()
            .filter(|&b| b != b' ')
            .collect::<Vec<u8>>()
    );

    // Verify a 0-byte non-solid file resets decoder state cleanly, and a subsequent
    // first solid file still loads initial tables safely via `!self.tables_ready`.
    let empty = dec.decode_file(&[], 0, false).unwrap();
    assert!(empty.is_empty());
    assert!(!dec.tables_ready);
    let out_first_solid = dec.decode_file(&f1_packed, 9, true).unwrap();
    assert_eq!(out_first_solid, b"AEIOOOOAE");
}

#[test]
fn test_rar29_streaming_roundtrip_large_crossing_window_flush() {
    // Larger than 2x 64 KiB flush threshold to exercise circular window streaming flush
    let data: Vec<u8> = (0..5000u32)
        .flat_map(|i| {
            format!("Row {i:05}: Streaming RAR29 circular sliding window test!\n").into_bytes()
        })
        .collect();
    let compressed = compress_rar29_stream(&data);
    let mut dec = Rar29Decoder::new();
    let mut out = Vec::new();
    let produced = dec
        .decode_to_writer(Cursor::new(&compressed), data.len() as u64, false, &mut out)
        .unwrap();
    assert_eq!(produced as usize, data.len());
    assert_eq!(out, data);
}

#[test]
fn test_canon_huff_10bit_fast_and_11_to_15bit_long_codes_across_64bit_boundaries() {
    // Complete Kraft=1.0 tree exercising 1, 2, 10, 11, 13, 15-bit codes:
    // len 1 (1): 1/2
    // len 2 (1): 1/4
    // len 3 (1): 3/4 + 1/8 = 7/8
    // len 10 (100): 7/8 + 100/1024 = 996/1024
    // len 11 (50): (1992 + 50)/2048 = 2042/2048
    // len 13 (20): (8168 + 20)/8192 = 8188/8192
    // len 15 (16): (32752 + 16)/32768 = 1.0
    let mut lengths = Vec::new();
    lengths.push(1u8);
    lengths.push(2u8);
    lengths.push(3u8);
    lengths.resize(lengths.len() + 100, 10);
    lengths.resize(lengths.len() + 50, 11);
    lengths.resize(lengths.len() + 20, 13);
    lengths.resize(lengths.len() + 16, 15);
    let huff = CanonHuff::from_lengths(&lengths).unwrap();

    // Build canonical encoder map from `huff`'s own lengths to pack a multi-word test stream
    let mut sym_code = vec![(0u32, 0u8); lengths.len()];
    let mut offsets = huff.first_sym;
    let mut next_code = huff.first_code;
    for (sym, &l) in lengths.iter().enumerate() {
        let len = l as usize;
        let c = next_code[len];
        next_code[len] += 1;
        offsets[len] += 1;
        sym_code[sym] = (c, l);
    }

    let sequence: Vec<u16> = (0..lengths.len() as u16)
        .chain((0..lengths.len() as u16).rev())
        .collect();
    let mut packed = Vec::new();
    let mut cur_byte = 0u8;
    let mut used = 0u8;
    let mut total_bits = 0usize;
    for &sym in &sequence {
        let (code, len) = sym_code[sym as usize];
        for b in (0..len).rev() {
            cur_byte = (cur_byte << 1) | (((code >> b) & 1) as u8);
            used += 1;
            total_bits += 1;
            if used == 8 {
                packed.push(cur_byte);
                cur_byte = 0;
                used = 0;
            }
        }
    }
    if used > 0 {
        packed.push(cur_byte << (8 - used));
    }

    let mut msb = MsbBitReader::new(&packed);
    for &exp in &sequence {
        assert_eq!(huff.decode(&mut msb).unwrap(), exp);
    }
    assert_eq!(msb.bit_pos, total_bits);

    let mut sbr = StreamingBitReader::new(&packed[..]);
    for &exp in &sequence {
        assert_eq!(huff.decode(&mut sbr).unwrap(), exp);
    }

    // Truncated 15-bit code (only 8 bits present) must return EOF error
    let (c15, _) = sym_code[lengths.len() - 1];
    let trunc = [(c15 >> 7) as u8];
    let mut msb_trunc = MsbBitReader::new(&trunc);
    assert!(huff.decode(&mut msb_trunc).is_err());
    let mut sbr_trunc = StreamingBitReader::new(&trunc[..]);
    assert!(huff.decode(&mut sbr_trunc).is_err());
}

#[test]
fn test_rar29_precode_sym16_3bit_repeat_and_prev_low_dist_reset() {
    let (stream, expected) = build_rar29_sym16_and_keep_old_fixture();
    let mut dec = Rar29Decoder::new();
    let decoded = dec.decode_file(&stream, expected.len(), false).unwrap();
    assert_eq!(decoded, expected);

    // Corrupting the compressed stream must still fail cleanly with an archive error.
    let mut bad = stream.clone();
    let flip_at = bad.len() / 2;
    bad[flip_at] ^= 0xFF;
    bad[flip_at + 1] ^= 0xAA;
    let mut dec_bad = Rar29Decoder::new();
    let bad_res = dec_bad.decode_file(&bad, expected.len(), false);
    assert!(
        bad_res.is_err() || bad_res.unwrap() != expected,
        "corrupted RAR4 stream must not silently decode to the original payload"
    );
}

#[test]
fn test_rar29_ppmd_h_roundtrip_oom_restart_escapes_switches_and_solid() {
    use super::super::super::ppmd::PpmTestEncoder;

    // 1. Multi-hundred-KB PPMd-H stream on a 1 MiB suballocator forcing real OOM restarts,
    //    glue_free_blocks, shrink/expand units, and hundreds of context rescales.
    let mut big_plain = Vec::with_capacity(400_000);
    let mut rng = 0x55AA_1234_9876_FEDCu64;
    for i in 0..8_000u32 {
        let line = format!(
            "Row {i:05}: The quick brown fox jumps over the lazy dog; h={:08x}\n",
            i.wrapping_mul(2654435761)
        );
        big_plain.extend_from_slice(line.as_bytes());
        if i % 40 == 0 {
            for _ in 0..64 {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                big_plain.push((rng >> 33) as u8);
            }
        }
    }
    let mut enc = PpmTestEncoder::new();
    enc.start_block(true, 5, 0, None); // order 6, 1 MiB suballocator, default esc = 2
    for &b in &big_plain {
        if b == 2 {
            enc.encode_char(2);
            enc.encode_char(1);
        } else {
            enc.encode_char(b);
        }
    }
    enc.encode_char(2);
    enc.encode_char(2); // EOF
    enc.flush_range_coder();
    let big_packed = enc.take_bytes();
    assert!(enc.restart_count >= 1, "expected OOM model restart");
    assert!(enc.glue_count >= 1, "expected glue_free_blocks");
    assert!(enc.rescale_count >= 10, "expected context rescales");

    let mut dec = Rar29Decoder::new();
    let mut big_out = Vec::new();
    dec.decode_to_writer(
        Cursor::new(&big_packed),
        big_plain.len() as u64,
        false,
        &mut big_out,
    )
    .unwrap();
    assert_eq!(big_out, big_plain);

    // 2. LZ -> PPMd -> LZ double-switch, order > 16 (order 25), custom EscChar (0x40),
    //    escape codes 0, 2, 3 (VM Delta inside PPMd), 4 (LZ match), 5 (RLE), literal esc,
    //    and solid File 2 PPMd Reset=0 continuation referencing File 1's sliding window!
    let lz_head = b"Start in LZ mode before switching into PPMd! ";
    let mut lzw = TestRar29LzWriter::new();
    lzw.write_lz_header();
    lzw.write_literals(lz_head);
    lzw.write_table_switch(); // sym 256, bit0 = 1 -> byte-aligned switch into PPMd!
    let mut f1_packed = lzw.finish();
    let mut f1_expected = lz_head.to_vec();

    let mut enc_s = PpmTestEncoder::new();
    let esc = 0x7Fu8;
    enc_s.start_block(true, 18, 0, Some(esc)); // order = 16 + (19-16)*3 = 25, custom esc = 0x7F
    let emit_ppm = |e: &mut PpmTestEncoder, bytes: &[u8]| {
        for &b in bytes {
            if b == esc {
                e.encode_char(esc);
                e.encode_char(1);
            } else {
                e.encode_char(b);
            }
        }
    };
    let ppm_text = b"Inside PPMd with literal \x7F escape! 1234567890";
    emit_ppm(&mut enc_s, ppm_text);
    f1_expected.extend_from_slice(ppm_text);

    // Escape 5: RLE (dist=1, len = b + 4 -> 20 copies of '0')
    enc_s.encode_char(esc);
    enc_s.encode_char(5);
    enc_s.encode_char(16);
    f1_expected.extend(std::iter::repeat_n(b'0', 20));

    // Escape 4: LZ match (dist = d + 2, len = l + 32 -> copy 36 bytes from dist 50)
    enc_s.encode_char(esc);
    enc_s.encode_char(4);
    enc_s.encode_char(0);
    enc_s.encode_char(0);
    enc_s.encode_char(48);
    enc_s.encode_char(4);
    for _ in 0..36 {
        let b = f1_expected[f1_expected.len() - 50];
        f1_expected.push(b);
    }

    // Escape 3: VM Delta filter inside PPMd (2 channels, 16 bytes)
    let delta_stub = make_std_filter_stub(STD_STUB_DELTA.0, STD_STUB_DELTA.1);
    let delta_plain: Vec<u8> = (0u8..16)
        .map(|i| i.wrapping_mul(9).wrapping_add(4))
        .collect();
    let mut delta_enc = Vec::with_capacity(16);
    for ch in 0..2 {
        let mut prev = 0u8;
        let mut idx = ch;
        while idx < 16 {
            delta_enc.push(prev.wrapping_sub(delta_plain[idx]));
            prev = delta_plain[idx];
            idx += 2;
        }
    }
    let (fb_d, desc_d) = build_vm_descriptor(
        Some(0),
        0,
        Some(delta_enc.len() as u32),
        &[(0, 2)],
        Some(&delta_stub),
        None,
    );
    enc_s.encode_char(esc);
    enc_s.encode_char(3);
    enc_s.encode_char((fb_d & 0xF8) | 6);
    enc_s.encode_char((desc_d.len() - 7) as u8);
    for &b in &desc_d {
        enc_s.encode_char(b);
    }
    emit_ppm(&mut enc_s, &delta_enc);
    f1_expected.extend_from_slice(&delta_plain);

    // Escape 0: switch back PPMd -> LZ mid-file!
    enc_s.encode_char(esc);
    enc_s.encode_char(0);
    enc_s.flush_range_coder();
    f1_packed.extend_from_slice(&enc_s.take_bytes());

    let lz_tail = b"Back in LZ mode at end of File 1! Repeat Repeat!";
    f1_packed.extend_from_slice(&compress_rar29_stream(lz_tail));
    f1_expected.extend_from_slice(lz_tail);

    // Solid File 2: starts with PPMd Reset=0 (reuses File 1's PPMd model + window + esc=0x7F)
    let mut f2_expected = Vec::new();
    enc_s.start_block(false, 0, 0, None);
    // Reference File 1's lz_tail via Escape 4
    enc_s.encode_char(esc);
    enc_s.encode_char(4);
    enc_s.encode_char(0);
    enc_s.encode_char(0);
    enc_s.encode_char((lz_tail.len() - 2) as u8);
    enc_s.encode_char(0); // len = 32
    f2_expected.extend_from_slice(&lz_tail[..32]);
    let f2_tail = b" -- solid PPMd Reset=0 continuation OK!";
    emit_ppm(&mut enc_s, f2_tail);
    f2_expected.extend_from_slice(f2_tail);
    enc_s.encode_char(esc);
    enc_s.encode_char(2); // EOF
    enc_s.flush_range_coder();
    let f2_packed = enc_s.take_bytes();

    let mut solid_dec = Rar29Decoder::new();
    let d1 = solid_dec
        .decode_file(&f1_packed, f1_expected.len(), false)
        .unwrap();
    assert_eq!(d1, f1_expected);
    let d2 = solid_dec
        .decode_file(&f2_packed, f2_expected.len(), true)
        .unwrap();
    assert_eq!(d2, f2_expected);
}

#[test]
fn test_rar4_encrypted_hp_corrupt_returns_corrupt_not_wrong_password() {
    use super::super::super::{
        aes_cbc_encrypt, decode_rar_file_to_file_with_options, rar4_derive_aes128_key_iv,
        RarArchiveDecoderState, RarChunkDiskSlice, RarDecodeFailure, RarFileStreamSpec,
        RAR4_DICT_SIZE,
    };

    let dir = tempfile::tempdir().unwrap();
    let pw = "correct-horse-battery";
    let salt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let (key, iv) = rar4_derive_aes128_key_iv(pw, Some(&salt));

    // Build a valid compressed payload, encrypt it, then corrupt the plaintext before encrypting
    // so decryption succeeds with the right key while RAR4 decompression fails!
    let plain =
        b"Verified -hp RAR4 payload for corruption vs wrong-password classification!".repeat(4);
    let mut bad_compressed = compress_rar29_stream(&plain);
    let mid = bad_compressed.len() / 2;
    bad_compressed[mid] ^= 0xFF;
    bad_compressed[mid + 1] ^= 0x55;
    let bad_enc = aes_cbc_encrypt(&key, &iv, &bad_compressed);
    let vol_path = dir.path().join("enc.rar");
    std::fs::write(&vol_path, &bad_enc).unwrap();
    let slice = RarChunkDiskSlice {
        volume_path: vol_path.clone(),
        data_offset: 0,
        pack_size: bad_enc.len() as u64,
    };

    let make_spec =
        |confirmed: Option<bool>, method: u8, unp_ver: u8, expected_crc: u32| RarFileStreamSpec {
            is_rar5: false,
            unpacked_size: plain.len() as u64,
            unp_unknown: false,
            expected_crc32: expected_crc,
            has_crc32: true,
            expected_blake2sp: None,
            method,
            unp_ver,
            is_solid: false,
            use_large_dc: false,
            dict_size: RAR4_DICT_SIZE,
            encrypted: true,
            rar4_salt: Some(salt),
            rar5_crypt: None,
            confirmed_rar350_mode: confirmed,
        };

    // 1. Verified `-hp` (`confirmed_rar350_mode: Some(true)`): corrupt compressed stream MUST be `Corrupt`, NOT `WrongPassword`.
    let out_path = dir.path().join("out1.bin");
    let mut state = RarArchiveDecoderState::new();
    let err = decode_rar_file_to_file_with_options(
        std::slice::from_ref(&slice),
        &make_spec(Some(true), 0x33, 29, crc32fast::hash(&plain)),
        Some(pw),
        &out_path,
        &mut state,
        None,
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err, RarDecodeFailure::Corrupt(_)),
        "expected Corrupt after verified -hp header, got {err:?}"
    );

    // 2. Verified `-hp` with unsupported compression version (`unp_ver = 14`): preserves Corrupt(reason).
    let err_ver = decode_rar_file_to_file_with_options(
        std::slice::from_ref(&slice),
        &make_spec(Some(true), 0x33, 14, crc32fast::hash(&plain)),
        Some(pw),
        &dir.path().join("out2.bin"),
        &mut state,
        None,
        false,
    )
    .unwrap_err();
    match err_ver {
        RarDecodeFailure::Corrupt(msg) => {
            assert!(
                msg.contains("Unsupported legacy RAR compression version 14"),
                "unexpected Corrupt message: {msg}"
            );
        }
        other => panic!("expected Corrupt for unsupported version on verified -hp, got {other:?}"),
    }

    // 3. Verified `-hp` with valid compressed payload but wrong CRC32 -> Corrupt (NOT WrongPassword).
    let good_enc = aes_cbc_encrypt(&key, &iv, &compress_rar29_stream(&plain));
    let good_path = dir.path().join("good_enc.rar");
    std::fs::write(&good_path, &good_enc).unwrap();
    let good_slice = RarChunkDiskSlice {
        volume_path: good_path,
        data_offset: 0,
        pack_size: good_enc.len() as u64,
    };
    let err_crc = decode_rar_file_to_file_with_options(
        &[good_slice],
        &make_spec(Some(true), 0x33, 29, crc32fast::hash(&plain) ^ 1),
        Some(pw),
        &dir.path().join("out3.bin"),
        &mut state,
        None,
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err_crc, RarDecodeFailure::Corrupt(_)),
        "expected Corrupt on CRC mismatch after verified -hp header, got {err_crc:?}"
    );

    // 4. Unverified `-p` (`confirmed_rar350_mode: None`): decode failure still maps to `WrongPassword`.
    let err_p = decode_rar_file_to_file_with_options(
        &[slice],
        &make_spec(None, 0x33, 29, crc32fast::hash(&plain)),
        Some(pw),
        &dir.path().join("out4.bin"),
        &mut state,
        None,
        false,
    )
    .unwrap_err();
    assert!(
        matches!(err_p, RarDecodeFailure::WrongPassword),
        "expected WrongPassword without verified -hp header, got {err_p:?}"
    );
}

#[test]
fn test_rar4_legacy_filename_decoding_and_huffman_error_message() {
    // P3-2: non-Unicode RAR4 filename decoding preserves valid UTF-8 and decodes legacy
    // Windows-1252 / Latin-1 single-byte filenames cleanly without U+FFFD replacement chars.
    assert_eq!(
        decode_rar4_unicode_name("dir\\café_日本語.txt".as_bytes(), false),
        "dir/café_日本語.txt"
    );
    // Windows-1252 bytes: 0x80='€', 0x97='—', 0x99='™', plus Latin-1: 0xE9='é', 0xFC='ü', 0xF1='ñ'
    let cp1252_raw: &[u8] = b"folder\\Caf\xE9_\xFCber_ni\xF1o_\x80100\x97Test\x99.bin";
    let decoded = decode_rar4_unicode_name(cp1252_raw, false);
    assert!(!decoded.contains('\u{FFFD}'));
    assert_eq!(decoded, "folder/Café_über_niño_€100—Test™.bin");

    // P3-3: invalid canonical Huffman code error message uses generic "RAR stream" (not "RAR4 stream").
    // Incomplete table: only symbol 0 has length 11 (code 00000000000), so all-1s is unmapped.
    let huff = CanonHuff::from_lengths(&[11]).unwrap();
    let mut br = MsbBitReader::new(&[0xFF, 0xFF, 0xFF]);
    let err = huff.decode(&mut br).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("Invalid canonical Huffman code in RAR stream"),
        "unexpected Huffman error message: {msg}"
    );
    assert!(!msg.contains("RAR4 stream"));
}

#[test]
fn test_rar29_stops_cleanly_at_unpacked_size_with_trailing_padding_lz_vm_and_ppmd() {
    use super::super::super::ppmd::PpmTestEncoder;

    struct LocalBitWriter {
        buf: Vec<u8>,
        cur: u8,
        bits: u8,
    }
    impl LocalBitWriter {
        fn new() -> Self {
            Self {
                buf: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }
        fn write_bits(&mut self, val: u32, n: u8) {
            for i in (0..n).rev() {
                self.cur = (self.cur << 1) | (((val >> i) & 1) as u8);
                self.bits += 1;
                if self.bits == 8 {
                    self.buf.push(self.cur);
                    self.cur = 0;
                    self.bits = 0;
                }
            }
        }
        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.buf.push(self.cur << (8 - self.bits));
            }
            self.buf
        }
    }

    // 1. Non-solid LZ without sym==256, followed by invalid Huffman bits (`11`) and 15 bytes of
    //    0xFF AES-128-CBC block padding.
    let mut bw = LocalBitWriter::new();
    bw.write_bits(0, 1); // LZ mode
    bw.write_bits(0, 1); // keep_old = 0
    bw.write_bits(1, 4); // BC[0] = 1 -> code 0
    bw.write_bits(2, 4); // BC[1] = 2 -> code 10
    bw.write_bits(2, 4); // BC[2] = 2 -> code 11
    for _ in 0..17 {
        bw.write_bits(0, 4);
    }
    for i in 0..404usize {
        if i == b'A' as usize {
            bw.write_bits(0b10, 2); // len 1 -> code 0
        } else if i == b'B' as usize {
            bw.write_bits(0b11, 2); // len 2 -> code 10 (code 11 is unassigned/invalid!)
        } else {
            bw.write_bits(0, 1); // len 0
        }
    }
    // Emit "ABAB" (6 bits: 0, 10, 0, 10) + 11 (invalid code) + 15 bytes of 0xFF padding
    bw.write_bits(0, 1);
    bw.write_bits(0b10, 2);
    bw.write_bits(0, 1);
    bw.write_bits(0b10, 2);
    bw.write_bits(0b11, 2);
    let mut lz_padded = bw.finish();
    lz_padded.extend_from_slice(&[0xFF; 15]);
    let mut dec = Rar29Decoder::new();
    let got_lz = dec.decode_file(&lz_padded, 4, false).unwrap();
    assert_eq!(got_lz, b"ABAB");

    // 2. Non-solid LZ with a pending VM Delta filter, NO sym==256, and 15 bytes of 0xFF padding.
    let delta_plain: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(11).wrapping_add(3))
        .collect();
    let mut delta_enc = Vec::with_capacity(delta_plain.len());
    for ch in 0..2usize {
        let mut prev = 0u8;
        let mut idx = ch;
        while idx < delta_plain.len() {
            delta_enc.push(prev.wrapping_sub(delta_plain[idx]));
            prev = delta_plain[idx];
            idx += 2;
        }
    }
    let delta_stub = make_std_filter_stub(STD_STUB_DELTA.0, STD_STUB_DELTA.1);
    let (fb, desc) = build_vm_descriptor(
        Some(0),
        0,
        Some(delta_enc.len() as u32),
        &[(0, 2)],
        Some(&delta_stub),
        None,
    );
    let mut lzw = TestRar29LzWriter::new();
    lzw.write_lz_header();
    lzw.write_vm_block(fb, &desc);
    lzw.write_literals(&delta_enc);
    let mut vm_padded = lzw.finish();
    vm_padded.extend_from_slice(&[0xFF; 15]);
    let mut dec_vm = Rar29Decoder::new();
    let got_vm = dec_vm
        .decode_file(&vm_padded, delta_plain.len(), false)
        .unwrap();
    assert_eq!(got_vm, delta_plain);

    // 3. Non-solid PPMd-H stream WITHOUT trailing Esc 2, followed by 15 bytes of 0xFF padding.
    let ppm_plain = b"PPMd-H payload ending without Esc 2 before AES block padding!";
    let mut enc = PpmTestEncoder::new();
    enc.start_block(true, 6, 1, Some(2));
    for &b in ppm_plain {
        if b == 2 {
            enc.encode_char(2);
            enc.encode_char(2);
        } else {
            enc.encode_char(b);
        }
    }
    enc.flush_range_coder();
    let mut ppm_padded = enc.take_bytes();
    ppm_padded.extend_from_slice(&[0xFF; 15]);
    let mut dec_ppm = Rar29Decoder::new();
    let got_ppm = dec_ppm
        .decode_file(&ppm_padded, ppm_plain.len(), false)
        .unwrap();
    assert_eq!(got_ppm, ppm_plain);
}
