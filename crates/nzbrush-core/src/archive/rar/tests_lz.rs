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

/// Build a spec-compliant RAR 2.9 (`UnpVer == 29`) compressed stream exercising:
/// - `sym == 16` 3-bit repeat counts (`3..=10`), which failed under the old 2-bit bug;
/// - mid-stream table reload (`sym == 256`, `bit0 = 1`) with `keep_old = 1`;
/// - `prev_low_dist = 0` reset across table reloads verified via `low_dist == 16`.
pub(crate) fn build_rar29_sym16_and_keep_old_fixture() -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::new();
    let mut cur = 0u8;
    let mut bits_in = 0u8;
    let mut wb = |val: u32, n: usize| {
        for i in (0..n).rev() {
            cur = (cur << 1) | (((val >> i) & 1) as u8);
            bits_in += 1;
            if bits_in == 8 {
                out.push(cur);
                cur = 0;
                bits_in = 0;
            }
        }
    };
    let flush_align = |out: &mut Vec<u8>, cur: &mut u8, bits_in: &mut u8| {
        if *bits_in > 0 {
            out.push(*cur << (8 - *bits_in));
            *cur = 0;
            *bits_in = 0;
        }
    };

    // Block 1: is_ppmd = 0, keep_old = 0
    wb(0, 1);
    wb(0, 1);
    // Pre-table (20 x 4 bits): 8 symbols (0, 3, 4, 5, 8, 9, 16, 19) with length 3 -> Kraft = 1.0
    let mut pre = [0u8; 20];
    for &s in &[0usize, 3, 4, 5, 8, 9, 16, 19] {
        pre[s] = 3;
    }
    for &l in &pre {
        wb(l as u32, 4);
    }
    let wpre = |w: &mut dyn FnMut(u32, usize), sym: usize| {
        let code = match sym {
            0 => 0,
            3 => 1,
            4 => 2,
            5 => 3,
            8 => 4,
            9 => 5,
            16 => 6,
            19 => 7,
            _ => unreachable!(),
        };
        w(code, 3);
    };
    // Main (299): 0..248 -> 8 (via sym 16 3-bit repeats!), 248..257 -> 9 (via sym 16),
    // 257..271 -> 0 (14 via sym 19), 271..278 -> 9 (via sym 16), 278..299 -> 0 (21 via sym 19)
    wpre(&mut wb, 8);
    for _ in 0..24 {
        wpre(&mut wb, 16);
        wb(7, 3); // 7 + 3 = 10 repeats
    }
    wpre(&mut wb, 16);
    wb(4, 3); // 4 + 3 = 7 repeats (total 1 + 240 + 7 = 248)
    wpre(&mut wb, 9);
    wpre(&mut wb, 16);
    wb(5, 3); // 5 + 3 = 8 repeats (total 9: 248..257)
    wpre(&mut wb, 19);
    wb(14 - 11, 7);
    wpre(&mut wb, 9);
    wpre(&mut wb, 16);
    wb(3, 3); // 3 + 3 = 6 repeats (total 7: 271..278)
    wpre(&mut wb, 19);
    wb(21 - 11, 7);

    // Dist (60): 0..16 -> 4 (1 + 10 + 5), 16..60 -> 0 (44 via sym 19)
    wpre(&mut wb, 4);
    wpre(&mut wb, 16);
    wb(7, 3);
    wpre(&mut wb, 16);
    wb(2, 3);
    wpre(&mut wb, 19);
    wb(44 - 11, 7);

    // Low-dist (17): 0..15 -> 4 (1 + 10 + 4), 15..17 -> 5 (so ld=16 has 5-bit code 11111)
    wpre(&mut wb, 4);
    wpre(&mut wb, 16);
    wb(7, 3);
    wpre(&mut wb, 16);
    wb(1, 3);
    wpre(&mut wb, 5);
    wpre(&mut wb, 5);

    // Rep-len (28): 0..8 -> 3 (1 + 7), 8..28 -> 0 (20 via sym 19)
    wpre(&mut wb, 3);
    wpre(&mut wb, 16);
    wb(4, 3);
    wpre(&mut wb, 19);
    wb(20 - 11, 7);

    // Block 1 payload: 48 distinct literals 0x20..0x50
    let mut expected = Vec::new();
    for b in 0x20u8..0x50u8 {
        wb(b as u32, 8);
        expected.push(b);
    }
    // Match sym 274 (code 0x1FC, 9 bits -> len = 6), dist_slot = 10 (code 10, 4 bits -> base 32+1=33),
    // low_dist = 7 (code 0111, 4 bits) -> dist = 40; sets prev_low_dist = 7!
    wb(0x1FC, 9);
    wb(10, 4);
    wb(7, 4);
    for _ in 0..6 {
        let b = expected[expected.len() - 40];
        expected.push(b);
    }
    // End of Block 1 with table reload: sym 256 (code 0x1F8, 9 bits), bit0 = 1
    wb(0x1F8, 9);
    wb(1, 1);
    drop(wb);
    flush_align(&mut out, &mut cur, &mut bits_in);

    // Block 2: is_ppmd = 0, keep_old = 1 (preserve all 404 table entries via 404 delta-0s)
    let mut wb2 = |val: u32, n: usize| {
        for i in (0..n).rev() {
            cur = (cur << 1) | (((val >> i) & 1) as u8);
            bits_in += 1;
            if bits_in == 8 {
                out.push(cur);
                cur = 0;
                bits_in = 0;
            }
        }
    };
    wb2(0, 1);
    wb2(1, 1);
    // Pre-table: sym 0 -> len 1 (code 0), sym 1 -> len 1 (code 1)
    let mut pre2 = [0u8; 20];
    pre2[0] = 1;
    pre2[1] = 1;
    for &l in &pre2 {
        wb2(l as u32, 4);
    }
    for _ in 0..404 {
        wb2(0, 1);
    }
    // Immediately emit match sym 274 (len 6), dist_slot = 10 (base 33), low_dist = 16 (code 11111, 5 bits).
    // Because `read_tables29` MUST reset `prev_low_dist = 0`, dist == 33 (NOT 40!).
    wb2(0x1FC, 9);
    wb2(10, 4);
    wb2(0b11111, 5);
    for _ in 0..6 {
        let b = expected[expected.len() - 33];
        expected.push(b);
    }
    // Emit one more match using the active `low_dist_rep_count` (still 0 -> dist = 33, len = 6)
    wb2(0x1FC, 9);
    wb2(10, 4);
    for _ in 0..6 {
        let b = expected[expected.len() - 33];
        expected.push(b);
    }
    // End of file: sym 256 (0x1F8), bit0 = 0, bit1 = 1
    wb2(0x1F8, 9);
    wb2(0, 1);
    wb2(1, 1);
    drop(wb2);
    flush_align(&mut out, &mut cur, &mut bits_in);

    (out, expected)
}
