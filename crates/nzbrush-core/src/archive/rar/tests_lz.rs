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

// ============================================================================
// RAR4 v29 VM Filter Engine, PPMd-H, Encrypted -hp Error, and P3-2/P3-3 Tests
// ============================================================================

/// Helper: encode a `RarVM::ReadData` vint into a bit vector.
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
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit {
                byte |= 1 << (7 - i);
            }
        }
        out.push(byte);
    }
    out
}

/// Build a standard filter stub matching exact `(len, CRC32)` and byte-0 XOR checksum.
fn make_std_filter_stub(len: usize, prefix: [u8; 6]) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[..6].copy_from_slice(&prefix);
    v
}

const STD_STUB_E8: (usize, [u8; 6]) = (53, [0x77, 0xa2, 0x72, 0x79, 0xde, 0x00]);
const STD_STUB_E8E9: (usize, [u8; 6]) = (57, [0xcd, 0x17, 0x08, 0x70, 0xa2, 0x00]);
const STD_STUB_ITANIUM: (usize, [u8; 6]) = (120, [0x86, 0x42, 0xef, 0x03, 0x28, 0x00]);
const STD_STUB_DELTA: (usize, [u8; 6]) = (29, [0x44, 0x53, 0x42, 0xee, 0xbb, 0x00]);
const STD_STUB_RGB: (usize, [u8; 6]) = (149, [0x74, 0x96, 0x27, 0x2b, 0xee, 0x00]);
const STD_STUB_AUDIO: (usize, [u8; 6]) = (216, [0x73, 0xed, 0x24, 0x51, 0xeb, 0x00]);
const STD_STUB_UPCASE: (usize, [u8; 6]) = (40, [0x41, 0x87, 0x46, 0xe2, 0x62, 0x00]);

/// Minimal RAR 2.9 VM bytecode assembler for self-contained unit tests.
struct TestVmAsm {
    bits: Vec<bool>,
}

#[derive(Clone, Copy)]
enum TestVmOp {
    Reg(u8),
    Int(u32),
    MemReg(u8),
    MemRegOff(u8, u32),
    MemAbs(u32),
}

impl TestVmAsm {
    fn new(static_data: &[u8]) -> Self {
        let mut a = Self { bits: Vec::new() };
        if static_data.is_empty() {
            push_vm_bits(&mut a.bits, 0, 1);
        } else {
            push_vm_bits(&mut a.bits, 1, 1);
            push_vm_data(&mut a.bits, (static_data.len() - 1) as u32);
            for &b in static_data {
                push_vm_bits(&mut a.bits, b as u32, 8);
            }
        }
        a
    }

    fn emit_op(&mut self, op: TestVmOp, byte_mode: bool) {
        match op {
            TestVmOp::Reg(r) => {
                push_vm_bits(&mut self.bits, 1, 1);
                push_vm_bits(&mut self.bits, r as u32, 3);
            }
            TestVmOp::Int(v) => {
                push_vm_bits(&mut self.bits, 0, 2);
                if byte_mode {
                    push_vm_bits(&mut self.bits, v & 0xFF, 8);
                } else {
                    push_vm_data(&mut self.bits, v);
                }
            }
            TestVmOp::MemReg(r) => {
                push_vm_bits(&mut self.bits, 0b010, 3);
                push_vm_bits(&mut self.bits, r as u32, 3);
            }
            TestVmOp::MemRegOff(r, off) => {
                push_vm_bits(&mut self.bits, 0b0110, 4);
                push_vm_bits(&mut self.bits, r as u32, 3);
                push_vm_data(&mut self.bits, off);
            }
            TestVmOp::MemAbs(addr) => {
                push_vm_bits(&mut self.bits, 0b0111, 4);
                push_vm_data(&mut self.bits, addr);
            }
        }
    }

    fn emit_opcode(&mut self, op: u8) {
        if op < 8 {
            push_vm_bits(&mut self.bits, op as u32, 4);
        } else {
            push_vm_bits(&mut self.bits, (op + 24) as u32, 6);
        }
    }

    fn op0(&mut self, op: u8) {
        self.emit_opcode(op);
    }

    fn op1(&mut self, op: u8, bm: Option<bool>, a1: TestVmOp) {
        self.emit_opcode(op);
        if let Some(b) = bm {
            push_vm_bits(&mut self.bits, u32::from(b), 1);
        }
        self.emit_op(a1, bm.unwrap_or(false));
    }

    fn op2(&mut self, op: u8, bm: Option<bool>, a1: TestVmOp, a2: TestVmOp) {
        self.emit_opcode(op);
        if let Some(b) = bm {
            push_vm_bits(&mut self.bits, u32::from(b), 1);
        }
        let byte_mode = bm.unwrap_or(false);
        self.emit_op(a1, byte_mode);
        self.emit_op(a2, byte_mode);
    }

    fn finish(self) -> Vec<u8> {
        let body = pack_vm_bits(&self.bits);
        let xor = body.iter().fold(0u8, |a, &b| a ^ b);
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(xor);
        out.extend_from_slice(&body);
        out
    }
}

/// Build a RAR 2.9 `AddVMCode` descriptor `(first_byte_hi, desc_bytes)`.
fn build_vm_descriptor(
    filt_pos_opt: Option<u32>,
    rel_block_start: u32,
    block_length_opt: Option<u32>,
    init_regs: &[(usize, u32)],
    new_vm_code: Option<&[u8]>,
    extra_global_data: Option<&[u8]>,
) -> (u8, Vec<u8>) {
    let mut fb = 0u8;
    let mut bits = Vec::new();
    if let Some(fp) = filt_pos_opt {
        fb |= 0x80;
        push_vm_data(&mut bits, fp);
    }
    let start_val = if rel_block_start >= 258 {
        fb |= 0x40;
        rel_block_start - 258
    } else {
        rel_block_start
    };
    push_vm_data(&mut bits, start_val);
    if let Some(len) = block_length_opt {
        fb |= 0x20;
        push_vm_data(&mut bits, len);
    }
    if !init_regs.is_empty() {
        fb |= 0x10;
        let mut mask = 0u32;
        for &(r, _) in init_regs {
            mask |= 1 << r;
        }
        push_vm_bits(&mut bits, mask, 7);
        for r in 0..7 {
            if let Some(&(_, v)) = init_regs.iter().find(|&&(idx, _)| idx == r) {
                push_vm_data(&mut bits, v);
            }
        }
    }
    if let Some(code) = new_vm_code {
        push_vm_data(&mut bits, code.len() as u32);
        for &b in code {
            push_vm_bits(&mut bits, b as u32, 8);
        }
    }
    if let Some(gdata) = extra_global_data {
        fb |= 0x08;
        push_vm_data(&mut bits, gdata.len() as u32);
        for &b in gdata {
            push_vm_bits(&mut bits, b as u32, 8);
        }
    }
    (fb, pack_vm_bits(&bits))
}

/// Minimal RAR 2.9 LZ bitstream writer supporting literals, RLE matches (`sym 271..=277` + `dist 1`),
/// VM filter blocks (`sym 257`), and end-of-block / end-of-file markers (`sym 256`).
struct TestRar29LzWriter {
    out: Vec<u8>,
    cur: u8,
    bits_in: u8,
}

impl TestRar29LzWriter {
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

    /// Write a fresh RAR 2.9 LZ Huffman table header supporting:
    /// - literals `0..248`: 8-bit codes `0x00..=0xF7`
    /// - literals `248..256`: 9-bit codes `0x1F0..=0x1F7`
    /// - `sym 256` (EOB/EOF): 9-bit code `0x1F8`
    /// - `sym 257` (VM filter): 9-bit code `0x1F9`
    /// - `sym 271..277` (match len 3..=8): 9-bit codes `0x1FA..=0x1FF`
    /// - `dist_slot 0..16`: 4-bit codes `0..15`
    fn write_lz_header(&mut self) {
        self.align_byte();
        self.wb(0, 1); // is_ppmd = 0
        self.wb(0, 1); // keep_old = 0
        let mut pre = [0u8; 20];
        for &s in &[0usize, 3, 4, 8, 9, 16, 18, 19] {
            pre[s] = 3;
        }
        for &l in &pre {
            self.wb(l as u32, 4);
        }
        let wpre = |w: &mut Self, sym: usize| {
            let code = match sym {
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
            w.wb(code, 3);
        };
        let wzeros = |w: &mut Self, mut cnt: usize| {
            while cnt >= 11 {
                let c = cnt.min(138);
                wpre(w, 19);
                w.wb((c - 11) as u32, 7);
                cnt -= c;
            }
            while cnt >= 3 {
                let c = cnt.min(10);
                wpre(w, 18);
                w.wb((c - 3) as u32, 3);
                cnt -= c;
            }
            for _ in 0..cnt {
                wpre(w, 0);
            }
        };
        // Main (299): 0..248 -> 8, 248..258 -> 9 (10 syms), 258..271 -> 0 (13), 271..277 -> 9 (6 syms), 277..299 -> 0 (22)
        // Kraft sum = 248/256 + 16/512 = 1.0
        for _ in 0..248 {
            wpre(self, 8);
        }
        for _ in 0..10 {
            wpre(self, 9);
        }
        wzeros(self, 13);
        for _ in 0..6 {
            wpre(self, 9);
        }
        wzeros(self, 299 - 277);
        // Dist (60): 0..16 -> 4, rest 0
        for _ in 0..16 {
            wpre(self, 4);
        }
        wzeros(self, 60 - 16);
        // Low dist (17): 0..16 -> 4, 16 -> 0
        for _ in 0..16 {
            wpre(self, 4);
        }
        wzeros(self, 1);
        // Rep len (28): 0..8 -> 3, rest 0
        for _ in 0..8 {
            wpre(self, 3);
        }
        wzeros(self, 28 - 8);
    }

    fn write_lit(&mut self, b: u8) {
        if b < 248 {
            self.wb(b as u32, 8);
        } else {
            self.wb((0x1F0 + (b as usize - 248)) as u32, 9);
        }
    }

    fn write_literals(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_lit(b);
        }
    }

    /// Emit `count` copies of the last byte using RLE matches (`dist = 1`, `len = 8`).
    fn write_repeat_last_byte(&mut self, mut count: usize) {
        while count >= 8 {
            self.wb(0x1FF, 9); // sym 276 -> len = 8
            self.wb(0, 4); // dist_slot 0 -> dist = 1
            count -= 8;
        }
        while count >= 3 {
            self.wb((0x1FA + (count - 3)) as u32, 9);
            self.wb(0, 4);
            count = 0;
        }
        assert_eq!(count, 0);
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

    fn write_table_switch(&mut self) {
        self.wb(0x1F8, 9); // sym 256
        self.wb(1, 1); // bit0 = 1 -> ReadTables29
        self.align_byte();
    }

    fn write_eof(&mut self, new_table: bool) {
        self.wb(0x1F8, 9); // sym 256
        self.wb(0, 1); // bit0 = 0 -> EOF
        self.wb(u32::from(new_table), 1);
        self.align_byte();
    }

    fn finish(mut self) -> Vec<u8> {
        self.align_byte();
        self.out
    }
}

#[test]
fn test_rar4_vm_all_seven_standard_filters() {
    use super::super::vm::{
        execute_standard_filter, is_standard_filter, StandardFilter, VM_GLOBALMEMADDR, VM_MEMSIZE,
    };

    // 1. Exact standard filter CRC32 recognition for all 7 filters.
    let expected_kinds = [
        (STD_STUB_E8, StandardFilter::E8),
        (STD_STUB_E8E9, StandardFilter::E8E9),
        (STD_STUB_ITANIUM, StandardFilter::Itanium),
        (STD_STUB_DELTA, StandardFilter::Delta),
        (STD_STUB_RGB, StandardFilter::Rgb),
        (STD_STUB_AUDIO, StandardFilter::Audio),
        (STD_STUB_UPCASE, StandardFilter::Upcase),
    ];
    for ((len, prefix), want) in expected_kinds {
        let stub = make_std_filter_stub(len, prefix);
        assert_eq!(is_standard_filter(&stub), Some(want));
    }

    let mut mem = vec![0u8; VM_MEMSIZE];

    // 2. VMSF_E8 and VMSF_E8E9: forward-encode then verify decode recovers original call/jmp offsets.
    {
        let file_offset = 0x1234u32;
        const FILE_SIZE: i32 = 0x100_0000;
        let mut orig = vec![0x90u8; 64];
        orig[4] = 0xE8;
        orig[5..9].copy_from_slice(&0x0000_2000i32.to_le_bytes()); // positive rel target
        orig[20] = 0xE9;
        orig[21..25].copy_from_slice(&(-0x0000_0500i32).to_le_bytes()); // negative rel target (within file_offset)
        orig[40] = 0xE8;
        orig[41..45].copy_from_slice(&0x0200_0000i32.to_le_bytes()); // out of range -> untouched

        // Forward transform (E8E9)
        let mut encoded = orig.clone();
        let mut cur = 0usize;
        while cur + 4 < encoded.len() {
            let b = encoded[cur];
            cur += 1;
            if b == 0xE8 || b == 0xE9 {
                let offset = (cur as u32).wrapping_add(file_offset) as i32;
                let addr = i32::from_le_bytes(encoded[cur..cur + 4].try_into().unwrap());
                let enc_addr = if addr < 0 {
                    if addr + offset >= 0 {
                        addr + offset
                    } else {
                        addr
                    }
                } else if addr + offset < FILE_SIZE {
                    addr + offset
                } else {
                    addr
                };
                encoded[cur..cur + 4].copy_from_slice(&enc_addr.to_le_bytes());
                cur += 4;
            }
        }
        // E8-only must restore the E8 at offset 4 while leaving E9 at offset 20 untouched!
        mem[..encoded.len()].copy_from_slice(&encoded);
        let mut regs = [0u32; 8];
        regs[4] = encoded.len() as u32;
        regs[6] = file_offset;
        execute_standard_filter(StandardFilter::E8, &mut mem, &regs);
        assert_eq!(&mem[5..9], &orig[5..9]);
        assert_eq!(&mem[21..25], &encoded[21..25]);
        assert_eq!(&mem[41..45], &orig[41..45]);

        // E8E9 restores both E8 and E9 exactly!
        mem[..encoded.len()].copy_from_slice(&encoded);
        execute_standard_filter(StandardFilter::E8E9, &mut mem, &regs);
        assert_eq!(&mem[..orig.len()], &orig[..]);
    }

    // 3. VMSF_ITANIUM: craft a 32-byte (2-bundle) IA-64 stream with template 0x16 (mask 7 -> all 3 slots),
    //    slot 1 op_type == 5 with immediate offset, verify exact subtraction by (file_offset >> 4) + bundle_idx.
    {
        mem.fill(0);
        let data_size = 48usize; // >= 22 so bundle 0 (0..16) and bundle 1 (16..32) are filtered
        let file_offset = 0x100u32; // >> 4 == 0x10
                                    // Bundle 0: template 0x16 (mask 7); set slot 1 (start_pos = 46) op_type = 5 at bit 83, imm20 = 0x12345 at bit 59
        mem[0] = 0x16;
        let set_bits_le = |buf: &mut [u8], bit_pos: usize, count: u32, val: u32| {
            let addr = bit_pos / 8;
            let shift = (bit_pos & 7) as u32;
            let mask = !(((1u32 << count) - 1) << shift);
            let mut w = u32::from_le_bytes(buf[addr..addr + 4].try_into().unwrap());
            w = (w & mask) | ((val & ((1u32 << count) - 1)) << shift);
            buf[addr..addr + 4].copy_from_slice(&w.to_le_bytes());
        };
        set_bits_le(&mut mem[0..24], 46 + 37, 4, 5);
        set_bits_le(&mut mem[0..24], 46 + 13, 20, 0x12345);
        // Bundle 1: template 0x10 (mask 4 -> slot 2 only, start_pos = 87), op_type = 5 at bit 124, imm20 = 0x00010 at bit 100
        mem[16] = 0x10;
        set_bits_le(&mut mem[16..40], 87 + 37, 4, 5);
        set_bits_le(&mut mem[16..40], 87 + 13, 20, 0x00010);

        let mut regs = [0u32; 8];
        regs[4] = data_size as u32;
        regs[6] = file_offset;
        execute_standard_filter(StandardFilter::Itanium, &mut mem, &regs);

        let get_bits_le = |buf: &[u8], bit_pos: usize, count: u32| -> u32 {
            let addr = bit_pos / 8;
            let shift = (bit_pos & 7) as u32;
            let w = u32::from_le_bytes(buf[addr..addr + 4].try_into().unwrap());
            (w >> shift) & ((1u32 << count) - 1)
        };
        assert_eq!(
            get_bits_le(&mem[0..24], 46 + 13, 20),
            (0x12345 - 0x10) & 0xF_FFFF
        );
        assert_eq!(
            get_bits_le(&mem[16..40], 87 + 13, 20),
            0x00010u32.wrapping_sub(0x11) & 0xF_FFFF
        );
    }

    // 4. VMSF_DELTA (3 channels): forward delta encode then decode back identically.
    {
        mem.fill(0);
        let orig: Vec<u8> = (0u8..99)
            .map(|i| i.wrapping_mul(17).wrapping_add(5))
            .collect();
        let channels = 3usize;
        let mut enc = Vec::with_capacity(orig.len());
        for ch in 0..channels {
            let mut prev = 0u8;
            let mut idx = ch;
            while idx < orig.len() {
                enc.push(prev.wrapping_sub(orig[idx]));
                prev = orig[idx];
                idx += channels;
            }
        }
        mem[..enc.len()].copy_from_slice(&enc);
        let mut regs = [0u32; 8];
        regs[0] = channels as u32;
        regs[4] = enc.len() as u32;
        execute_standard_filter(StandardFilter::Delta, &mut mem, &regs);
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, enc.len());
        assert_eq!(&mem[out_off..out_off + orig.len()], &orig[..]);
    }

    // 5. VMSF_RGB (width = 4 pixels = 12 bytes, so R[0] = 15, PosR = 0): forward RGB Paeth encode then decode.
    {
        mem.fill(0);
        let width_bytes = 12usize;
        let rows = 4usize;
        let data_size = width_bytes * rows;
        let orig: Vec<u8> = (0..data_size)
            .map(|i| ((i * 29 + 11) ^ (i >> 2)) as u8)
            .collect();
        // Reverse color decorrelation first: R' = R - G, B' = B - G (PosR = 0 -> [R, G, B])
        let mut decor = orig.clone();
        for p in (0..data_size).step_by(3) {
            let g = decor[p + 1];
            decor[p] = decor[p].wrapping_sub(g);
            decor[p + 2] = decor[p + 2].wrapping_sub(g);
        }
        let mut enc = Vec::with_capacity(data_size);
        for ch in 0..3 {
            let mut prev = 0u32;
            let mut i = ch;
            while i < data_size {
                let pred = if i >= width_bytes + 3 {
                    let up = decor[i - width_bytes] as u32;
                    let ul = decor[i - width_bytes - 3] as u32;
                    let p = prev.wrapping_add(up).wrapping_sub(ul);
                    let pa = (p.wrapping_sub(prev) as i32).abs();
                    let pb = (p.wrapping_sub(up) as i32).abs();
                    let pc = (p.wrapping_sub(ul) as i32).abs();
                    if pa <= pb && pa <= pc {
                        prev
                    } else if pb <= pc {
                        up
                    } else {
                        ul
                    }
                } else {
                    prev
                };
                let cur = decor[i] as u32;
                enc.push(pred.wrapping_sub(cur) as u8);
                prev = cur;
                i += 3;
            }
        }
        mem[..data_size].copy_from_slice(&enc);
        let mut regs = [0u32; 8];
        regs[0] = (width_bytes + 3) as u32;
        regs[1] = 0; // PosR
        regs[4] = data_size as u32;
        execute_standard_filter(StandardFilter::Rgb, &mut mem, &regs);
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, data_size);
        assert_eq!(&mem[out_off..out_off + data_size], &orig[..]);
    }

    // 6. VMSF_AUDIO (2 channels, 200 bytes -> triggers adaptive K1/K2/K3 every 32 samples):
    //    verify deterministic non-trivial output and exact match against predictor recurrence.
    {
        mem.fill(0);
        let data_size = 200usize;
        let enc: Vec<u8> = (0..data_size)
            .map(|i| ((i.wrapping_mul(37)) as i8).wrapping_sub(12) as u8)
            .collect();
        mem[..data_size].copy_from_slice(&enc);
        let mut regs = [0u32; 8];
        regs[0] = 2; // 2 channels
        regs[4] = data_size as u32;
        execute_standard_filter(StandardFilter::Audio, &mut mem, &regs);
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, data_size);
        // Verify first sample of each channel (K1=K2=K3=0, PrevByte=0 => Predicted=0 - CurByte):
        assert_eq!(mem[out_off], 0u8.wrapping_sub(enc[0]));
        assert_eq!(mem[out_off + 1], 0u8.wrapping_sub(enc[data_size / 2]));
        // Output must differ from raw input across full 200-byte adaptive run
        assert_ne!(&mem[out_off..out_off + data_size], &enc[..]);
    }

    // 7. VMSF_UPCASE: `0x02, 'a'` -> `'A'`, `0x02, 0x02` -> `0x02`, shrinking output size in [0x1C]!
    {
        mem.fill(0);
        let encoded = b"\x02hello \x02world\x02\x02!\x02z";
        mem[..encoded.len()].copy_from_slice(encoded);
        let mut regs = [0u32; 8];
        regs[4] = encoded.len() as u32;
        execute_standard_filter(StandardFilter::Upcase, &mut mem, &regs);
        let out_len = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x1C..VM_GLOBALMEMADDR + 0x20]
                .try_into()
                .unwrap(),
        ) as usize;
        let out_off = u32::from_le_bytes(
            mem[VM_GLOBALMEMADDR + 0x20..VM_GLOBALMEMADDR + 0x24]
                .try_into()
                .unwrap(),
        ) as usize;
        assert_eq!(out_off, encoded.len());
        assert_eq!(&mem[out_off..out_off + out_len], b"Hello World\x02!Z");
    }
}

#[test]
fn test_rar4_vm_general_bytecode_opcodes_static_and_persistent_global_data() {
    use super::super::vm::{RarVmEngine, VM_GLOBALMEMADDR};

    // Assemble a non-standard RarVM program exercising:
    // - StaticData loaded at [VM_GLOBALMEMADDR + 64]
    // - Custom GlobalData passed via FirstByte & 0x08 (overlaid at [VM_GLOBALMEMADDR + 64])
    // - Persistent GlobalData saved across two executions via [VM_GLOBALMEMADDR + 0x30]
    // - Arithmetic/logic/shifts/flags/stack/procedures: MOV, CMP, ADD, SUB, JZ, JNZ, INC, DEC,
    //   JMP, XOR, AND, OR, TEST, JS, JNS, JB, JBE, JA, JAE, PUSH, POP, CALL, RET, NOT, SHL, SHR,
    //   SAR, NEG, PUSHA, POPA, PUSHF, POPF, MOVZX, MOVSX, XCHG, MUL, DIV, ADC, SBB, MemAbs!
    let mut a = TestVmAsm::new(&[]);
    // On first execution (R5 == 0): initialize persistent counter [R3 + 64] from [R3 + 64] (passed via 0x08 = 0x10).
    // On every execution: add R5 (ExecCount) + computed arithmetic witness to each input byte, then
    // increment persistent counter [R3 + 64] by 5 and set [R3 + 0x30] = 4 to persist it!
    // ip 0: MOV R0, [R3 + 64]         (load persistent/custom global u32)
    a.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::MemRegOff(3, 64));
    // ip 1: CALL 256 + 15             (compute witness in R2 using full ALU/stack/shift/flag exercise)
    a.op1(21, None, TestVmOp::Int(256 + 15));
    // ip 2: ADD R0, R2                (combine persistent state + witness)
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2));
    // ip 3: ADD R0, R5                (mix ExecCount)
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(5));
    // ip 4: MOV R1, 0                 (loop index i = 0)
    a.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0));
    // ip 5: CMP R1, R4                (i < BlockLength?)
    a.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4));
    // ip 6: JAE 256 + 11              (done)
    a.op1(18, None, TestVmOp::Int(256 + 11));
    // ip 7: MOVZX R6, [R1]
    a.op2(32, None, TestVmOp::Reg(6), TestVmOp::MemReg(1));
    // ip 8: XOR R6, R0
    a.op2(9, Some(false), TestVmOp::Reg(6), TestVmOp::Reg(0));
    // ip 9: MOV.b [R1], R6
    a.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(6));
    // ip 10: INC R1; JMP 256 + 5 -> split into ip 10 INC, ip 11 JMP (adjust targets below!)
    // Let's re-index cleanly: build with exact IPs!
    drop(a);

    let mut a = TestVmAsm::new(&[]);
    // ip 0:  MOV R0, [R3 + 64]
    a.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::MemRegOff(3, 64));
    // ip 1:  CALL 256 + 16
    a.op1(21, None, TestVmOp::Int(256 + 16));
    // ip 2:  ADD R0, R2
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2));
    // ip 3:  ADD R0, R5
    a.op2(2, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(5));
    // ip 4:  MOV R1, 0
    a.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0));
    // ip 5:  CMP R1, R4
    a.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4));
    // ip 6:  JAE 256 + 12
    a.op1(18, None, TestVmOp::Int(256 + 12));
    // ip 7:  MOVZX R6, [R1]
    a.op2(32, None, TestVmOp::Reg(6), TestVmOp::MemReg(1));
    // ip 8:  XOR R6, R0
    a.op2(9, Some(false), TestVmOp::Reg(6), TestVmOp::Reg(0));
    // ip 9:  MOV.b [R1], R6
    a.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(6));
    // ip 10: INC R1
    a.op1(6, Some(false), TestVmOp::Reg(1));
    // ip 11: JMP 256 + 5
    a.op1(8, None, TestVmOp::Int(256 + 5));
    // ip 12: ADD [R3 + 64], 5         (persist counter += 5)
    a.op2(2, Some(false), TestVmOp::MemRegOff(3, 64), TestVmOp::Int(5));
    // ip 13: MOV [VM_GLOBALMEMADDR + 0x30], 4 (persist 4 bytes of GlobalData!)
    a.op2(
        0,
        Some(false),
        TestVmOp::MemAbs((VM_GLOBALMEMADDR + 0x30) as u32),
        TestVmOp::Int(4),
    );
    // ip 14: PRINT (no-op)
    a.op0(39);
    // ip 15: RET
    a.op0(22);

    // Subroutine at ip 16: compute witness into R2 (and preserve other regs via PUSHA/POPA + stash at [R3+56]):
    // ip 16: PUSHA
    a.op0(28);
    // ip 17: PUSHF
    a.op0(30);
    // ip 18: MOV R0, 7
    a.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::Int(7));
    // ip 19: MUL R0, 6                (R0 = 42)
    a.op2(35, Some(false), TestVmOp::Reg(0), TestVmOp::Int(6));
    // ip 20: DIV R0, 3                (R0 = 14)
    a.op2(36, Some(false), TestVmOp::Reg(0), TestVmOp::Int(3));
    // ip 21: SHL R0, 2                (R0 = 56)
    a.op2(24, Some(false), TestVmOp::Reg(0), TestVmOp::Int(2));
    // ip 22: SHR R0, 1                (R0 = 28)
    a.op2(25, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 23: MOV R1, 0xFC             (-4 as i8)
    a.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0xFC));
    // ip 24: MOVSX R1, R1             (R1 = 0xFFFF_FFFC = -4)
    a.op2(33, None, TestVmOp::Reg(1), TestVmOp::Reg(1));
    // ip 25: SAR R1, 1                (R1 = -2 = 0xFFFF_FFFE, carry = 0)
    a.op2(26, Some(false), TestVmOp::Reg(1), TestVmOp::Int(1));
    // ip 26: NEG R1                   (R1 = 2, carry = 1!)
    a.op1(27, Some(false), TestVmOp::Reg(1));
    // ip 27: ADC R0, R1               (R0 = 28 + 2 + 1 = 31)
    a.op2(37, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(1));
    // ip 28: SUB R0, 1                (R0 = 30, carry = 0)
    a.op2(3, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 29: SBB R0, 2                (R0 = 28)
    a.op2(38, Some(false), TestVmOp::Reg(0), TestVmOp::Int(2));
    // ip 30: NOT R1                   (R1 = !2)
    a.op1(23, Some(false), TestVmOp::Reg(1));
    // ip 31: AND R1, 0x0F             (R1 = 0x0D = 13)
    a.op2(10, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0x0F));
    // ip 32: OR R0, 1                 (R0 = 29)
    a.op2(11, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 33: TEST R0, 1               (NZ)
    a.op2(12, Some(false), TestVmOp::Reg(0), TestVmOp::Int(1));
    // ip 34: JNZ 256 + 36             (taken -> skip DEC)
    a.op1(5, None, TestVmOp::Int(256 + 36));
    // ip 35: DEC R0                   (skipped)
    a.op1(7, Some(false), TestVmOp::Reg(0));
    // ip 36: PUSH R0
    a.op1(19, None, TestVmOp::Reg(0));
    // ip 37: POP R2
    a.op1(20, None, TestVmOp::Reg(2));
    // ip 38: XCHG R2, R1              (R2 = 13, R1 = 29)
    a.op2(34, Some(false), TestVmOp::Reg(2), TestVmOp::Reg(1));
    // ip 39: ADD R2, R1               (R2 = 42)
    a.op2(2, Some(false), TestVmOp::Reg(2), TestVmOp::Reg(1));
    // ip 40: MOV [R3 + 56], R2
    a.op2(0, Some(false), TestVmOp::MemRegOff(3, 56), TestVmOp::Reg(2));
    // ip 41: POPF
    a.op0(31);
    // ip 42: POPA
    a.op0(29);
    // ip 43: MOV R2, [R3 + 56]
    a.op2(0, Some(false), TestVmOp::Reg(2), TestVmOp::MemRegOff(3, 56));
    // ip 44: RET
    a.op0(22);

    let vm_code = a.finish();

    let mut vm = RarVmEngine::new();
    let input = b"ABCDEFGHIJKLMNOP";
    // Execution 0: pass initial persistent counter = 0x10 via FirstByte & 0x08.
    let (fb0, desc0) = build_vm_descriptor(
        Some(0),
        0,
        Some(input.len() as u32),
        &[],
        Some(&vm_code),
        Some(&0x10u32.to_le_bytes()),
    );
    vm.add_vm_code(fb0, &desc0, 0, 0, 4096, 4095).unwrap();
    let mut flt0 = vm.prg_stack[0].take().unwrap();
    vm.set_memory_from_circular(input, 0, input.len(), input.len());
    let (off0, len0) = vm.execute_stack_filter(&mut flt0, 0).unwrap();
    assert_eq!((off0, len0), (0, input.len()));
    // Expected key for exec 0: counter(0x10) + witness(42) + exec_count(0) = 58
    let want0: Vec<u8> = input.iter().map(|&b| b ^ 58).collect();
    assert_eq!(&vm.mem[off0..off0 + len0], &want0[..]);

    // Execution 1 (reuse filter 0 without 0x08 -> inherits persisted counter 0x10 + 5 = 0x15, ExecCount = 1!):
    let (fb1, desc1) = build_vm_descriptor(None, 0, None, &[], None, None);
    vm.add_vm_code(fb1, &desc1, 0, 0, 4096, 4095).unwrap();
    let mut flt1 = vm.prg_stack[1].take().unwrap();
    vm.set_memory_from_circular(input, 0, input.len(), input.len());
    let (off1, len1) = vm.execute_stack_filter(&mut flt1, 16).unwrap();
    assert_eq!((off1, len1), (0, input.len()));
    // Expected key for exec 1: persisted_counter(0x15 = 21) + witness(42) + exec_count(1) = 64
    let want1: Vec<u8> = input.iter().map(|&b| b ^ 64).collect();
    assert_eq!(&vm.mem[off1..off1 + len1], &want1[..]);

    // Also verify chained filters at the exact same BlockStart via Rar29Decoder:
    // Filter 0 (Delta, 1 channel) chained directly with Filter 1 (custom XOR 0x33) at BlockStart=0!
    let mut xor_asm = TestVmAsm::new(&[0x33]); // StaticData[0] = 0x33 at [R3 + 64]
    xor_asm.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0)); // ip 0: R1 = 0
    xor_asm.op2(32, None, TestVmOp::Reg(2), TestVmOp::MemRegOff(3, 64)); // ip 1: R2 = 0x33
    xor_asm.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4)); // ip 2: CMP R1, R4
    xor_asm.op1(18, None, TestVmOp::Int(256 + 8)); // ip 3: JAE 8
    xor_asm.op2(32, None, TestVmOp::Reg(0), TestVmOp::MemReg(1)); // ip 4: MOVZX R0, [R1]
    xor_asm.op2(9, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2)); // ip 5: XOR R0, R2
    xor_asm.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(0)); // ip 6: MOV.b [R1], R0
    xor_asm.op1(6, Some(false), TestVmOp::Reg(1)); // ip 7: INC R1 (wait -> loop!)
    drop(xor_asm);
    let mut xor_asm = TestVmAsm::new(&[0x33]);
    xor_asm.op2(0, Some(false), TestVmOp::Reg(1), TestVmOp::Int(0)); // ip 0
    xor_asm.op2(32, None, TestVmOp::Reg(2), TestVmOp::MemRegOff(3, 64)); // ip 1
    xor_asm.op2(1, Some(false), TestVmOp::Reg(1), TestVmOp::Reg(4)); // ip 2
    xor_asm.op1(18, None, TestVmOp::Int(256 + 9)); // ip 3
    xor_asm.op2(32, None, TestVmOp::Reg(0), TestVmOp::MemReg(1)); // ip 4
    xor_asm.op2(9, Some(false), TestVmOp::Reg(0), TestVmOp::Reg(2)); // ip 5
    xor_asm.op2(0, Some(true), TestVmOp::MemReg(1), TestVmOp::Reg(0)); // ip 6
    xor_asm.op1(6, Some(false), TestVmOp::Reg(1)); // ip 7
    xor_asm.op1(8, None, TestVmOp::Int(256 + 2)); // ip 8: JMP 2
    xor_asm.op0(22); // ip 9: RET
    let xor_code = xor_asm.finish();
    let delta_stub = make_std_filter_stub(STD_STUB_DELTA.0, STD_STUB_DELTA.1);

    let chain_final = b"Chained RAR4 VM filters!";
    let mut after_delta: Vec<u8> = chain_final.iter().map(|&b| b ^ 0x33).collect();
    let mut pre_delta = Vec::with_capacity(after_delta.len());
    let mut prev = 0u8;
    for &b in &after_delta {
        pre_delta.push(prev.wrapping_sub(b));
        prev = b;
    }
    let _ = &mut after_delta;

    let mut lz = TestRar29LzWriter::new();
    lz.write_lz_header();
    let (fb_d, desc_d) = build_vm_descriptor(
        Some(0),
        0,
        Some(pre_delta.len() as u32),
        &[(0, 1)],
        Some(&delta_stub),
        None,
    );
    let (fb_x, desc_x) = build_vm_descriptor(
        Some(2), // FiltPos = 2 -> index 1 (new filter 1)
        0,
        Some(pre_delta.len() as u32),
        &[],
        Some(&xor_code),
        None,
    );
    lz.write_vm_block(fb_d, &desc_d);
    lz.write_vm_block(fb_x, &desc_x);
    lz.write_literals(&pre_delta);
    lz.write_eof(true);
    let packed = lz.finish();

    let mut dec = Rar29Decoder::new();
    let decoded = dec.decode_file(&packed, chain_final.len(), false).unwrap();
    assert_eq!(decoded, chain_final);
}

#[test]
fn test_rar4_vm_safety_bounds_and_step_limit() {
    use super::super::vm::{RarVmEngine, VM_MEMSIZE};

    // 1. Infinite loop must fail cleanly via MAX_VM_OPS without hanging.
    let mut loop_asm = TestVmAsm::new(&[]);
    loop_asm.op1(8, None, TestVmOp::Int(256)); // ip 0: JMP 0
    let loop_code = loop_asm.finish();
    let mut vm = RarVmEngine::new();
    let (fb, desc) = build_vm_descriptor(Some(0), 0, Some(8), &[], Some(&loop_code), None);
    vm.add_vm_code(fb, &desc, 0, 0, 4096, 4095).unwrap();
    let mut flt = vm.prg_stack[0].take().unwrap();
    let err = vm.execute_stack_filter(&mut flt, 0).unwrap_err();
    assert!(
        err.to_string().contains("step limit"),
        "expected step limit error, got {err}"
    );

    // 2. OOB memory read/write near 0x3FFFE and DIV-by-0 must wrap safely without panicking.
    let mut safe_asm = TestVmAsm::new(&[]);
    // Write 32-bit word at 0x3FFFE (wraps across end of 256 KiB VM memory)
    safe_asm.op2(
        0,
        Some(false),
        TestVmOp::MemAbs((VM_MEMSIZE - 2) as u32),
        TestVmOp::Int(0x1122_3344),
    );
    // DIV by 0 must be a safe no-op
    safe_asm.op2(0, Some(false), TestVmOp::Reg(0), TestVmOp::Int(99));
    safe_asm.op2(36, Some(false), TestVmOp::Reg(0), TestVmOp::Int(0));
    safe_asm.op0(22); // RET
    let safe_code = safe_asm.finish();
    let mut vm2 = RarVmEngine::new();
    let (fb2, desc2) = build_vm_descriptor(Some(0), 0, Some(8), &[], Some(&safe_code), None);
    vm2.add_vm_code(fb2, &desc2, 0, 0, 4096, 4095).unwrap();
    let mut flt2 = vm2.prg_stack[0].take().unwrap();
    let (off, len) = vm2.execute_stack_filter(&mut flt2, 0).unwrap();
    assert_eq!((off, len), (0, 8));
    // Verify wrapping write landed at bytes [0x3FFFE, 0x3FFFF, 0, 1]
    assert_eq!(vm2.mem[VM_MEMSIZE - 2], 0x44);
    assert_eq!(vm2.mem[VM_MEMSIZE - 1], 0x33);
    assert_eq!(vm2.mem[0], 0x22);
    assert_eq!(vm2.mem[1], 0x11);

    // 3. Invalid XOR checksum and invalid filter index must return Err.
    let mut bad_xor = safe_code.clone();
    bad_xor[0] ^= 0xFF;
    let (fb_bad, desc_bad) = build_vm_descriptor(Some(0), 0, Some(8), &[], Some(&bad_xor), None);
    assert!(vm2
        .add_vm_code(fb_bad, &desc_bad, 0, 0, 4096, 4095)
        .is_err());

    let (fb_oob, desc_oob) = build_vm_descriptor(Some(99), 0, Some(8), &[], None, None);
    assert!(vm2
        .add_vm_code(fb_oob, &desc_oob, 0, 0, 4096, 4095)
        .is_err());
}

#[test]
fn test_rar29_vm_filter_end_to_end_nonsolid_solid_and_window_wrap() {
    let delta_stub = make_std_filter_stub(STD_STUB_DELTA.0, STD_STUB_DELTA.1);
    let forward_delta = |src: &[u8], channels: usize| -> Vec<u8> {
        let mut enc = Vec::with_capacity(src.len());
        for ch in 0..channels {
            let mut prev = 0u8;
            let mut idx = ch;
            while idx < src.len() {
                enc.push(prev.wrapping_sub(src[idx]));
                prev = src[idx];
                idx += channels;
            }
        }
        enc
    };

    // 1. Solid 2-file VM filter reuse: File 1 defines filter 0 (Delta 2ch, len 32),
    //    File 2 (solid=true) reuses filter 0 with FirstByte & 0x80 == 0 and FirstByte & 0x20 == 0
    //    (inheriting OldFilterLengths[0] == 32!).
    let f1_prefix = b"File1-prefix:";
    let f1_plain: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(11).wrapping_add(1))
        .collect();
    let f1_enc = forward_delta(&f1_plain, 2);
    let mut lz1 = TestRar29LzWriter::new();
    lz1.write_lz_header();
    lz1.write_literals(f1_prefix);
    let (fb1, desc1) = build_vm_descriptor(
        Some(0),
        0,
        Some(f1_enc.len() as u32),
        &[(0, 2)],
        Some(&delta_stub),
        None,
    );
    lz1.write_vm_block(fb1, &desc1);
    lz1.write_literals(&f1_enc);
    lz1.write_eof(false); // keep tables for solid File 2!
    let f1_packed = lz1.finish();
    let mut f1_want = f1_prefix.to_vec();
    f1_want.extend_from_slice(&f1_plain);

    let f2_plain: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(23).wrapping_add(9))
        .collect();
    let f2_enc = forward_delta(&f2_plain, 2);
    let mut lz2 = TestRar29LzWriter::new();
    // Solid File 2 reuses File 1's Huffman tables AND filter 0 AND OldFilterLengths[0] == 32!
    let (fb2, desc2) = build_vm_descriptor(None, 0, None, &[(0, 2)], None, None);
    lz2.write_vm_block(fb2, &desc2);
    lz2.write_literals(&f2_enc);
    lz2.write_eof(true);
    let f2_packed = lz2.finish();

    let mut dec = Rar29Decoder::new();
    let mut out1 = Vec::new();
    dec.decode_to_writer(
        Cursor::new(&f1_packed),
        f1_want.len() as u64,
        false,
        &mut out1,
    )
    .unwrap();
    assert_eq!(out1, f1_want);

    let mut out2 = Vec::new();
    dec.decode_to_writer(
        Cursor::new(&f2_packed),
        f2_plain.len() as u64,
        true,
        &mut out2,
    )
    .unwrap();
    assert_eq!(out2, f2_plain);

    // 2. Circular sliding window wrap-around with a filter straddling the 512 KiB boundary
    //    AND a filter placed after the wrap (`NextWindow`).
    let win_size = 512 * 1024usize;
    let lead_zeros = win_size - 64; // places filter block at [win_size - 64 .. win_size + 64] -> straddles wrap!
    let straddle_plain: Vec<u8> = (0u8..128)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    let straddle_enc = forward_delta(&straddle_plain, 4);
    let after_plain: Vec<u8> = (0u8..64)
        .map(|i| i.wrapping_mul(19).wrapping_add(5))
        .collect();
    let after_enc = forward_delta(&after_plain, 4);

    let mut lzw = TestRar29LzWriter::new();
    lzw.write_lz_header();
    lzw.write_lit(0x55);
    lzw.write_repeat_last_byte(lead_zeros - 1);
    let (fb_s, desc_s) = build_vm_descriptor(
        Some(0),
        0,
        Some(straddle_enc.len() as u32),
        &[(0, 4)],
        Some(&delta_stub),
        None,
    );
    lzw.write_vm_block(fb_s, &desc_s);
    lzw.write_literals(&straddle_enc);
    // Add another filter using relative start >= 258 (exercises FirstByte & 0x40!) after the wrap
    let gap_len = 300usize;
    let (fb_a, desc_a) = build_vm_descriptor(
        None,
        gap_len as u32,
        Some(after_enc.len() as u32),
        &[(0, 4)],
        None,
        None,
    );
    lzw.write_vm_block(fb_a, &desc_a);
    lzw.write_lit(0xAA);
    lzw.write_repeat_last_byte(gap_len - 1);
    lzw.write_literals(&after_enc);
    lzw.write_eof(true);
    let wrap_packed = lzw.finish();

    let mut wrap_want = vec![0x55u8; lead_zeros];
    wrap_want.extend_from_slice(&straddle_plain);
    wrap_want.extend(std::iter::repeat_n(0xAAu8, gap_len));
    wrap_want.extend_from_slice(&after_plain);

    let mut wrap_dec = Rar29Decoder::with_window_size(win_size - 2048);
    assert_eq!(wrap_dec.window.size, win_size);
    let mut wrap_out = Vec::new();
    wrap_dec
        .decode_to_writer(
            Cursor::new(&wrap_packed),
            wrap_want.len() as u64,
            false,
            &mut wrap_out,
        )
        .unwrap();
    assert_eq!(wrap_out, wrap_want);
}

#[test]
fn test_rar29_ppmd_h_roundtrip_oom_restart_escapes_switches_and_solid() {
    use super::super::ppmd::PpmTestEncoder;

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
    use super::super::{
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

    // 2. Verified `-hp` with unsupported compression version (`unp_ver = 15`): preserves Corrupt(reason).
    let err_ver = decode_rar_file_to_file_with_options(
        std::slice::from_ref(&slice),
        &make_spec(Some(true), 0x33, 15, crc32fast::hash(&plain)),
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
                msg.contains("Unsupported legacy RAR compression version 15"),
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
    use super::super::ppmd::PpmTestEncoder;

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
