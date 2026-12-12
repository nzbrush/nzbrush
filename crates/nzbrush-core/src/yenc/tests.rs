use super::*;

#[test]
fn test_three_part_fixture_exact_hashes() {
    let mut payload = Vec::with_capacity(2048);
    for _ in 0..8 {
        for b in 0u8..=255u8 {
            payload.push(b);
        }
    }
    assert_eq!(crc32fast::hash(&payload), 0x9f5edd58);
    let p1 = &payload[0..700];
    let p2 = &payload[700..1500];
    let p3 = &payload[1500..2048];
    assert_eq!(crc32fast::hash(p1), 0x2e185bd1);
    assert_eq!(crc32fast::hash(p2), 0xe4260696);
    assert_eq!(crc32fast::hash(p3), 0x3f14bdf8);

    let enc1 = encode_yenc(p1, "payload.bin", 128, Some((1, 3, 1, 700, 2048, None)));
    let enc2 = encode_yenc(p2, "payload.bin", 128, Some((2, 3, 701, 1500, 2048, None)));
    let enc3 = encode_yenc(
        p3,
        "payload.bin",
        128,
        Some((3, 3, 1501, 2048, 2048, Some(0x9f5edd58))),
    );

    let f1 = decode_yenc(&enc1).unwrap();
    let f2 = decode_yenc(&enc2).unwrap();
    let f3 = decode_yenc(&enc3).unwrap();

    assert_eq!(f1.offset, 0);
    assert_eq!(f1.data, p1);
    assert_eq!(f2.offset, 700);
    assert_eq!(f2.data, p2);
    assert_eq!(f3.offset, 1500);
    assert_eq!(f3.data, p3);
    assert_eq!(f3.declared_file_crc32, Some(0x9f5edd58));
}

#[test]
fn test_corrupt_pcrc32_rejected() {
    let data = b"hello world yEnc test";
    let mut enc = encode_yenc(
        data,
        "a.bin",
        128,
        Some((1, 1, 1, data.len() as u64, data.len() as u64, None)),
    );
    let s = String::from_utf8_lossy(&enc).replace("pcrc32=", "pcrc32=deadbeef ");
    enc = s.into_bytes();
    // Actually corrupt the hex value cleanly:
    let enc2 = encode_yenc(
        data,
        "a.bin",
        128,
        Some((1, 1, 1, data.len() as u64, data.len() as u64, None)),
    );
    let pos = find_subslice(&enc2, b"pcrc32=").unwrap() + 7;
    let mut bad = enc2.clone();
    bad[pos] = if bad[pos] == b'0' { b'1' } else { b'0' };
    let err = decode_yenc(&bad).unwrap_err();
    assert!(err.to_string().contains("CRC32 mismatch"), "got {err}");
    let _ = enc;
}

#[test]
fn test_non_utf8_filename_and_binary_bytes() {
    let mut raw = b"=ybegin line=128 size=4 name=bad\xff\xfe.bin\r\n".to_vec();
    let body = [0u8, 10, 13, 255];
    encode_yenc_body(&body, 128, &mut raw);
    let crc = crc32fast::hash(&body);
    raw.extend_from_slice(format!("=yend size=4 crc32={crc:08x}\r\n").as_bytes());
    let frame = decode_yenc(&raw).unwrap();
    assert_eq!(frame.data, body);
    assert_eq!(frame.raw_name, b"bad\xff\xfe.bin");
}

fn reference_decode_body_scalar(body: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for line in body
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
    {
        if line.starts_with(b"=yend ") {
            return Ok((out, Some(line.to_vec())));
        }
        let mut i = 0;
        while i < line.len() {
            let b = line[i];
            if b == b'=' {
                i += 1;
                if i >= line.len() {
                    return Err(NzbError::Integrity(
                        "Dangling yEnc escape character '=' at end of line".into(),
                    ));
                }
                out.push(line[i].wrapping_sub(64).wrapping_sub(42));
            } else {
                out.push(b.wrapping_sub(42));
            }
            i += 1;
        }
    }
    Ok((out, None))
}

#[test]
fn test_fast_neon_and_swar_match_scalar_edge_cases() {
    // Test all 256 byte values across multiple line lengths and boundary alignments
    let mut payload = Vec::with_capacity(4096);
    for rep in 0..16u8 {
        for b in 0u8..=255u8 {
            payload.push(b.wrapping_add(rep));
        }
    }

    for &line_len in &[16usize, 17, 31, 32, 33, 64, 128, 129] {
        let enc = encode_yenc(&payload, "edge.bin", line_len, None);
        let frame = decode_yenc(&enc).unwrap();
        assert_eq!(frame.data, payload, "mismatch for line_len={line_len}");
        assert_eq!(frame.actual_crc32, crc32fast::hash(&payload));

        // Compare SWAR and fast paths directly against scalar reference on the raw body
        let mut pos = 0;
        let _ = next_line(&enc, &mut pos).unwrap();
        let body = &enc[pos..];

        let (ref_data, ref_end) = reference_decode_body_scalar(body).unwrap();
        let ref_crc = crc32fast::hash(&ref_data);
        let mut swar_out = Vec::with_capacity(payload.len() + 32);
        let (swar_end, swar_crc) = decode_yenc_body_swar(body, &mut swar_out).unwrap();
        assert_eq!(swar_out, ref_data);
        assert_eq!(swar_end.map(|s| s.to_vec()), ref_end);
        assert_eq!(swar_crc, ref_crc);

        let mut fast_out = Vec::with_capacity(payload.len() + 32);
        let (fast_end, fast_crc) = decode_yenc_body_fast(body, &mut fast_out).unwrap();
        assert_eq!(fast_out, ref_data);
        assert_eq!(fast_end.map(|s| s.to_vec()), ref_end);
        assert_eq!(fast_crc, ref_crc);
    }

    // Empty body (0 bytes), LF-only line endings, bare CR inside line, escapes at 15/16/31/32 boundaries
    let special_bodies: &[&[u8]] = &[
        b"=yend size=0\r\n",
        b"=yend size=0\n",
        b"0123456789abcde=J0123456789abcdef\n=yend size=32\n",
        b"0123456789abcdef=J0123456789abcde\r\n=yend size=32\r\n",
        b"0123456789abcdef0123456789abcde=J0123456789abcdef\r\n=yend size=48\r\n",
        b"0123456789abcdef0123456789abcdef=J0123456789abcdef\r\n=yend size=49\r\n",
        b"0123456789abcd\r\n=yend size=14\r\n",
        b"0123456789abcde\n=yend size=15\n",
        b"0123456789abcde\r\n=yend size=15\r\n",
        b"0123==J456=K=L\r\n=M0123456789abcdef\r\n=yend size=28\r\n",
        b"abc\rdef\r\n=yend size=7\r\n",
        b"0123456789abcd=\r\n=yend size=14\r\n",
        b"0123456789abcdef=\n=yend size=16\n",
    ];

    for &b in special_bodies {
        let ref_res = reference_decode_body_scalar(b);
        let mut swar_out = Vec::new();
        let swar_res = decode_yenc_body_swar(b, &mut swar_out)
            .map(|(e, crc)| (swar_out, e.map(|s| s.to_vec()), crc));
        let mut fast_out = Vec::new();
        let fast_res = decode_yenc_body_fast(b, &mut fast_out)
            .map(|(e, crc)| (fast_out, e.map(|s| s.to_vec()), crc));

        match ref_res {
            Ok((exp_data, exp_end)) => {
                let exp_crc = crc32fast::hash(&exp_data);
                assert_eq!(
                    swar_res.unwrap(),
                    (exp_data.clone(), exp_end.clone(), exp_crc)
                );
                assert_eq!(fast_res.unwrap(), (exp_data, exp_end, exp_crc));
            }
            Err(_) => {
                assert!(swar_res.is_err());
                assert!(fast_res.is_err());
            }
        }
    }
}

/// Every dispatch level (16/32/64-byte SIMD steps, SWAR) must match the reference decoder
/// on encoder output and on hand-mangled bodies with escapes/CR/LF at every alignment.
#[test]
fn every_simd_level_matches_reference_decoder() {
    let mut x = 0x1234_5678_9ABC_DEF1u64;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    // Encoder output: dense critical bytes, many line lengths.
    for &line_len in &[16usize, 31, 32, 33, 63, 64, 65, 127, 128, 200] {
        let payload: Vec<u8> = (0..5000)
            .map(|_| {
                let r = rnd();
                // Bias towards bytes that encode to '=', CR, LF, NUL, TAB, '.'.
                if r & 3 == 0 {
                    [214u8, 227, 224, 0xD6, 0xDF, 4][(r >> 8) as usize % 6]
                } else {
                    (r >> 16) as u8
                }
            })
            .collect();
        let enc = encode_yenc(&payload, "x.bin", line_len, None);
        let mut pos = 0;
        let _ = next_line(&enc, &mut pos).unwrap();
        bodies.push(enc[pos..].to_vec());
    }
    // Hand-made bodies: a token (escape pair, bare CR, LF, CRLF, '==') placed at every
    // offset 0..130 inside clean filler, with and without a trailer.
    let tokens: &[&[u8]] = &[
        b"=J",
        b"==J",
        b"\r",
        b"\n",
        b"\r\n",
        b"=\r\n",
        b"\n=yend size=1\n",
        b"=\r=J",
    ];
    for tok in tokens {
        for off in 0..130usize {
            let mut b: Vec<u8> = (0..off).map(|k| b'a' + (k % 26) as u8).collect();
            b.extend_from_slice(tok);
            b.extend((0..70).map(|k| b'A' + (k % 26) as u8));
            if off % 2 == 0 {
                b.extend_from_slice(b"\r\n=yend size=0\r\n");
            }
            bodies.push(b);
        }
    }
    for caps in crate::simd::all_supported() {
        for body in &bodies {
            let want = reference_decode_body_scalar(body).map(|(d, e)| (crc32fast::hash(&d), d, e));
            let mut out = Vec::new();
            let got = crate::simd::with_caps(caps, || decode_yenc_body_fast(body, &mut out))
                .map(|(e, crc)| (crc, out.clone(), e.map(<[u8]>::to_vec)));
            match (&want, &got) {
                (Ok(w), Ok(g)) => assert_eq!(
                    g,
                    w,
                    "{} body={:?}",
                    caps.describe(),
                    String::from_utf8_lossy(body)
                ),
                (Err(_), Err(_)) => {}
                _ => panic!(
                    "{}: ok/err mismatch want={:?} got={:?} body={:?}",
                    caps.describe(),
                    want.is_ok(),
                    got.is_ok(),
                    String::from_utf8_lossy(body)
                ),
            }
        }
    }
}

#[test]
fn test_fused_l1_crc32_and_32byte_neon_large_payload() {
    // 140 KiB payload crosses >4 FUSED_CRC_CHUNK_BYTES (32 KiB) boundaries,
    // includes long clean runs (>64 bytes) and every byte value 0..=255.
    let mut payload = Vec::with_capacity(140 * 1024 + 19);
    let mut state = 0x1234_5678_9abc_def0u64;
    for i in 0..(140 * 1024 + 19) {
        if i % 512 < 256 {
            // Clean printable run (triggers 32-byte unrolled NEON fast path heavily)
            payload.push(b'A' + (i % 26) as u8);
        } else {
            // Pseudo-random full binary range (triggers escapes and special bytes at all mod-32 offsets)
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            payload.push((state >> 32) as u8);
        }
    }

    let expected_crc = crc32fast::hash(&payload);
    for &line_len in &[128usize, 256] {
        let enc = encode_yenc(&payload, "large_fused.bin", line_len, None);
        let frame = decode_yenc(&enc).unwrap();
        assert_eq!(frame.data, payload);
        assert_eq!(frame.actual_crc32, expected_crc);

        // Also verify SWAR and fast paths starting from a tiny initial capacity (forces reserve mid-stream)
        let mut pos = 0;
        let _ = next_line(&enc, &mut pos).unwrap();
        let body = &enc[pos..];
        let (ref_data, ref_end) = reference_decode_body_scalar(body).unwrap();

        let mut fast_out = Vec::with_capacity(64);
        let (fast_end, fast_crc) = decode_yenc_body_fast(body, &mut fast_out).unwrap();
        assert_eq!(fast_out, ref_data);
        assert_eq!(fast_end.map(|s| s.to_vec()), ref_end);
        assert_eq!(fast_crc, expected_crc);

        let mut swar_out = Vec::with_capacity(64);
        let (swar_end, swar_crc) = decode_yenc_body_swar(body, &mut swar_out).unwrap();
        assert_eq!(swar_out, ref_data);
        assert_eq!(swar_end.map(|s| s.to_vec()), ref_end);
        assert_eq!(swar_crc, expected_crc);
    }
}

#[test]
fn test_multipart_ypart_exceeds_ybegin_size_retains_hint_and_checks_bounds() {
    // Multipart segment whose `=ypart end` exceeds bogus `=ybegin size` must decode by `=ypart`
    // while preserving `total_size` as a whole-file size hint and recording a warning.
    let payload: Vec<u8> = (0..1024).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    let enc = encode_yenc(
        &payload,
        "obf_seg2.bin",
        128,
        Some((2, 99, 768_001, 769_024, 500_000, None)),
    );
    let frame = decode_yenc(&enc).unwrap();
    assert_eq!(frame.part, Some(2));
    assert_eq!(frame.offset, 768_000);
    assert_eq!(frame.expected_len, 1024);
    assert_eq!(frame.total_size, 500_000);
    assert_eq!(frame.data, payload);
    assert_eq!(frame.actual_crc32, crc32fast::hash(&payload));
    assert!(
        frame
            .warnings
            .iter()
            .any(|w| w.contains("exceeds =ybegin size hint")),
        "expected size-hint mismatch warning, got {:?}",
        frame.warnings
    );

    // Overflowing `=ypart` range (`begin=1 end=u64::MAX`) must fail cleanly without panic.
    let overflow_raw = format!(
        "=ybegin part=1 total=2 line=128 size=100 name=ovf.bin\r\n=ypart begin=1 end={}\r\nabcd\r\n=yend size=4 part=1 pcrc32=00000000\r\n",
        u64::MAX
    );
    assert!(decode_yenc(overflow_raw.as_bytes()).is_err());

    // Decoded byte count disagreeing with `=ypart` length must fail even if `=yend size` matches decoded bytes.
    let crc4 = crc32fast::hash(b"ABCD");
    let mut mismatch_raw =
        b"=ybegin part=1 total=2 line=128 size=100 name=badlen.bin\r\n=ypart begin=1 end=10\r\n"
            .to_vec();
    encode_yenc_body(b"ABCD", 128, &mut mismatch_raw);
    mismatch_raw.extend_from_slice(format!("=yend size=4 part=1 pcrc32={crc4:08x}\r\n").as_bytes());
    let err = decode_yenc(&mismatch_raw).unwrap_err();
    assert!(err.to_string().contains("=ypart range length"), "got {err}");

    // Single-part articles must continue rejecting `decoded_len != =ybegin size`.
    let mut single_bad = b"=ybegin line=128 size=100 name=single.bin\r\n".to_vec();
    encode_yenc_body(b"ABCD", 128, &mut single_bad);
    single_bad.extend_from_slice(format!("=yend size=4 crc32={crc4:08x}\r\n").as_bytes());
    let err_single = decode_yenc(&single_bad).unwrap_err();
    assert!(
        err_single
            .to_string()
            .contains("Single-part yEnc decoded length"),
        "got {err_single}"
    );
}

#[test]
fn test_stream_decoder_matches_oneshot_across_chunk_sizes_and_edge_cases() {
    let mut payload = Vec::with_capacity(4096);
    for i in 0..4096usize {
        payload.push(((i * 31 + (i >> 3)) & 0xFF) as u8);
    }
    let multipart = encode_yenc(
        &payload,
        "stream test.bin",
        128,
        Some((2, 5, 4097, 8192, 20480, None)),
    );
    let single = encode_yenc(&payload, "single.bin", 64, None);
    let empty = encode_yenc(&[], "empty.bin", 128, None);
    // Synthetic tricky body with `=y` at line start, `==` at line start, escaped CR (`=\rX`), bare CR, and bare LF.
    let mut tricky =
        b"preamble line\r\n=ybegin line=128 size=12 name=tricky.bin\r\n=yX\n==Z\r\n=\rQ\rW\n"
            .to_vec();
    let tricky_decoded = vec![
        b'y'.wrapping_sub(106),
        b'X'.wrapping_sub(42),
        b'='.wrapping_sub(106),
        b'Z'.wrapping_sub(42),
        b'\r'.wrapping_sub(106),
        b'Q'.wrapping_sub(42),
        b'\r'.wrapping_sub(42),
        b'W'.wrapping_sub(42),
    ];
    // Pad to 12 bytes
    tricky.extend_from_slice(b"ABCD\n");
    let mut expected_tricky = tricky_decoded;
    expected_tricky.extend(b"ABCD".iter().map(|b| b.wrapping_sub(42)));
    let tcrc = crc32fast::hash(&expected_tricky);
    tricky.extend_from_slice(format!("=yend size=12 crc32={tcrc:08x}").as_bytes()); // no trailing \n!

    for sample in [&multipart, &single, &empty, &tricky] {
        let want = decode_yenc(sample).unwrap();
        for step in [
            1,
            2,
            3,
            5,
            7,
            13,
            16,
            17,
            31,
            32,
            63,
            64,
            127,
            4096,
            sample.len().max(1),
        ] {
            let mut dec = YencStreamDecoder::new(want.expected_len as usize);
            for chunk in sample.chunks(step) {
                dec.feed(chunk);
            }
            let got = dec.finish().unwrap();
            assert_eq!(got.data, want.data, "step={step}");
            assert_eq!(got.actual_crc32, want.actual_crc32, "step={step}");
            assert_eq!(got.name, want.name, "step={step}");
            assert_eq!(got.offset, want.offset, "step={step}");
            assert_eq!(got.expected_len, want.expected_len, "step={step}");
            assert_eq!(got.part, want.part, "step={step}");
            assert_eq!(
                got.declared_part_crc32, want.declared_part_crc32,
                "step={step}"
            );
            assert_eq!(
                got.declared_file_crc32, want.declared_file_crc32,
                "step={step}"
            );
        }
    }

    // Error cases must match one-shot error behavior across arbitrary splits (including 1-byte).
    let bad_cases: &[&[u8]] = &[
        b"not yenc at all\r\n",
        b"=ybegin part=1 size=10 name=a.bin\r\n",
        b"=ybegin line=128 size=10 name=a.bin\r\nabcd=\r\n=yend size=5 crc32=00000000\r\n",
        b"=ybegin line=128 size=10 name=a.bin\r\n=\r\n=yend size=1 crc32=00000000\r\n",
        b"=ybegin line=128 size=10 name=a.bin\r\nabc=",
        b"=ybegin line=128 size=4 name=a.bin\r\nabcd\r\n=yend size=4 crc32=deadbeef\r\n",
        b"=ybegin line=128 size=4 name=a.bin\r\nabcd\r\n",
    ];
    for &bad in bad_cases {
        assert!(decode_yenc(bad).is_err());
        for step in [1, 3, 16, bad.len().max(1)] {
            let mut dec = YencStreamDecoder::new(0);
            for chunk in bad.chunks(step) {
                dec.feed(chunk);
            }
            assert!(
                dec.finish().is_err(),
                "expected err for {bad:?} step={step}"
            );
        }
    }
}

#[test]
fn test_overlong_yenc_control_lines_rejected_without_dropping_crc() {
    let payload = b"hello world payload";
    let pad = " ".repeat(MAX_YENC_CONTROL_LINE);
    // Overlong `=yend ` with a bogus CRC pushed past 64 KiB must NEVER be silently accepted.
    let mut bad_yend =
        format!("=ybegin line=128 size={} name=test.bin\r\n", payload.len()).into_bytes();
    encode_yenc_body(payload, 128, &mut bad_yend);
    bad_yend.extend_from_slice(
        format!("=yend size={}{pad} crc32=ffffffff\r\n", payload.len()).as_bytes(),
    );
    let err = decode_yenc(&bad_yend).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum line length"),
        "got {err}"
    );
    for step in [1, 1024, 16384, bad_yend.len()] {
        let mut dec = YencStreamDecoder::new(payload.len());
        for chunk in bad_yend.chunks(step) {
            dec.feed(chunk);
        }
        let err = dec.finish().unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum line length"),
            "overlong =yend must fail with line-length error for step={step}, got {err}"
        );
    }

    // Overlong `=ybegin ` and `=ypart ` with valid body/CRC must fail specifically on line length.
    let valid4: Vec<u8> = b"abcd".iter().map(|b| b.wrapping_sub(42)).collect();
    let crc4 = crc32fast::hash(&valid4);
    let bad_ybegin = format!(
        "=ybegin line=128 size=4 name={pad}x.bin\r\nabcd\r\n=yend size=4 crc32={crc4:08x}\r\n"
    );
    let err = decode_yenc(bad_ybegin.as_bytes()).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum line length"),
        "got {err}"
    );
    for step in [3, 4096, bad_ybegin.len()] {
        let mut dec = YencStreamDecoder::new(4);
        for chunk in bad_ybegin.as_bytes().chunks(step) {
            dec.feed(chunk);
        }
        let err = dec.finish().unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum line length"),
            "overlong =ybegin must fail with line-length error for step={step}, got {err}"
        );
    }

    let bad_ypart = format!(
        "=ybegin part=1 total=2 line=128 size=8 name=p.bin\r\n=ypart begin=1{pad} end=4\r\nabcd\r\n=yend size=4 part=1 pcrc32={crc4:08x}\r\n"
    );
    let err = decode_yenc(bad_ypart.as_bytes()).unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum line length"),
        "got {err}"
    );
    for step in [5, 4096, bad_ypart.len()] {
        let mut dec = YencStreamDecoder::new(4);
        for chunk in bad_ypart.as_bytes().chunks(step) {
            dec.feed(chunk);
        }
        let err = dec.finish().unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum line length"),
            "overlong =ypart must fail with line-length error for step={step}, got {err}"
        );
    }

    // A non-`=ybegin ` preamble line > 64 KiB must still be skipped cleanly on both paths.
    let mut long_preamble = vec![b'X'; MAX_YENC_CONTROL_LINE + 1024];
    long_preamble.extend_from_slice(b"\r\n");
    long_preamble.extend_from_slice(&encode_yenc(payload, "ok.bin", 128, None));
    let want = decode_yenc(&long_preamble).unwrap();
    for step in [7, 4096, long_preamble.len()] {
        let mut dec = YencStreamDecoder::new(payload.len());
        for chunk in long_preamble.chunks(step) {
            dec.feed(chunk);
        }
        let got = dec.finish().unwrap();
        assert_eq!(got.data, want.data);
        assert_eq!(got.actual_crc32, want.actual_crc32);
    }

    // Boundary check: a `=yend ` line of exact length `MAX_YENC_CONTROL_LINE` succeeds on both paths.
    let exact_crc = crc32fast::hash(payload);
    let prefix = format!("=yend size={} ", payload.len());
    let suffix = format!("crc32={exact_crc:08x}");
    let exact_pad = " ".repeat(MAX_YENC_CONTROL_LINE - prefix.len() - suffix.len());
    let mut exact_yend =
        format!("=ybegin line=128 size={} name=exact.bin\r\n", payload.len()).into_bytes();
    encode_yenc_body(payload, 128, &mut exact_yend);
    exact_yend.extend_from_slice(format!("{prefix}{exact_pad}{suffix}\r\n").as_bytes());
    let want_exact = decode_yenc(&exact_yend).unwrap();
    for step in [4096, exact_yend.len()] {
        let mut dec = YencStreamDecoder::new(payload.len());
        for chunk in exact_yend.chunks(step) {
            dec.feed(chunk);
        }
        assert_eq!(dec.finish().unwrap().data, want_exact.data);
    }
}

#[test]
fn test_midline_yend_at_32k_swar_chunk_boundary_succeeds_all_simd_levels() {
    // Build a valid yEnc body with <=128-byte lines where literal `=yend ` appears mid-line
    // right at the internal `FUSED_CRC_CHUNK_BYTES - 8` (32760) SWAR chunk boundary.
    let mut body = Vec::new();
    let mut decoded = Vec::new();
    // 251 full 128-byte lines + CRLF (32,630 B), one 110-byte line + CRLF (32,742 B),
    // and an 18-byte prefix bring `body.len()` to exact offset 32,760 mid-line before `=yend `.
    for _ in 0..251 {
        body.extend_from_slice(&[b'A'; 128]);
        body.extend_from_slice(b"\r\n");
        decoded.extend(std::iter::repeat_n(b'A'.wrapping_sub(42), 128));
    }
    body.extend_from_slice(&[b'B'; 110]);
    body.extend_from_slice(b"\r\n");
    decoded.extend(std::iter::repeat_n(b'B'.wrapping_sub(42), 110));

    let prefix_len = (FUSED_CRC_CHUNK_BYTES - 8) - body.len();
    assert!(prefix_len > 0 && prefix_len < 64);
    body.extend(std::iter::repeat_n(b'C', prefix_len));
    decoded.extend(std::iter::repeat_n(b'C'.wrapping_sub(42), prefix_len));
    assert_eq!(body.len(), FUSED_CRC_CHUNK_BYTES - 8);

    // Mid-line `=yend ` (`=y` is escaped `y`, then `e`, `n`, `d`, ` `) followed by more bytes on same line.
    body.extend_from_slice(b"=yend ABCD\r\n");
    decoded.push(b'y'.wrapping_sub(106));
    for &b in b"end ABCD" {
        decoded.push(b.wrapping_sub(42));
    }
    let crc = crc32fast::hash(&decoded);

    let mut article = format!(
        "=ybegin line=128 size={} name=midline.bin\r\n",
        decoded.len()
    )
    .into_bytes();
    article.extend_from_slice(&body);
    article
        .extend_from_slice(format!("=yend size={} crc32={crc:08x}\r\n", decoded.len()).as_bytes());

    for caps in crate::simd::all_supported() {
        crate::simd::with_caps(caps, || {
            let one_shot = decode_yenc(&article).unwrap_or_else(|e| {
                panic!("one-shot failed under {caps:?}: {e}");
            });
            assert_eq!(one_shot.data, decoded);
            assert_eq!(one_shot.actual_crc32, crc);

            for step in [17, 4096, FUSED_CRC_CHUNK_BYTES - 8, article.len()] {
                let mut dec = YencStreamDecoder::new(decoded.len());
                for chunk in article.chunks(step) {
                    dec.feed(chunk);
                }
                let streamed = dec.finish().unwrap_or_else(|e| {
                    panic!("stream failed under {caps:?} step={step}: {e}");
                });
                assert_eq!(streamed.data, decoded);
                assert_eq!(streamed.actual_crc32, crc);
            }
        });
    }
}

#[test]
fn test_stream_vs_oneshot_deterministic_differential_fuzz() {
    let alphabet: &[u8] = b"=yend \r\n=AB\x00\x7f\xff";
    let mut seed = 0x5EED_CAFE_1234_5678u64;
    let next_u64 = |s: &mut u64| {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    };

    for case in 0..256usize {
        let len = (next_u64(&mut seed) as usize) % 240;
        let mut body = Vec::with_capacity(len + 64);
        for _ in 0..len {
            let r = next_u64(&mut seed) as usize;
            if (r & 31) == 0 {
                body.extend_from_slice(b"=yend ");
            } else {
                body.push(alphabet[r % alphabet.len()]);
            }
        }
        // Build either raw synthetic article or valid encoded trailer so both Ok and Err paths are covered.
        let mut raw = if case % 3 == 0 {
            encode_yenc(&body, "fuzz.bin", 32 + (case % 96), None)
        } else {
            let mut r = format!("=ybegin line=128 size={len} name=fuzz.bin\r\n").into_bytes();
            r.extend_from_slice(&body);
            if case % 2 == 0 {
                r.extend_from_slice(b"\r\n=yend size=0 crc32=00000000\r\n");
            }
            r
        };
        if case % 7 == 0 && !raw.is_empty() {
            let idx = (next_u64(&mut seed) as usize) % raw.len();
            raw[idx] = b'=';
        }

        for caps in crate::simd::all_supported() {
            crate::simd::with_caps(caps, || {
                let want = decode_yenc(&raw);
                for step in [1, 7, 19, 64] {
                    let mut dec = YencStreamDecoder::new(len);
                    for chunk in raw.chunks(step) {
                        dec.feed(chunk);
                    }
                    let got = dec.finish();
                    match (&want, &got) {
                        (Ok(w), Ok(g)) => {
                            assert_eq!(g.data, w.data, "case={case} step={step} caps={caps:?}");
                            assert_eq!(g.actual_crc32, w.actual_crc32);
                        }
                        (Err(_), Err(_)) => {}
                        _ => panic!(
                            "stream/oneshot divergence case={case} step={step} caps={caps:?}: want={want:?} got={got:?}"
                        ),
                    }
                }
            });
        }
    }
}

#[test]
fn test_malformed_ybegin_yend_tokens_and_single_part_yend_part_mismatch_rejected() {
    let body_raw = b"ABCD";
    let decoded: Vec<u8> = body_raw.iter().map(|b| b.wrapping_sub(42)).collect();
    let crc = crc32fast::hash(&decoded);

    let malformed_cases: Vec<Vec<u8>> = vec![
        format!("=ybegin part=1x total=2 line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1 pcrc32={crc:08x}\r\n").into_bytes(),
        format!("=ybegin part=0 total=2 line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1 pcrc32={crc:08x}\r\n").into_bytes(),
        format!("=ybegin part=1 total=0 line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1 pcrc32={crc:08x}\r\n").into_bytes(),
        format!("=ybegin part=1 total=2z line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1 pcrc32={crc:08x}\r\n").into_bytes(),
        b"=ybegin part=1 total=2 line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1 pcrc32=8f3a12b~\r\n".to_vec(),
        b"=ybegin part=1 total=2 line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1 pcrc32=123456789\r\n".to_vec(),
        format!("=ybegin part=1 total=2 line=128 size=4 name=a.bin\r\n=ypart begin=1 end=4\r\nABCD\r\n=yend size=4 part=1x pcrc32={crc:08x}\r\n").into_bytes(),
        b"=ybegin line=128 size=4 name=a.bin\r\nABCD\r\n=yend size=4 crc32=8f3a12b~\r\n".to_vec(),
        b"=ybegin line=128 size=4 name=a.bin\r\nABCD\r\n=yend size=4 crc32=012345678\r\n".to_vec(),
        // Single-part `=ybegin` paired with multipart `=yend part=2`
        format!("=ybegin line=128 size=4 name=a.bin\r\nABCD\r\n=yend size=4 part=2 crc32={crc:08x}\r\n").into_bytes(),
    ];

    for (idx, raw) in malformed_cases.iter().enumerate() {
        let err = decode_yenc(raw).expect_err(&format!("case {idx} must fail decode_yenc"));
        assert!(
            matches!(err, NzbError::Integrity(_)),
            "case {idx}: expected NzbError::Integrity, got {err:?}"
        );
        if idx == malformed_cases.len() - 1 {
            assert!(
                err.to_string().contains("=ybegin/=yend part mismatch"),
                "expected part mismatch message, got {err}"
            );
        }
        for step in [1, 5, 32, raw.len()] {
            let mut dec = YencStreamDecoder::new(4);
            for chunk in raw.chunks(step) {
                dec.feed(chunk);
            }
            let serr = dec
                .finish()
                .expect_err(&format!("case {idx} step={step} must fail YencStreamDecoder"));
            assert!(
                matches!(serr, NzbError::Integrity(_)),
                "case {idx} step={step}: expected NzbError::Integrity, got {serr:?}"
            );
            if idx == malformed_cases.len() - 1 {
                assert!(
                    serr.to_string().contains("=ybegin/=yend part mismatch"),
                    "expected part mismatch message, got {serr}"
                );
            }
        }
    }
}

#[test]
fn test_single_part_ybegin_with_yend_part_1_allowed_and_part_ge_2_rejected() {
    let payload = b"single-part nfo payload with =yend part=1 trailer\r\nline two\n";
    let crc = crc32fast::hash(payload);

    for trailer in [
        format!("=yend size={} part=1 crc32={crc:08x}\r\n", payload.len()),
        format!("=yend size={} part=1 pcrc32={crc:08x}\r\n", payload.len()),
        format!(
            "=yend size={} part=1 pcrc32={crc:08x} crc32={crc:08x}\r\n",
            payload.len()
        ),
    ] {
        let mut raw = format!(
            "=ybegin line=128 size={} name=release.nfo\r\n",
            payload.len()
        )
        .into_bytes();
        encode_yenc_body(payload, 128, &mut raw);
        raw.extend_from_slice(trailer.as_bytes());

        let one_shot =
            decode_yenc(&raw).expect("single-part =ybegin with =yend part=1 must succeed");
        assert_eq!(one_shot.name, "release.nfo");
        assert_eq!(one_shot.part, None);
        assert_eq!(one_shot.total_parts, None);
        assert_eq!(one_shot.offset, 0);
        assert_eq!(one_shot.total_size, payload.len() as u64);
        assert_eq!(one_shot.expected_len, payload.len() as u64);
        assert_eq!(one_shot.data, payload);
        assert_eq!(one_shot.actual_crc32, crc);
        assert_eq!(one_shot.declared_part_crc32, Some(crc));
        assert!(
            one_shot.warnings.is_empty(),
            "unexpected warnings: {:?}",
            one_shot.warnings
        );

        for step in [1, 7, 32, raw.len()] {
            let mut dec = YencStreamDecoder::new(payload.len());
            for chunk in raw.chunks(step) {
                dec.feed(chunk);
            }
            let streamed = dec
                .finish()
                .unwrap_or_else(|e| panic!("stream decode failed for step={step}: {e}"));
            assert_eq!(streamed.name, one_shot.name);
            assert_eq!(streamed.part, one_shot.part);
            assert_eq!(streamed.total_parts, one_shot.total_parts);
            assert_eq!(streamed.offset, 0);
            assert_eq!(streamed.total_size, one_shot.total_size);
            assert_eq!(streamed.expected_len, one_shot.expected_len);
            assert_eq!(streamed.data, one_shot.data);
            assert_eq!(streamed.actual_crc32, one_shot.actual_crc32);
            assert_eq!(streamed.declared_part_crc32, one_shot.declared_part_crc32);
            assert_eq!(streamed.declared_file_crc32, one_shot.declared_file_crc32);
            assert_eq!(streamed.warnings, one_shot.warnings);
        }
    }

    // Single-part `=ybegin` paired with `=yend part=2` (or higher) must still be rejected.
    for bad_part in [2u32, 3] {
        let mut bad_raw = format!(
            "=ybegin line=128 size={} name=release.nfo\r\n",
            payload.len()
        )
        .into_bytes();
        encode_yenc_body(payload, 128, &mut bad_raw);
        bad_raw.extend_from_slice(
            format!(
                "=yend size={} part={bad_part} crc32={crc:08x}\r\n",
                payload.len()
            )
            .as_bytes(),
        );

        let err =
            decode_yenc(&bad_raw).expect_err("single-part =ybegin with =yend part>=2 must fail");
        assert!(
            matches!(err, NzbError::Integrity(ref m) if m.contains("=ybegin/=yend part mismatch")),
            "expected =ybegin/=yend part mismatch, got {err:?}"
        );

        for step in [1, 11, bad_raw.len()] {
            let mut dec = YencStreamDecoder::new(payload.len());
            for chunk in bad_raw.chunks(step) {
                dec.feed(chunk);
            }
            let serr = dec
                .finish()
                .expect_err("streaming single-part =ybegin with =yend part>=2 must fail");
            assert!(
                matches!(serr, NzbError::Integrity(ref m) if m.contains("=ybegin/=yend part mismatch")),
                "expected =ybegin/=yend part mismatch for step={step}, got {serr:?}"
            );
        }
    }
}
