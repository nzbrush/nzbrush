use super::codec::*;
use super::crypto::*;
use super::*;
use tempfile::tempdir;

#[test]
fn rar5_dict_size_decodes_exponent_and_rar7_fraction() {
    // RAR 5.0: 128 KiB << N, N in bits 10..=14 (bit 14 must not be masked off).
    assert_eq!(rar5_dict_size(0), 128 * 1024);
    assert_eq!(rar5_dict_size(5 << 10), 4 << 20);
    assert_eq!(rar5_dict_size(7 << 10), 16 << 20);
    assert_eq!(rar5_dict_size(15 << 10), 4u64 << 30);
    assert_eq!(rar5_dict_size(16 << 10), 8u64 << 30);
    // Method / solid bits do not leak into the size.
    assert_eq!(rar5_dict_size((7 << 10) | (3 << 7) | 0x40), 16 << 20);
    // RAR 7.0 (version 1): base + base/32 * F, F in bits 15..=19.
    assert_eq!(
        rar5_dict_size(1 | (15 << 10) | (16 << 15)),
        (4u64 << 30) * 3 / 2
    );
    // Version 0 ignores the fraction field.
    assert_eq!(rar5_dict_size((15 << 10) | (16 << 15)), 4u64 << 30);
}

#[test]
fn rar4_key_schedule_matches_legacy_at_block_boundaries() {
    // Reference values from the original scalar implementation using UTF-16 "x".
    for (length, legacy, key, iv) in [
        (
            28,
            true,
            "dee6499a5e3b8ce1fd3246c16db5454c",
            "3248062a51bdea9c8a84c2ef732017a2",
        ),
        (
            29,
            false,
            "dc9b9a47c95f1a9890bdecb7d89012ae",
            "d525e79256048e091842ee31a757d301",
        ),
        (
            29,
            true,
            "3e80eecb09dc24aeb595ae7cbec4288d",
            "d5ff386583ceed3904719dd2741ad947",
        ),
        (
            61,
            true,
            "7f30334b1a2a3d86207483208e4ae792",
            "5677e8a73ef312ab31306e5078515aa0",
        ),
    ] {
        let got = rar4_derive_aes128_key_iv_ex(&"x".repeat(length), Some(b"12345678"), legacy);
        assert_eq!(hex::encode(got.0), key);
        assert_eq!(hex::encode(got.1), iv);
    }
}

#[test]
fn nist_cbc_decryption_with_split_ciphertext() {
    let iv = std::array::from_fn(|i| i as u8);
    let plain = hex::decode(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51"
    ))
    .unwrap();
    // NIST SP 800-38A F.2, first two blocks for each key size used by RAR.
    let cases = [
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2",
        ),
        (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d",
        ),
    ];
    for (key, ciphertext) in cases {
        let key = hex::decode(key).unwrap();
        let ciphertext = hex::decode(ciphertext).unwrap();
        assert_eq!(aes_cbc_decrypt(&key, &iv, &ciphertext), plain);
        for n in 1..=32 {
            let mut decoder = AesCbcStreamDecryptor::new(&key, &iv);
            let mut result = Vec::new();
            for group in ciphertext.chunks(n) {
                decoder.decrypt_into(group, &mut result);
            }
            assert_eq!(result, plain);
        }
    }
}

#[test]
fn delta_and_arm_filters_match_scalar_across_boundaries() {
    for len in [0, 1, 3, 4, 15, 16, 17, 31, 32, 65, 257] {
        let input: Vec<u8> = (0..len)
            .map(|i| if i % 8 == 3 { 0xeb } else { (i * 19) as u8 })
            .collect();
        for channels in [1, 2, 3, 7, 32] {
            let mut want = vec![0; len];
            let mut iter = input.iter();
            for ch in 0..channels {
                let mut prev = 0u8;
                for i in (ch..len).step_by(channels) {
                    prev = prev.wrapping_sub(*iter.next().unwrap());
                    want[i] = prev;
                }
            }
            let mut got = input.clone();
            let f = Rar5Filter {
                block_start: 0,
                block_length: len,
                filter_type: 0,
                channels,
            };
            apply_rar5_filter(&mut got, &f, 0);
            assert_eq!(got, want);
        }
        let mut want = input.clone();
        let start = (u32::MAX - 9) as usize;
        for (i, w) in want.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            if w[3] == 0xeb {
                let addr = u32::from_le_bytes(*w);
                let n = addr.wrapping_sub((start as u32).wrapping_add(i as u32 * 4) / 4);
                w[..3].copy_from_slice(&n.to_le_bytes()[..3]);
            }
        }
        let mut got = input;
        let f = Rar5Filter {
            block_start: 0,
            block_length: len,
            filter_type: 3,
            channels: 1,
        };
        apply_rar5_filter(&mut got, &f, start);
        assert_eq!(got, want);
    }
}

#[test]
fn test_rar5_compressed_and_aes256_pbkdf2_multivolume_roundtrip() {
    let dir = tempdir().unwrap();
    let payload =
        b"RAR5 real LZ77 Huffman compression and AES-256-CBC PBKDF2-HMAC-SHA256 encryption test! "
            .repeat(50);

    let vols = create_rar5_volumes(
        &[("movie_rar5.mkv", &payload)],
        dir.path(),
        &[
            "r5.part1.rar".into(),
            "r5.part2.rar".into(),
            "r5.part3.rar".into(),
        ],
        true,
        Some("UltraSecretRar5!"),
    )
    .unwrap();

    let mut packed = Vec::new();
    let mut meta = None;
    let mut final_crc = 0u32;
    for v in &vols {
        let parsed = parse_any_rar_volume(&std::fs::read(v).unwrap()).unwrap();
        assert!(parsed.is_rar5);
        for ch in parsed.chunks {
            packed.extend_from_slice(&ch.data);
            if ch.has_crc32 || !ch.split_after {
                final_crc = ch.file_crc32;
            }
            if meta.is_none() {
                meta = Some((ch.unpacked_size, ch.method, ch.rar5_crypt));
            }
        }
    }
    let (unp, method, crypt) = meta.unwrap();
    let crc = final_crc;
    assert_eq!(method, 3);
    // Wrong password rejected cleanly by PswCheck!
    assert!(matches!(
        decode_rar_file_payload(
            true,
            &packed,
            unp,
            crc,
            method,
            true,
            None,
            crypt.as_ref(),
            Some("wrong")
        ),
        Err(RarDecodeFailure::WrongPassword)
    ));
    // Real password decrypts AES-256-CBC + verifies CHKSUM HMAC-CRC32 + decompresses LZ77/Huffman identically!
    let decoded = decode_rar_file_payload(
        true,
        &packed,
        unp,
        crc,
        method,
        true,
        None,
        crypt.as_ref(),
        Some("UltraSecretRar5!"),
    )
    .unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn test_rar4_compressed_and_aes128_sha1_salted_roundtrip() {
    let dir = tempdir().unwrap();
    let payload =
        b"RAR4 real AES-128-CBC SHA-1 salted encryption and compressed payload data. ".repeat(40);
    let vols = create_rar4_volumes_real(
        &[("legacy_rar4.bin", &payload)],
        dir.path(),
        &["r4.part1.rar".into(), "r4.part2.rar".into()],
        true,
        Some("Rar4Pass#99"),
    )
    .unwrap();

    let mut packed = Vec::new();
    let mut meta = None;
    let mut final_crc = 0u32;
    for v in &vols {
        let parsed = parse_any_rar_volume(&std::fs::read(v).unwrap()).unwrap();
        assert!(!parsed.is_rar5);
        for ch in parsed.chunks {
            packed.extend_from_slice(&ch.data);
            if !ch.split_after {
                final_crc = ch.file_crc32;
            }
            if meta.is_none() {
                meta = Some((ch.unpacked_size, ch.method, ch.rar4_salt));
            }
        }
    }
    let (unp, method, salt) = meta.unwrap();
    let crc = final_crc;
    assert_eq!(method, 0x33);
    assert!(salt.is_some());
    assert!(matches!(
        decode_rar_file_payload(
            false,
            &packed,
            unp,
            crc,
            method,
            true,
            salt,
            None,
            Some("bad")
        ),
        Err(RarDecodeFailure::WrongPassword)
    ));
    let decoded = decode_rar_file_payload(
        false,
        &packed,
        unp,
        crc,
        method,
        true,
        salt,
        None,
        Some("Rar4Pass#99"),
    )
    .unwrap();
    assert_eq!(decoded, payload);
}

#[test]
fn test_rar4_and_rar5_independent_bsdtar_interoperability_and_streaming_du() {
    let dir = tempdir().unwrap();
    // Large enough (> 32 KiB) so RAR5 produces multiple 16 KiB LZ77 blocks across 2 volumes
    let payload: Vec<u8> = (0..1200u32)
        .flat_map(|i| {
            format!("Line {i:04}: Unicode-多卷-RAR4/RAR5-LZ77-Stream-Verify!\n").into_bytes()
        })
        .collect();

    // 1. Compressed RAR5 multi-volume with Unicode filename -> verify streaming Direct Unpack writes plaintext on Vol 1!
    let r5_vols = create_rar5_volumes(
        &[("文档_測試_ü.txt", &payload)],
        &dir.path().join("r5"),
        &["uni.part1.rar".into(), "uni.part2.rar".into()],
        true,
        None,
    )
    .unwrap();

    let unpack_dir = dir.path().join("_UNPACK_r5");
    let mut du = crate::archive::DirectUnpacker::new(unpack_dir.clone(), false);
    assert!(du.feed_volume(&r5_vols[0]).unwrap());
    let partial_len = std::fs::metadata(unpack_dir.join("文档_測試_ü.txt"))
        .unwrap()
        .len();
    assert!(
        partial_len > 0 && (partial_len as usize) < payload.len(),
        "Compressed RAR5 Direct Unpack MUST decode and write early blocks on Vol 1 (got {partial_len} of {})!",
        payload.len()
    );
    assert!(du.feed_volume(&r5_vols[1]).unwrap());
    let rep = du.finish().unwrap();
    assert_eq!(std::fs::read(&rep.extracted_files[0]).unwrap(), payload);

    // 2. Compressed RAR4 (UnpVer 29) single-volume + RAR5 single-volume cross-checked against independent bsdtar if available!
    let r4_single = create_rar4_volumes_real(
        &[("compat_rar29.txt", &payload)],
        &dir.path().join("r4_single"),
        &["compat_r4.rar".into()],
        true,
        None,
    )
    .unwrap();
    let r5_single = create_rar5_volumes(
        &[("compat_rar5.txt", &payload)],
        &dir.path().join("r5_single"),
        &["compat_r5.rar".into()],
        true,
        None,
    )
    .unwrap();

    if std::path::Path::new("/usr/bin/bsdtar").exists() {
        let out_r4 = dir.path().join("bsdtar_r4");
        let out_r5 = dir.path().join("bsdtar_r5");
        std::fs::create_dir_all(&out_r4).unwrap();
        std::fs::create_dir_all(&out_r5).unwrap();

        let st4 = std::process::Command::new("/usr/bin/bsdtar")
            .args([
                "-xf",
                r4_single[0].to_str().unwrap(),
                "-C",
                out_r4.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(
            st4.success(),
            "Independent bsdtar/libarchive must extract NZBrush RAR 2.9 compressed archive!"
        );
        assert_eq!(
            std::fs::read(out_r4.join("compat_rar29.txt")).unwrap(),
            payload
        );

        let st5 = std::process::Command::new("/usr/bin/bsdtar")
            .args([
                "-xf",
                r5_single[0].to_str().unwrap(),
                "-C",
                out_r5.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(
            st5.success(),
            "Independent bsdtar/libarchive must extract NZBrush RAR 5.0 compressed archive!"
        );
        assert_eq!(
            std::fs::read(out_r5.join("compat_rar5.txt")).unwrap(),
            payload
        );
    }
}

#[test]
fn test_undo_delta_matches_scalar_at_every_simd_level() {
    let input: Vec<u8> = (0..131).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 64, 131] {
        let mut expected = input[..len].to_vec();
        crate::simd::with_caps(crate::simd::SimdCaps::SCALAR, || {
            super::codec::undo_delta(&mut expected);
        });
        for caps in crate::simd::all_supported() {
            let mut got = input[..len].to_vec();
            crate::simd::with_caps(caps, || {
                super::codec::undo_delta(&mut got);
            });
            assert_eq!(
                got,
                expected,
                "undo_delta mismatch len={len} {}",
                caps.describe()
            );
        }
    }
}

#[test]
fn test_rar5_output_callback_failure_is_sticky_until_next_file() {
    let payload: Vec<u8> = (0..4096usize)
        .map(|i| ((i * 19 + 7) & 0xFF) as u8)
        .collect();
    let compressed = super::compress_rar5_stream(&payload);
    let mut dec =
        super::Rar5StreamDecoder::new(Some(payload.len()), false, super::RAR5_DICT_UNKNOWN);
    dec.feed(&compressed);
    let err = dec
        .decode_available_with(None, |chunk| {
            assert_eq!(chunk.len(), payload.len());
            Err(crate::error::NzbError::Archive(
                "simulated disk write failure".into(),
            ))
        })
        .unwrap_err();
    assert!(err.to_string().contains("simulated disk write failure"));

    // Subsequent finish/decode calls on the same failed stream must keep failing instead of
    // silently returning `Ok(vec![])`.
    assert!(dec.finish().is_err());
    assert!(dec.decode_available().is_err());

    // Continuing a solid chain after an output failure would inherit an incomplete dictionary,
    // so `solid = true` must keep the sticky error until a non-solid file resets the dictionary.
    dec.start_next_file(Some(payload.len()), true, false, super::RAR5_DICT_UNKNOWN);
    dec.feed(&compressed);
    assert!(dec.decode_available().is_err());
    assert!(dec.finish().is_err());

    // Starting a new non-solid file resets the dictionary and sticky error and decodes cleanly.
    dec.start_next_file(Some(payload.len()), false, false, super::RAR5_DICT_UNKNOWN);
    dec.feed(&compressed);
    let recovered = dec.finish().unwrap();
    assert_eq!(recovered, payload);
}
