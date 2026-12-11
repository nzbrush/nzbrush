use super::*;

#[test]
fn par2_detection_sniffs_split_volume_extensions_but_skips_named_media() {
    let dir = tempfile::tempdir().unwrap();
    let mut par2_like = b"PAR2\0PKT".to_vec();
    par2_like.resize(128, 0);
    let mut plain = b"Rar!\x1a\x07\x01\x00".to_vec();
    plain.resize(128, 0);

    for name in [
        "obf.001", "obf.r41", "obf.s00", "obf.t99", "a1b2c3d4", "obf.bin",
    ] {
        let p = dir.path().join(name);
        std::fs::write(&p, &par2_like).unwrap();
        assert!(
            is_par2_file_path(&p),
            "{name}: PAR2 magic behind an obfuscated/split-volume name must be detected"
        );
        std::fs::write(&p, &plain).unwrap();
        assert!(
            !is_par2_file_path(&p),
            "{name}: non-PAR2 payload must not be detected"
        );
    }

    // Named media/archive extensions are trusted by name and never sniffed.
    let mkv = dir.path().join("movie.mkv");
    std::fs::write(&mkv, &par2_like).unwrap();
    assert!(!is_par2_file_path(&mkv));

    // `.par2` is accepted by name alone.
    let idx = dir.path().join("set.PAR2");
    std::fs::write(&idx, b"x").unwrap();
    assert!(is_par2_file_path(&idx));
}

#[test]
fn par2_detection_scans_zero_prefixed_extensionless_files_but_skips_named_and_non_par2() {
    let dir = tempfile::tempdir().unwrap();

    let make_par2_pkt = |pkt_len: u64, pkt_type: &[u8; 16]| -> Vec<u8> {
        let mut pkt = vec![0u8; pkt_len.max(64) as usize];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&pkt_len.to_le_bytes());
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };
    let valid_pkt = make_par2_pkt(128, b"PAR 2.0\0Main\0\0\0\0");

    // (a) Extensionless zero-prefixed PAR2 file with valid `PAR2\0PKT` + `PAR 2.0\0` after a
    // multi-chunk zero hole (exercises the 64 KiB all-zero fast skip).
    let mut multi_chunk = vec![0u8; 128 * 1024 + 32];
    multi_chunk.extend_from_slice(&valid_pkt);
    let p_multi = dir.path().join("m5n6b7v8");
    std::fs::write(&p_multi, &multi_chunk).unwrap();
    assert!(
        is_par2_file_path(&p_multi),
        "zero-prefixed extensionless PAR2 file with valid packet after zero hole must be detected"
    );

    // (a2) 4-byte-aligned header straddling a 64 KiB read boundary (8-byte prefix + 64 KiB chunk - 12 bytes).
    let mut boundary = vec![0u8; 8 + 64 * 1024 - 12];
    boundary.extend_from_slice(&valid_pkt);
    let p_boundary = dir.path().join("a9b8c7d6");
    std::fs::write(&p_boundary, &boundary).unwrap();
    assert!(
        is_par2_file_path(&p_boundary),
        "zero-prefixed extensionless PAR2 header straddling 64 KiB chunk boundary must be detected"
    );

    // Unaligned `PAR2\0PKT` offset (`pkt_off % 4 != 0`) cannot be a real PAR2 packet and must be rejected.
    let mut unaligned_off = vec![0u8; 8 + 64 * 1024 - 10];
    unaligned_off.extend_from_slice(&valid_pkt);
    let p_unaligned_off = dir.path().join("u9n8a7l6");
    std::fs::write(&p_unaligned_off, &unaligned_off).unwrap();
    assert!(
        !is_par2_file_path(&p_unaligned_off),
        "non-4-byte-aligned PAR2 packet offset must be rejected"
    );

    // (a3) Exact 64-byte packet ending right at EOF.
    let mut at_eof = vec![0u8; 4096];
    at_eof.extend_from_slice(&make_par2_pkt(64, b"PAR 2.0\0Creator\0"));
    let p_eof = dir.path().join("e0f1a2b3");
    std::fs::write(&p_eof, &at_eof).unwrap();
    assert!(is_par2_file_path(&p_eof));

    // (a4) Bogus `PAR2\0PKT` candidates (unaligned length, out-of-bounds length, wrong type prefix)
    // must be rejected, unless followed by a genuine valid packet.
    let mut bogus_only = vec![0u8; 4096];
    let mut unaligned = vec![0u8; 68];
    unaligned[0..8].copy_from_slice(b"PAR2\0PKT");
    unaligned[8..16].copy_from_slice(&65u64.to_le_bytes());
    unaligned[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");
    bogus_only.extend_from_slice(&unaligned);
    let mut oob = vec![0u8; 64];
    oob[0..8].copy_from_slice(b"PAR2\0PKT");
    oob[8..16].copy_from_slice(&4096u64.to_le_bytes());
    oob[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");
    bogus_only.extend_from_slice(&oob);
    let wrong_type = make_par2_pkt(64, b"NOTPAR20Main\0\0\0\0");
    bogus_only.extend_from_slice(&wrong_type);
    let p_bogus = dir.path().join("boguspar2");
    std::fs::write(&p_bogus, &bogus_only).unwrap();
    assert!(
        !is_par2_file_path(&p_bogus),
        "malformed zero-prefixed PAR2 magic headers must not trigger false positive"
    );

    bogus_only.extend_from_slice(&valid_pkt);
    std::fs::write(&p_bogus, &bogus_only).unwrap();
    assert!(
        is_par2_file_path(&p_bogus),
        "valid PAR2 packet following bogus magic bytes must still be detected"
    );

    // (b) Extensionless zero-prefixed RAR/random data and all-zeros files -> false.
    let mut zero_rar = vec![0u8; 16 * 1024];
    zero_rar.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
    for i in 0..8192u32 {
        zero_rar.push(((i.wrapping_mul(2654435761) >> 24) & 0xff) as u8);
    }
    let p_zero_rar = dir.path().join("c1d2e3f4");
    std::fs::write(&p_zero_rar, &zero_rar).unwrap();
    assert!(!is_par2_file_path(&p_zero_rar));

    let p_all_zeros = dir.path().join("00000000");
    std::fs::write(&p_all_zeros, vec![0u8; 96 * 1024]).unwrap();
    assert!(!is_par2_file_path(&p_all_zeros));

    // (c) Named `.rar` / `.mkv` zero-prefixed files are rejected by extension without scanning.
    for named in ["release.part1.rar", "movie.mkv"] {
        let p_named = dir.path().join(named);
        std::fs::write(&p_named, &multi_chunk).unwrap();
        assert!(
            !is_par2_file_path(&p_named),
            "{named} must be excluded by known non-PAR2 extension without scanning"
        );
    }

    // (d) Extensionless zero-prefixed `-m0` stored RAR archive containing an uncompressed `.par2`
    // file inside it: embedded `PAR2\0PKT` is followed by RAR HEAD_ENDARC (not PAR2/EOF), so
    // `is_par2_file_path` MUST reject it and never misclassify a damaged RAR volume as PAR2.
    {
        let mut inner_par2 = Vec::new();
        inner_par2.extend_from_slice(&valid_pkt);
        inner_par2.extend_from_slice(&make_par2_pkt(256, b"PAR 2.0\0RecvSlic"));
        let rar_vols = nzbrush_core::archive::create_rar5_volumes(
            &[("nested.par2", inner_par2.as_slice())],
            dir.path(),
            &["stored_rar_with_par2".to_string()],
            false,
            None,
        )
        .unwrap();
        let mut rar_bytes = std::fs::read(&rar_vols[0]).unwrap();
        // Zero-fill segment 0 prefix (wiping RAR5 signature & HEAD_MAIN while leaving nested.par2 intact).
        for b in &mut rar_bytes[..16] {
            *b = 0;
        }
        let obf_rar = dir.path().join("obfrar_m0_nested_par2");
        std::fs::write(&obf_rar, &rar_bytes).unwrap();
        assert!(
            !is_par2_file_path(&obf_rar),
            "zero-prefixed stored RAR containing an embedded .par2 must NOT be misclassified as PAR2"
        );
    }

    // (e) Zero-prefixed extensionless PAR2 file with an interior missing-segment hole AND with a
    // trailing missing-segment hole still chains cleanly and returns `true`.
    let mut two_holes = vec![0u8; 4096];
    two_holes.extend_from_slice(&valid_pkt);
    two_holes.extend_from_slice(&vec![0u8; 8192]); // interior missing segment
    two_holes.extend_from_slice(&make_par2_pkt(192, b"PAR 2.0\0RecvSlic"));
    let p_two_holes = dir.path().join("par2_two_holes");
    std::fs::write(&p_two_holes, &two_holes).unwrap();
    assert!(is_par2_file_path(&p_two_holes));

    let mut trailing_hole = vec![0u8; 4096];
    trailing_hole.extend_from_slice(&valid_pkt);
    trailing_hole.extend_from_slice(&vec![0u8; 4096]); // missing final segment
    let p_trailing = dir.path().join("par2_trailing_hole");
    std::fs::write(&p_trailing, &trailing_hole).unwrap();
    assert!(is_par2_file_path(&p_trailing));
}

#[test]
fn par2_detection_accepts_zero_prefixed_truncated_tail_variants() {
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload: Vec<u8> = (0..24 * 1024)
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();
    let data_file = src_dir.join("movie.bin");
    std::fs::write(&data_file, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_file),
        &src_dir,
        "trunc_set",
        4096,
        &[(0, 6)],
    )
    .unwrap();
    let rec_bytes = std::fs::read(&par2_paths[1]).unwrap();

    // Parse exact packet start offsets from the real PAR2 recovery volume.
    let mut pkt_offsets = Vec::new();
    let mut off = 0usize;
    while off + 64 <= rec_bytes.len() && &rec_bytes[off..off + 8] == b"PAR2\0PKT" {
        pkt_offsets.push(off);
        let len = u64::from_le_bytes(rec_bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        assert!(len >= 64 && len.is_multiple_of(4));
        off += len;
    }
    assert!(
        pkt_offsets.len() >= 6,
        "real recovery volume must have >= 6 packets: {pkt_offsets:?}"
    );

    // (1) Missing seg 0 (first packet header zeroed) AND truncated mid-packet body after >= 1 complete packet.
    let mut trunc_mid_body = rec_bytes[..pkt_offsets[4] + 512].to_vec();
    trunc_mid_body[..2048].fill(0);
    let p_mid_body = dir.path().join("trunc_mid_body");
    std::fs::write(&p_mid_body, &trunc_mid_body).unwrap();
    assert!(
        is_par2_file_path(&p_mid_body),
        "zero-prefixed PAR2 truncated mid-packet body must be detected"
    );

    // (2) Missing seg 0 AND truncated mid-64-byte header at various cut lengths (1..63 bytes).
    for cut in [1usize, 4, 8, 12, 20, 48, 52, 56, 60] {
        let mut trunc_hdr = rec_bytes[..pkt_offsets[4] + cut].to_vec();
        trunc_hdr[..2048].fill(0);
        let p = dir.path().join(format!("trunc_hdr_{cut}"));
        std::fs::write(&p, &trunc_hdr).unwrap();
        assert!(
            is_par2_file_path(&p),
            "zero-prefixed PAR2 truncated {cut} bytes into next packet header must be detected"
        );
    }

    // (3) Post-`set_len` zero-padded truncated 64-byte header (header split across penultimate and
    // missing final segment, then zero-filled to full size).
    let mut zero_padded_hdr = rec_bytes.clone();
    zero_padded_hdr[..2048].fill(0);
    zero_padded_hdr[pkt_offsets[4] + 20..].fill(0);
    let p_padded_hdr = dir.path().join("zero_padded_trunc_hdr");
    std::fs::write(&p_padded_hdr, &zero_padded_hdr).unwrap();
    assert!(
        is_par2_file_path(&p_padded_hdr),
        "zero-prefixed PAR2 with zero-padded truncated final header must be detected"
    );

    // (4) Single surviving packet after seg 0 that is ITSELF truncated mid-body by missing final
    // segment (real non-zero MD5 + set_id -> accepted).
    let mut single_trunc = rec_bytes[..pkt_offsets[1] + 512].to_vec();
    single_trunc[..pkt_offsets[1]].fill(0);
    let p_single_trunc = dir.path().join("single_trunc_real");
    std::fs::write(&p_single_trunc, &single_trunc).unwrap();
    assert!(
        is_par2_file_path(&p_single_trunc),
        "zero-prefixed PAR2 whose sole surviving packet is truncated mid-body must be detected"
    );

    // Same shape but with zeroed MD5/set_id (synthetic bogus header) must be rejected.
    let mut single_trunc_bogus = single_trunc.clone();
    single_trunc_bogus[pkt_offsets[1] + 16..pkt_offsets[1] + 48].fill(0);
    let p_single_bogus = dir.path().join("single_trunc_bogus");
    std::fs::write(&p_single_bogus, &single_trunc_bogus).unwrap();
    assert!(
        !is_par2_file_path(&p_single_bogus),
        "truncated single packet with zeroed MD5/set_id must be rejected"
    );

    // (5) Interior missing-segment hole + truncated final packet after the hole.
    let mut hole_and_trunc = rec_bytes[..pkt_offsets[5] + 256].to_vec();
    hole_and_trunc[..2048].fill(0);
    hole_and_trunc[pkt_offsets[2]..pkt_offsets[2] + 1024].fill(0);
    let p_hole_trunc = dir.path().join("hole_and_trunc");
    std::fs::write(&p_hole_trunc, &hole_and_trunc).unwrap();
    assert!(
        is_par2_file_path(&p_hole_trunc),
        "zero-prefixed PAR2 with interior hole AND truncated final packet must be detected"
    );

    // (6) Negative controls: invalid `< 64`-byte tails or unknown `PAR 2.0\0` packet type after a
    // valid packet must still be rejected.
    let mut valid_prefix = rec_bytes[..pkt_offsets[2]].to_vec();
    valid_prefix[..2048].fill(0);

    let mut bad_tail_1 = valid_prefix.clone();
    bad_tail_1.extend_from_slice(b"X");
    let p_bad1 = dir.path().join("bad_tail_1");
    std::fs::write(&p_bad1, &bad_tail_1).unwrap();
    assert!(!is_par2_file_path(&p_bad1));

    let mut bad_tail_2 = valid_prefix.clone();
    bad_tail_2.extend_from_slice(b"PAR2\0PKT");
    bad_tail_2.extend_from_slice(&65u64.to_le_bytes()); // unaligned length
    let p_bad2 = dir.path().join("bad_tail_2");
    std::fs::write(&p_bad2, &bad_tail_2).unwrap();
    assert!(!is_par2_file_path(&p_bad2));

    let mut bad_type = valid_prefix;
    let mut bogus_pkt = vec![0u8; 64];
    bogus_pkt[0..8].copy_from_slice(b"PAR2\0PKT");
    bogus_pkt[8..16].copy_from_slice(&64u64.to_le_bytes());
    bogus_pkt[16..48].fill(0xAB);
    bogus_pkt[48..64].copy_from_slice(b"PAR 2.0\0BogusTyp");
    bad_type.extend_from_slice(&bogus_pkt);
    let p_bad_type = dir.path().join("bad_pkt_type");
    std::fs::write(&p_bad_type, &bad_type).unwrap();
    assert!(!is_par2_file_path(&p_bad_type));
}

#[test]
fn par2_detection_accepts_interior_hole_ending_inside_packet_magic() {
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload: Vec<u8> = (0..24 * 1024)
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();
    let data_file = src_dir.join("movie.bin");
    std::fs::write(&data_file, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_file),
        &src_dir,
        "hole_magic_set",
        4096,
        &[(0, 6)],
    )
    .unwrap();
    let rec_bytes = std::fs::read(&par2_paths[1]).unwrap();

    // Parse exact packet start offsets from the real PAR2 recovery volume.
    let mut pkt_offsets = Vec::new();
    let mut off = 0usize;
    while off + 64 <= rec_bytes.len() && &rec_bytes[off..off + 8] == b"PAR2\0PKT" {
        pkt_offsets.push(off);
        let len = u64::from_le_bytes(rec_bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        assert!(len >= 64 && len.is_multiple_of(4));
        off += len;
    }
    assert!(
        pkt_offsets.len() >= 6,
        "real recovery volume must have >= 6 packets: {pkt_offsets:?}"
    );

    // Pick a target packet whose predecessor has a body (len > 64) and which itself has a body
    // (len > 128) so we can test both full-packet chaining and truncated-final-packet EOF.
    let target_idx = (2..pkt_offsets.len() - 1)
        .find(|&i| {
            pkt_offsets[i] - pkt_offsets[i - 1] > 64 && pkt_offsets[i + 1] - pkt_offsets[i] > 128
        })
        .expect("recovery volume must have two consecutive packets with bodies");
    let prev_off = pkt_offsets[target_idx - 1];
    let target_off = pkt_offsets[target_idx];
    let next_off = pkt_offsets[target_idx + 1];

    // Base slice ends right at `next_off` so `prev_off` is the ONLY intact `PAR2\0PKT` header
    // in the file (ensuring `scan_zero_prefixed_par2_file` cannot bypass `target_off` by
    // resynchronizing on a later intact packet).
    let base_exact = &rec_bytes[..next_off];

    // (1) Interior missing segment starts inside `prev`'s body and ends `k` bytes (1..=7,
    // including k=4 where PAR2_MAGIC[4] is also 0, and k=7 where only 'T' survives) into
    // `target`'s 64-byte header -> must be accepted.
    for k in 1usize..=7 {
        let mut bytes = base_exact.to_vec();
        bytes[..prev_off].fill(0);
        bytes[prev_off + 64..target_off + k].fill(0);
        let p = dir.path().join(format!("masked_magic_k{k}"));
        std::fs::write(&p, &bytes).unwrap();
        assert!(
            is_par2_file_path(&p),
            "interior missing segment ending {k} bytes into PAR2 packet header must be detected"
        );

        // Same leading-zero-masked header followed by a trailing missing-segment hole must also
        // chain past `target` via `next_pos <= file_len`.
        let mut with_trailing_hole = bytes;
        with_trailing_hole.extend_from_slice(&[0u8; 4096]);
        let p_trail = dir.path().join(format!("masked_magic_k{k}_trailing_hole"));
        std::fs::write(&p_trail, &with_trailing_hole).unwrap();
        assert!(
            is_par2_file_path(&p_trail),
            "leading-zero-masked header (k={k}) followed by trailing zero hole must be detected"
        );
    }

    // (2) Truncated final packet at EOF when the final packet's magic is also leading-zero-masked.
    for k in [1usize, 4, 7] {
        let mut trunc = rec_bytes[..target_off + 128].to_vec();
        trunc[..prev_off].fill(0);
        trunc[prev_off + 64..target_off + k].fill(0);
        let p = dir.path().join(format!("masked_magic_trunc_k{k}"));
        std::fs::write(&p, &trunc).unwrap();
        assert!(
            is_par2_file_path(&p),
            "truncated final packet with {k}-byte leading-zero-masked magic must be detected"
        );
    }

    // (3) Negative controls: corrupted non-PAR2 byte sequences at `target_off` must still be rejected.
    for (tag, k, corrupt_idx, bad_byte) in [
        ("bad_suffix_k3", 3usize, 3usize, b'X'),
        ("bad_suffix_k7", 7, 7, b'X'),
        ("bad_zero_slot_k1", 1, 4, 0x01),
    ] {
        let mut bad = base_exact.to_vec();
        bad[..prev_off].fill(0);
        bad[prev_off + 64..target_off + k].fill(0);
        bad[target_off + corrupt_idx] = bad_byte;
        let p = dir.path().join(format!("masked_magic_{tag}"));
        std::fs::write(&p, &bad).unwrap();
        assert!(
            !is_par2_file_path(&p),
            "{tag}: corrupted byte inside partially masked PAR2 magic must be rejected"
        );
    }

    let mut non_par2 = base_exact.to_vec();
    non_par2[..prev_off].fill(0);
    non_par2[target_off..target_off + 64].fill(0xDE);
    let p_non_par2 = dir.path().join("masked_magic_non_par2");
    std::fs::write(&p_non_par2, &non_par2).unwrap();
    assert!(
        !is_par2_file_path(&p_non_par2),
        "corrupted non-PAR2 sequence at next packet offset must be rejected"
    );

    let mut bad_type = base_exact.to_vec();
    bad_type[..prev_off].fill(0);
    bad_type[prev_off + 64..target_off + 4].fill(0);
    bad_type[target_off + 48..target_off + 64].copy_from_slice(b"PAR 2.0\0BogusTyp");
    let p_bad_type = dir.path().join("masked_magic_bad_type");
    std::fs::write(&p_bad_type, &bad_type).unwrap();
    assert!(
        !is_par2_file_path(&p_bad_type),
        "leading-zero-masked header with unknown packet type must be rejected"
    );

    let mut bad_len = base_exact.to_vec();
    bad_len[..prev_off].fill(0);
    bad_len[prev_off + 64..target_off + 4].fill(0);
    bad_len[target_off + 8..target_off + 16].copy_from_slice(&65u64.to_le_bytes());
    let p_bad_len = dir.path().join("masked_magic_bad_len");
    std::fs::write(&p_bad_len, &bad_len).unwrap();
    assert!(
        !is_par2_file_path(&p_bad_len),
        "leading-zero-masked header with unaligned pkt_len must be rejected"
    );

    let mut trailing_junk = base_exact.to_vec();
    trailing_junk[..prev_off].fill(0);
    trailing_junk[prev_off + 64..target_off + 4].fill(0);
    trailing_junk.extend_from_slice(&[0xDEu8; 64]);
    let p_junk = dir.path().join("masked_magic_trailing_junk");
    std::fs::write(&p_junk, &trailing_junk).unwrap();
    assert!(
        !is_par2_file_path(&p_junk),
        "non-PAR2 data after leading-zero-masked packet must still be rejected"
    );
}

#[test]
fn par2_detection_rejects_zero_prefixed_containers_with_embedded_par2() {
    use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Real multi-packet PAR2 recovery volume (>= 6 packets) so packet 1+ bypass bugs are exposed.
    let inner_payload: Vec<u8> = (0..16 * 1024)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let inner_src = src_dir.join("inner.bin");
    std::fs::write(&inner_src, &inner_payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&inner_src),
        &src_dir,
        "inner_set",
        2048,
        &[(0, 4)],
    )
    .unwrap();
    let inner_par2 = std::fs::read(&par2_paths[1]).unwrap();
    let filler = vec![0x5Au8; 12 * 1024];

    // (1) Zero-prefixed extensionless `.tar` (both POSIX ustar and v7/old) containing an
    // uncompressed multi-packet `.par2` followed by TAR's 1024-byte all-zero EOF blocks!
    for (tag, ustar) in [("ustar", true), ("v7", false)] {
        let mut tar_bytes = build_test_tar_archive(
            &[("movie.bin", &filler), ("nested.par2", &inner_par2)],
            ustar,
        );
        let par2_off = tar_bytes
            .windows(8)
            .position(|w| w == b"PAR2\0PKT")
            .unwrap();
        assert_eq!(par2_off % 512, 0);
        // Zero-fill segment 0 (wiping first TAR entry's header + start of movie.bin).
        tar_bytes[..8192].fill(0);
        let p_tar = dir.path().join(format!("obftar_{tag}_seg0"));
        std::fs::write(&p_tar, &tar_bytes).unwrap();
        assert!(
            !is_par2_file_path(&p_tar),
            "{tag}: zero-prefixed .tar with embedded multi-packet .par2 must NOT be misclassified"
        );

        // Also missing final segment (truncating embedded .par2 + wiping TAR zero EOF).
        let trunc_len = par2_off + inner_par2.len() - 512;
        let p_tar_trunc = dir.path().join(format!("obftar_{tag}_seg0_last"));
        std::fs::write(&p_tar_trunc, &tar_bytes[..trunc_len]).unwrap();
        assert!(
            !is_par2_file_path(&p_tar_trunc),
            "{tag}: zero-prefixed .tar missing seg 0 + last must NOT be misclassified"
        );
    }

    // Helper to align `nested.par2` to a 4-byte boundary inside RAR5/RAR4/ZIP so container header
    // detection (not accidental offset misalignment) is strictly exercised.
    let align_archive = |build: &dyn Fn(&[u8]) -> Vec<u8>| -> (Vec<u8>, usize) {
        let probe = build(&filler);
        let off = probe.windows(8).position(|w| w == b"PAR2\0PKT").unwrap();
        let pad = (4 - (off % 4)) % 4;
        let mut adjusted = filler.clone();
        adjusted.resize(adjusted.len() + pad, 0x5A);
        let bytes = build(&adjusted);
        let aligned_off = bytes.windows(8).position(|w| w == b"PAR2\0PKT").unwrap();
        assert_eq!(
            aligned_off % 4,
            0,
            "embedded .par2 must be 4-byte aligned to exercise container header detection"
        );
        (bytes, aligned_off)
    };

    // (2) Zero-prefixed `-m0` RAR5 containing 4-byte-aligned multi-packet `.par2` with trailing
    // bytes zeroed AND truncated (simulating seg 0 + seg last both missing!).
    let (rar5_bytes, rar5_par2_off) = align_archive(&|lead| {
        let vols = create_rar5_volumes(
            &[("movie.bin", lead), ("nested.par2", inner_par2.as_slice())],
            dir.path(),
            &["tmp_m0_rar5".to_string()],
            false,
            None,
        )
        .unwrap();
        std::fs::read(&vols[0]).unwrap()
    });
    let mut rar5_zero_tail = rar5_bytes.clone();
    rar5_zero_tail[..8192].fill(0);
    rar5_zero_tail[rar5_par2_off + inner_par2.len() - 256..].fill(0);
    let p_rar5_zt = dir.path().join("obfrar5_m0_seg0_last_zero");
    std::fs::write(&p_rar5_zt, &rar5_zero_tail).unwrap();
    assert!(
        !is_par2_file_path(&p_rar5_zt),
        "zero-prefixed -m0 RAR5 missing seg 0 + last (zero-padded) must NOT be misclassified"
    );
    let p_rar5_tr = dir.path().join("obfrar5_m0_seg0_last_trunc");
    std::fs::write(
        &p_rar5_tr,
        &rar5_zero_tail[..rar5_par2_off + inner_par2.len() - 256],
    )
    .unwrap();
    assert!(
        !is_par2_file_path(&p_rar5_tr),
        "zero-prefixed -m0 RAR5 missing seg 0 + last (truncated) must NOT be misclassified"
    );

    // Single-file `-m0` RAR5 where `inner.par2` starts right after `HEAD_FILE` at a 4-byte-aligned
    // offset, with sig+HEAD_MAIN zeroed and HEAD_ENDARC wiped.
    let single_vols = create_rar5_volumes(
        &[("inner.par2", inner_par2.as_slice())],
        dir.path(),
        &["tmp_m0_rar5_single".to_string()],
        false,
        None,
    )
    .unwrap();
    let mut single_rar5 = std::fs::read(&single_vols[0]).unwrap();
    let single_off = single_rar5
        .windows(8)
        .position(|w| w == b"PAR2\0PKT")
        .unwrap();
    single_rar5[..16].fill(0);
    single_rar5[single_off + inner_par2.len()..].fill(0);
    let p_rar5_single = dir.path().join("obfrar5_m0_single_seg0_last");
    std::fs::write(&p_rar5_single, &single_rar5).unwrap();
    assert!(!is_par2_file_path(&p_rar5_single));

    // (3) Zero-prefixed `-m0` RAR4 containing 4-byte-aligned multi-packet `.par2` with trailing
    // bytes zeroed AND truncated.
    let (rar4_bytes, rar4_par2_off) = align_archive(&|lead| {
        let vols = create_rar4_volumes_real(
            &[("movie.bin", lead), ("nested.par2", inner_par2.as_slice())],
            dir.path(),
            &["tmp_m0_rar4".to_string()],
            false,
            None,
        )
        .unwrap();
        std::fs::read(&vols[0]).unwrap()
    });
    let mut rar4_zero_tail = rar4_bytes;
    rar4_zero_tail[..8192].fill(0);
    rar4_zero_tail[rar4_par2_off + inner_par2.len() - 256..].fill(0);
    let p_rar4_zt = dir.path().join("obfrar4_m0_seg0_last_zero");
    std::fs::write(&p_rar4_zt, &rar4_zero_tail).unwrap();
    assert!(
        !is_par2_file_path(&p_rar4_zt),
        "zero-prefixed -m0 RAR4 missing seg 0 + last (zero-padded) must NOT be misclassified"
    );
    let p_rar4_tr = dir.path().join("obfrar4_m0_seg0_last_trunc");
    std::fs::write(
        &p_rar4_tr,
        &rar4_zero_tail[..rar4_par2_off + inner_par2.len() - 256],
    )
    .unwrap();
    assert!(
        !is_par2_file_path(&p_rar4_tr),
        "zero-prefixed -m0 RAR4 missing seg 0 + last (truncated) must NOT be misclassified"
    );

    // (4) Zero-prefixed `-0` stored ZIP containing 4-byte-aligned multi-packet `.par2` with
    // central directory zeroed AND truncated.
    let (zip_bytes, zip_par2_off) = align_archive(&|lead| {
        build_test_stored_zip_archive(&[
            ("movie.bin", lead),
            ("nested.par2", inner_par2.as_slice()),
        ])
    });
    let mut zip_zero_tail = zip_bytes;
    zip_zero_tail[..8192].fill(0);
    zip_zero_tail[zip_par2_off + inner_par2.len() - 256..].fill(0);
    let p_zip_zt = dir.path().join("obfzip_m0_seg0_last_zero");
    std::fs::write(&p_zip_zt, &zip_zero_tail).unwrap();
    assert!(
        !is_par2_file_path(&p_zip_zt),
        "zero-prefixed stored ZIP missing seg 0 + last (zero-padded) must NOT be misclassified"
    );
    let p_zip_tr = dir.path().join("obfzip_m0_seg0_last_trunc");
    std::fs::write(
        &p_zip_tr,
        &zip_zero_tail[..zip_par2_off + inner_par2.len() - 256],
    )
    .unwrap();
    assert!(
        !is_par2_file_path(&p_zip_tr),
        "zero-prefixed stored ZIP missing seg 0 + last (truncated) must NOT be misclassified"
    );
}

#[test]
fn par2_detection_supports_big_slice_over_32mib_zero_prefixed_gap() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().unwrap();
    let p_big = dir.path().join("big_slice_40mib");

    let seg0_zeros: u64 = 64 * 1024;
    let nonzero_gap: u64 = 40 * 1024 * 1024; // 40 MiB > old 32 MiB cap
    let pkt_off: u64 = seg0_zeros + nonzero_gap;
    let slice_pkt_len: u64 = 40 * 1024 * 1024 + 68;

    let mut hdr = [0u8; 64];
    hdr[0..8].copy_from_slice(b"PAR2\0PKT");
    hdr[8..16].copy_from_slice(&slice_pkt_len.to_le_bytes());
    hdr[16..32].fill(0x11);
    hdr[32..48].fill(0x22);
    hdr[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");

    {
        let mut f = std::fs::File::create(&p_big).unwrap();
        // Leading 64 KiB sparse zero hole (missing seg 0), then 40 MiB non-zero slice 0 tail.
        f.seek(SeekFrom::Start(seg0_zeros)).unwrap();
        let chunk = vec![0xA5u8; 1024 * 1024];
        for _ in 0..40 {
            f.write_all(&chunk).unwrap();
        }
        // Intact 40 MiB RecvSlic packet header at 40 MiB + 64 KiB, with fast sparse slice body.
        f.write_all(&hdr).unwrap();
        f.set_len(pkt_off + slice_pkt_len).unwrap();
    }

    assert!(
        is_par2_file_path(&p_big),
        "zero-prefixed extensionless PAR2 with a 40 MiB non-zero gap before first intact header must be detected"
    );

    // Also verify interior zero hole followed by a 5 MiB non-zero gap (> old 4 MiB hole resync cap).
    let p_hole = dir.path().join("big_hole_resync_5mib");
    let pkt1_len: u64 = 128;
    let mut pkt1 = [0u8; 128];
    pkt1[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt1[8..16].copy_from_slice(&pkt1_len.to_le_bytes());
    pkt1[16..32].fill(0x33);
    pkt1[32..48].fill(0x44);
    pkt1[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");

    let hole_len: u64 = 64 * 1024;
    let mid_nonzero: u64 = 5 * 1024 * 1024;
    let pkt2_off = 4096 + pkt1_len + hole_len + mid_nonzero;
    let pkt2_len: u64 = 128;
    let mut pkt2 = [0u8; 128];
    pkt2[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt2[8..16].copy_from_slice(&pkt2_len.to_le_bytes());
    pkt2[16..32].fill(0x55);
    pkt2[32..48].fill(0x44);
    pkt2[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");

    {
        let mut f = std::fs::File::create(&p_hole).unwrap();
        f.seek(SeekFrom::Start(4096)).unwrap();
        f.write_all(&pkt1).unwrap();
        f.seek(SeekFrom::Start(4096 + pkt1_len + hole_len)).unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..5 {
            f.write_all(&chunk).unwrap();
        }
        f.write_all(&pkt2).unwrap();
        f.set_len(pkt2_off + pkt2_len).unwrap();
    }

    assert!(
        is_par2_file_path(&p_hole),
        "zero-prefixed extensionless PAR2 with a 5 MiB non-zero interior hole resync gap must be detected"
    );
}

#[test]
fn par2_detection_rejects_intact_extensionless_iso_and_udf_with_embedded_par2() {
    use nzbrush_core::par2::create_par2_set;
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Real multi-packet PAR2 recovery volume (> 64 KiB so it spans well past 0x9800 for the
    // positive control test too).
    let payload: Vec<u8> = (0..64 * 1024)
        .map(|i| ((i * 31 + 17) & 0xFF) as u8)
        .collect();
    let data_file = src_dir.join("archive.bin");
    std::fs::write(&data_file, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_file),
        &src_dir,
        "iso_udf_set",
        16 * 1024,
        &[(0, 4)],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[1]).unwrap();
    assert!(
        par2_bytes.len() > 0x10000,
        "test PAR2 recovery volume should exceed 64 KiB (got {})",
        par2_bytes.len()
    );

    // Helper to build a synthetic extensionless disc image with 32 KiB+ leading zeros, a volume
    // descriptor signature at `sig_off`, embedded real PAR2 bytes at `0x10000`, and trailing zeros.
    let write_disc_image = |name: &str, sig_off: usize, sig: &[u8; 7]| -> PathBuf {
        let par2_off = 0x10000usize;
        let total_len = par2_off + par2_bytes.len() + 0x10000;
        let mut img = vec![0u8; total_len];
        img[sig_off..sig_off + 7].copy_from_slice(sig);
        img[par2_off..par2_off + par2_bytes.len()].copy_from_slice(&par2_bytes);
        let p = dir.path().join(name);
        std::fs::write(&p, &img).unwrap();
        p
    };

    // (1) Intact extensionless ISO 9660 images at 2048-byte sector offsets and raw 2352-byte CD
    // sector offsets (Mode 1 `0x9310` and Mode 2 Form 1 `0x9318`).
    let iso_cases: &[(&str, usize, [u8; 7])] = &[
        ("extless_iso_pvd_8000", 0x8000, *b"\x01CD001\x01"),
        ("extless_iso_boot_8000", 0x8000, *b"\x00CD001\x01"),
        ("extless_iso_svd_8800", 0x8800, *b"\x02CD001\x01"),
        ("extless_iso_term_9000", 0x9000, *b"\xFFCD001\x01"),
        ("extless_iso_raw_m1_9310", 0x9310, *b"\x01CD001\x01"),
        ("extless_iso_raw_m2_9318", 0x9318, *b"\x01CD001\x01"),
    ];
    for &(name, sig_off, ref sig) in iso_cases {
        let p = write_disc_image(name, sig_off, sig);
        let start = Instant::now();
        let detected = is_par2_file_path(&p);
        let elapsed = start.elapsed();
        assert!(
            !detected,
            "{name}: intact extensionless ISO 9660 image with embedded PAR2 must NOT be classified as PAR2"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "{name}: ISO 9660 rejection must be O(1), took {elapsed:?}"
        );
    }

    // (2) Intact extensionless ISO 9660 image with a multi-MiB (4 MiB) non-PAR2 gap between two
    // embedded PAR2 files plus trailing zero padding — must reject in O(1) without scanning.
    let p_iso_gap = dir.path().join("extless_iso_4mib_gap");
    {
        let mut f = std::fs::File::create(&p_iso_gap).unwrap();
        f.seek(SeekFrom::Start(0x8000)).unwrap();
        f.write_all(b"\x01CD001\x01").unwrap();
        f.seek(SeekFrom::Start(0x10000)).unwrap();
        f.write_all(&par2_bytes).unwrap();
        let non_par2_chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..4 {
            f.write_all(&non_par2_chunk).unwrap();
        }
        // Align second embedded PAR2 to a 2048-byte sector boundary, followed by trailing zeros.
        let cur = f.stream_position().unwrap();
        let aligned = (cur + 2047) & !2047;
        f.seek(SeekFrom::Start(aligned)).unwrap();
        f.write_all(&par2_bytes).unwrap();
        f.set_len(aligned + par2_bytes.len() as u64 + 65536)
            .unwrap();
    }
    let start = Instant::now();
    assert!(
        !is_par2_file_path(&p_iso_gap),
        "extensionless ISO 9660 with 4 MiB non-PAR2 gap between embedded PAR2 files must NOT be classified as PAR2"
    );
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "ISO 9660 with 4 MiB gap must reject in O(1), took {:?}",
        start.elapsed()
    );

    // (3) Intact extensionless UDF / ECMA-167 disc images (`BEA01`, `NSR02`, `NSR03`, `BOOT2`, `TEA01`).
    let udf_cases: &[(&str, usize, [u8; 7])] = &[
        ("extless_udf_bea01_8000", 0x8000, *b"\x00BEA01\x01"),
        ("extless_udf_nsr02_8000", 0x8000, *b"\x00NSR02\x01"),
        ("extless_udf_nsr02_8800", 0x8800, *b"\x00NSR02\x01"),
        ("extless_udf_nsr03_9000", 0x9000, *b"\x00NSR03\x01"),
        ("extless_udf_tea01_9800", 0x9800, *b"\x00TEA01\x01"),
        ("extless_udf_boot2_8800", 0x8800, *b"\x00BOOT2\x01"),
    ];
    for &(name, sig_off, ref sig) in udf_cases {
        let p = write_disc_image(name, sig_off, sig);
        let start = Instant::now();
        let detected = is_par2_file_path(&p);
        let elapsed = start.elapsed();
        assert!(
            !detected,
            "{name}: intact extensionless UDF image with embedded PAR2 must NOT be classified as PAR2"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "{name}: UDF rejection must be O(1), took {elapsed:?}"
        );
    }

    // (4) Positive control: a real zero-prefixed PAR2 recovery volume (missing seg 0 across the
    // first 32 KiB, without any ISO/UDF signature) must still be detected as PAR2.
    let mut real_zero_par2 = par2_bytes;
    real_zero_par2[..0x8000].fill(0);
    let p_real = dir.path().join("real_zero_prefixed_par2");
    std::fs::write(&p_real, &real_zero_par2).unwrap();
    assert!(
        is_par2_file_path(&p_real),
        "real zero-prefixed PAR2 recovery volume (without ISO/UDF magic) must still be detected"
    );
}

#[test]
fn par2_detection_rejects_large_header_rar5_and_zip_containers() {
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let inner_payload: Vec<u8> = (0..16 * 1024)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let inner_src = src_dir.join("inner.bin");
    std::fs::write(&inner_src, &inner_payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&inner_src),
        &src_dir,
        "large_hdr_set",
        2048,
        &[(0, 4)],
    )
    .unwrap();
    let inner_par2 = std::fs::read(&par2_paths[1]).unwrap();

    fn push_rar5_vint(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut b = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn build_rar5_head_file(name: &[u8], extra_len: usize, data_len: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_rar5_vint(&mut body, 2); // HEAD_FILE
        let head_flags = if extra_len > 0 { 0x0003 } else { 0x0002 }; // HFL_DATA | optional HFL_EXTRA
        push_rar5_vint(&mut body, head_flags);
        if extra_len > 0 {
            push_rar5_vint(&mut body, extra_len as u64);
        }
        push_rar5_vint(&mut body, data_len); // data size
        push_rar5_vint(&mut body, 0); // file flags
        push_rar5_vint(&mut body, data_len); // unpacked size
        push_rar5_vint(&mut body, 0); // attributes
        push_rar5_vint(&mut body, 0); // compression info (-m0 store)
        push_rar5_vint(&mut body, 1); // host OS (Unix)
        push_rar5_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name);
        body.resize(body.len() + extra_len, 0xA5);

        let mut after_crc = Vec::new();
        push_rar5_vint(&mut after_crc, body.len() as u64);
        after_crc.extend_from_slice(&body);

        let crc = crc32fast::hash(&after_crc);
        let mut hdr = Vec::with_capacity(4 + after_crc.len());
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&after_crc);
        hdr
    }

    fn build_rar4_head_file(name: &[u8], extra_len: usize, data_len: u32) -> Vec<u8> {
        let head_size = 32 + name.len() + extra_len;
        assert!(head_size <= u16::MAX as usize);
        let mut hdr = vec![0u8; head_size];
        hdr[2] = 0x74; // HEAD_FILE
        hdr[3..5].copy_from_slice(&0x8000u16.to_le_bytes()); // LHD_LONG_BLOCK
        hdr[5..7].copy_from_slice(&(head_size as u16).to_le_bytes());
        hdr[7..11].copy_from_slice(&data_len.to_le_bytes()); // pack size
        hdr[11..15].copy_from_slice(&data_len.to_le_bytes()); // unp size
        hdr[25] = 0x30; // method = store (-m0)
        hdr[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        hdr[32..32 + name.len()].copy_from_slice(name);
        hdr[32 + name.len()..].fill(0x5A);
        let crc16 = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
        hdr[0..2].copy_from_slice(&crc16.to_le_bytes());
        hdr
    }

    fn build_zip_local_header(name: &[u8], extra_len: usize, data: &[u8]) -> Vec<u8> {
        let crc = crc32fast::hash(data);
        let mut hdr = Vec::with_capacity(30 + name.len() + extra_len);
        hdr.extend_from_slice(b"PK\x03\x04");
        hdr.extend_from_slice(&20u16.to_le_bytes()); // version needed
        hdr.extend_from_slice(&0u16.to_le_bytes()); // flags
        hdr.extend_from_slice(&0u16.to_le_bytes()); // method 0 = store
        hdr.extend_from_slice(&0u16.to_le_bytes()); // mod time
        hdr.extend_from_slice(&0u16.to_le_bytes()); // mod date
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&(extra_len as u16).to_le_bytes());
        hdr.extend_from_slice(name);
        hdr.resize(hdr.len() + extra_len, 0xCC);
        hdr
    }

    let long_rar5_name = format!("{}nested.par2", "subdir/".repeat(360)); // ~2.5 KiB path
    let rar5_2k5 = build_rar5_head_file(long_rar5_name.as_bytes(), 512, inner_par2.len() as u64);
    assert!(rar5_2k5.len() > 2048);

    let rar5_70k = build_rar5_head_file(b"nested.par2", 70 * 1024, inner_par2.len() as u64);
    assert!(rar5_70k.len() > 64 * 1024);

    let rar4_4k = build_rar4_head_file(
        format!("{}nested.par2", "dir/".repeat(512)).as_bytes(),
        2048,
        inner_par2.len() as u32,
    );
    assert!(rar4_4k.len() > 4096);

    let zip_8k = build_zip_local_header(b"nested.par2", 8 * 1024, &inner_par2);
    assert!(zip_8k.len() > 8192);

    let long_zip_name = format!("{}nested.par2", "nested/".repeat(1400)); // ~9.8 KiB path
    let zip_70k = build_zip_local_header(long_zip_name.as_bytes(), 60 * 1024, &inner_par2);
    assert!(zip_70k.len() > 65 * 1024);

    for (tag, hdr) in [
        ("rar5_2k5", rar5_2k5),
        ("rar5_70k", rar5_70k),
        ("rar4_4k", rar4_4k),
        ("zip_8k", zip_8k),
        ("zip_70k", zip_70k),
    ] {
        // Choose zero-prefix length >= 8192 so `par2_off` is strictly 4-byte aligned, ensuring
        // rejection exercises the 132 KiB container header lookback rather than alignment failure.
        let pad = (4 - (hdr.len() % 4)) % 4;
        let lead_zeros = 8192 + pad;
        let par2_off = lead_zeros + hdr.len();
        assert_eq!(par2_off % 4, 0);

        let mut base = vec![0u8; lead_zeros];
        base.extend_from_slice(&hdr);
        base.extend_from_slice(&inner_par2);

        // (a) Zero-padded tail (missing final segment after embedded PAR2).
        let mut zero_tail = base.clone();
        zero_tail.resize(zero_tail.len() + 4096, 0);
        let p_zero = dir.path().join(format!("large_hdr_{tag}_zero"));
        std::fs::write(&p_zero, &zero_tail).unwrap();
        assert!(
            !is_par2_file_path(&p_zero),
            "{tag}: zero-prefixed container with {}-byte header before PAR2 (zero tail) must be rejected",
            hdr.len()
        );

        // (b) Truncated tail (missing final segment before `set_len`).
        let p_trunc = dir.path().join(format!("large_hdr_{tag}_trunc"));
        std::fs::write(&p_trunc, &base[..base.len() - 256]).unwrap();
        assert!(
            !is_par2_file_path(&p_trunc),
            "{tag}: zero-prefixed container with {}-byte header before PAR2 (truncated tail) must be rejected",
            hdr.len()
        );

        // (c) Negative control: corrupt the header's CRC / magic so it is no longer a valid
        // container header; the exact same 4-byte-aligned PAR2 chain must then be detected.
        let mut corrupted = zero_tail;
        corrupted[lead_zeros] ^= 0xFF;
        let p_ctrl = dir.path().join(format!("large_hdr_{tag}_corrupted_ctrl"));
        std::fs::write(&p_ctrl, &corrupted).unwrap();
        assert!(
            is_par2_file_path(&p_ctrl),
            "{tag}: control with invalidated container header must be accepted as PAR2"
        );
    }
}

#[test]
fn par2_detection_bounds_multi_packet_rescan_linear_time() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();

    let make_pkt = |pkt_len: usize, pkt_type: &[u8; 16], fill: u8| -> Vec<u8> {
        let mut pkt = vec![fill; pkt_len];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&(pkt_len as u64).to_le_bytes());
        pkt[16..32].fill(fill.max(1));
        pkt[32..48].fill(0x42);
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };

    // (1) Zero-prefixed non-ISO file containing 600 chained `PAR2\0PKT` packets followed by a
    // 64 KiB zero hole and 16 MiB of non-PAR2 data. Without `dead_chain_offsets`, verifying each
    // chained packet rescans the 16 MiB tail 600 times (9.6 GiB); with memoization + shared
    // budget it completes linearly well under 1s even in debug builds.
    let p_many = dir.path().join("many_chained_par2_then_16mib_junk");
    {
        let mut f = std::fs::File::create(&p_many).unwrap();
        f.seek(SeekFrom::Start(0x10000)).unwrap();
        let pkt = make_pkt(128, b"PAR 2.0\0FileDesc", 0x33);
        for _ in 0..600 {
            f.write_all(&pkt).unwrap();
        }
        // 64 KiB interior zero hole followed by 16 MiB non-PAR2 payload.
        let hole_end = f.stream_position().unwrap() + 64 * 1024;
        f.seek(SeekFrom::Start(hole_end)).unwrap();
        let junk_chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..16 {
            f.write_all(&junk_chunk).unwrap();
        }
    }
    let start = Instant::now();
    let detected = is_par2_file_path(&p_many);
    let elapsed = start.elapsed();
    assert!(
        !detected,
        "zero-prefixed non-PAR2 file with 600 embedded PAR2 packets + hole + 16 MiB junk must return false"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "multi-packet rescan must stay linear (well under 2s), took {elapsed:?}"
    );

    // (2) Distinct candidate merging mid-chain into an already-failed packet suffix must abort in
    // O(1) via `dead_chain_offsets.contains(&pos)` without re-walking the suffix or tail.
    let p_merge = dir.path().join("merged_dead_chain_suffix");
    {
        let mut f = std::fs::File::create(&p_merge).unwrap();
        // `P_a` at 0x10000 jumps over `P_b` (at 0x20000) directly to shared suffix at 0x30000.
        let mut pa_hdr = make_pkt(0x20000, b"PAR 2.0\0RecvSlic", 0x11);
        pa_hdr.truncate(64);
        let mut pb_hdr = make_pkt(0x10000, b"PAR 2.0\0RecvSlic", 0x22);
        pb_hdr.truncate(64);
        f.seek(SeekFrom::Start(0x10000)).unwrap();
        f.write_all(&pa_hdr).unwrap();
        f.write_all(&vec![0x77u8; 0x10000 - 64]).unwrap();
        f.write_all(&pb_hdr).unwrap();
        f.write_all(&vec![0x88u8; 0x10000 - 64]).unwrap();
        // Shared dead suffix of 200 chained packets at 0x30000 -> 64 KiB hole -> 8 MiB junk.
        let pkt = make_pkt(128, b"PAR 2.0\0FileDesc", 0x44);
        for _ in 0..200 {
            f.write_all(&pkt).unwrap();
        }
        let hole_end = f.stream_position().unwrap() + 64 * 1024;
        f.seek(SeekFrom::Start(hole_end)).unwrap();
        let junk_chunk = vec![0x6Bu8; 1024 * 1024];
        for _ in 0..8 {
            f.write_all(&junk_chunk).unwrap();
        }
    }
    let start = Instant::now();
    assert!(
        !is_par2_file_path(&p_merge),
        "merged dead chain suffix must return false"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "merged dead chain must exit in O(1), took {:?}",
        start.elapsed()
    );

    // (3) Real large-slice PAR2 volume (8 MiB slices, missing seg 0 + interior hole at 40 MiB)
    // must still pass cleanly within the shared 256 MiB non-zero scan budget.
    let p_large_ok = dir.path().join("real_8mib_slices_seg0_and_hole_40mib");
    {
        let slice_pkt_len: u64 = 8 * 1024 * 1024 + 68;
        let mut slice_hdr = make_pkt(64, b"PAR 2.0\0RecvSlic", 0x55);
        slice_hdr[8..16].copy_from_slice(&slice_pkt_len.to_le_bytes());

        let mut f = std::fs::File::create(&p_large_ok).unwrap();
        let mib_chunk = vec![0x99u8; 1024 * 1024];

        // Slice 0: missing first 64 KiB (seg 0), remaining non-zero tail up to Slice 1.
        let tail_len = (slice_pkt_len - 64 * 1024) as usize;
        let write_nonzero_span = |f: &mut std::fs::File, mut rem: usize| {
            while rem > 0 {
                let n = rem.min(mib_chunk.len());
                f.write_all(&mib_chunk[..n]).unwrap();
                rem -= n;
            }
        };
        f.seek(SeekFrom::Start(64 * 1024)).unwrap();
        write_nonzero_span(&mut f, tail_len);
        // Slices 1..=4: intact headers, sparse bodies (jump directly via `pkt_len`).
        for idx in 1u64..=4 {
            f.seek(SeekFrom::Start(idx * slice_pkt_len)).unwrap();
            f.write_all(&slice_hdr).unwrap();
        }
        // Slice 5 (at ~40 MiB): interior missing-segment zero hole wipes its first 64 KiB,
        // leaving ~8 MiB non-zero tail before Slice 6.
        let slice5_off = 5 * slice_pkt_len;
        f.seek(SeekFrom::Start(slice5_off + 64 * 1024)).unwrap();
        write_nonzero_span(&mut f, tail_len);
        // Slice 6: intact header to EOF.
        let slice6_off = 6 * slice_pkt_len;
        f.seek(SeekFrom::Start(slice6_off)).unwrap();
        f.write_all(&slice_hdr).unwrap();
        f.set_len(slice6_off + slice_pkt_len).unwrap();
    }
    assert!(
        is_par2_file_path(&p_large_ok),
        "real 8 MiB slice PAR2 volume with missing seg 0 + interior hole at 40 MiB must still pass"
    );
}

#[test]
fn par2_detection_handles_over_131072_packets_linear_fast() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let p_many = dir.path().join("par2_140k_packets");

    const PKT_LEN: usize = 136;
    const PKT_COUNT: usize = 140_000;
    let mut pkt = [0u8; PKT_LEN];
    pkt[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt[8..16].copy_from_slice(&(PKT_LEN as u64).to_le_bytes());
    pkt[16..32].fill(0x3C);
    pkt[32..48].fill(0xA7);
    pkt[48..64].copy_from_slice(b"PAR 2.0\0FileDesc");

    let mut batch = Vec::with_capacity(PKT_LEN * 512);
    for _ in 0..512 {
        batch.extend_from_slice(&pkt);
    }

    {
        let mut f = std::fs::File::create(&p_many).unwrap();
        // Leading 4 KiB zero hole (missing seg 0) followed by 140,000 chained packets (~19 MiB).
        f.seek(SeekFrom::Start(4096)).unwrap();
        let mut remaining = PKT_COUNT;
        while remaining > 0 {
            let n = remaining.min(512);
            f.write_all(&batch[..n * PKT_LEN]).unwrap();
            remaining -= n;
        }
    }

    let start = Instant::now();
    let detected = is_par2_file_path(&p_many);
    let elapsed = start.elapsed();
    assert!(
        detected,
        "zero-prefixed PAR2 volume with {PKT_COUNT} (> 131,072) chained packets must be detected"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "140k-packet valid PAR2 chain must complete in < 2s (debug), took {elapsed:?}"
    );

    // Append non-PAR2 garbage at EOF so the entire 140,000-packet chain is dead; dead-chain
    // memoization must still record all visited offsets past 131,072 so rejection stays linear.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&p_many)
            .unwrap();
        f.write_all(&[0xDEu8; 64]).unwrap();
    }

    let start_dead = Instant::now();
    let detected_dead = is_par2_file_path(&p_many);
    let elapsed_dead = start_dead.elapsed();
    assert!(
        !detected_dead,
        "140k chained PAR2 packets followed by non-PAR2 EOF garbage must be rejected"
    );
    assert!(
        elapsed_dead < Duration::from_secs(2),
        "140k-packet dead chain must memoize past 131,072 and reject in < 2s (debug), took {elapsed_dead:?}"
    );
}

#[test]
fn par2_detection_accepts_multi_hole_large_slice_beyond_256mib_total() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let chunk = vec![0x99u8; 4 * 1024 * 1024];
    let write_nonzero_span = |f: &mut std::fs::File, mut rem: u64| {
        while rem > 0 {
            let n = rem.min(chunk.len() as u64) as usize;
            f.write_all(&chunk[..n]).unwrap();
            rem -= n as u64;
        }
    };

    // (1) Valid 64 MiB-slice PAR2 volume with missing seg 0 (~64 MiB outer scan) PLUS 4 separate
    // interior header holes (~64 MiB each = ~256 MiB successful hole resyncs; ~320 MiB total
    // non-zero scanned > 256 MiB). Separated outer/wasted/total budgets must accept it.
    let p_multi_hole = dir.path().join("bigslice_64mib_5_holes_320mib");
    let slice_pkt_len: u64 = 64 * 1024 * 1024 + 68;
    let hole_len: u64 = 64 * 1024;
    let tail_len: u64 = slice_pkt_len - hole_len;

    let mut slice_hdr = [0u8; 64];
    slice_hdr[0..8].copy_from_slice(b"PAR2\0PKT");
    slice_hdr[8..16].copy_from_slice(&slice_pkt_len.to_le_bytes());
    slice_hdr[16..32].fill(0x21);
    slice_hdr[32..48].fill(0x63);
    slice_hdr[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");

    {
        let mut f = std::fs::File::create(&p_multi_hole).unwrap();
        // Slice 0: missing seg 0 (64 KiB zeros) + ~64 MiB non-zero tail (~64 MiB outer scan).
        f.seek(SeekFrom::Start(hole_len)).unwrap();
        write_nonzero_span(&mut f, tail_len);
        // Alternating intact slices (1, 3, 5, 7) with sparse bodies and 4 separate interior header
        // holes (slices 2, 4, 6, 8), each followed by ~64 MiB non-zero tail (~256 MiB resyncs).
        for hole_idx in [2u64, 4, 6, 8] {
            let intact_off = (hole_idx - 1) * slice_pkt_len;
            f.seek(SeekFrom::Start(intact_off)).unwrap();
            f.write_all(&slice_hdr).unwrap();

            let hole_off = hole_idx * slice_pkt_len;
            f.seek(SeekFrom::Start(hole_off + hole_len)).unwrap();
            write_nonzero_span(&mut f, tail_len);
        }
        // Slice 9: intact final slice to EOF.
        let slice9_off = 9 * slice_pkt_len;
        f.seek(SeekFrom::Start(slice9_off)).unwrap();
        f.write_all(&slice_hdr).unwrap();
        f.set_len(slice9_off + slice_pkt_len).unwrap();
    }

    let start_ok = Instant::now();
    let detected_ok = is_par2_file_path(&p_multi_hole);
    let elapsed_ok = start_ok.elapsed();
    assert!(
        detected_ok,
        "valid 64 MiB-slice PAR2 volume with seg0 + 4 interior header holes (~320 MiB total) must be accepted"
    );
    assert!(
        elapsed_ok < Duration::from_secs(3),
        "320 MiB multi-hole large-slice PAR2 scan should stay fast (< 3s), took {elapsed_ok:?}"
    );

    // (2) `pkmany`-style non-PAR2 file with 500 non-chaining aligned PAR2 headers each jumping
    // into a zero hole followed by 16 MiB of non-PAR2 garbage to EOF (8 GiB uncapped). Wasted
    // hole-resync budget (256 MiB) must abort cleanly after 16 failed resyncs and return false.
    let p_pkmany = dir.path().join("pkmany_failed_resync_abort");
    {
        let mut f = std::fs::File::create(&p_pkmany).unwrap();
        let hdr_base: u64 = 0x10000;
        let hole_base: u64 = 0x20000;
        let count: u64 = 500;
        let junk_start: u64 = hole_base + count * 4096;
        f.seek(SeekFrom::Start(hdr_base)).unwrap();
        for i in 0..count {
            let hdr_off = hdr_base + i * 64;
            let target_hole = hole_base + i * 4096;
            let pkt_len = target_hole - hdr_off;
            let mut h = [0u8; 64];
            h[0..8].copy_from_slice(b"PAR2\0PKT");
            h[8..16].copy_from_slice(&pkt_len.to_le_bytes());
            h[16..32].fill(0x41);
            h[32..48].fill(0x77);
            h[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");
            f.write_all(&h).unwrap();
        }
        f.seek(SeekFrom::Start(junk_start)).unwrap();
        write_nonzero_span(&mut f, 16 * 1024 * 1024);
    }

    let start_bad = Instant::now();
    let detected_bad = is_par2_file_path(&p_pkmany);
    let elapsed_bad = start_bad.elapsed();
    assert!(
        !detected_bad,
        "pkmany-style file with 500 failed hole resyncs must be rejected"
    );
    assert!(
        elapsed_bad < Duration::from_secs(3),
        "pkmany-style failed resyncs must abort at 256 MiB budget (< 3s), took {elapsed_bad:?}"
    );
}

#[test]
fn par2_detection_enforces_consistent_recovery_set_id_and_caps_unaligned_flood() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();

    let make_pkt = |pkt_len: usize, set_byte: u8, pkt_type: &[u8; 16]| -> Vec<u8> {
        let mut pkt = vec![0x11u8; pkt_len];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&(pkt_len as u64).to_le_bytes());
        pkt[16..32].fill(0x22);
        pkt[32..48].fill(set_byte);
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };

    let set_a = 0xAAu8;
    let set_b = 0xBBu8;
    let pkt_a1 = make_pkt(128, set_a, b"PAR 2.0\0Main\0\0\0\0");
    let pkt_a2 = make_pkt(128, set_a, b"PAR 2.0\0RecvSlic");
    let pkt_b1 = make_pkt(128, set_b, b"PAR 2.0\0RecvSlic");
    let pkt_b2 = make_pkt(128, set_b, b"PAR 2.0\0FileDesc");

    // (1) Mid-chain `recovery_set_id` switch must be rejected; consistent set ID passes.
    let mut mid_switch = vec![0u8; 4096];
    mid_switch.extend_from_slice(&pkt_a1);
    mid_switch.extend_from_slice(&pkt_a2);
    mid_switch.extend_from_slice(&pkt_b1);
    mid_switch.extend_from_slice(&pkt_b2);
    let p_mid = dir.path().join("set_id_switch_mid_chain");
    std::fs::write(&p_mid, &mid_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_mid),
        "zero-prefixed PAR2 chain switching recovery_set_id mid-chain must be rejected"
    );

    let mut mid_ok = vec![0u8; 4096];
    mid_ok.extend_from_slice(&pkt_a1);
    mid_ok.extend_from_slice(&pkt_a2);
    let p_mid_ok = dir.path().join("set_id_consistent_mid_chain");
    std::fs::write(&p_mid_ok, &mid_ok).unwrap();
    assert!(is_par2_file_path(&p_mid_ok));

    // (2) `recovery_set_id` switch across an interior hole (both pure-zero and zero+nonzero)
    // must be rejected; matching set ID across the same hole passes.
    for (tag, gap_nonzero) in [("pure_zero", false), ("nonzero_tail", true)] {
        let mut hole_switch = vec![0u8; 4096];
        hole_switch.extend_from_slice(&pkt_a1);
        hole_switch.extend_from_slice(&[0u8; 4096]);
        if gap_nonzero {
            hole_switch.extend_from_slice(&[0x5Au8; 4096]);
        }
        hole_switch.extend_from_slice(&pkt_b1);
        let p_hole = dir.path().join(format!("set_id_switch_hole_{tag}"));
        std::fs::write(&p_hole, &hole_switch).unwrap();
        assert!(
            !is_par2_file_path(&p_hole),
            "{tag}: switching recovery_set_id across an interior hole must be rejected"
        );

        let mut hole_ok = vec![0u8; 4096];
        hole_ok.extend_from_slice(&pkt_a1);
        hole_ok.extend_from_slice(&[0u8; 4096]);
        if gap_nonzero {
            hole_ok.extend_from_slice(&[0x5Au8; 4096]);
        }
        hole_ok.extend_from_slice(&pkt_a2);
        let p_hole_ok = dir.path().join(format!("set_id_consistent_hole_{tag}"));
        std::fs::write(&p_hole_ok, &hole_ok).unwrap();
        assert!(is_par2_file_path(&p_hole_ok));
    }

    // (3) Leading-zero-masked packet and truncated header (>= 48 bytes) with mismatched set ID
    // must also be rejected.
    let mut masked_switch = vec![0u8; 4096];
    masked_switch.extend_from_slice(&pkt_a1);
    let mut pkt_b_masked = pkt_b1.clone();
    pkt_b_masked[..4].fill(0);
    masked_switch.extend_from_slice(&pkt_b_masked);
    let p_masked = dir.path().join("set_id_switch_masked");
    std::fs::write(&p_masked, &masked_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_masked),
        "leading-zero-masked packet with mismatched recovery_set_id must be rejected"
    );

    let mut trunc_switch = vec![0u8; 4096];
    trunc_switch.extend_from_slice(&pkt_a1);
    trunc_switch.extend_from_slice(&pkt_b1[..52]);
    let p_trunc = dir.path().join("set_id_switch_trunc_hdr");
    std::fs::write(&p_trunc, &trunc_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_trunc),
        "truncated PAR2 header (>= 48 bytes) with mismatched recovery_set_id must be rejected"
    );

    let mut split_switch = vec![0u8; 4096];
    split_switch.extend_from_slice(&pkt_a1);
    let mut split_b = [0u8; 64];
    split_b[..52].copy_from_slice(&pkt_b1[..52]);
    split_switch.extend_from_slice(&split_b);
    split_switch.extend_from_slice(&[0u8; 4096]);
    split_switch.extend_from_slice(&pkt_b2);
    let p_split = dir.path().join("set_id_switch_split_hdr");
    std::fs::write(&p_split, &split_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_split),
        "zero-padded split PAR2 header with mismatched recovery_set_id must be rejected"
    );

    // (4) Flood of 2,000 unaligned (`pkt_off % 4 != 0`) `PAR2\0PKT` headers positioned past 128 KiB
    // so every hit would otherwise trigger a full 132 KiB container lookback scan. Container probe
    // budgeting + buffer reuse must reject it in well under 1s even in debug mode.
    let p_flood = dir.path().join("unaligned_par2_flood_2000");
    {
        let mut f = std::fs::File::create(&p_flood).unwrap();
        // Start at 0x20001 (128 KiB + 1 byte) so every 64-byte header sits at offset % 4 == 1.
        f.seek(SeekFrom::Start(0x20001)).unwrap();
        let hdr = make_pkt(64, set_a, b"PAR 2.0\0Main\0\0\0\0");
        let mut flood = Vec::with_capacity(64 * 2000);
        for _ in 0..2000 {
            flood.extend_from_slice(&hdr);
        }
        f.write_all(&flood).unwrap();
    }

    let start_flood = Instant::now();
    let detected_flood = is_par2_file_path(&p_flood);
    let elapsed_flood = start_flood.elapsed();
    assert!(
        !detected_flood,
        "flood of 2,000 unaligned PAR2 headers must be rejected"
    );
    assert!(
        elapsed_flood < Duration::from_secs(1),
        "2,000 unaligned PAR2 header flood must finish in < 1s (debug), took {elapsed_flood:?}"
    );
}

#[test]
fn par2_detection_rejects_ext4_gpt_btrfs_disk_images() {
    use super::fs_ops::is_primary_par2_file_path;
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().unwrap();

    let make_pkt = |pkt_len: usize, pkt_type: &[u8; 16]| -> Vec<u8> {
        let mut pkt = vec![0x33u8; pkt_len];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&(pkt_len as u64).to_le_bytes());
        pkt[16..32].fill(0x44);
        pkt[32..48].fill(0x55);
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };
    let pkt1 = make_pkt(128, b"PAR 2.0\0Main\0\0\0\0");
    let pkt2 = make_pkt(256, b"PAR 2.0\0RecvSlic");

    let build_zero_prefixed_with_par2 = |name: &str, patch: &dyn Fn(&mut [u8])| -> PathBuf {
        let mut data = vec![0u8; 0x20000];
        patch(&mut data);
        data.extend_from_slice(&pkt1);
        data.extend_from_slice(&pkt2);
        let p = dir.path().join(name);
        std::fs::write(&p, &data).unwrap();
        p
    };

    // Control: pure zero-prefixed file with valid PAR2 chain at 0x20000 is detected as PAR2
    // by `is_par2_file_path`, and rejected by `is_primary_par2_file_path`.
    let p_ctrl = build_zero_prefixed_with_par2("real_zero_par2", &|_| {});
    assert!(
        is_par2_file_path(&p_ctrl),
        "control zero-prefixed PAR2 must return true"
    );
    assert!(
        !is_primary_par2_file_path(&p_ctrl),
        "zero-prefixed PAR2 must NOT match is_primary_par2_file_path"
    );

    // Primary PAR2 check accepts explicit `.par2` and offset-0 `PAR2\0PKT` extensionless files,
    // while rejecting known non-PAR2 extensions even with offset-0 magic.
    let p_primary_extless = dir.path().join("obf_primary_par2");
    {
        let mut f = std::fs::File::create(&p_primary_extless).unwrap();
        f.write_all(&pkt1).unwrap();
        f.write_all(&pkt2).unwrap();
    }
    assert!(is_primary_par2_file_path(&p_primary_extless));
    let p_img_ext = dir.path().join("disk.img");
    std::fs::write(&p_img_ext, &pkt1).unwrap();
    assert!(!is_primary_par2_file_path(&p_img_ext));
    let p_dot_par2 = dir.path().join("explicit.PAR2");
    std::fs::write(&p_dot_par2, [0u8; 64]).unwrap();
    assert!(is_primary_par2_file_path(&p_dot_par2));

    // (1) ext2/3/4 superblock at 0x400 with valid geometry -> rejected in O(1).
    let p_ext4 = build_zero_prefixed_with_par2("ext4_image_noext", &|buf| {
        let sb = &mut buf[0x400..0x460];
        sb[0x00..0x04].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_count
        sb[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes()); // s_blocks_count_lo
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size (4 KiB)
        sb[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes()); // s_blocks_per_group
        sb[0x28..0x2C].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_per_group
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
    });
    assert!(
        !is_par2_file_path(&p_ext4),
        "zero-prefixed ext4 disk image containing valid PAR2 packets must be rejected"
    );

    // Collision guard: stray 0xEF53 at 0x438 without valid ext4 geometry must NOT reject real PAR2.
    let p_ext4_bogus_geom = build_zero_prefixed_with_par2("par2_stray_ef53", &|buf| {
        let sb = &mut buf[0x400..0x460];
        sb[0x00..0x04].copy_from_slice(&1024u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&99u32.to_le_bytes()); // invalid s_log_block_size > 6
        sb[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&1024u32.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    });
    assert!(
        is_par2_file_path(&p_ext4_bogus_geom),
        "stray 0xEF53 with invalid ext4 geometry must still allow real zero-prefixed PAR2"
    );

    // (2) GPT headers at 0x200 (512B LBA1) and 0x1000 (4096B LBA1) -> rejected in O(1).
    for (tag, gpt_off) in [("gpt_512", 0x200usize), ("gpt_4096", 0x1000usize)] {
        let p_gpt = build_zero_prefixed_with_par2(tag, &|buf| {
            buf[gpt_off..gpt_off + 8].copy_from_slice(b"EFI PART");
            buf[gpt_off + 8..gpt_off + 12].copy_from_slice(b"\x00\x00\x01\x00");
        });
        assert!(
            !is_par2_file_path(&p_gpt),
            "{tag}: zero-prefixed GPT disk image containing valid PAR2 packets must be rejected"
        );
    }

    // (3) Btrfs superblock magic at 0x10040 -> rejected in O(1).
    let p_btrfs = build_zero_prefixed_with_par2("btrfs_image_noext", &|buf| {
        buf[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    });
    assert!(
        !is_par2_file_path(&p_btrfs),
        "zero-prefixed Btrfs image containing valid PAR2 packets must be rejected"
    );

    // (4) HFS+/HFSX volume header at 0x400 -> rejected in O(1), while bogus block size is ignored.
    for (tag, sig, ver) in [("hfsplus_noext", b"H+", 4u16), ("hfsx_noext", b"HX", 5u16)] {
        let p_hfs = build_zero_prefixed_with_par2(tag, &|buf| {
            buf[0x400..0x402].copy_from_slice(sig);
            buf[0x402..0x404].copy_from_slice(&ver.to_be_bytes());
            buf[0x428..0x42C].copy_from_slice(&4096u32.to_be_bytes());
            buf[0x42C..0x430].copy_from_slice(&1024u32.to_be_bytes());
        });
        assert!(
            !is_par2_file_path(&p_hfs),
            "{tag}: zero-prefixed HFS+/HFSX image containing valid PAR2 packets must be rejected"
        );
    }
    let p_hfs_bogus = build_zero_prefixed_with_par2("par2_stray_hfs_magic", &|buf| {
        buf[0x400..0x402].copy_from_slice(b"H+");
        buf[0x402..0x404].copy_from_slice(&4u16.to_be_bytes());
        buf[0x428..0x42C].copy_from_slice(&300u32.to_be_bytes()); // non-power-of-two < 512
        buf[0x42C..0x430].copy_from_slice(&1024u32.to_be_bytes());
    });
    assert!(
        is_par2_file_path(&p_hfs_bogus),
        "stray H+ magic with invalid block size must still allow real zero-prefixed PAR2"
    );

    // Ensure seek-back works properly even when file is shorter than 0x10048.
    let p_short_real = dir.path().join("short_real_zero_par2");
    {
        let mut f = std::fs::File::create(&p_short_real).unwrap();
        f.seek(SeekFrom::Start(64)).unwrap();
        f.write_all(&pkt1).unwrap();
        f.write_all(&pkt2).unwrap();
    }
    assert!(is_par2_file_path(&p_short_real));
}

#[test]
fn par2_detection_bounds_over_2m_chained_packets_linear_time() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let p_2m = dir.path().join("dc_2m_plus_60000");

    const PKT_LEN: usize = 64;
    const PKT_COUNT: usize = 2_060_000;
    const BATCH_PKTS: usize = 16_384; // 1 MiB write batch

    let mut pkt = [0u8; PKT_LEN];
    pkt[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt[8..16].copy_from_slice(&(PKT_LEN as u64).to_le_bytes());
    pkt[16..32].fill(0x2B);
    pkt[32..48].fill(0x91);
    pkt[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");

    let mut batch = Vec::with_capacity(PKT_LEN * BATCH_PKTS);
    for _ in 0..BATCH_PKTS {
        batch.extend_from_slice(&pkt);
    }

    let valid_end_len: u64 = 4096 + (PKT_COUNT as u64) * (PKT_LEN as u64);
    {
        let mut f = std::fs::File::create(&p_2m).unwrap();
        f.seek(SeekFrom::Start(4096)).unwrap();
        let mut remaining = PKT_COUNT;
        while remaining > 0 {
            let n = remaining.min(BATCH_PKTS);
            f.write_all(&batch[..n * PKT_LEN]).unwrap();
            remaining -= n;
        }
        // Non-PAR2 garbage at EOF invalidates the entire 2,060,000-packet chain.
        f.write_all(&[0xDEu8; 64]).unwrap();
    }

    let start_dead = Instant::now();
    let detected_dead = is_par2_file_path(&p_2m);
    let elapsed_dead = start_dead.elapsed();
    assert!(
        !detected_dead,
        "2,060,000 chained 64-byte PAR2 packets ending in garbage must be rejected"
    );
    assert!(
        elapsed_dead < Duration::from_secs(3),
        "2,060,000-packet dead chain must reject in linear time (< 3s debug), took {elapsed_dead:?}"
    );

    // Truncate off the trailing garbage: a valid 2,060,000-packet chain must still be accepted
    // cleanly within the `file_len / 32` step budget.
    {
        let f = std::fs::OpenOptions::new().write(true).open(&p_2m).unwrap();
        f.set_len(valid_end_len).unwrap();
    }
    let start_valid = Instant::now();
    let detected_valid = is_par2_file_path(&p_2m);
    let elapsed_valid = start_valid.elapsed();
    assert!(
        detected_valid,
        "valid 2,060,000-packet zero-prefixed PAR2 chain must still be accepted"
    );
    assert!(
        elapsed_valid < Duration::from_secs(3),
        "valid 2,060,000-packet PAR2 chain must complete in < 3s (debug), took {elapsed_valid:?}"
    );
}
