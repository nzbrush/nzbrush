use super::super::packets::*;
use super::super::repair::*;
use super::super::streaming::*;
use super::super::verify::*;
use std::collections::HashSet;
use tempfile::tempdir;

#[test]
fn test_try_bind_by_prefix_unambiguous_and_ambiguous_guard() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    // Two distinct files with distinct first-16 KiB prefixes
    let f1 = dir.path().join("vol01.bin");
    let f2 = dir.path().join("vol02.bin");
    let d1: Vec<u8> = (0..40_000).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let d2: Vec<u8> = (0..52_000).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();
    std::fs::write(&f2, &d2).unwrap();

    let par2_paths = create_par2_set(&[f1, f2], dir.path(), "bind_test", slice_size, &[]).unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);

    // Obfuscated filename binds unambiguously via first 16 KiB MD5
    assert!(sv.file_spec("obf_alpha.dat").is_none());
    let spec1 = sv
        .try_bind_by_prefix("obf_alpha.dat", &d1[..16_384], None)
        .expect("unique hash_16k must bind");
    assert_eq!(spec1.length, 40_000);
    assert_eq!(sv.file_spec("obf_alpha.dat").unwrap().length, 40_000);

    // Snapshot roundtrip preserves alias even when `restore_snapshot` runs before `register_set`
    let frags =
        compute_par2_range_crc_fragments(&spec1, 0, &d1, spec1.length, Some(crc32fast::hash(&d1)));
    sv.record_slice_crc_fragments("obf_alpha.dat", &frags);
    assert_eq!(sv.streaming_verified_slices, 3);

    let snap = sv.export_snapshot(false);
    let mut sv_restored = StreamingPar2Verifier::default();
    sv_restored.restore_snapshot(&snap);
    sv_restored.register_set(set);
    assert_eq!(
        sv_restored.file_spec("obf_alpha.dat").unwrap().length,
        40_000
    );
    assert_eq!(sv_restored.streaming_verified_slices, 3);

    // Ambiguity guard: two distinct volumes sharing identical first 16 KiB (different total sizes)
    // must NOT bind by `hash_16k`, and two sets declaring the same canonical filename with distinct
    // `file_id`s must NOT bind by filename alone!
    let dir_amb = tempdir().unwrap();
    let shared_16k: Vec<u8> = (0..16_384).map(|i| ((i * 53 + 9) & 0xFF) as u8).collect();
    let mut a_bytes = shared_16k.clone();
    a_bytes.extend((0..16_384).map(|i| (i & 0xFF) as u8)); // 32,768 B
    let mut b_bytes = shared_16k.clone();
    b_bytes.extend((0..32_768).map(|i| ((i ^ 0xAA) & 0xFF) as u8)); // 49,152 B

    let fa = dir_amb.path().join("dup_prefix_a.bin");
    let fb = dir_amb.path().join("dup_prefix_b.bin");
    std::fs::write(&fa, &a_bytes).unwrap();
    std::fs::write(&fb, &b_bytes).unwrap();

    let par2_amb =
        create_par2_set(&[fa, fb], dir_amb.path(), "amb_prefix", slice_size, &[]).unwrap();
    let sets_amb = load_par2_files(&par2_amb).unwrap();
    let mut sv_amb = StreamingPar2Verifier::default();
    for s in sets_amb.values() {
        sv_amb.register_set(s);
    }
    assert!(
        sv_amb
            .try_bind_by_prefix("mystery_vol.bin", &shared_16k, None)
            .is_none(),
        "ambiguous hash_16k shared by two volumes must stay undetermined"
    );

    // Duplicate canonical filename across two sets
    let dir_s1 = tempdir().unwrap();
    let dir_s2 = tempdir().unwrap();
    let same1 = dir_s1.path().join("same.bin");
    let same2 = dir_s2.path().join("same.bin");
    std::fs::write(&same1, &d1).unwrap();
    std::fs::write(&same2, &d2).unwrap();
    let p_s1 = create_par2_set(&[same1], dir_s1.path(), "s1", slice_size, &[]).unwrap();
    let p_s2 = create_par2_set(&[same2], dir_s2.path(), "s2", slice_size, &[]).unwrap();
    let mut sv_dup_name = StreamingPar2Verifier::default();
    for s in load_par2_files(&p_s1).unwrap().values() {
        sv_dup_name.register_set(s);
    }
    for s in load_par2_files(&p_s2).unwrap().values() {
        sv_dup_name.register_set(s);
    }
    assert!(
        sv_dup_name.file_spec("same.bin").is_none(),
        "colliding canonical filename across two distinct PAR2 sets must be treated as ambiguous"
    );
}

#[test]
fn test_par2_metadata_only_loader_generation_and_no_basename_collision() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;
    let f1 = dir.path().join("vol1.bin");
    let d1: Vec<u8> = (0..40_000).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "meta_only",
        slice_size,
        &[(0, 4)],
    )
    .unwrap();
    let rec_vol = par2_paths
        .iter()
        .find(|p| p.to_string_lossy().contains("vol00+04"))
        .unwrap()
        .clone();

    // Flip a byte inside the first `RecvSlic` recovery block body (`b"PAR 2.0\0RecvSlic"` + 24).
    // `load_par2_metadata_files` skips `RecvSlic` bodies via `seek` without hashing recovery data,
    // whereas full `load_par2_files` validates `RecvSlic` packet MD5s and drops corrupted slices.
    let mut raw_vol = std::fs::read(&rec_vol).unwrap();
    let recv_type_pos = raw_vol
        .windows(16)
        .position(|w| w == b"PAR 2.0\0RecvSlic")
        .expect("RecvSlic packet header");
    raw_vol[recv_type_pos + 24] ^= 0x55;
    std::fs::write(&rec_vol, &raw_vol).unwrap();

    let meta_sets = load_par2_metadata_files(std::slice::from_ref(&rec_vol)).unwrap();
    let meta_set = meta_sets.values().next().unwrap();
    assert_eq!(meta_set.files.len(), 1);
    assert_eq!(meta_set.recovery_slice_count(), 0);

    let full_sets = load_par2_files(std::slice::from_ref(&rec_vol)).unwrap();
    let full_set = full_sets.values().next().unwrap();
    assert!(
        full_set.recovery_slice_count() < 4,
        "corrupted RecvSlic packet must be rejected by full recovery loader"
    );

    // Generation counter increments only when new file descriptors are registered, and subdir
    // basename collisions do not match without `hash_16k` confirmation.
    let mut sv = StreamingPar2Verifier::default();
    assert_eq!(sv.registration_generation(), 0);
    sv.register_set(meta_set);
    let gen1 = sv.registration_generation();
    assert_eq!(gen1, 1);
    sv.register_set(meta_set);
    assert_eq!(
        sv.registration_generation(),
        gen1,
        "re-registering identical PAR2 set must not bump generation"
    );

    assert!(
        sv.file_spec("nested/vol1.bin").is_none(),
        "non-exact path sharing only basename must not auto-match before hash_16k confirmation"
    );
    let digest = StreamingPar2Verifier::compute_prefix_16k_md5(&d1[..16_384]).unwrap();
    let bound = sv
        .try_bind_by_digest_16k("nested/vol1.bin", digest)
        .expect("cryptographic hash_16k digest must bind alias");
    assert_eq!(bound.length, 40_000);
    assert_eq!(sv.file_spec("nested/vol1.bin").unwrap().length, 40_000);
}

#[test]
fn test_par2_metadata_only_loader_rescans_metadata_hidden_by_bogus_recvslic_length() {
    let dir = tempdir().unwrap();
    let f1 = dir.path().join("hidden.bin");
    let d1: Vec<u8> = (0..40_000).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    std::fs::write(&f1, &d1).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "hidden",
        16_384,
        &[(0, 1)],
    )
    .unwrap();
    let index = par2_paths
        .iter()
        .find(|p| !p.to_string_lossy().contains(".vol"))
        .unwrap();
    let idx_bytes = std::fs::read(index).unwrap();
    let clean = load_par2_files(std::slice::from_ref(index)).unwrap();
    let clean_set = clean.values().next().unwrap();
    assert_eq!(clean_set.files.len(), 1);

    // A `RecvSlic` header with a zero MD5 and an in-bounds bogus `pkt_len` that spans over every
    // genuine metadata packet of the index file.
    let bogus_header = |pkt_len: u64| {
        let mut h = Vec::with_capacity(68);
        h.extend_from_slice(b"PAR2\0PKT");
        h.extend_from_slice(&pkt_len.to_le_bytes());
        h.extend_from_slice(&[0u8; 16]);
        h.extend_from_slice(&clean_set.set_id);
        h.extend_from_slice(b"PAR 2.0\0RecvSlic");
        h.extend_from_slice(&0u32.to_le_bytes());
        h
    };
    let idx_len = idx_bytes.len() as u64;
    let cases = [
        // Skip lands 4 bytes into trailing junk (not on a packet magic).
        ("lands_in_junk", 68 + idx_len + 4, vec![0xEEu8; 16]),
        // Skip ends exactly at EOF, swallowing every metadata packet in the file.
        ("swallows_to_eof", 68 + idx_len, Vec::new()),
    ];
    for (label, pkt_len, trailer) in cases {
        let mut raw = bogus_header(pkt_len);
        raw.extend_from_slice(&idx_bytes);
        raw.extend_from_slice(&trailer);
        let path = dir.path().join(format!("{label}.par2"));
        std::fs::write(&path, &raw).unwrap();

        let meta = load_par2_metadata_files(std::slice::from_ref(&path)).unwrap();
        let set = meta
            .get(&clean_set.set_id)
            .unwrap_or_else(|| panic!("{label}: metadata hidden by bogus RecvSlic not recovered"));
        assert_eq!(set.slice_size, clean_set.slice_size, "{label}");
        assert_eq!(
            set.recovery_file_ids, clean_set.recovery_file_ids,
            "{label}"
        );
        assert_eq!(set.files.len(), 1, "{label}");
        let desc = set.files.values().next().unwrap();
        assert_eq!(desc.length, 40_000, "{label}");
        assert_eq!(desc.filename, "hidden.bin", "{label}");
    }
}

#[test]
fn test_par2_phase2_sliding_window_8mib_slice_linear_time() {
    use std::time::{Duration, Instant};

    // Fast deterministic non-repeating byte generator (8 bytes/iter).
    fn gen_bytes(len: usize, mut state: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let bytes = state.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    // 1. Regression test for `slice_size >= 8 MiB`: previously `buf_cap` collapsed to `w`,
    //    forcing 1-byte refills with O(N * w) memmoves + CRC32 resets (hours on a 17 MiB file).
    let dir = tempdir().unwrap();
    let slice_size = 8 * 1024 * 1024u64; // 8 MiB
    let slice_usize = slice_size as usize;
    let f1 = dir.path().join("remux_8mib.bin");

    let original = gen_bytes(2 * slice_usize, 0x9E37_79B9_7F4A_7C15);
    std::fs::write(&f1, &original).unwrap();

    let par2_paths = create_par2_set(
        std::slice::from_ref(&f1),
        dir.path(),
        "slide_8mib",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    // Replace slice 0 with `8 MiB + shift` unaligned junk bytes followed by intact slice 1,
    // creating a ~17 MiB file so Phase 2 must scan > 9 MiB byte-by-byte across multiple refill
    // boundaries before matching slice 1 at unaligned offset `8 MiB + 1 MiB + 37`.
    let shift = 1024 * 1024 + 37usize; // 1 MiB + 37 bytes
    let expected_off = slice_usize + shift;
    let mut shifted = gen_bytes(expected_off, 0xD1B5_4A32_D192_ED03);
    shifted.extend_from_slice(&original[slice_usize..2 * slice_usize]);
    assert_eq!(shifted.len(), 2 * slice_usize + shift);
    std::fs::write(&f1, &shifted).unwrap();

    let mut vrep = verify_par2_set_phase1_cancellable(set, dir.path(), None, false, None).unwrap();
    assert!(vrep.needs_repair);
    assert_eq!(vrep.valid_slices, 0);
    assert_eq!(vrep.files[0].damaged_slices, vec![0, 1]);

    let reread_before_p2 = vrep.disk_reread_bytes;
    let started = Instant::now();
    verify_par2_set_phase2_cancellable(set, dir.path(), &mut vrep, &HashSet::new(), None).unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(5),
        "Phase 2 8 MiB sliding-window scan took {elapsed:?} (expected linear time < 5s)"
    );
    assert_eq!(vrep.valid_slices, 1);
    assert_eq!(vrep.missing_or_damaged_slices, 1);
    assert_eq!(vrep.files[0].valid_slices, 1);
    assert_eq!(vrep.files[0].damaged_slices, vec![0]);
    assert!(vrep.files[0].needs_reconstruction);

    let loc = vrep.files[0]
        .relocated_slices
        .get(&1)
        .expect("unaligned shifted 8 MiB slice 1 must be recovered");
    assert_eq!(loc.source_path, f1);
    assert_eq!(loc.byte_offset, expected_off as u64);
    assert_eq!(loc.byte_len, slice_usize);

    let p2_reread = vrep.disk_reread_bytes - reread_before_p2;
    assert_eq!(
        p2_reread,
        shifted.len() as u64,
        "Phase 2 must read the ~17 MiB file in a single linear pass (got {p2_reread} bytes)"
    );

    // 2. Boundary precision check: verify exact rolling-CRC32 recovery right across buffer refill
    //    boundaries (first byte after `need_refill_roll`, exact end-of-buffer match, and first
    //    byte after post-match refill).
    let bdir = tempdir().unwrap();
    let bw = 1024usize;
    let bf = bdir.path().join("boundary.bin");
    let borig = gen_bytes(4 * bw, 0xA5A5_1234_5678_9ABC);
    std::fs::write(&bf, &borig).unwrap();
    let bpar2 = create_par2_set(
        std::slice::from_ref(&bf),
        bdir.path(),
        "refill_boundary",
        bw as u64,
        &[],
    )
    .unwrap();
    let bsets = load_par2_files(&bpar2).unwrap();
    let bset = bsets.values().next().unwrap();

    // For `w = 1024`, `headroom = 256 KiB` and `buf_cap = 256 KiB + 1024`:
    // - `off1 = 256 KiB + 1`: first offset evaluated immediately after `need_refill_roll`
    // - `off2 = 512 KiB`: last offset of Fill 2 (`cursor + w == valid_len` on match)
    // - `off3 = 512 KiB + 1024`: first offset immediately after post-match refill
    let off1 = 256 * 1024 + 1;
    let off2 = 512 * 1024;
    let off3 = 512 * 1024 + bw;
    let mut bshifted = gen_bytes(off3 + bw + 64, 0x517C_C1B7_2722_0A95);
    bshifted[off1..off1 + bw].copy_from_slice(&borig[bw..2 * bw]);
    bshifted[off2..off2 + bw].copy_from_slice(&borig[2 * bw..3 * bw]);
    bshifted[off3..off3 + bw].copy_from_slice(&borig[3 * bw..4 * bw]);
    std::fs::write(&bf, &bshifted).unwrap();

    let bvrep = verify_par2_set(bset, bdir.path(), None).unwrap();
    assert_eq!(bvrep.valid_slices, 3);
    assert_eq!(bvrep.files[0].damaged_slices, vec![0]);
    assert_eq!(bvrep.files[0].relocated_slices[&1].byte_offset, off1 as u64);
    assert_eq!(bvrep.files[0].relocated_slices[&2].byte_offset, off2 as u64);
    assert_eq!(bvrep.files[0].relocated_slices[&3].byte_offset, off3 as u64);
}

#[test]
fn test_try_bind_by_digest_16k_refuses_all_zero_prefix() {
    use md5::{Digest, Md5};

    // Confirm cached `zero_16k_md5()` matches `MD5([0u8; 16384])` exactly.
    let zero_md5: [u8; 16] = Md5::digest([0u8; 16_384]).into();
    assert_eq!(zero_16k_md5(), zero_md5);

    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    // ISO 9660-like image: 32 KiB all-zero system area followed by non-zero volume descriptor.
    let mut iso_a = vec![0u8; 48 * 1024];
    iso_a[32_768..32_774].copy_from_slice(b"\x01CD001");
    for (i, b) in iso_a[32_774..].iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    let f_iso = dir.path().join("a.iso");
    std::fs::write(&f_iso, &iso_a).unwrap();

    // Short all-zero file (< 16 KiB) and empty 0-byte file.
    let f_short_zero = dir.path().join("zeros_short.bin");
    std::fs::write(&f_short_zero, vec![0u8; 4096]).unwrap();
    let f_empty = dir.path().join("empty.bin");
    std::fs::write(&f_empty, []).unwrap();

    let par2_paths = create_par2_set(
        &[f_iso, f_short_zero, f_empty],
        dir.path(),
        "zero_prefix_iso",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);

    // Exact canonical names MUST still resolve via `file_spec`.
    let spec_a = sv
        .file_spec("a.iso")
        .expect("exact canonical name a.iso must still resolve");
    assert_eq!(spec_a.length, iso_a.len() as u64);
    assert_eq!(
        sv.try_bind_by_digest_16k("a.iso", zero_md5)
            .expect("canonical a.iso already resolves")
            .file_id,
        spec_a.file_id
    );
    assert_eq!(sv.file_spec("zeros_short.bin").unwrap().length, 4096);
    assert_eq!(sv.file_spec("empty.bin").unwrap().length, 0);

    // Another ISO (`b.iso`) sharing the all-zero 16 KiB prefix MUST NOT bind to `a.iso`.
    assert!(
        sv.try_bind_by_digest_16k("b.iso", zero_md5).is_none(),
        "try_bind_by_digest_16k must refuse all-zero 16 KiB digest"
    );
    assert!(sv.file_spec("b.iso").is_none());

    assert!(
        sv.try_bind_by_prefix("b.iso", &vec![0u8; 32_768], None)
            .is_none(),
        "try_bind_by_prefix must refuse >=16 KiB all-zero prefix"
    );
    assert!(sv.file_spec("b.iso").is_none());

    // Short all-zero file and 0-byte file MUST NOT bind by prefix either.
    assert!(
        sv.try_bind_by_prefix("other_short.bin", &vec![0u8; 4096], Some(4096))
            .is_none(),
        "try_bind_by_prefix must refuse short (<16 KiB) all-zero prefix"
    );
    assert!(sv.file_spec("other_short.bin").is_none());

    assert!(
        sv.try_bind_by_prefix("other_empty.bin", &[], Some(0))
            .is_none(),
        "try_bind_by_prefix must refuse empty 0-byte prefix"
    );
    assert!(sv.file_spec("other_empty.bin").is_none());
}

#[test]
fn test_try_bind_by_digest_16k_refuses_duplicate_fid_binding() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    let f_vol = dir.path().join("vol1.bin");
    let d_vol: Vec<u8> = (0..40_000).map(|i| ((i * 23 + 17) & 0xFF) as u8).collect();
    std::fs::write(&f_vol, &d_vol).unwrap();

    let f_small = dir.path().join("small.bin");
    let d_small: Vec<u8> = (0..2048).map(|i| ((i * 41 + 9) & 0xFF) as u8).collect();
    std::fs::write(&f_small, &d_small).unwrap();

    let par2_paths = create_par2_set(
        &[f_vol, f_small],
        dir.path(),
        "dup_fid_guard",
        slice_size,
        &[],
    )
    .unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();

    let digest = StreamingPar2Verifier::compute_prefix_16k_md5(&d_vol[..16_384]).unwrap();

    // 1. Once `"obf_1"` binds `fid_1`, a second distinct `"obf_2"` with the same digest MUST fail.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);

    let bound_1 = sv
        .try_bind_by_digest_16k("obf_1", digest)
        .expect("first obfuscated alias for vol1.bin must succeed");
    assert_eq!(bound_1.length, d_vol.len() as u64);
    assert_eq!(
        sv.try_bind_by_digest_16k("obf_1", digest)
            .expect("idempotent re-bind for same filename must succeed")
            .file_id,
        bound_1.file_id
    );
    assert!(
        sv.try_bind_by_digest_16k("obf_2", digest).is_none(),
        "second distinct filename must not bind to an already-aliased file_id"
    );
    assert!(
        sv.try_bind_by_prefix("obf_3", &d_vol[..16_384], None)
            .is_none(),
        "try_bind_by_prefix must also refuse already-aliased file_id"
    );
    assert!(sv.file_spec("obf_2").is_none());
    assert!(sv.file_spec("obf_3").is_none());
    assert_eq!(sv.file_spec("obf_1").unwrap().file_id, bound_1.file_id);

    // Same duplicate-fid guard for short (<16 KiB) non-zero files.
    let bound_small = sv
        .try_bind_by_prefix("obf_small_1", &d_small, Some(d_small.len() as u64))
        .expect("first short non-zero alias must succeed");
    assert_eq!(bound_small.length, d_small.len() as u64);
    assert!(
        sv.try_bind_by_prefix("obf_small_2", &d_small, Some(d_small.len() as u64))
            .is_none(),
        "second distinct short filename must not bind to already-aliased file_id"
    );
    assert!(sv.file_spec("obf_small_2").is_none());

    // 2. If canonical `"vol1.bin"` already has verified streaming progress, binding `"other_file"`
    //    with the same `digest_16k` MUST return `None`.
    let mut sv_verified = StreamingPar2Verifier::default();
    sv_verified.register_set(set);
    let canon_spec = sv_verified.file_spec("vol1.bin").unwrap();
    let hits = verify_par2_range(&canon_spec, 0, &d_vol[..16_384], d_vol.len() as u64);
    assert_eq!(hits, vec![(0, true)]);
    sv_verified.record_verified_slices("vol1.bin", &hits);
    assert!(sv_verified.has_file_progress("vol1.bin"));
    assert!(
        sv_verified
            .try_bind_by_digest_16k("other_file", digest)
            .is_none(),
        "must not bind alias when canonical filename already has verified streaming progress"
    );
    assert!(sv_verified
        .try_bind_by_prefix("other_file", &d_vol[..16_384], None)
        .is_none());
    assert!(sv_verified.file_spec("other_file").is_none());

    // 3. Same check when canonical `"vol1.bin"` has only partial (in-progress) CRC fragments,
    //    and for short canonical `"small.bin"` with progress.
    let mut sv_partial = StreamingPar2Verifier::default();
    sv_partial.register_set(set);
    let partial_frags = compute_par2_range_crc_fragments(
        &canon_spec,
        0,
        &d_vol[..4096],
        d_vol.len() as u64,
        Some(crc32fast::hash(&d_vol[..4096])),
    );
    sv_partial.record_slice_crc_fragments("vol1.bin", &partial_frags);
    assert!(sv_partial.has_file_progress("vol1.bin"));
    assert!(
        sv_partial
            .try_bind_by_digest_16k("other_partial", digest)
            .is_none(),
        "must not bind alias when canonical filename already has partial CRC progress"
    );

    let small_spec = sv_partial.file_spec("small.bin").unwrap();
    let small_hits = verify_par2_range(&small_spec, 0, &d_small, d_small.len() as u64);
    sv_partial.record_verified_slices("small.bin", &small_hits);
    assert!(sv_partial.has_file_progress("small.bin"));
    assert!(
        sv_partial
            .try_bind_by_prefix("other_small", &d_small, Some(d_small.len() as u64))
            .is_none(),
        "must not bind short alias when canonical short filename already has progress"
    );
}

#[test]
fn test_register_set_revokes_colliding_alias_and_rejects_poisoned_snapshot_aliases() {
    let slice_size = 16_384u64;
    let shared_16k: Vec<u8> = (0..16_384).map(|i| ((i * 59 + 13) & 0xFF) as u8).collect();

    // Set 1: `tpl_a.bin` (40 KiB, starts with `shared_16k`), `unique.bin`, and `other_u.bin`.
    let dir1 = tempdir().unwrap();
    let mut tpl_a = shared_16k.clone();
    tpl_a.extend((0..24_000).map(|i| ((i * 7 + 1) & 0xFF) as u8));
    let unique_data: Vec<u8> = (0..32_768).map(|i| ((i * 19 + 5) & 0xFF) as u8).collect();
    let other_u_data: Vec<u8> = (0..32_768).map(|i| ((i * 31 + 3) & 0xFF) as u8).collect();
    let f_tpl_a = dir1.path().join("tpl_a.bin");
    let f_unique = dir1.path().join("unique.bin");
    let f_other_u = dir1.path().join("other_u.bin");
    std::fs::write(&f_tpl_a, &tpl_a).unwrap();
    std::fs::write(&f_unique, &unique_data).unwrap();
    std::fs::write(&f_other_u, &other_u_data).unwrap();
    let p1 = create_par2_set(
        &[f_tpl_a, f_unique, f_other_u],
        dir1.path(),
        "s1",
        slice_size,
        &[],
    )
    .unwrap();
    let sets1 = load_par2_files(&p1).unwrap();
    let set1 = sets1.values().next().unwrap();

    // Set 2: `tpl_b.bin` (60 KiB, ALSO starts with `shared_16k`!) and `a.iso` (zero 16 KiB prefix).
    let dir2 = tempdir().unwrap();
    let mut tpl_b = shared_16k.clone();
    tpl_b.extend((0..44_000).map(|i| (((i * 11) ^ 0xA5) & 0xFF) as u8));
    let mut iso_a = vec![0u8; 40_000];
    iso_a[20_000..20_005].copy_from_slice(b"CD001");
    let f_tpl_b = dir2.path().join("tpl_b.bin");
    let f_iso_a = dir2.path().join("a.iso");
    std::fs::write(&f_tpl_b, &tpl_b).unwrap();
    std::fs::write(&f_iso_a, &iso_a).unwrap();
    let p2 = create_par2_set(&[f_tpl_b, f_iso_a], dir2.path(), "s2", slice_size, &[]).unwrap();
    let sets2 = load_par2_files(&p2).unwrap();
    let set2 = sets2.values().next().unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set1);

    let shared_digest = StreamingPar2Verifier::compute_prefix_16k_md5(&shared_16k).unwrap();
    let other_u_digest = StreamingPar2Verifier::compute_prefix_16k_md5(&other_u_data).unwrap();

    // Bind obfuscated alias for `tpl_a.bin` and a non-colliding alias for `other_u.bin`, plus
    // record verified progress on canonical `unique.bin` and on `obf_mystery.bin`.
    let bound_mystery = sv
        .try_bind_by_digest_16k("obf_mystery.bin", shared_digest)
        .expect("unique hash_16k before Set 2 arrives");
    assert_eq!(bound_mystery.length, tpl_a.len() as u64);
    let bound_other = sv
        .try_bind_by_digest_16k("obf_other.bin", other_u_digest)
        .expect("non-colliding alias must bind");
    assert_eq!(bound_other.length, other_u_data.len() as u64);

    let unique_spec = sv.file_spec("unique.bin").unwrap();
    let unique_hits = verify_par2_range(&unique_spec, 0, &unique_data, unique_data.len() as u64);
    sv.record_verified_slices("unique.bin", &unique_hits);
    let mystery_hits = verify_par2_range(&bound_mystery, 0, &shared_16k, tpl_a.len() as u64);
    sv.record_verified_slices("obf_mystery.bin", &mystery_hits);
    assert_eq!(sv.streaming_verified_slices, 3);

    // Register Set 2 introducing `tpl_b.bin` with colliding `hash_16k`:
    // `obf_mystery.bin` must be revoked and cleared, while canonical progress and non-colliding
    // aliases stay intact!
    sv.register_set(set2);
    assert!(
        sv.file_spec("obf_mystery.bin").is_none(),
        "late-arriving colliding hash_16k must revoke non-canonical alias"
    );
    assert!(!sv.has_file_progress("obf_mystery.bin"));
    assert!(sv
        .try_bind_by_digest_16k("obf_mystery.bin", shared_digest)
        .is_none());
    assert_eq!(sv.streaming_verified_slices, 2);
    assert!(sv.has_file_progress("unique.bin"));
    assert_eq!(
        sv.file_spec("tpl_a.bin").unwrap().length,
        tpl_a.len() as u64
    );
    assert_eq!(
        sv.file_spec("tpl_b.bin").unwrap().length,
        tpl_b.len() as u64
    );
    assert_eq!(
        sv.file_spec("obf_other.bin").unwrap().file_id,
        bound_other.file_id
    );

    // Poisoned legacy snapshot with a zero-prefix alias (`b.iso -> a.iso`) and duplicate aliases
    // (`dup_1`, `dup_2 -> other_u.bin`) must be rejected regardless of register/restore order.
    let iso_fid_hex = hex::encode(sv.file_spec("a.iso").unwrap().file_id);
    let other_fid_hex = hex::encode(bound_other.file_id);
    let mut poisoned = StreamingPar2Snapshot::default();
    poisoned.aliases.insert("b.iso".into(), iso_fid_hex);
    poisoned
        .aliases
        .insert("dup_1".into(), other_fid_hex.clone());
    poisoned.aliases.insert("dup_2".into(), other_fid_hex);
    poisoned.verified.insert("b.iso".into(), vec![(0, true)]);

    for register_first in [true, false] {
        let mut sv_snap = StreamingPar2Verifier::default();
        if register_first {
            sv_snap.register_set(set1);
            sv_snap.register_set(set2);
            sv_snap.restore_snapshot(&poisoned);
        } else {
            sv_snap.restore_snapshot(&poisoned);
            sv_snap.register_set(set1);
            sv_snap.register_set(set2);
        }
        assert!(
            sv_snap.file_spec("b.iso").is_none(),
            "zero-prefix alias in snapshot must be rejected (register_first={register_first})"
        );
        assert!(!sv_snap.has_file_progress("b.iso"));
        assert!(
            sv_snap.file_spec("dup_1").is_none() && sv_snap.file_spec("dup_2").is_none(),
            "duplicate aliases for same file_id in snapshot must be rejected (register_first={register_first})"
        );
    }
}

#[test]
fn streaming_cache_isolated_across_sets_sharing_filename_or_alias() {
    let dir = tempfile::tempdir().unwrap();
    let d1 = dir.path().join("set1");
    let d2 = dir.path().join("set2");
    std::fs::create_dir_all(&d1).unwrap();
    std::fs::create_dir_all(&d2).unwrap();

    // Two distinct PAR2 sets both protect a file named `same.bin` of identical length (32 KiB)
    // but completely different contents.
    let bytes1: Vec<u8> = (0..32_768usize)
        .map(|i| ((i.wrapping_mul(31) ^ 0x5A) & 0xFF) as u8)
        .collect();
    let bytes2: Vec<u8> = (0..32_768usize)
        .map(|i| ((i.wrapping_mul(73) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let p1 = d1.join("same.bin");
    let p2 = d2.join("same.bin");
    std::fs::write(&p1, &bytes1).unwrap();
    std::fs::write(&p2, &bytes2).unwrap();

    let par1 = create_par2_set(&[p1], &d1, "s1", 16_384, &[]).unwrap();
    let par2 = create_par2_set(&[p2], &d2, "s2", 16_384, &[]).unwrap();
    let sets1 = load_par2_files(&par1).unwrap();
    let sets2 = load_par2_files(&par2).unwrap();
    let set1 = sets1.values().next().unwrap();
    let set2 = sets2.values().next().unwrap();
    let fid1 = set1.recovery_file_ids[0];
    let fid2 = set2.recovery_file_ids[0];
    assert_ne!(fid1, fid2);

    // 1) Set1 registers first, streaming verifies `same.bin` against set1, then set2 arrives
    //    making `same.bin` ambiguous. Neither set may reuse stale un-bound cache, and verify on
    //    set2 against d1 (which contains set1's bytes!) MUST fail disk check.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set1);
    sv.feed_contiguous_range("same.bin", 0, &bytes1, bytes1.len() as u64);
    assert_eq!(
        sv.get_cached_slice_status_for_file("same.bin", &fid1)
            .map(|m| m.len()),
        Some(2)
    );
    sv.register_set(set2);
    assert!(sv.file_spec("same.bin").is_none());
    assert!(sv
        .get_cached_slice_status_for_file("same.bin", &fid1)
        .is_none());
    assert!(sv
        .get_cached_slice_status_for_file("same.bin", &fid2)
        .is_none());

    // 2) Explicitly disambiguating `same.bin` to `fid1` via `hash_16k` caches ONLY for `fid1`.
    let bound = sv.try_bind_by_prefix("same.bin", &bytes1, None).unwrap();
    assert_eq!(bound.file_id, fid1);
    sv.feed_contiguous_range("same.bin", 0, &bytes1, bytes1.len() as u64);
    assert!(sv
        .get_cached_slice_status_for_file("same.bin", &fid1)
        .is_some());
    assert!(
        sv.get_cached_slice_status_for_file("same.bin", &fid2)
            .is_none(),
        "cached slices for fid1 must never be returned when verifying fid2"
    );

    let rep2 = verify_par2_set(set2, &d1, Some(&sv)).unwrap();
    assert_eq!(
        rep2.valid_slices, 0,
        "set2 verification must NOT falsely trust set1's cached slices on same.bin"
    );
    assert_eq!(rep2.missing_or_damaged_slices, 2);

    // 3) Snapshot-only restore (no `register_set`, matching `restore_postproc_par2` restart):
    //    `verified_file_ids` preserves `reread=0B` for `fid1` while still rejecting `fid2`.
    let snap = sv.export_snapshot(false);
    let mut sv_restart = StreamingPar2Verifier::default();
    sv_restart.restore_snapshot(&snap);
    assert!(sv_restart
        .get_cached_slice_status_for_file("same.bin", &fid1)
        .is_some());
    assert!(sv_restart
        .get_cached_slice_status_for_file("same.bin", &fid2)
        .is_none());
    let rep1_restart = verify_par2_set(set1, &d1, Some(&sv_restart)).unwrap();
    assert_eq!(rep1_restart.disk_reread_bytes, 0);
    assert_eq!(rep1_restart.valid_slices, 2);
    let rep2_restart = verify_par2_set(set2, &d1, Some(&sv_restart)).unwrap();
    assert_eq!(rep2_restart.valid_slices, 0);
}

#[test]
fn test_register_job_filenames_reserves_canonical_and_revokes_conflicting_alias() {
    let dir = tempdir().unwrap();
    let slice_size = 16_384u64;

    let d_vhdx: Vec<u8> = (0..65_536).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
    let d_small: Vec<u8> = (0..4_096).map(|i| ((i * 53 + 11) & 0xFF) as u8).collect();
    let f_vhdx = dir.path().join("a.vhdx");
    let f_small = dir.path().join("small.bin");
    std::fs::write(&f_vhdx, &d_vhdx).unwrap();
    std::fs::write(&f_small, &d_small).unwrap();

    let par2_paths =
        create_par2_set(&[f_vhdx, f_small], dir.path(), "canon_res", slice_size, &[]).unwrap();
    let sets = load_par2_files(&par2_paths).unwrap();
    let set = sets.values().next().unwrap();
    let digest_vhdx = StreamingPar2Verifier::compute_prefix_16k_md5(&d_vhdx[..16_384]).unwrap();

    // 1. Canonical filenames registered in `job_filenames` block non-canonical alias binding.
    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(set);
    sv.register_job_filenames(["a.vhdx", "obf_b", "small.bin", "obf_small"]);

    assert!(
        sv.try_bind_by_digest_16k("obf_b", digest_vhdx).is_none(),
        "non-canonical obf_b must not steal fid whose canonical name a.vhdx is in job_filenames"
    );
    assert!(
        sv.try_bind_by_prefix("obf_b", &d_vhdx[..16_384], None)
            .is_none(),
        "try_bind_by_prefix must also refuse stealing reserved canonical a.vhdx"
    );
    assert!(
        sv.try_bind_by_prefix("obf_small", &d_small, Some(d_small.len() as u64))
            .is_none(),
        "short non-canonical alias must not steal reserved canonical small.bin"
    );
    assert!(sv.file_spec("obf_b").is_none());
    assert!(sv.file_spec("obf_small").is_none());
    assert_eq!(sv.file_spec("a.vhdx").unwrap().length, d_vhdx.len() as u64);
    assert_eq!(
        sv.file_spec("small.bin").unwrap().length,
        d_small.len() as u64
    );

    // 2. Late `register_job_filenames` revokes an already-bound conflicting alias, clears its
    //    cached streaming progress, and bumps `registration_generation()`.
    let mut sv_late = StreamingPar2Verifier::default();
    sv_late.register_set(set);
    let bound = sv_late
        .try_bind_by_digest_16k("obf_b", digest_vhdx)
        .expect("binds when job_filenames does not include a.vhdx");
    let hits = verify_par2_range(&bound, 0, &d_vhdx[..16_384], d_vhdx.len() as u64);
    sv_late.record_verified_slices("obf_b", &hits);
    assert_eq!(sv_late.streaming_verified_slices, 1);
    let gen_before = sv_late.registration_generation();

    sv_late.register_job_filenames(["a.vhdx", "obf_b"]);
    assert!(
        sv_late.file_spec("obf_b").is_none(),
        "register_job_filenames must revoke alias whose canonical name is present in job"
    );
    assert!(!sv_late.has_file_progress("obf_b"));
    assert_eq!(sv_late.streaming_verified_slices, 0);
    assert_ne!(sv_late.registration_generation(), gen_before);

    // 3. Snapshot alias restoration rejects reserved canonical aliases in all call orderings.
    let fid_hex = hex::encode(bound.file_id);
    let mut snap = StreamingPar2Snapshot::default();
    snap.aliases.insert("obf_b".into(), fid_hex);
    snap.verified.insert("obf_b".into(), vec![(0, true)]);

    for order in 0..3 {
        let mut sv_snap = StreamingPar2Verifier::default();
        match order {
            0 => {
                sv_snap.register_job_filenames(["a.vhdx", "obf_b"]);
                sv_snap.register_set(set);
                sv_snap.restore_snapshot(&snap);
            }
            1 => {
                sv_snap.register_job_filenames(["a.vhdx", "obf_b"]);
                sv_snap.restore_snapshot(&snap);
                sv_snap.register_set(set);
            }
            _ => {
                sv_snap.register_set(set);
                sv_snap.restore_snapshot(&snap);
                sv_snap.register_job_filenames(["a.vhdx", "obf_b"]);
            }
        }
        assert!(
            sv_snap.file_spec("obf_b").is_none(),
            "reserved canonical alias from snapshot must be rejected (order={order})"
        );
        assert!(
            !sv_snap.has_file_progress("obf_b"),
            "rejected snapshot alias must clear cached progress (order={order})"
        );
    }

    // 4. Ambiguous canonical filename across two sets (`same.bin`) still allows `same.bin` itself
    //    to disambiguate via prefix, and once `same.bin` binds `fid1`, another file may bind `fid2`.
    let d1_dir = dir.path().join("amb1");
    let d2_dir = dir.path().join("amb2");
    std::fs::create_dir_all(&d1_dir).unwrap();
    std::fs::create_dir_all(&d2_dir).unwrap();
    let bytes1: Vec<u8> = (0..32_768).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let bytes2: Vec<u8> = (0..32_768).map(|i| ((i * 71 + 9) & 0xFF) as u8).collect();
    let p1 = d1_dir.join("same.bin");
    let p2 = d2_dir.join("same.bin");
    std::fs::write(&p1, &bytes1).unwrap();
    std::fs::write(&p2, &bytes2).unwrap();
    let par1 = create_par2_set(&[p1], &d1_dir, "amb1", slice_size, &[]).unwrap();
    let par2 = create_par2_set(&[p2], &d2_dir, "amb2", slice_size, &[]).unwrap();
    let set1 = load_par2_files(&par1)
        .unwrap()
        .into_values()
        .next()
        .unwrap();
    let set2 = load_par2_files(&par2)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    let mut sv_amb = StreamingPar2Verifier::default();
    sv_amb.register_job_filenames(["same.bin", "other.bin"]);
    sv_amb.register_set(&set1);
    sv_amb.register_set(&set2);
    assert!(sv_amb.file_spec("same.bin").is_none());
    assert!(
        sv_amb
            .try_bind_by_prefix("other.bin", &bytes2, None)
            .is_none(),
        "before same.bin disambiguates, other.bin must not claim either fid named same.bin"
    );
    let b1 = sv_amb
        .try_bind_by_prefix("same.bin", &bytes1, None)
        .expect("same.bin itself must disambiguate to fid1");
    assert_eq!(b1.file_id, set1.recovery_file_ids[0]);
    let b2 = sv_amb
        .try_bind_by_prefix("other.bin", &bytes2, None)
        .expect("once same.bin owns fid1, other.bin may bind fid2");
    assert_eq!(b2.file_id, set2.recovery_file_ids[0]);
}

#[test]
fn test_try_bind_by_digest_16k_with_size_hint_guards_mismatched_sizes() {
    let dir = tempdir().unwrap();
    let slice_size = 65_536u64;
    let a_len = 196_608usize; // 3 slices
    let a_bytes: Vec<u8> = (0..a_len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    let f_a = dir.path().join("a.vhdx");
    std::fs::write(&f_a, &a_bytes).unwrap();

    let par2_paths = create_par2_set(&[f_a], dir.path(), "size_hint", slice_size, &[]).unwrap();
    let set = load_par2_files(&par2_paths)
        .unwrap()
        .into_values()
        .next()
        .unwrap();
    let digest = StreamingPar2Verifier::compute_prefix_16k_md5(&a_bytes[..16_384]).unwrap();

    let mut sv = StreamingPar2Verifier::default();
    sv.register_set(&set);

    // Larger and smaller consistent declared sizes MUST be refused for non-canonical aliases.
    assert!(
        sv.try_bind_by_digest_16k_with_size_hint("obf_b", digest, Some(300_000), Some(65_536),)
            .is_none(),
        "larger consistent declared size must not bind to a.vhdx"
    );
    assert!(
        sv.try_bind_by_digest_16k_with_size_hint("obf_c", digest, Some(100_000), Some(65_536),)
            .is_none(),
        "smaller consistent declared size must not bind to a.vhdx"
    );
    // Observed non-conflicting range extending past `spec.length` MUST also be refused even when
    // `consistent_declared_size` is `None`.
    assert!(
        sv.try_bind_by_digest_16k_with_size_hint("obf_over", digest, None, Some(a_len as u64 + 1),)
            .is_none(),
        "non-conflicting observed end exceeding spec.length must not bind"
    );
    assert!(sv.file_spec("obf_b").is_none());
    assert!(sv.file_spec("obf_c").is_none());
    assert!(sv.file_spec("obf_over").is_none());

    // Exact canonical filename is never blocked by mismatched size hints.
    let canon = sv
        .try_bind_by_digest_16k_with_size_hint("a.vhdx", digest, Some(999_999), Some(999_999))
        .expect("exact canonical filename must resolve regardless of size hint");
    assert_eq!(canon.length, a_len as u64);

    // Matching consistent declared size binds cleanly and keeps streaming verification intact.
    let bound_a = sv
        .try_bind_by_digest_16k_with_size_hint("obf_a", digest, Some(a_len as u64), Some(65_536))
        .expect("matching consistent declared size must bind");
    assert_eq!(bound_a.length, a_len as u64);
    assert_eq!(sv.file_spec("obf_a").unwrap().file_id, bound_a.file_id);

    // Conflicting/bogus yEnc stream (`consistent_declared_size = None, non_conflicting_max_end = None`)
    // still binds when no other file owns the fid.
    let mut sv_conflicted = StreamingPar2Verifier::default();
    sv_conflicted.register_set(&set);
    let bound_conflicted = sv_conflicted
        .try_bind_by_digest_16k_with_size_hint("data_blob.bin", digest, None, None)
        .expect("conflicting yEnc headers with None size hint must still bind");
    assert_eq!(bound_conflicted.length, a_len as u64);
}
