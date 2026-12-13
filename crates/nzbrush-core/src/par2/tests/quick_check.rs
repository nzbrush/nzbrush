use super::super::packets::*;
use super::super::repair::*;
use super::super::verify::*;
use super::super::{gen_par2_bytes, Par2TestFixture};

#[test]
fn quick_check_ext_ignore_skips_missing_nfo_and_preserves_guards() {
    let fx = Par2TestFixture::new(
        &[
            ("release.part01.rar", &vec![0xA5u8; 4096]),
            ("release.part02.rar", &vec![0x5Au8; 4096]),
            ("release.nfo", &vec![b'x'; 479]),
        ],
        "rel",
        1024,
        &[],
    );

    // 1. Delete 479-byte .nfo while both RAR volumes remain 100% intact.
    fx.remove("release.nfo");
    let mut vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(!vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 1);

    // Empty ignore list -> does NOT skip.
    assert_eq!(apply_quick_check_ext_ignore(&mut vrep, &[]), None);
    assert!(vrep.needs_repair);

    // Leading dot and uppercase matching (".NFO") -> skips cleanly.
    let res = apply_quick_check_ext_ignore(&mut vrep, &[".NFO".into(), "sfv".into()])
        .expect("missing .nfo should be ignored when all non-ignored files are intact");
    assert_eq!(res.skipped_files, vec!["release.nfo".to_string()]);
    assert!(!res.non_ignored_needs_reconstruction);
    assert!(!vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 0);
    assert!(
        vrep.files
            .iter()
            .find(|f| f.filename == "release.nfo")
            .unwrap()
            .ignored
    );

    // 2. If a non-ignored data file IS damaged, quick_check_ext_ignore must NOT bypass repair.
    let mut damaged_data = fx.read("release.part01.rar");
    damaged_data[123] ^= 0xFF;
    fx.write("release.part01.rar", &damaged_data);
    let mut vrep_dmg = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(vrep_dmg.needs_repair);
    assert_eq!(
        apply_quick_check_ext_ignore(&mut vrep_dmg, &["nfo".into()]),
        None
    );
    assert!(vrep_dmg.needs_repair);
    assert!(!vrep_dmg.repairable);

    // 3. A PAR2 set containing ONLY ignored files must NOT vacuously pass when missing.
    let nfo_fx = Par2TestFixture::new(&[("only.nfo", b"only-nfo-body")], "only", 512, &[]);
    nfo_fx.remove("only.nfo");
    let mut nfo_vrep = verify_par2_set(nfo_fx.set(), nfo_fx.dir(), None).unwrap();
    assert_eq!(
        apply_quick_check_ext_ignore(&mut nfo_vrep, &["nfo".into()]),
        None
    );
    assert!(nfo_vrep.needs_repair);
}

#[test]
fn quick_check_ext_ignore_allows_zero_block_rename_of_obfuscated_intact_files() {
    let b1 = gen_par2_bytes(4096, 13);
    let b2 = gen_par2_bytes(4096, 29);
    let fx = Par2TestFixture::new(
        &[
            ("movie.part01.rar", &b1),
            ("movie.part02.rar", &b2),
            ("movie.nfo", &vec![b'n'; 479]),
        ],
        "mov",
        1024,
        &[],
    );

    // Obfuscate both intact RAR volumes and delete the .nfo (0 recovery blocks available).
    fx.rename("movie.part01.rar", "obf_001.bin");
    fx.rename("movie.part02.rar", "obf_002.bin");
    fx.remove("movie.nfo");

    let mut vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(!vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 1);

    let res = apply_quick_check_ext_ignore(&mut vrep, &["nfo".into()]).unwrap();
    assert_eq!(res.skipped_files, vec!["movie.nfo".to_string()]);
    assert!(res.non_ignored_needs_reconstruction);
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 0);

    // Pure rename path succeeds with 0 recovery slices and restores both canonical RAR filenames.
    let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
    assert_eq!(rrep.repaired_slices, 0);
    assert!(rrep.verified_after_repair);
    assert_eq!(fx.read("movie.part01.rar"), b1);
    assert_eq!(fx.read("movie.part02.rar"), b2);
    assert!(
        !fx.path("movie.nfo").exists(),
        "ignored missing .nfo should remain absent"
    );
}

#[test]
fn count_verified_recovery_slices_rejects_truncated_and_sparse_holed_partial_volumes() {
    let body = gen_par2_bytes(16_384, 0x9E37_79B9_7F4A_7C15);
    let fx = Par2TestFixture::new(&[("payload.bin", &body)], "part", 2048, &[(0, 2)]);
    let set_id = fx.set().set_id;
    let vol_path = fx
        .par2_paths()
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap()
        .clone();
    let full_bytes = std::fs::read(&vol_path).unwrap();

    // Complete volume reports 2 verified recovery slices.
    assert_eq!(
        count_verified_recovery_slices_for_set(std::slice::from_ref(&vol_path), set_id),
        2
    );

    // Truncated volume (first-segment only, smaller than a single recovery packet) -> 0 usable slices.
    let trunc_path = fx.write("truncated.vol00+02.par2", &full_bytes[..1024]);
    assert_eq!(
        count_verified_recovery_slices_for_set(std::slice::from_ref(&trunc_path), set_id),
        0
    );

    // Full-length sparse-holed partial volume where every recovery packet payload is zeroed
    // (simulating missing middle segments with a later segment extending file length):
    // header-only scan would see pkt_len <= file_len, but MD5 verification rejects all packets -> 0!
    let mut holed = full_bytes.clone();
    let hole_start = 100.min(holed.len());
    let hole_end = holed.len().saturating_sub(100);
    holed[hole_start..hole_end].fill(0);
    let holed_path = fx.write("holed.vol00+02.par2", &holed);
    assert_eq!(
        count_verified_recovery_slices_for_set(std::slice::from_ref(&holed_path), set_id),
        0
    );
}

#[test]
fn zero_slice_donor_not_claimed_as_matched_source_or_deleted_on_repair() {
    let slice_size = 4096usize;
    let mut a_sparse = gen_par2_bytes(4 * slice_size, 0xD1B5_4A32_D192_ED03);
    a_sparse[slice_size..2 * slice_size].fill(0);

    let mut donor_bytes = vec![0u8; 8192];
    donor_bytes.extend_from_slice(&gen_par2_bytes(16_384, 0x7777_8888_9999_AAAA));

    let mut damaged_a = a_sparse.clone();
    damaged_a[slice_size..2 * slice_size].fill(0xA5);

    let mut damaged_b = a_sparse.clone();
    damaged_b[0..slice_size].fill(0x11);
    damaged_b[slice_size..2 * slice_size].fill(0x22);

    for (set_name, canon_bytes, obf_seed, exp_missing, exp_present) in [
        // Subcase A: Canonical target present with its all-zero slice corrupted.
        ("set_a", Some(damaged_a.as_slice()), None, 0usize, true),
        // Subcase B: Obfuscated target (`zz_obf_a`) missing slice 0 + corrupted slice 1.
        (
            "set_b",
            None,
            Some(("zz_obf_a", damaged_b.as_slice())),
            1usize,
            false,
        ),
        // Subcase C: Canonical target completely absent from disk.
        ("set_c", None, None, 3usize, false),
    ] {
        let fx = Par2TestFixture::new(
            &[("a_sparse.bin", &a_sparse)],
            set_name,
            slice_size as u64,
            &[(0, 4)],
        );
        match canon_bytes {
            Some(bytes) => {
                fx.write("a_sparse.bin", bytes);
            }
            None => fx.remove("a_sparse.bin"),
        }
        let obf_path = obf_seed.map(|(name, bytes)| fx.write(name, bytes));
        let donor = fx.write("aa_donor", &donor_bytes);

        let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, exp_missing, "{set_name}");
        assert!(vrep.needs_repair, "{set_name}");
        let st = &vrep.files[0];
        assert_eq!(st.present, exp_present, "{set_name}");
        assert_eq!(
            st.relocated_slices.get(&1).map(|l| &l.source_path),
            Some(&donor),
            "{set_name}"
        );
        assert_eq!(st.matched_source_path, obf_path, "{set_name}");

        let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, exp_missing, "{set_name}");
        assert!(rrep.verified_after_repair, "{set_name}");
        assert_eq!(fx.read("a_sparse.bin"), a_sparse, "{set_name}");
        if let Some(obf) = obf_path {
            assert!(
                !obf.exists(),
                "{set_name}: consumed obfuscated source must be removed"
            );
        }
        assert_eq!(
            std::fs::read(&donor).unwrap(),
            donor_bytes,
            "{set_name}: read-only zero-slice donor must remain intact on disk"
        );
    }
}

#[test]
fn step2a_hash16k_zero_prefix_does_not_claim_or_delete_unrelated_donor() {
    let slice_size = 8192usize;
    let mut target_bytes = vec![0u8; 2 * slice_size];
    target_bytes.extend_from_slice(&gen_par2_bytes(2 * slice_size, 0x517C_C1B7_2722_0A95));

    let mut u_same_len = vec![0u8; 2 * slice_size];
    u_same_len.extend_from_slice(&gen_par2_bytes(2 * slice_size, 0x1234_5678_9ABC_DEF1));
    assert_ne!(
        &u_same_len[2 * slice_size..],
        &target_bytes[2 * slice_size..]
    );

    let mut u_larger = vec![0u8; 2 * slice_size];
    u_larger.extend_from_slice(&gen_par2_bytes(4 * slice_size, 0xFEDC_BA98_7654_3211));

    // Case 1: Target `t.img` absent; unrelated `u.img` (same zero prefix + different non-zero tail)
    // in both same-length and larger-length subcases -> never claimed or deleted.
    for (label, u_bytes) in [("same_len", &u_same_len), ("larger_len", &u_larger)] {
        let fx = Par2TestFixture::new(
            &[("t.img", &target_bytes)],
            "case1",
            slice_size as u64,
            &[(0, 4)],
        );
        fx.remove("t.img");
        let unrelated = fx.write("u.img", u_bytes);

        let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 2, "case1/{label}");
        let st = &vrep.files[0];
        assert!(!st.present, "case1/{label}");
        for sidx in [0usize, 1] {
            assert_eq!(
                st.relocated_slices.get(&sidx).map(|l| &l.source_path),
                Some(&unrelated),
                "case1/{label}"
            );
        }
        assert_eq!(st.matched_source_path, None, "case1/{label}");

        let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 2, "case1/{label}");
        assert!(rrep.verified_after_repair, "case1/{label}");
        assert_eq!(fx.read("t.img"), target_bytes, "case1/{label}");
        assert_eq!(
            std::fs::read(&unrelated).unwrap(),
            *u_bytes,
            "case1/{label}"
        );
    }

    // Cases 2a (intact `zz_real_t`) & 2b (damaged slice 3 on `zz_real_t`) alongside `aa_fake_u`.
    let mut damaged_t = target_bytes.clone();
    damaged_t[3 * slice_size..4 * slice_size].fill(0xEE);
    for (set_name, real_bytes, exp_missing, expect_zero_copy) in [
        ("case2a", target_bytes.as_slice(), 0usize, true),
        ("case2b", damaged_t.as_slice(), 1usize, false),
    ] {
        let fx = Par2TestFixture::new(
            &[("t.img", &target_bytes)],
            set_name,
            slice_size as u64,
            &[(0, 4)],
        );
        fx.remove("t.img");
        let real_obf = fx.write("zz_real_t", real_bytes);
        let fake_u = fx.write("aa_fake_u", &u_same_len);

        let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, exp_missing, "{set_name}");
        let st = &vrep.files[0];
        assert!(!st.present);
        assert_eq!(
            st.matched_source_path.as_ref(),
            Some(&real_obf),
            "{set_name}"
        );
        if expect_zero_copy {
            for sidx in 0..4 {
                assert_eq!(
                    st.relocated_slices.get(&sidx).map(|l| &l.source_path),
                    Some(&real_obf)
                );
            }
        }

        let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, exp_missing, "{set_name}");
        if expect_zero_copy {
            assert_eq!(rrep.disk_read_bytes, 0, "{set_name}");
        }
        assert!(rrep.verified_after_repair, "{set_name}");
        assert_eq!(fx.read("t.img"), target_bytes, "{set_name}");
        assert!(!real_obf.exists(), "{set_name}");
        assert_eq!(std::fs::read(&fake_u).unwrap(), u_same_len, "{set_name}");
    }

    // Cases 3a, 3b, 3c: Target `z.bin` is 100% all-zero (1 MiB, 4 x 256 KiB slices).
    let z_slice_size = 256 * 1024usize;
    let z_bytes = vec![0u8; 4 * z_slice_size];
    let mut notes0_bytes = vec![0u8; 4 * z_slice_size];
    notes0_bytes.extend_from_slice(&gen_par2_bytes(8 * z_slice_size, 0x3141_5926_5358_9793));
    let mut half_zero_bytes = vec![0u8; 2 * z_slice_size];
    half_zero_bytes.extend_from_slice(&gen_par2_bytes(2 * z_slice_size, 0x2718_2818_2845_9045));

    for (set_name, has_obf_z, has_half_zero) in [
        ("case3a", false, false),
        ("case3b", true, false),
        ("case3c", true, true),
    ] {
        let fx = Par2TestFixture::new(
            &[("z.bin", &z_bytes)],
            set_name,
            z_slice_size as u64,
            &[(0, 2)],
        );
        let obf_z = if has_obf_z {
            Some(fx.rename("z.bin", "zz_obf_z"))
        } else {
            fx.remove("z.bin");
            None
        };
        let half_zero = has_half_zero.then(|| fx.write("aa_half_zero.img", &half_zero_bytes));
        let notes0 = fx.write("aa_notes0.img", &notes0_bytes);

        let vrep = verify_par2_set(fx.set(), fx.dir(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0, "{set_name}");
        assert!(vrep.needs_repair, "{set_name}");
        let st = &vrep.files[0];
        assert!(!st.present, "{set_name}");
        assert_eq!(st.matched_source_path, obf_z, "{set_name}");

        let rrep = repair_par2_set(fx.set(), fx.dir(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0, "{set_name}");
        if obf_z.is_some() {
            assert_eq!(rrep.disk_read_bytes, 0, "{set_name}");
        }
        assert!(rrep.verified_after_repair, "{set_name}");
        assert_eq!(fx.read("z.bin"), z_bytes, "{set_name}");
        if let Some(obf) = obf_z {
            assert!(!obf.exists(), "{set_name}");
        }
        if let Some(hz) = half_zero {
            assert_eq!(std::fs::read(&hz).unwrap(), half_zero_bytes, "{set_name}");
        }
        assert_eq!(std::fs::read(&notes0).unwrap(), notes0_bytes, "{set_name}");
    }
}
