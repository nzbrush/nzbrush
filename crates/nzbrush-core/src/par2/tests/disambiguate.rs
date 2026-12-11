use super::super::packets::*;
use super::super::repair::*;
use super::super::streaming::*;
use super::super::verify::*;
use tempfile::tempdir;

fn make_deterministic_bytes(seed_init: u64, len: usize) -> Vec<u8> {
    let mut seed = seed_init;
    (0..len)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 33) as u8) | 1
        })
        .collect()
}

/// Build two distinct PAR2 sets (`set1`, `set2`) in `work_dir` that BOTH declare target filename
/// `same.bin`, protecting distinct byte payloads `c1` and `c2`.
fn build_two_colliding_par2_sets(
    work_dir: &std::path::Path,
    c1: &[u8],
    c2: &[u8],
    slice_size: usize,
) -> (Par2Set, Par2Set) {
    let stage1 = tempfile::tempdir().unwrap();
    let p1 = stage1.path().join("same.bin");
    std::fs::write(&p1, c1).unwrap();
    let par1 = create_par2_set(
        std::slice::from_ref(&p1),
        work_dir,
        "set1",
        slice_size as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set1 = load_par2_files(&par1)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    let stage2 = tempfile::tempdir().unwrap();
    let p2 = stage2.path().join("same.bin");
    std::fs::write(&p2, c2).unwrap();
    let par2 = create_par2_set(
        std::slice::from_ref(&p2),
        work_dir,
        "set2",
        slice_size as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set2 = load_par2_files(&par2)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    (set1, set2)
}

fn record_set_claimed_paths(
    work_dir: &std::path::Path,
    vrep: &Par2VerifyReport,
    rrep: Option<&Par2RepairReport>,
    claimed: &mut std::collections::HashSet<std::path::PathBuf>,
) {
    for f in &vrep.files {
        if let Some(ref src) = f.matched_source_path {
            claimed.insert(src.clone());
        }
        if let Ok(target) = safe_par2_target_path(work_dir, &f.filename) {
            if f.present
                || f.valid_slices > 0
                || f.matched_source_path.is_some()
                || target.is_file()
            {
                claimed.insert(target);
            }
        }
    }
    if let Some(rep) = rrep {
        for name in &rep.repaired_files {
            if let Ok(target) = safe_par2_target_path(work_dir, name) {
                claimed.insert(target);
            }
        }
    }
}

fn run_two_set_verify_disambiguate_repair(
    work_dir: &std::path::Path,
    mut first_set: Par2Set,
    mut second_set: Par2Set,
    in_place: bool,
) -> (Par2VerifyReport, Par2VerifyReport) {
    use std::collections::{HashMap, HashSet};

    let colliding: HashSet<String> = ["same.bin".to_string()].into_iter().collect();

    // Multi-set Phase 1 first (mirroring postproc multi-set flow).
    let mut vrep_a =
        verify_par2_set_phase1_cancellable(&first_set, work_dir, None, false, None).unwrap();
    let mut vrep_b =
        verify_par2_set_phase1_cancellable(&second_set, work_dir, None, false, None).unwrap();

    let mut owned_by_set: HashMap<[u8; 16], Vec<std::path::PathBuf>> = HashMap::new();
    let owned_a = par2_report_owned_paths(work_dir, &vrep_a);
    if !owned_a.is_empty() {
        owned_by_set.insert(first_set.set_id, owned_a);
    }
    let owned_b = par2_report_owned_paths(work_dir, &vrep_b);
    if !owned_b.is_empty() {
        owned_by_set.insert(second_set.set_id, owned_b);
    }

    let mut claimed: HashSet<std::path::PathBuf> = HashSet::new();

    // Process first set (Phase 2 -> disambiguate -> repair -> claim).
    if vrep_a.needs_repair {
        let mut excl = claimed.clone();
        if let Some(other) = owned_by_set.get(&second_set.set_id) {
            excl.extend(other.iter().cloned());
        }
        verify_par2_set_phase2_cancellable(&first_set, work_dir, &mut vrep_a, &excl, None).unwrap();
    }
    disambiguate_par2_target_filenames(&mut first_set, &mut vrep_a, work_dir, &colliding, &claimed);
    let rrep_a = if vrep_a.needs_repair {
        Some(repair_par2_set(&first_set, work_dir, &vrep_a, in_place).unwrap())
    } else {
        None
    };
    record_set_claimed_paths(work_dir, &vrep_a, rrep_a.as_ref(), &mut claimed);

    // Process second set (Phase 2 -> disambiguate -> repair -> claim).
    if vrep_b.needs_repair {
        let mut excl = claimed.clone();
        if let Some(other) = owned_by_set.get(&first_set.set_id) {
            excl.extend(other.iter().cloned());
        }
        verify_par2_set_phase2_cancellable(&second_set, work_dir, &mut vrep_b, &excl, None)
            .unwrap();
    }
    disambiguate_par2_target_filenames(
        &mut second_set,
        &mut vrep_b,
        work_dir,
        &colliding,
        &claimed,
    );
    let rrep_b = if vrep_b.needs_repair {
        Some(repair_par2_set(&second_set, work_dir, &vrep_b, in_place).unwrap())
    } else {
        None
    };
    record_set_claimed_paths(work_dir, &vrep_b, rrep_b.as_ref(), &mut claimed);

    (vrep_a, vrep_b)
}

#[test]
fn disambiguate_par2_two_sets_same_filename_intact_both_orders() {
    let slice_size = 4096usize;
    let c1 = make_deterministic_bytes(0x1111_2222_3333_4444, 4 * slice_size);
    let c2 = make_deterministic_bytes(0x9999_8888_7777_6666, 4 * slice_size);

    for set2_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2).unwrap();

        let (v_first, v_second) = if set2_first {
            run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true)
        } else {
            run_two_set_verify_disambiguate_repair(dir.path(), set1, set2, true)
        };

        assert!(
            !v_first.needs_repair && !v_second.needs_repair,
            "intact deduplicated files should need zero repair (set2_first={set2_first})"
        );
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }
}

#[test]
fn disambiguate_par2_two_sets_same_filename_damaged_and_reverse_order() {
    let slice_size = 4096usize;
    let c1 = make_deterministic_bytes(0xAAAA_1111_BBBB_2222, 4 * slice_size);
    let c2 = make_deterministic_bytes(0xCCCC_3333_DDDD_4444, 4 * slice_size);

    let mut c1_dmg = c1.clone();
    c1_dmg[0..slice_size].fill(0xEE);
    let mut c2_dmg = c2.clone();
    c2_dmg[slice_size..2 * slice_size].fill(0xDD);

    // Subcase A: Set 1 damaged, Set 2 intact, Set 2 runs BEFORE Set 1.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_dmg).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert!(!v2.needs_repair);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert!(v1.needs_repair);
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }

    // Subcase B: Set 1 intact, Set 2 damaged, Set 2 runs BEFORE Set 1.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert!(v2.needs_repair);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert!(!v1.needs_repair);
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }

    // Subcase C: BOTH damaged, Set 2 runs BEFORE Set 1, tested for both `in_place` modes.
    for in_place in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_dmg).unwrap();
        std::fs::write(dir.path().join("same.1.bin"), &c2_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, in_place);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }

    // Subcase D: Set 2's file completely missing while Set 1's `same.bin` is damaged,
    // Set 2 runs BEFORE Set 1 -> Set 2 must reconstruct into `same.1.bin` without clobbering
    // Set 1's damaged `same.bin`.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
    }
}

#[test]
fn disambiguate_par2_two_sets_same_filename_obfuscated_sources() {
    let slice_size = 4096usize;
    let c1 = make_deterministic_bytes(0x1357_2468_AAAA_0001, 4 * slice_size);
    let c2 = make_deterministic_bytes(0x2468_1357_BBBB_0002, 4 * slice_size);

    // Subcase A: Two intact obfuscated files (`k1a2s3d4` and `k5f6g7h8`), no `same.bin` on disk.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        let obf1 = dir.path().join("k1a2s3d4");
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf1, &c1).unwrap();
        std::fs::write(&obf2, &c2).unwrap();

        let (v1, v2) = run_two_set_verify_disambiguate_repair(dir.path(), set1, set2, true);
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
        assert!(!obf1.exists());
        assert!(!obf2.exists());
    }

    // Subcase B: Two damaged obfuscated files, Set 2 runs BEFORE Set 1.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        let mut c1_dmg = c1.clone();
        c1_dmg[0..slice_size].fill(0x5A);
        let mut c2_dmg = c2.clone();
        c2_dmg[2 * slice_size..3 * slice_size].fill(0xA5);
        let obf1 = dir.path().join("one.bin");
        let obf2 = dir.path().join("two.bin");
        std::fs::write(&obf1, &c1_dmg).unwrap();
        std::fs::write(&obf2, &c2_dmg).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.bin");
        assert_eq!(v1.files[0].filename, "same.1.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c2);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c1);
        assert!(!obf1.exists());
        assert!(!obf2.exists());
    }

    // Subcase C: `same.bin` (`c1`) already on disk alongside obfuscated `k5f6g7h8` (`c2`),
    // Set 2 runs BEFORE Set 1 -> Set 2 must not overwrite `same.bin` and must cleanly rename
    // `k5f6g7h8` to `same.1.bin`.
    {
        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) = build_two_colliding_par2_sets(dir.path(), &c1, &c2, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1).unwrap();
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf2, &c2).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("same.1.bin")).unwrap(), c2);
        assert!(
            !obf2.exists(),
            "obfuscated source should be renamed cleanly"
        );
    }

    // Subcase D: `c1` and `c2` share an identical all-zero slice (slice 3) while `same.bin` (`c1`)
    // and obfuscated `k5f6g7h8` (`c2`) sit on disk and Set 2 runs BEFORE Set 1. Phase 1 for Set 2
    // sees 1 incidental zero-slice hit on `same.bin`, which must NOT fool Set 2 into claiming or
    // overwriting `same.bin` and must re-anchor slice 3 cleanly without ENOENT.
    {
        let mut c1_zero = make_deterministic_bytes(0x3141_5926_5358_9793, 4 * slice_size);
        let mut c2_zero = make_deterministic_bytes(0x2718_2818_2845_9045, 4 * slice_size);
        c1_zero[3 * slice_size..4 * slice_size].fill(0);
        c2_zero[3 * slice_size..4 * slice_size].fill(0);

        let dir = tempfile::tempdir().unwrap();
        let (set1, set2) =
            build_two_colliding_par2_sets(dir.path(), &c1_zero, &c2_zero, slice_size);
        std::fs::write(dir.path().join("same.bin"), &c1_zero).unwrap();
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf2, &c2_zero).unwrap();

        let (v2, v1) = run_two_set_verify_disambiguate_repair(dir.path(), set2, set1, true);
        assert_eq!(v2.files[0].filename, "same.1.bin");
        assert_eq!(v1.files[0].filename, "same.bin");
        assert_eq!(std::fs::read(dir.path().join("same.bin")).unwrap(), c1_zero);
        assert_eq!(
            std::fs::read(dir.path().join("same.1.bin")).unwrap(),
            c2_zero
        );
        assert!(!obf2.exists());
    }

    // Subcase E: Case-insensitive collision across two sets (`same.bin` vs `SAME.BIN`) when
    // Set 1 has already claimed `same.bin` -> Set 2 must disambiguate `SAME.BIN` to `SAME.1.BIN`.
    {
        let dir = tempfile::tempdir().unwrap();
        let stage2 = tempfile::tempdir().unwrap();
        let p2 = stage2.path().join("SAME.BIN");
        std::fs::write(&p2, &c2).unwrap();
        let par2 = create_par2_set(
            std::slice::from_ref(&p2),
            dir.path(),
            "set2_upper",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let mut set2 = load_par2_files(&par2)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let same_lower = dir.path().join("same.bin");
        std::fs::write(&same_lower, &c1).unwrap();
        let obf2 = dir.path().join("k5f6g7h8");
        std::fs::write(&obf2, &c2).unwrap();

        let mut claimed = std::collections::HashSet::new();
        claimed.insert(same_lower.clone());
        let colliding: std::collections::HashSet<String> =
            ["same.bin".to_string()].into_iter().collect();

        let mut v2 = verify_par2_set_with_exclusions_cancellable(
            &set2,
            dir.path(),
            None,
            false,
            &claimed,
            None,
        )
        .unwrap();
        let renames = disambiguate_par2_target_filenames(
            &mut set2,
            &mut v2,
            dir.path(),
            &colliding,
            &claimed,
        );
        assert_eq!(
            renames,
            vec![("SAME.BIN".to_string(), "SAME.1.BIN".to_string())]
        );
        let rrep = repair_par2_set(&set2, dir.path(), &v2, true).unwrap();
        assert!(rrep.verified_after_repair);
        assert_eq!(std::fs::read(&same_lower).unwrap(), c1);
        assert_eq!(std::fs::read(dir.path().join("SAME.1.BIN")).unwrap(), c2);
        assert!(!obf2.exists());
    }
}

#[test]
fn repair_par2_set_self_source_never_deletes_target_on_reconstruct_or_rs_repair() {
    let slice_size = 4096usize;
    let payload = make_deterministic_bytes(0x7777_6666_5555_4444, 4 * slice_size);

    // Case 1: Pure byte-shift reconstruction (`m == 0`) with `matched_source_path == Some(target)`.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("same.1.bin");
        std::fs::write(&target, &payload).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "self_shift",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let mut shifted = vec![0x99u8; 73];
        shifted.extend_from_slice(&payload);
        std::fs::write(&target, &shifted).unwrap();

        let mut vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 0);
        assert!(vrep.needs_repair);
        vrep.files[0].matched_source_path = Some(target.clone());

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            payload,
            "target must survive m==0 reconstruction when matched_source_path == target"
        );
    }

    // Case 2: RS repair (`m > 0`) with `matched_source_path == Some(target)` and reconstruction.
    {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("same.1.bin");
        std::fs::write(&target, &payload).unwrap();
        let par2_files = create_par2_set(
            std::slice::from_ref(&target),
            dir.path(),
            "self_rs",
            slice_size as u64,
            &[(0, 4)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let mut damaged = payload.clone();
        damaged[slice_size..2 * slice_size].fill(0xCC);
        std::fs::write(&target, &damaged).unwrap();

        let mut vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert_eq!(vrep.missing_or_damaged_slices, 1);
        vrep.files[0].matched_source_path = Some(target.clone());
        vrep.files[0].needs_reconstruction = true;

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 1);
        assert!(rrep.verified_after_repair);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            payload,
            "target must survive RS repair when matched_source_path == target"
        );
    }
}

#[test]
fn par2_repair_report_zero_copy_rename_metadata() {
    let slice_size = 4096usize;
    let data1 = make_deterministic_bytes(0x1111_2222_3333_4444, 4 * slice_size);
    let data2 = make_deterministic_bytes(0x5555_6666_7777_8888, 3 * slice_size + 777);

    // Case 1: Pure zero-copy rename (m == 0, intact obfuscated files).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("release.part1.rar");
        let f2 = dir.path().join("release.part2.rar");
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_files = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "zc_pure",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf1 = dir.path().join("deadbeef01");
        let obf2 = dir.path().join("deadbeef02");
        std::fs::rename(&f1, &obf1).unwrap();
        std::fs::rename(&f2, &obf2).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 0);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(rrep.all_zero_copy_renames);
        assert_eq!(rrep.disk_read_bytes, 0);
        assert_eq!(rrep.zero_copy_renames.len(), 2);
        let rename_set: std::collections::HashSet<(std::path::PathBuf, std::path::PathBuf)> =
            rrep.zero_copy_renames.iter().cloned().collect();
        assert!(rename_set.contains(&(obf1.clone(), f1.clone())));
        assert!(rename_set.contains(&(obf2.clone(), f2.clone())));
        assert!(!obf1.exists());
        assert!(!obf2.exists());
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    // Case 2a: Byte-shift / copy reconstruction (m == 0, shifted slices requiring temp-file copy).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("shifted.part1.rar");
        std::fs::write(&f1, &data1).unwrap();

        let par2_files = create_par2_set(
            std::slice::from_ref(&f1),
            dir.path(),
            "zc_shift",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        std::fs::remove_file(&f1).unwrap();
        let obf1 = dir.path().join("shifted_obf");
        let mut shifted = vec![0xABu8; 91];
        shifted.extend_from_slice(&data1);
        std::fs::write(&obf1, &shifted).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 0);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(!rrep.all_zero_copy_renames);
        assert!(rrep.disk_read_bytes > 0);
        assert!(rrep.zero_copy_renames.is_empty());
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
    }

    // Case 2b: Mixed m == 0 (one intact obfuscated file + one byte-shifted obfuscated file).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("mixed.part1.rar");
        let f2 = dir.path().join("mixed.part2.rar");
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_files = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "zc_mixed_m0",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf1 = dir.path().join("obf_intact");
        let obf2 = dir.path().join("obf_shifted");
        std::fs::rename(&f1, &obf1).unwrap();
        std::fs::remove_file(&f2).unwrap();
        let mut shifted2 = vec![0xCDu8; 37];
        shifted2.extend_from_slice(&data2);
        std::fs::write(&obf2, &shifted2).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 0);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(
            !rrep.all_zero_copy_renames,
            "byte-copy reconstruction on sibling must set all_zero_copy_renames=false"
        );
        assert!(rrep.disk_read_bytes > 0);
        assert_eq!(rrep.stripes, 0);
        assert_eq!(rrep.stripe_size, 0);
        assert_eq!(rrep.gf_ms, 0);
        assert_eq!(rrep.zero_copy_renames, vec![(obf1, f1.clone())]);
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    // Case 3: Reed-Solomon slice repair (m > 0).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("rs.part1.rar");
        let f2 = dir.path().join("rs.part2.rar");
        std::fs::write(&f1, &data1).unwrap();
        std::fs::write(&f2, &data2).unwrap();

        let par2_files = create_par2_set(
            &[f1.clone(), f2.clone()],
            dir.path(),
            "zc_rs",
            slice_size as u64,
            &[(0, 3)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let obf1 = dir.path().join("rs_obf1");
        let obf2 = dir.path().join("rs_obf2");
        let mut damaged1 = data1.clone();
        damaged1[slice_size..2 * slice_size].fill(0xEE);
        std::fs::remove_file(&f1).unwrap();
        std::fs::write(&obf1, &damaged1).unwrap();
        std::fs::rename(&f2, &obf2).unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(vrep.needs_repair);
        assert_eq!(vrep.missing_or_damaged_slices, 1);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert!(rrep.repaired_slices > 0);
        assert!(rrep.verified_after_repair);
        assert!(!rrep.all_zero_copy_renames);
        assert_eq!(rrep.zero_copy_renames, vec![(obf2, f2.clone())]);
        assert_eq!(std::fs::read(&f1).unwrap(), data1);
        assert_eq!(std::fs::read(&f2).unwrap(), data2);
    }

    // Case 4: No-op repair (!verify.needs_repair).
    {
        let dir = tempdir().unwrap();
        let f1 = dir.path().join("intact.part1.rar");
        std::fs::write(&f1, &data1).unwrap();

        let par2_files = create_par2_set(
            std::slice::from_ref(&f1),
            dir.path(),
            "zc_noop",
            slice_size as u64,
            &[(0, 2)],
        )
        .unwrap();
        let set = load_par2_files(&par2_files)
            .unwrap()
            .into_values()
            .next()
            .unwrap();

        let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
        assert!(!vrep.needs_repair);

        let rrep = repair_par2_set(&set, dir.path(), &vrep, true).unwrap();
        assert_eq!(rrep.repaired_slices, 0);
        assert!(rrep.verified_after_repair);
        assert!(rrep.all_zero_copy_renames);
        assert_eq!(rrep.disk_read_bytes, 0);
        assert_eq!(rrep.stripes, 0);
        assert_eq!(rrep.stripe_size, 0);
        assert_eq!(rrep.read_ms, 0);
        assert_eq!(rrep.gf_ms, 0);
        assert_eq!(rrep.write_ms, 0);
        assert_eq!(rrep.sync_ms, 0);
        assert!(rrep.zero_copy_renames.is_empty());
        assert!(rrep.repaired_files.is_empty());
    }
}

#[test]
fn test_multi_mib_slice_single_pass_repair_and_telemetry() {
    let dir = tempdir().unwrap();
    let slice_size = 3 * 1024 * 1024usize; // 3 MiB slices (typical large Usenet PAR2)
    let f1 = dir.path().join("movie.part01.rar");
    let f2 = dir.path().join("movie.part02.rar");

    // File 1: 4 full 3 MiB slices (12 MiB); File 2: 2 full slices + partial tail slice (~7.2 MiB)
    let data1 = make_deterministic_bytes(0xA1B2_C3D4_E5F6_0718, 4 * slice_size);
    let tail_len = 1_234_567usize;
    let data2 = make_deterministic_bytes(0x5D4E_3F2A_1B0C_9D8E, 2 * slice_size + tail_len);
    std::fs::write(&f1, &data1).unwrap();
    std::fs::write(&f2, &data2).unwrap();

    let par2_paths = create_par2_set(
        &[f1.clone(), f2.clone()],
        dir.path(),
        "single_pass_3mib",
        slice_size as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set = load_par2_files(&par2_paths)
        .unwrap()
        .into_values()
        .next()
        .unwrap();

    // Corrupt m = 4 slices across both files, including the trailing partial slice of f2.
    let mut bad1 = data1.clone();
    bad1[1024..2048].fill(0xFE); // f1 slice 0
    bad1[2 * slice_size + 512..2 * slice_size + 1024].fill(0xED); // f1 slice 2
    std::fs::write(&f1, &bad1).unwrap();

    let mut bad2 = data2.clone();
    bad2[slice_size + 64..slice_size + 320].fill(0xDC); // f2 slice 1
    bad2[2 * slice_size + 128..2 * slice_size + 640].fill(0xCB); // f2 partial tail slice 2
    std::fs::write(&f2, &bad2).unwrap();

    let vrep = verify_par2_set(&set, dir.path(), None).unwrap();
    assert!(vrep.needs_repair);
    assert!(vrep.repairable);
    assert_eq!(vrep.missing_or_damaged_slices, 4);

    let rrep = repair_par2_set_with_limits(&set, dir.path(), &vrep, true, 0, 256).unwrap();
    assert_eq!(rrep.repaired_slices, 4);
    assert!(rrep.verified_after_repair);
    assert_eq!(
        rrep.stripes, 1,
        "3 MiB slices with m=4 and 256 MiB budget must execute in 1 single sequential pass"
    );
    assert_eq!(rrep.stripe_size, slice_size);
    // Single-pass reads only the 3 intact slices once (2 in f1 + 1 in f2), zero strided reread!
    assert_eq!(rrep.disk_read_bytes, (3 * slice_size) as u64);
    assert_eq!(std::fs::read(&f1).unwrap(), data1);
    assert_eq!(std::fs::read(&f2).unwrap(), data2);

    // Verify serde roundtrip + backwards-compatible deserialization when telemetry fields are omitted.
    let json = serde_json::to_string(&rrep).unwrap();
    let decoded: Par2RepairReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.stripes, 1);
    assert_eq!(decoded.stripe_size, slice_size);
    assert_eq!(decoded.read_ms, rrep.read_ms);
    assert_eq!(decoded.gf_ms, rrep.gf_ms);
    assert_eq!(decoded.write_ms, rrep.write_ms);
    assert_eq!(decoded.sync_ms, rrep.sync_ms);

    let legacy_json = r#"{
        "set_id": "deadbeef",
        "repaired_slices": 2,
        "repaired_files": ["a.bin"],
        "in_place": true,
        "verified_after_repair": true
    }"#;
    let legacy: Par2RepairReport = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.stripes, 0);
    assert_eq!(legacy.stripe_size, 0);
    assert_eq!(legacy.read_ms, 0);
    assert_eq!(legacy.gf_ms, 0);
    assert_eq!(legacy.write_ms, 0);
    assert_eq!(legacy.sync_ms, 0);
}
