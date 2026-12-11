use super::*;

#[tokio::test]
async fn test_extensionless_containers_with_nested_par2_missing_seg0_not_misclassified() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner");
    let outer_dir = tmp.path().join("outer");
    std::fs::create_dir_all(&inner_dir).unwrap();
    std::fs::create_dir_all(&outer_dir).unwrap();

    // Build a real multi-packet inner PAR2 volume covering `movie.mkv`, then align `movie.mkv` so
    // `nested.par2` sits at a 4-byte-aligned offset inside the `-m0` RAR5 archive.
    let base_movie = test_deterministic_payload(0x0EC7_0001, 20 * 1024);
    let base_movie_path = inner_dir.join("movie.mkv");
    std::fs::write(&base_movie_path, &base_movie).unwrap();
    let probe_par2 = create_par2_set(
        std::slice::from_ref(&base_movie_path),
        &inner_dir,
        "probe",
        4096,
        &[(0, 4)],
    )
    .unwrap();
    let probe_rec = std::fs::read(&probe_par2[1]).unwrap();
    let probe_rar_vols = create_rar5_volumes(
        &[
            ("movie.mkv", base_movie.as_slice()),
            ("nested.par2", probe_rec.as_slice()),
        ],
        &inner_dir,
        &["probe_align.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let probe_rar = std::fs::read(&probe_rar_vols[0]).unwrap();
    let probe_off = probe_rar
        .windows(8)
        .position(|w| w == b"PAR2\0PKT")
        .unwrap();
    let align_pad = (4 - (probe_off % 4)) % 4;
    let movie = test_deterministic_payload(0x0EC7_0001, 20 * 1024 + align_pad);
    std::fs::write(&base_movie_path, &movie).unwrap();
    let inner_par2_paths = create_par2_set(
        std::slice::from_ref(&base_movie_path),
        &inner_dir,
        "inner",
        4096,
        &[(0, 4)],
    )
    .unwrap();
    let inner_par2_rec = std::fs::read(&inner_par2_paths[1]).unwrap();

    // (1) Extensionless `.tar` containing `[movie.mkv, nested.par2]` missing seg 0 (and seg 0 + last)
    // WITH outer PAR2 -> outer PAR2 must repair & rename to `release.tar` without misclassifying it
    // as a PAR2 file.
    let tar_bytes = build_ustar_fixture(&[
        ("movie.mkv", movie.as_slice()),
        ("nested.par2", inner_par2_rec.as_slice()),
    ]);
    let tar_path = outer_dir.join("release.tar");
    std::fs::write(&tar_path, &tar_bytes).unwrap();
    let outer_tar_par2 = create_par2_set(
        std::slice::from_ref(&tar_path),
        &outer_dir,
        "outer_tar",
        4096,
        &[(0, 10)],
    )
    .unwrap();
    let outer_tar_idx = std::fs::read(&outer_tar_par2[0]).unwrap();
    let outer_tar_rec = std::fs::read(&outer_tar_par2[1]).unwrap();

    for (label, drop_last, serial) in [
        ("tar_seg0_serial", false, true),
        ("tar_seg0_last_parallel", true, false),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("ec_container_{label}"),
            &[
                ("t0a1r2b3", tar_bytes.as_slice(), 8192),
                ("outer_tar.par2", outer_tar_idx.as_slice(), 16 * 1024),
                (
                    "outer_tar.vol00+10.par2",
                    outer_tar_rec.as_slice(),
                    16 * 1024,
                ),
            ],
        );
        assert!(file_mids[0].len() >= 4);
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        if drop_last {
            assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());
        }

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            serial,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("EcContainer_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: outer PAR2 must repair damaged extensionless .tar containing nested .par2: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), movie);
        assert!(!final_dir.join("t0a1r2b3").exists());
        assert!(!final_dir.join("release.tar").exists());
        assert!(!final_dir.join("nested.par2").exists());
        srv.abort();
    }

    // (2) Extensionless `.tar` containing nested `.par2` missing seg 0 with NO outer PAR2 recovery
    // MUST fail with `"Download failed - Not on your server(s)"`.
    {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "ec_tar_seg0_no_par2",
            &[("t0a1r2b3", tar_bytes.as_slice(), 8192)],
        );
        assert!(bodies.remove(&file_mids[0][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_tar_no_par2"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "ec_tar_seg0_no_par2.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("EcTarSeg0NoPar2".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let failed = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            failed.status,
            JobStatus::Failed,
            "extensionless .tar containing nested .par2 missing seg 0 without outer PAR2 must fail"
        );
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
        srv.abort();
    }

    // (3) Extensionless `-m0` stored RAR5 archive containing 4-byte-aligned `[movie.mkv, nested.par2]`
    // missing BOTH seg 0 AND seg last (wiping HEAD_ENDARC and truncating nested.par2!) with outer
    // PAR2 -> outer PAR2 must repair & rename `release.rar`, unpack cleanly, and deliver `movie.mkv`.
    let rar_vols = create_rar5_volumes(
        &[
            ("movie.mkv", movie.as_slice()),
            ("nested.par2", inner_par2_rec.as_slice()),
        ],
        &outer_dir,
        &["release.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    let rar_bytes = std::fs::read(&rar_vols[0]).unwrap();
    let nested_off = rar_bytes
        .windows(8)
        .position(|w| w == b"PAR2\0PKT")
        .unwrap();
    assert_eq!(
        nested_off % 4,
        0,
        "nested.par2 inside -m0 RAR5 must be 4-byte aligned to test container header guard"
    );

    let outer_rar_par2 = create_par2_set(
        std::slice::from_ref(&rar_vols[0]),
        &outer_dir,
        "outer_rar",
        4096,
        &[(0, 10)],
    )
    .unwrap();
    let outer_rar_idx = std::fs::read(&outer_rar_par2[0]).unwrap();
    let outer_rar_rec = std::fs::read(&outer_rar_par2[1]).unwrap();

    for (label, serial) in [
        ("m0_rar5_seg0_last_serial", true),
        ("m0_rar5_seg0_last_parallel", false),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("ec_{label}"),
            &[
                ("r0a1r2m0", rar_bytes.as_slice(), 8192),
                ("outer_rar.par2", outer_rar_idx.as_slice(), 16 * 1024),
                (
                    "outer_rar.vol00+10.par2",
                    outer_rar_rec.as_slice(),
                    16 * 1024,
                ),
            ],
        );
        assert!(file_mids[0].len() >= 4);
        // Drop BOTH seg 0 AND seg last of the extensionless `-m0` RAR5 archive.
        assert!(bodies.remove(&file_mids[0][0]).is_some());
        assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            serial,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                &format!("{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("Ec_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: outer PAR2 must repair extensionless -m0 RAR5 missing seg 0 + last and unpack movie.mkv: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        let final_dir = done.final_dir.unwrap();
        assert_eq!(std::fs::read(final_dir.join("movie.mkv")).unwrap(), movie);
        assert!(!final_dir.join("r0a1r2m0").exists());
        srv.abort();
    }
}

#[tokio::test]
async fn test_obfuscated_containers_with_wiped_inner_par2_header_mode_a_b_c_complete() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::{create_par2_set, load_par2_files};

    let tmp = tempfile::tempdir().unwrap();

    // =========================================================================
    // Mode A (ec3_tarb_seg0_seg16): Obfuscated `.tar` holding `notes.txt`,
    // `extra.dat`, `inner.par2`, `inner.vol00+04.par2`, protected by an outer
    // obfuscated PAR2 set (`z9x8c7v6` + `m5n6b7v8`). Missing BOTH seg 0 AND the
    // interior segment covering the TAR headers before `inner.par2` /
    // `inner.vol00+04.par2` causes `is_par2_file_path` to heuristically classify
    // the damaged `.tar` as a PAR2 file containing `inner_set_id < outer_set_id`
    // with fewer recovery slices than input slices.
    // Primary outer PAR2 MUST run first, repair & rename `t5y6u7i8 -> tb_*.tar`,
    // skip the stale heuristic-only inner set, unpack, verify nested PAR2, and
    // publish `notes.txt` + `extra.dat` byte-for-byte.
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_a_inner");
        let outer_dir = tmp.path().join("mode_a_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let notes = test_deterministic_payload(0x0EC3_A001, 4096);
        let extra = test_deterministic_payload(0x0EC3_A002, 32 * 1024);
        let notes_path = inner_dir.join("notes.txt");
        let extra_path = inner_dir.join("extra.dat");
        std::fs::write(&notes_path, &notes).unwrap();
        std::fs::write(&extra_path, &extra).unwrap();

        let inner_par2_paths = create_par2_set(
            &[notes_path, extra_path],
            &inner_dir,
            "inner",
            4096,
            &[(0, 4)],
        )
        .unwrap();
        let inner_idx = std::fs::read(&inner_par2_paths[0]).unwrap();
        let inner_vol = std::fs::read(&inner_par2_paths[1]).unwrap();
        let inner_sid = *load_par2_files(&inner_par2_paths)
            .unwrap()
            .keys()
            .next()
            .unwrap();

        let tar_bytes = build_ustar_fixture(&[
            ("notes.txt", notes.as_slice()),
            ("extra.dat", extra.as_slice()),
            ("inner.par2", inner_idx.as_slice()),
            ("inner.vol00+04.par2", inner_vol.as_slice()),
        ]);

        // Deterministically choose a canonical `.tar` filename whose outer PAR2
        // `set_id` sorts AFTER `inner_sid` (`inner_sid < outer_sid`) so Mode A
        // would run the bogus inner heuristic set first without batch ordering.
        let mut chosen_outer = None;
        for attempt in 0u32..128 {
            let candidate_name = format!("tb_{attempt}.tar");
            let candidate_path = outer_dir.join(&candidate_name);
            std::fs::write(&candidate_path, &tar_bytes).unwrap();
            let base = format!("outer_a_{attempt}");
            let par2_paths = create_par2_set(
                std::slice::from_ref(&candidate_path),
                &outer_dir,
                &base,
                4096,
                &[(0, 16)],
            )
            .unwrap();
            let outer_sid = *load_par2_files(&par2_paths).unwrap().keys().next().unwrap();
            if inner_sid < outer_sid {
                chosen_outer = Some((
                    candidate_name,
                    outer_sid,
                    std::fs::read(&par2_paths[0]).unwrap(),
                    std::fs::read(&par2_paths[1]).unwrap(),
                ));
                break;
            }
        }
        let (canonical_tar_name, outer_sid, outer_idx, outer_vol) = chosen_outer
            .expect("must find canonical .tar name with inner_sid < outer_sid for Mode A");
        assert!(inner_sid < outer_sid);

        // Locate the TAR header immediately before `inner.par2` and verify that
        // dropping seg 0 + the interior 4096-byte segment covering both
        // `inner.par2`'s and `inner.vol00+04.par2`'s TAR headers makes
        // `is_par2_file_path` heuristically classify the damaged `.tar` as PAR2.
        let seg_sz = 4096usize;
        let inner_idx_off = tar_bytes
            .windows(inner_idx.len())
            .position(|w| w == inner_idx.as_slice())
            .unwrap();
        let inner_tar_hdr_off = inner_idx_off - 512;
        let interior_seg = inner_tar_hdr_off / seg_sz;
        assert!(interior_seg > 0);

        let mut damaged_tar = tar_bytes.clone();
        damaged_tar[0..seg_sz].fill(0);
        let int_start = interior_seg * seg_sz;
        let int_end = ((interior_seg + 1) * seg_sz).min(damaged_tar.len());
        damaged_tar[int_start..int_end].fill(0);
        let probe_damaged = tmp.path().join("t5y6u7i8_mode_a_probe");
        std::fs::write(&probe_damaged, &damaged_tar).unwrap();
        assert!(
            crate::postproc::is_par2_file_path(&probe_damaged),
            "Mode A fixture must trigger zero-prefixed heuristic PAR2 classification on damaged .tar"
        );
        let probe_sets = load_par2_files(&[probe_damaged]).unwrap();
        let probe_inner = probe_sets
            .get(&inner_sid)
            .expect("Mode A damaged .tar must expose inner PAR2 set");
        assert!(
            probe_inner.recovery_slices.len() < probe_inner.total_input_slices(),
            "Mode A fixture must have fewer inner recovery slices ({}) than input slices ({})",
            probe_inner.recovery_slices.len(),
            probe_inner.total_input_slices()
        );

        for (label, serial) in [("mode_a_tar_serial", true), ("mode_a_tar_parallel", false)] {
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                label,
                &[
                    ("t5y6u7i8", tar_bytes.as_slice(), seg_sz),
                    ("z9x8c7v6", outer_idx.as_slice(), 16 * 1024),
                    ("m5n6b7v8", outer_vol.as_slice(), 16 * 1024),
                ],
            );
            assert!(bodies.remove(&file_mids[0][0]).is_some());
            assert!(bodies.remove(&file_mids[0][interior_seg]).is_some());

            let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let engine = NzbEngine::new(make_obf_par2_test_config(
                &tmp.path().join(format!("data_{label}")),
                port,
                serial,
            ))
            .unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{label}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("ModeA_{label}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();

            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{label}: outer PAR2 must repair & rename {canonical_tar_name} before skipping bogus inner set: fail_message={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            let final_dir = done.final_dir.unwrap();
            assert_eq!(std::fs::read(final_dir.join("notes.txt")).unwrap(), notes);
            assert_eq!(std::fs::read(final_dir.join("extra.dat")).unwrap(), extra);
            assert!(!final_dir.join("t5y6u7i8").exists());
            assert!(!final_dir.join(&canonical_tar_name).exists());
            assert!(!final_dir.join("inner.par2").exists());
            assert!(!final_dir.join("inner.vol00+04.par2").exists());
            assert!(!final_dir.join("z9x8c7v6").exists());
            assert!(!final_dir.join("m5n6b7v8").exists());
            let inner_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                inner_sid[0], inner_sid[1], inner_sid[2], inner_sid[3]
            );
            let outer_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                outer_sid[0], outer_sid[1], outer_sid[2], outer_sid[3]
            );
            let all_actions: Vec<&str> = done
                .stage_log
                .iter()
                .flat_map(|s| s.actions.iter().map(String::as_str))
                .collect();
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {outer_short}:"))),
                "{label}: expected outer PAR2 set {outer_short} verification in stage_log={:?}",
                done.stage_log
            );
            assert!(
                !all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {inner_short}:"))),
                "{label}: stale heuristic inner PAR2 set {inner_short} must be skipped in outer Step 1: stage_log={:?}",
                done.stage_log
            );
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("Nested PAR2 set {inner_short}:"))),
                "{label}: expected nested PAR2 set {inner_short} verification after unpack: stage_log={:?}",
                done.stage_log
            );
            srv.abort();
        }
    }

    // =========================================================================
    // Mode B (ec3_m0b16k_seg0_67_last / ec4_zxa_seg0_last): Obfuscated stored
    // (`-m0`) RAR5 archive holding `notes.txt`, `extra.dat`, `inner.par2`,
    // `inner.vol00+07.par2`, protected by an outer obfuscated PAR2 set with
    // `outer_sid < inner_sid`. Missing seg 0 + the interior segment covering the
    // RAR `HEAD_FILE` before `inner.par2` / `inner.vol00+07.par2` + the final
    // segment (wiping `HEAD_ENDARC`) makes `is_par2_file_path` classify the
    // damaged RAR as a heuristic PAR2 file whose inner set is repairable
    // (`available_recovery_slices >= total_input_slices`).
    // Without skipping/pruning stale heuristic sets after the outer set renames
    // `r7t8y9u0 -> m0b_*.rar`, `repair_par2_set` opens `r7t8y9u0` -> ENOENT ->
    // job enters `Paused`. With the fix, job MUST complete cleanly.
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_b_inner");
        let outer_dir = tmp.path().join("mode_b_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let seg_sz = 4096usize;
        let notes = test_deterministic_payload(0x0EC3_B001, 4096);
        let notes_path = inner_dir.join("notes.txt");
        let extra_path = inner_dir.join("extra.dat");
        std::fs::write(&notes_path, &notes).unwrap();

        // Probe once to determine the exact `extra.dat` length (within 8193..=16000
        // so `total_input_slices <= 5` and RAR5 vint header sizes stay constant)
        // that simultaneously gives:
        //   - 4-byte-aligned `inner.vol00+07.par2` offset inside the `-m0` RAR5
        //   - `inner.par2` HEAD_FILE + body + `inner.vol00+07.par2` HEAD_FILE all
        //     inside one interior 4096-byte segment
        //   - a short trailing final segment (32..=72 bytes) wiping HEAD_ENDARC
        //     while leaving Main/FileDesc/IFSC and >= 5 RecvSlic packets intact.
        let probe_extra = test_deterministic_payload(0x0EC3_B002, 9216);
        std::fs::write(&extra_path, &probe_extra).unwrap();
        let probe_par2 = create_par2_set(
            &[notes_path.clone(), extra_path.clone()],
            &inner_dir,
            "probe_b",
            4096,
            &[(0, 7)],
        )
        .unwrap();
        let probe_idx = std::fs::read(&probe_par2[0]).unwrap();
        let probe_vol = std::fs::read(&probe_par2[1]).unwrap();
        let probe_rar_path = create_rar5_volumes(
            &[
                ("notes.txt", notes.as_slice()),
                ("extra.dat", probe_extra.as_slice()),
                ("inner.par2", probe_idx.as_slice()),
                ("inner.vol00+07.par2", probe_vol.as_slice()),
            ],
            &inner_dir,
            &["probe_b.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let probe_rar = std::fs::read(&probe_rar_path[0]).unwrap();
        let probe_idx_off = probe_rar
            .windows(probe_idx.len())
            .position(|w| w == probe_idx.as_slice())
            .unwrap();
        let probe_vol_off = probe_rar[probe_idx_off + probe_idx.len()..]
            .windows(8)
            .position(|w| w == b"PAR2\0PKT")
            .unwrap()
            + probe_idx_off
            + probe_idx.len();
        let align_rem = (4 - (probe_vol_off % 4)) % 4;
        let mut target_extra_len = None;
        for delta in (align_rem..=6000).step_by(4) {
            let cand_len = 9216 + delta;
            if cand_len > 12288 {
                continue;
            }
            let cand_total = probe_rar.len() + delta;
            let tail = cand_total % seg_sz;
            if !(32..=72).contains(&tail) {
                continue;
            }
            let cand_idx_hdr = (probe_idx_off + delta).saturating_sub(64);
            let cand_vol_off = probe_vol_off + delta;
            if cand_idx_hdr / seg_sz == cand_vol_off / seg_sz {
                target_extra_len = Some(cand_len);
                break;
            }
        }
        let extra_len = target_extra_len
            .expect("must find aligned extra.dat length for Mode B -m0 RAR5 fixture");
        let extra = test_deterministic_payload(0x0EC3_B002, extra_len);
        std::fs::write(&extra_path, &extra).unwrap();

        let inner_par2_paths = create_par2_set(
            &[notes_path, extra_path],
            &inner_dir,
            "inner",
            4096,
            &[(0, 7)],
        )
        .unwrap();
        let inner_idx = std::fs::read(&inner_par2_paths[0]).unwrap();
        let inner_vol = std::fs::read(&inner_par2_paths[1]).unwrap();
        let inner_sid = *load_par2_files(&inner_par2_paths)
            .unwrap()
            .keys()
            .next()
            .unwrap();

        // Pick a canonical `.rar` filename whose outer PAR2 `set_id` sorts
        // BEFORE `inner_sid` (`outer_sid < inner_sid`) to exercise Mode B.
        let mut chosen_outer = None;
        for attempt in 0u32..128 {
            let candidate_name = format!("m0b_{attempt}.rar");
            let rar_vols = create_rar5_volumes(
                &[
                    ("notes.txt", notes.as_slice()),
                    ("extra.dat", extra.as_slice()),
                    ("inner.par2", inner_idx.as_slice()),
                    ("inner.vol00+07.par2", inner_vol.as_slice()),
                ],
                &outer_dir,
                std::slice::from_ref(&candidate_name),
                false,
                None,
            )
            .unwrap();
            let base = format!("outer_b_{attempt}");
            let par2_paths = create_par2_set(
                std::slice::from_ref(&rar_vols[0]),
                &outer_dir,
                &base,
                4096,
                &[(0, 16)],
            )
            .unwrap();
            let outer_sid = *load_par2_files(&par2_paths).unwrap().keys().next().unwrap();
            if outer_sid < inner_sid {
                chosen_outer = Some((
                    candidate_name,
                    outer_sid,
                    std::fs::read(&rar_vols[0]).unwrap(),
                    std::fs::read(&par2_paths[0]).unwrap(),
                    std::fs::read(&par2_paths[1]).unwrap(),
                ));
                break;
            }
        }
        let (canonical_rar_name, outer_sid, rar_bytes, outer_idx, outer_vol) = chosen_outer
            .expect("must find canonical .rar name with outer_sid < inner_sid for Mode B");
        assert!(outer_sid < inner_sid);

        let idx_off = rar_bytes
            .windows(inner_idx.len())
            .position(|w| w == inner_idx.as_slice())
            .unwrap();
        let vol_off = rar_bytes[idx_off + inner_idx.len()..]
            .windows(8)
            .position(|w| w == b"PAR2\0PKT")
            .unwrap()
            + idx_off
            + inner_idx.len();
        assert_eq!(vol_off % 4, 0);
        let interior_seg = vol_off / seg_sz;
        let last_seg = rar_bytes.len().div_ceil(seg_sz) - 1;
        assert!(interior_seg > 0 && interior_seg < last_seg);

        let mut damaged_rar = rar_bytes.clone();
        damaged_rar[0..seg_sz].fill(0);
        let rar_int_end = ((interior_seg + 1) * seg_sz).min(damaged_rar.len());
        damaged_rar[interior_seg * seg_sz..rar_int_end].fill(0);
        damaged_rar[last_seg * seg_sz..].fill(0);
        let probe_damaged = tmp.path().join("r7t8y9u0_mode_b_probe");
        std::fs::write(&probe_damaged, &damaged_rar).unwrap();
        assert!(
            crate::postproc::is_par2_file_path(&probe_damaged),
            "Mode B fixture must trigger zero-prefixed heuristic PAR2 classification on damaged -m0 RAR5"
        );
        let probe_sets = load_par2_files(&[probe_damaged]).unwrap();
        let probe_inner = probe_sets
            .get(&inner_sid)
            .expect("Mode B damaged -m0 RAR5 must expose inner PAR2 set");
        assert!(
            probe_inner.recovery_slices.len() >= probe_inner.total_input_slices(),
            "Mode B fixture must have enough inner recovery slices ({}) for repairable=true (input={})",
            probe_inner.recovery_slices.len(),
            probe_inner.total_input_slices()
        );

        for (label, serial) in [("mode_b_rar_serial", true), ("mode_b_rar_parallel", false)] {
            let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
                label,
                &[
                    ("r7t8y9u0", rar_bytes.as_slice(), seg_sz),
                    ("z9x8c7v6", outer_idx.as_slice(), 16 * 1024),
                    ("m5n6b7v8", outer_vol.as_slice(), 16 * 1024),
                ],
            );
            assert!(bodies.remove(&file_mids[0][0]).is_some());
            assert!(bodies.remove(&file_mids[0][interior_seg]).is_some());
            assert!(bodies.remove(file_mids[0].last().unwrap()).is_some());

            let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
            let engine = NzbEngine::new(make_obf_par2_test_config(
                &tmp.path().join(format!("data_{label}")),
                port,
                serial,
            ))
            .unwrap();
            let nzo_id = engine
                .add_nzb_bytes(
                    &format!("{label}.nzb"),
                    nzb_xml.as_bytes(),
                    AddJobOptions {
                        name: Some(format!("ModeB_{label}")),
                        pp: Some(PostProcessLevel::Delete),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
                .nzo_ids[0]
                .clone();

            engine.run_until_idle().await.unwrap();

            let done = engine.get_job(&nzo_id).unwrap().unwrap();
            assert_eq!(
                done.status,
                JobStatus::Completed,
                "{label}: outer PAR2 must repair & rename {canonical_rar_name} without ENOENT/Paused from stale inner set: fail_message={:?}, stage_log={:?}",
                done.fail_message,
                done.stage_log
            );
            assert!(done.fail_message.is_empty());
            let final_dir = done.final_dir.unwrap();
            assert_eq!(std::fs::read(final_dir.join("notes.txt")).unwrap(), notes);
            assert_eq!(std::fs::read(final_dir.join("extra.dat")).unwrap(), extra);
            assert!(!final_dir.join("r7t8y9u0").exists());
            assert!(!final_dir.join(&canonical_rar_name).exists());
            assert!(!final_dir.join("inner.par2").exists());
            assert!(!final_dir.join("inner.vol00+07.par2").exists());
            assert!(!final_dir.join("z9x8c7v6").exists());
            assert!(!final_dir.join("m5n6b7v8").exists());
            let inner_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                inner_sid[0], inner_sid[1], inner_sid[2], inner_sid[3]
            );
            let outer_short = format!(
                "{:02x}{:02x}{:02x}{:02x}",
                outer_sid[0], outer_sid[1], outer_sid[2], outer_sid[3]
            );
            let all_actions: Vec<&str> = done
                .stage_log
                .iter()
                .flat_map(|s| s.actions.iter().map(String::as_str))
                .collect();
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {outer_short}:"))),
                "{label}: expected outer PAR2 set {outer_short} verification in stage_log={:?}",
                done.stage_log
            );
            assert!(
                !all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("PAR2 set {inner_short}:"))),
                "{label}: stale heuristic inner PAR2 set {inner_short} must be skipped in outer Step 1: stage_log={:?}",
                done.stage_log
            );
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.starts_with(&format!("Nested PAR2 set {inner_short}:"))),
                "{label}: expected nested PAR2 set {inner_short} verification after unpack: stage_log={:?}",
                done.stage_log
            );
            srv.abort();
        }
    }

    // =========================================================================
    // Mode C (Publish safety): A non-archive protected target file claimed by
    // an outer primary PAR2 set that starts with zero bytes + valid PAR2 packet
    // chain (so `is_par2_file_path` returns true) MUST NOT be mistakenly
    // dropped as a PAR2 file during Step 3 publish in `PostProcessLevel::Delete`.
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_c_inner");
        let outer_dir = tmp.path().join("mode_c_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let dummy_payload = test_deterministic_payload(0x0EC3_C001, 8192);
        let dummy_path = inner_dir.join("inner_data.bin");
        std::fs::write(&dummy_path, &dummy_payload).unwrap();
        let inner_par2_paths = create_par2_set(
            std::slice::from_ref(&dummy_path),
            &inner_dir,
            "embedded",
            4096,
            &[(0, 1)],
        )
        .unwrap();
        let embedded_par2 = std::fs::read(&inner_par2_paths[1]).unwrap();

        // Extensionless protected target starting with 64 zero bytes followed by
        // a contiguous PAR2 packet chain so `is_par2_file_path` returns `true`.
        let mut zero_blob = vec![0u8; 64];
        zero_blob.extend_from_slice(&embedded_par2);
        let target_path = outer_dir.join("payload_blob");
        std::fs::write(&target_path, &zero_blob).unwrap();
        assert!(
            crate::postproc::is_par2_file_path(&target_path),
            "Mode C target must match heuristic is_par2_file_path to test publish guard"
        );

        let outer_par2 = create_par2_set(
            std::slice::from_ref(&target_path),
            &outer_dir,
            "outer_c",
            4096,
            &[(0, 4)],
        )
        .unwrap();
        let outer_idx = std::fs::read(&outer_par2[0]).unwrap();
        let outer_vol = std::fs::read(&outer_par2[1]).unwrap();

        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            "mode_c_publish",
            &[
                ("payload_blob", zero_blob.as_slice(), 4096),
                ("outer_c.par2", outer_idx.as_slice(), 16 * 1024),
                ("outer_c.vol00+04.par2", outer_vol.as_slice(), 16 * 1024),
            ],
        );

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_mode_c"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "mode_c_publish.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("ModeCPublishGuard".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "Mode C: protected zero-prefixed target must complete and be published: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("payload_blob")).unwrap(),
            zero_blob,
            "Mode C: claimed protected target file must NOT be dropped as a PAR2 file during publish"
        );
        assert!(!final_dir.join("outer_c.par2").exists());
        assert!(!final_dir.join("outer_c.vol00+04.par2").exists());
        srv.abort();
    }
}

#[tokio::test]
async fn test_primary_set_zero_slice_donor_does_not_prune_heuristic_set() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::yenc::encode_yenc;

    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("src_a");
    let src_b = tmp.path().join("src_b");
    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();

    // Set A (primary `.par2` + recovery vol): protects `a_sparse.bin` (4 x 4 KiB slices)
    // where slice 1 (`[4096..8192)`) is an all-zero slice.
    let slice_sz = 4096usize;
    let mut a_sparse = test_deterministic_payload(0x0A5A_0001, 4 * slice_sz);
    a_sparse[slice_sz..2 * slice_sz].fill(0);
    let a_path = src_a.join("a_sparse.bin");
    std::fs::write(&a_path, &a_sparse).unwrap();
    let par2_a = create_par2_set(
        std::slice::from_ref(&a_path),
        &src_a,
        "set_a",
        slice_sz as u64,
        &[(0, 4)],
    )
    .unwrap();
    let set_a_idx = std::fs::read(&par2_a[0]).unwrap();
    let set_a_vol = std::fs::read(&par2_a[1]).unwrap();

    // Set B (heuristic-only: NO offset-0 `.par2`, ONLY an obfuscated extensionless recovery
    // volume `rec_b` missing seg 0 of length 8192 >= Set A's slice_size so `[0..8192)` is all
    // zeros): protects `b_data.bin` (16 KiB, non-zero, 2 KiB segments so dropping 1 segment leaves
    // only a 2 KiB zero hole and `rec_b` is the sole 4 KiB zero donor in `work_dir`).
    let b_data = test_deterministic_payload(0x0B5B_0002, 4 * slice_sz);
    assert!(
        !b_data.windows(slice_sz).any(|w| w.iter().all(|&b| b == 0)),
        "b_data must not accidentally contain a 4 KiB zero run"
    );
    let b_path = src_b.join("b_data.bin");
    std::fs::write(&b_path, &b_data).unwrap();
    let par2_b = create_par2_set(
        std::slice::from_ref(&b_path),
        &src_b,
        "set_b",
        slice_sz as u64,
        &[(0, 8)],
    )
    .unwrap();
    let rec_b_bytes = std::fs::read(&par2_b[1]).unwrap();
    assert!(rec_b_bytes.len() > 24 * 1024);

    // Sanity-check that `rec_b` missing seg 0 (8 KiB zero prefix) is heuristically classified as
    // a PAR2 file (not primary).
    let mut probe_rec_b = rec_b_bytes.clone();
    probe_rec_b[0..8192].fill(0);
    let probe_rec_b_path = tmp.path().join("rec_b_probe");
    std::fs::write(&probe_rec_b_path, &probe_rec_b).unwrap();
    assert!(
        crate::postproc::is_par2_file_path(&probe_rec_b_path),
        "zero-prefixed rec_b must classify as heuristic PAR2"
    );

    for (label, a_nzb_name, drop_a_seg0) in [
        ("canonical_a", "a_sparse.bin", false),
        ("obfuscated_a", "obf_a_sparse", false),
        ("obfuscated_a_missing_seg0", "zz_obf_a", true),
    ] {
        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            &format!("zero_donor_{label}"),
            &[
                ("set_a.par2", set_a_idx.as_slice(), 16 * 1024),
                ("set_a.vol00+04.par2", set_a_vol.as_slice(), 16 * 1024),
                (a_nzb_name, a_sparse.as_slice(), slice_sz),
                ("rec_b", rec_b_bytes.as_slice(), 8192),
                ("b_data.bin", b_data.as_slice(), 2048),
            ],
        );

        if drop_a_seg0 {
            // Also drop seg 0 of `zz_obf_a` (breaking `hash_16k`) so Step 2b scans `rec_b`
            // alphabetically before `zz_obf_a`.
            assert!(bodies.remove(&file_mids[2][0]).is_some());
        }

        // Corrupt segment 1 (the all-zero slice `[4096..8192)`) of `a_sparse.bin` with valid yEnc
        // non-zero bytes so Phase 1 flags slice 1 damaged and Phase 2 matches it against `rec_b@0`.
        let corrupt_chunk = vec![0xA5u8; slice_sz];
        let corrupt_yenc = encode_yenc(
            &corrupt_chunk,
            a_nzb_name,
            128,
            Some((
                2,
                4,
                (slice_sz + 1) as u64,
                (2 * slice_sz) as u64,
                a_sparse.len() as u64,
                None,
            )),
        );
        bodies.insert(file_mids[2][1].clone(), corrupt_yenc);

        // Drop seg 0 of `rec_b` so `[0..8192)` is zero-filled on disk (heuristic-only PAR2 volume).
        assert!(bodies.remove(&file_mids[3][0]).is_some());
        // Drop 1 segment (2 KiB) of `b_data.bin` so Set B MUST repair `b_data.bin`.
        assert!(bodies.remove(&file_mids[4][2]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join(format!("data_{label}")),
            port,
            true,
        ))
        .unwrap();

        let nzo_id = engine
            .add_nzb_bytes(
                &format!("zero_donor_{label}.nzb"),
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some(format!("ZeroDonor_{label}")),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "{label}: both primary Set A and heuristic-only Set B must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let all_actions: Vec<&str> = done
            .stage_log
            .iter()
            .flat_map(|s| s.actions.iter().map(String::as_str))
            .collect();
        if !drop_a_seg0 {
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.contains("a_sparse.bin") && a.contains("0 recovery slices needed")),
                "{label}: expected Set A to borrow the missing all-zero slice from rec_b via Phase 2 (0 recovery slices needed), stage_log={:?}",
                done.stage_log
            );
        } else {
            assert!(
                all_actions
                    .iter()
                    .any(|a| a.contains("a_sparse.bin") && a.contains("Repaired 1 slice(s)")),
                "{label}: expected Set A to repair only seg 0 via RS while borrowing slice 1 from rec_b, stage_log={:?}",
                done.stage_log
            );
        }
        assert!(
            all_actions
                .iter()
                .any(|a| a.contains("b_data.bin") && a.contains("Repaired 1 slice(s)")),
            "{label}: expected heuristic-only Set B to repair b_data.bin, stage_log={:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("a_sparse.bin")).unwrap(),
            a_sparse,
            "{label}: a_sparse.bin must be repaired and published byte-for-byte intact"
        );
        assert_eq!(
            std::fs::read(final_dir.join("b_data.bin")).unwrap(),
            b_data,
            "{label}: b_data.bin must be repaired by heuristic-only Set B and published intact"
        );
        assert!(
            !final_dir.join("rec_b").exists(),
            "{label}: heuristic PAR2 recovery volume rec_b must NOT be published under Delete PP"
        );
        assert!(!final_dir.join("set_a.par2").exists());
        assert!(!final_dir.join("set_a.vol00+04.par2").exists());
        srv.abort();
    }
}

#[tokio::test]
async fn test_intact_extensionless_zero_prefixed_non_fs_image_with_embedded_par2_published_intact()
{
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_par2");
    std::fs::create_dir_all(&inner_dir).unwrap();

    // Build an embedded PAR2 set for an unrelated dummy file inside the disk image.
    let dummy_payload = test_deterministic_payload(0x0E4E_1001, 8192);
    let dummy_path = inner_dir.join("inner_secret.bin");
    std::fs::write(&dummy_path, &dummy_payload).unwrap();
    let inner_par2_paths = create_par2_set(
        std::slice::from_ref(&dummy_path),
        &inner_dir,
        "inner_embed",
        4096,
        &[(0, 2)],
    )
    .unwrap();
    let embedded_par2 = std::fs::read(&inner_par2_paths[1]).unwrap();

    // Construct an extensionless binary image with:
    // - 64 KiB leading zeros (NO ext4 / GPT / Btrfs / ISO / UDF signature!),
    // - 8 KiB arbitrary non-FS binary data (4-byte aligned),
    // - embedded valid PAR2 recovery volume bytes,
    // - 4 KiB trailing zero padding.
    // Standalone `is_par2_file_path` WILL classify this as heuristic PAR2 (proving the architectural
    // intact-download bypass is what protects it!), while `is_primary_par2_file_path` returns false.
    let mut raw_image = vec![0u8; 64 * 1024];
    raw_image.extend_from_slice(&test_deterministic_payload(0x0E4E_2002, 8192));
    raw_image.extend_from_slice(&embedded_par2);
    raw_image.extend_from_slice(&vec![0u8; 4096]);

    let probe_path = tmp.path().join("raw_disk_blob_probe");
    std::fs::write(&probe_path, &raw_image).unwrap();
    assert!(
        crate::postproc::is_par2_file_path(&probe_path),
        "standalone heuristic is_par2_file_path must match raw_image so this test proves the intact-download guard"
    );
    assert!(
        !crate::postproc::is_primary_par2_file_path(&probe_path),
        "is_primary_par2_file_path must reject zero-prefixed raw_image"
    );

    // =========================================================================
    // Part A: 100%-intact extensionless zero-prefixed image with embedded PAR2
    // and NO outer PAR2 set at all. Must complete with ZERO PAR2 verify/repair
    // triggered and be published byte-for-byte intact under Delete PP.
    // =========================================================================
    {
        let (nzb_xml, bodies, _file_mids) = build_multi_seg_nzb_fixture(
            "intact_extless_zero_img",
            &[("raw_disk_blob", raw_image.as_slice(), 16 * 1024)],
        );

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_part_a"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "intact_extless_zero_img.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("IntactExtlessZeroImg".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "Part A: intact extensionless zero-prefixed image must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        assert!(
            !done
                .stage_log
                .iter()
                .any(|s| matches!(s.name.as_str(), "Verify" | "Repair")),
            "Part A: ZERO PAR2 verify/repair must be triggered on an intact zero-prefixed image without outer PAR2, stage_log={:?}",
            done.stage_log
        );
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("raw_disk_blob")).unwrap(),
            raw_image,
            "Part A: intact extensionless zero-prefixed image must be published byte-for-byte intact under Delete PP"
        );
        assert!(
            !final_dir.join("inner_secret.bin").exists(),
            "Part A: embedded PAR2 must never be run to fabricate inner_secret.bin"
        );
        srv.abort();
    }

    // =========================================================================
    // Part B: Same intact extensionless image alongside a REAL damaged data file
    // (`real_data.bin`, missing 1 segment) AND a REAL extensionless PAR2 recovery
    // volume (`extless_rec`, missing seg 0 -> zero-prefixed on disk!).
    // Verifies that:
    // 1. `extless_rec` (missing seg 0) IS still detected, repairs `real_data.bin`,
    //    and is deleted under Delete PP.
    // 2. `raw_disk_blob` (intact, 0 missing segs) is NOT misclassified as PAR2
    //    and is published byte-for-byte intact alongside `real_data.bin`.
    // =========================================================================
    {
        let outer_dir = tmp.path().join("outer_real_par2");
        std::fs::create_dir_all(&outer_dir).unwrap();
        let real_data = test_deterministic_payload(0x0E4E_3003, 16 * 1024);
        let real_data_path = outer_dir.join("real_data.bin");
        std::fs::write(&real_data_path, &real_data).unwrap();
        let real_par2 = create_par2_set(
            std::slice::from_ref(&real_data_path),
            &outer_dir,
            "real_set",
            4096,
            &[(0, 8)],
        )
        .unwrap();
        let extless_rec_bytes = std::fs::read(&real_par2[1]).unwrap();
        assert!(extless_rec_bytes.len() > 16 * 1024);

        let (nzb_xml, mut bodies, file_mids) = build_multi_seg_nzb_fixture(
            "mixed_intact_img_and_missing_seg0_par2",
            &[
                ("raw_disk_blob", raw_image.as_slice(), 16 * 1024),
                ("real_data.bin", real_data.as_slice(), 4096),
                ("extless_rec", extless_rec_bytes.as_slice(), 4096),
            ],
        );

        // Drop 1 segment of `real_data.bin` (requiring PAR2 repair).
        assert!(bodies.remove(&file_mids[1][1]).is_some());
        // Drop segment 0 of `extless_rec` (so it starts with 4 KiB zeros on disk).
        assert!(bodies.remove(&file_mids[2][0]).is_some());

        let (port, _requested, srv) = spawn_obf_par2_mock_nntp(bodies).await;
        let engine = NzbEngine::new(make_obf_par2_test_config(
            &tmp.path().join("data_part_b"),
            port,
            true,
        ))
        .unwrap();
        let nzo_id = engine
            .add_nzb_bytes(
                "mixed_intact_img_and_missing_seg0_par2.nzb",
                nzb_xml.as_bytes(),
                AddJobOptions {
                    name: Some("MixedIntactImgAndMissingSeg0Par2".into()),
                    pp: Some(PostProcessLevel::Delete),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .nzo_ids[0]
            .clone();

        engine.run_until_idle().await.unwrap();

        let done = engine.get_job(&nzo_id).unwrap().unwrap();
        assert_eq!(
            done.status,
            JobStatus::Completed,
            "Part B: job with intact zero-prefixed image + damaged data + extensionless PAR2 missing seg 0 must complete: fail_message={:?}, stage_log={:?}",
            done.fail_message,
            done.stage_log
        );
        assert!(done.fail_message.is_empty());
        assert!(done.published);
        let final_dir = done.final_dir.unwrap();
        assert_eq!(
            std::fs::read(final_dir.join("real_data.bin")).unwrap(),
            real_data,
            "Part B: real_data.bin must be repaired by extensionless PAR2 missing seg 0"
        );
        assert_eq!(
            std::fs::read(final_dir.join("raw_disk_blob")).unwrap(),
            raw_image,
            "Part B: intact raw_disk_blob must still be published byte-for-byte intact"
        );
        assert!(
            !final_dir.join("extless_rec").exists(),
            "Part B: real extensionless PAR2 recovery volume must be deleted under Delete PP"
        );
        assert!(
            !final_dir.join("inner_secret.bin").exists(),
            "Part B: embedded PAR2 inside intact raw_disk_blob must never run"
        );
        srv.abort();
    }
}
