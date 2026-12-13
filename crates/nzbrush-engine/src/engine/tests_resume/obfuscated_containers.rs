use super::*;
use nzbrush_core::archive::create_rar5_volumes;
use nzbrush_core::par2::{create_par2_set, load_par2_files};

fn make_container_engine(srv: &MockNntpTestServer, serial: bool) -> TestEngine {
    if serial {
        TestEngine::with_serial_nntp(srv)
    } else {
        TestEngine::with_nntp(srv)
    }
}

fn par2_short_sid(sid: &[u8; 16]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}", sid[0], sid[1], sid[2], sid[3])
}

struct RepairedExtlessContainerCase<'a> {
    tag: &'a str,
    nzb_filename: &'a str,
    job_name: &'a str,
    serial: bool,
    container_obf_name: &'a str,
    container_bytes: &'a [u8],
    drop_segs: &'a [usize],
    outer_idx_entry: (&'a str, &'a [u8]),
    outer_rec_entry: (&'a str, &'a [u8]),
    expected_movie: &'a [u8],
    absent_files: &'a [&'a str],
}

async fn assert_repaired_extensionless_container_case(case: RepairedExtlessContainerCase<'_>) {
    assert!(case.container_bytes.chunks(8192).len() >= 4);
    let (nzb_xml, bodies) = NzbFixtureBuilder::new(case.tag)
        .add_file(
            NzbFileSpec::new(case.container_obf_name, case.container_bytes, 8192)
                .drop_articles(case.drop_segs),
        )
        .file(case.outer_idx_entry.0, case.outer_idx_entry.1, 16 * 1024)
        .file(case.outer_rec_entry.0, case.outer_rec_entry.1, 16 * 1024)
        .build()
        .into_xml_and_bodies();

    let srv = MockNntpTestServer::spawn(bodies).await;
    let engine = make_container_engine(&srv, case.serial);
    let nzo_id = engine
        .add_simple_and_run_idle(
            case.nzb_filename,
            &nzb_xml,
            case.job_name,
            PostProcessLevel::Delete,
        )
        .await;

    let (_done, final_dir) = engine.assert_published(&nzo_id);
    assert_eq!(
        std::fs::read(final_dir.join("movie.mkv")).unwrap(),
        case.expected_movie
    );
    for absent in case.absent_files {
        assert!(!final_dir.join(absent).exists());
    }
}

struct WipedInnerHeaderCase<'a> {
    labels: [(&'a str, bool); 2],
    job_prefix: &'a str,
    container_obf_name: &'a str,
    canonical_name: &'a str,
    inner_vol_name: &'a str,
    container_bytes: &'a [u8],
    seg_sz: usize,
    drop_segs: &'a [usize],
    outer_idx: &'a [u8],
    outer_vol: &'a [u8],
    notes: &'a [u8],
    extra: &'a [u8],
    inner_sid: [u8; 16],
    outer_sid: [u8; 16],
}

async fn assert_wiped_inner_header_container_cases(case: &WipedInnerHeaderCase<'_>) {
    let inner_short = par2_short_sid(&case.inner_sid);
    let outer_short = par2_short_sid(&case.outer_sid);

    for (label, serial) in case.labels {
        let (nzb_xml, bodies) = NzbFixtureBuilder::new(label)
            .add_file(
                NzbFileSpec::new(case.container_obf_name, case.container_bytes, case.seg_sz)
                    .drop_articles(case.drop_segs),
            )
            .file("z9x8c7v6", case.outer_idx, 16 * 1024)
            .file("m5n6b7v8", case.outer_vol, 16 * 1024)
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = make_container_engine(&srv, serial);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("{label}.nzb"),
                &nzb_xml,
                &format!("{}_{label}", case.job_prefix),
                PostProcessLevel::Delete,
            )
            .await;

        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("notes.txt")).unwrap(),
            case.notes
        );
        assert_eq!(
            std::fs::read(final_dir.join("extra.dat")).unwrap(),
            case.extra
        );
        for absent in [
            case.container_obf_name,
            case.canonical_name,
            "inner.par2",
            case.inner_vol_name,
            "z9x8c7v6",
            "m5n6b7v8",
        ] {
            assert!(!final_dir.join(absent).exists());
        }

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
    }
}

#[tokio::test]
async fn test_extensionless_containers_with_nested_par2_missing_seg0_not_misclassified() {
    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner");
    let outer_dir = tmp.path().join("outer");
    std::fs::create_dir_all(&inner_dir).unwrap();
    std::fs::create_dir_all(&outer_dir).unwrap();

    // Build a real multi-packet inner PAR2 volume covering `movie.mkv`, then align `movie.mkv` so
    // `nested.par2` sits at a 4-byte-aligned offset inside the `-m0` RAR5 archive.
    let base_movie = deterministic_payload(0x0EC7_0001, 20 * 1024);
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
    let movie = deterministic_payload(0x0EC7_0001, 20 * 1024 + align_pad);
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
    let tar_bytes = build_ustar_tar(&[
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
    let tar_last_seg = tar_bytes.len().div_ceil(8192) - 1;

    for (label, drop_last, serial) in [
        ("tar_seg0_serial", false, true),
        ("tar_seg0_last_parallel", true, false),
    ] {
        let drops: &[usize] = if drop_last { &[0, tar_last_seg] } else { &[0] };
        assert_repaired_extensionless_container_case(RepairedExtlessContainerCase {
            tag: &format!("ec_container_{label}"),
            nzb_filename: &format!("{label}.nzb"),
            job_name: &format!("EcContainer_{label}"),
            serial,
            container_obf_name: "t0a1r2b3",
            container_bytes: &tar_bytes,
            drop_segs: drops,
            outer_idx_entry: ("outer_tar.par2", &outer_tar_idx),
            outer_rec_entry: ("outer_tar.vol00+10.par2", &outer_tar_rec),
            expected_movie: &movie,
            absent_files: &["t0a1r2b3", "release.tar", "nested.par2"],
        })
        .await;
    }

    // (2) Extensionless `.tar` containing nested `.par2` missing seg 0 with NO outer PAR2 recovery
    // MUST fail with `"Download failed - Not on your server(s)"`.
    {
        let (nzb_xml, bodies) = NzbFixtureBuilder::new("ec_tar_seg0_no_par2")
            .add_file(NzbFileSpec::new("t0a1r2b3", &tar_bytes, 8192).drop_articles(&[0]))
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_serial_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "ec_tar_seg0_no_par2.nzb",
                &nzb_xml,
                "EcTarSeg0NoPar2",
                PostProcessLevel::Delete,
            )
            .await;

        let failed = engine.assert_failed(&nzo_id);
        assert_eq!(
            failed.fail_message,
            "Download failed - Not on your server(s)"
        );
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
    let rar_last_seg = rar_bytes.len().div_ceil(8192) - 1;

    for (label, serial) in [
        ("m0_rar5_seg0_last_serial", true),
        ("m0_rar5_seg0_last_parallel", false),
    ] {
        assert_repaired_extensionless_container_case(RepairedExtlessContainerCase {
            tag: &format!("ec_{label}"),
            nzb_filename: &format!("{label}.nzb"),
            job_name: &format!("Ec_{label}"),
            serial,
            container_obf_name: "r0a1r2m0",
            container_bytes: &rar_bytes,
            drop_segs: &[0, rar_last_seg],
            outer_idx_entry: ("outer_rar.par2", &outer_rar_idx),
            outer_rec_entry: ("outer_rar.vol00+10.par2", &outer_rar_rec),
            expected_movie: &movie,
            absent_files: &["r0a1r2m0"],
        })
        .await;
    }
}

#[tokio::test]
async fn test_obfuscated_containers_with_wiped_inner_par2_header_mode_a_b_c_complete() {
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

        let notes = deterministic_payload(0x0EC3_A001, 4096);
        let extra = deterministic_payload(0x0EC3_A002, 32 * 1024);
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

        let tar_bytes = build_ustar_tar(&[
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

        assert_wiped_inner_header_container_cases(&WipedInnerHeaderCase {
            labels: [("mode_a_tar_serial", true), ("mode_a_tar_parallel", false)],
            job_prefix: "ModeA",
            container_obf_name: "t5y6u7i8",
            canonical_name: &canonical_tar_name,
            inner_vol_name: "inner.vol00+04.par2",
            container_bytes: &tar_bytes,
            seg_sz,
            drop_segs: &[0, interior_seg],
            outer_idx: &outer_idx,
            outer_vol: &outer_vol,
            notes: &notes,
            extra: &extra,
            inner_sid,
            outer_sid,
        })
        .await;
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
    // =========================================================================
    {
        let inner_dir = tmp.path().join("mode_b_inner");
        let outer_dir = tmp.path().join("mode_b_outer");
        std::fs::create_dir_all(&inner_dir).unwrap();
        std::fs::create_dir_all(&outer_dir).unwrap();

        let seg_sz = 4096usize;
        let notes = deterministic_payload(0x0EC3_B001, 4096);
        let notes_path = inner_dir.join("notes.txt");
        let extra_path = inner_dir.join("extra.dat");
        std::fs::write(&notes_path, &notes).unwrap();

        let probe_extra = deterministic_payload(0x0EC3_B002, 9216);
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
        let extra = deterministic_payload(0x0EC3_B002, extra_len);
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

        assert_wiped_inner_header_container_cases(&WipedInnerHeaderCase {
            labels: [("mode_b_rar_serial", true), ("mode_b_rar_parallel", false)],
            job_prefix: "ModeB",
            container_obf_name: "r7t8y9u0",
            canonical_name: &canonical_rar_name,
            inner_vol_name: "inner.vol00+07.par2",
            container_bytes: &rar_bytes,
            seg_sz,
            drop_segs: &[0, interior_seg, last_seg],
            outer_idx: &outer_idx,
            outer_vol: &outer_vol,
            notes: &notes,
            extra: &extra,
            inner_sid,
            outer_sid,
        })
        .await;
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

        let dummy_payload = deterministic_payload(0x0EC3_C001, 8192);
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

        let (nzb_xml, bodies) = NzbFixtureBuilder::new("mode_c_publish")
            .file("payload_blob", &zero_blob, 4096)
            .file("outer_c.par2", &outer_idx, 16 * 1024)
            .file("outer_c.vol00+04.par2", &outer_vol, 16 * 1024)
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_serial_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "mode_c_publish.nzb",
                &nzb_xml,
                "ModeCPublishGuard",
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("payload_blob")).unwrap(),
            zero_blob,
            "Mode C: claimed protected target file must NOT be dropped as a PAR2 file during publish"
        );
        assert!(!final_dir.join("outer_c.par2").exists());
        assert!(!final_dir.join("outer_c.vol00+04.par2").exists());
    }
}

#[tokio::test]
async fn test_primary_set_zero_slice_donor_does_not_prune_heuristic_set() {
    let tmp = tempfile::tempdir().unwrap();
    let src_a = tmp.path().join("src_a");
    let src_b = tmp.path().join("src_b");
    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();

    // Set A (primary `.par2` + recovery vol): protects `a_sparse.bin` (4 x 4 KiB slices)
    // where slice 1 (`[4096..8192)`) is an all-zero slice.
    let slice_sz = 4096usize;
    let mut a_sparse = deterministic_payload(0x0A5A_0001, 4 * slice_sz);
    a_sparse[slice_sz..2 * slice_sz].fill(0);
    let a_full_crc = crc32fast::hash(&a_sparse);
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

    // Corrupt slice 1 (`[4096..8192)`) with non-zero bytes while preserving the original file CRC
    // on the final segment so Phase 1 flags slice 1 damaged and Phase 2 matches it against `rec_b@0`.
    let mut corrupt_a_sparse = a_sparse.clone();
    corrupt_a_sparse[slice_sz..2 * slice_sz].fill(0xA5);

    // Set B (heuristic-only: NO offset-0 `.par2`, ONLY an obfuscated extensionless recovery
    // volume `rec_b` missing seg 0 of length 8192 >= Set A's slice_size so `[0..8192)` is all
    // zeros): protects `b_data.bin` (16 KiB, non-zero, 2 KiB segments so dropping 1 segment leaves
    // only a 2 KiB zero hole and `rec_b` is the sole 4 KiB zero donor in `work_dir`).
    let b_data = deterministic_payload(0x0B5B_0002, 4 * slice_sz);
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
        let a_drops: &[usize] = if drop_a_seg0 { &[0] } else { &[] };
        let (nzb_xml, bodies) = NzbFixtureBuilder::new(&format!("zero_donor_{label}"))
            .file("set_a.par2", &set_a_idx, 16 * 1024)
            .file("set_a.vol00+04.par2", &set_a_vol, 16 * 1024)
            .add_file(
                NzbFileSpec::new(a_nzb_name, &corrupt_a_sparse, slice_sz)
                    .last_part_file_crc(Some(a_full_crc))
                    .drop_articles(a_drops),
            )
            .add_file(NzbFileSpec::new("rec_b", &rec_b_bytes, 8192).drop_articles(&[0]))
            .add_file(NzbFileSpec::new("b_data.bin", &b_data, 2048).drop_articles(&[2]))
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_serial_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                &format!("zero_donor_{label}.nzb"),
                &nzb_xml,
                &format!("ZeroDonor_{label}"),
                PostProcessLevel::Delete,
            )
            .await;

        let (done, final_dir) = engine.assert_published(&nzo_id);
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
        for absent in ["rec_b", "set_a.par2", "set_a.vol00+04.par2"] {
            assert!(!final_dir.join(absent).exists());
        }
    }
}

#[tokio::test]
async fn test_intact_extensionless_zero_prefixed_non_fs_image_with_embedded_par2_published_intact()
{
    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_par2");
    std::fs::create_dir_all(&inner_dir).unwrap();

    // Build an embedded PAR2 set for an unrelated dummy file inside the disk image.
    let dummy_payload = deterministic_payload(0x0E4E_1001, 8192);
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

    // Extensionless binary image with 64 KiB leading zeros (NO FS signature), 8 KiB non-FS data,
    // embedded valid PAR2 recovery volume bytes, and 4 KiB trailing zeros.
    let mut raw_image = vec![0u8; 64 * 1024];
    raw_image.extend_from_slice(&deterministic_payload(0x0E4E_2002, 8192));
    raw_image.extend_from_slice(&embedded_par2);
    raw_image.resize(raw_image.len() + 4096, 0);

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

    // Part A: 100%-intact extensionless zero-prefixed image with embedded PAR2 and NO outer PAR2.
    {
        let (nzb_xml, bodies) = NzbFixtureBuilder::new("intact_extless_zero_img")
            .file("raw_disk_blob", &raw_image, 16 * 1024)
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_serial_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "intact_extless_zero_img.nzb",
                &nzb_xml,
                "IntactExtlessZeroImg",
                PostProcessLevel::Delete,
            )
            .await;

        let (done, final_dir) = engine.assert_published(&nzo_id);
        assert!(
            !done
                .stage_log
                .iter()
                .any(|s| matches!(s.name.as_str(), "Verify" | "Repair")),
            "Part A: ZERO PAR2 verify/repair must be triggered on an intact zero-prefixed image without outer PAR2, stage_log={:?}",
            done.stage_log
        );
        assert_eq!(
            std::fs::read(final_dir.join("raw_disk_blob")).unwrap(),
            raw_image,
            "Part A: intact extensionless zero-prefixed image must be published byte-for-byte intact under Delete PP"
        );
        assert!(
            !final_dir.join("inner_secret.bin").exists(),
            "Part A: embedded PAR2 must never be run to fabricate inner_secret.bin"
        );
    }

    // Part B: Same intact extensionless image alongside a REAL damaged data file (`real_data.bin`,
    // missing 1 segment) AND a REAL extensionless PAR2 recovery volume (`extless_rec`, missing seg 0).
    {
        let outer_dir = tmp.path().join("outer_real_par2");
        std::fs::create_dir_all(&outer_dir).unwrap();
        let real_data = deterministic_payload(0x0E4E_3003, 16 * 1024);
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

        let (nzb_xml, bodies) = NzbFixtureBuilder::new("mixed_intact_img_and_missing_seg0_par2")
            .file("raw_disk_blob", &raw_image, 16 * 1024)
            .add_file(NzbFileSpec::new("real_data.bin", &real_data, 4096).drop_articles(&[1]))
            .add_file(NzbFileSpec::new("extless_rec", &extless_rec_bytes, 4096).drop_articles(&[0]))
            .build()
            .into_xml_and_bodies();

        let srv = MockNntpTestServer::spawn(bodies).await;
        let engine = TestEngine::with_serial_nntp(&srv);
        let nzo_id = engine
            .add_simple_and_run_idle(
                "mixed_intact_img_and_missing_seg0_par2.nzb",
                &nzb_xml,
                "MixedIntactImgAndMissingSeg0Par2",
                PostProcessLevel::Delete,
            )
            .await;

        let (_done, final_dir) = engine.assert_published(&nzo_id);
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
    }
}
