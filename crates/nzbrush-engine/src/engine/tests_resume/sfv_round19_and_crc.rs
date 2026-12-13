use super::*;
use nzbrush_core::archive::create_rar5_volumes;
use nzbrush_core::rar_recovery::append_rar5_recovery_record;
use nzbrush_core::yenc::encode_yenc;

fn pp_tag(pp_level: PostProcessLevel) -> &'static str {
    match pp_level {
        PostProcessLevel::Repair => "repair",
        PostProcessLevel::Unpack => "unpack",
        PostProcessLevel::Delete => "delete",
        _ => unreachable!(),
    }
}

fn make_rar5_4vol_set(seed: u64) -> (Vec<u8>, [Vec<u8>; 4]) {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let payload = deterministic_payload(seed, 64 * 1024);
    let vol_names: Vec<String> = (1..=4).map(|i| format!("nr.part{i}.rar")).collect();
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let bytes = [
        std::fs::read(&vols[0]).unwrap(),
        std::fs::read(&vols[1]).unwrap(),
        std::fs::read(&vols[2]).unwrap(),
        std::fs::read(&vols[3]).unwrap(),
    ];
    (payload, bytes)
}

async fn run_sfv_case(
    tag: &str,
    bodies: HashMap<String, Vec<u8>>,
    nzb_xml: &str,
    pp_level: PostProcessLevel,
    serial: bool,
    direct_unpack: Option<bool>,
) -> (TestEngine, String) {
    let srv = MockNntpTestServer::spawn(bodies).await;
    let mut builder = TestEngine::builder().default_pp(PostProcessLevel::Delete);
    builder = if serial {
        builder.serial_server(&srv)
    } else {
        builder.server(&srv, 2)
    };
    if let Some(du) = direct_unpack {
        builder = builder.direct_unpack(du);
    }
    let engine = builder.configure(|c| c.sfv_check = true).build();
    let nzo_id = engine
        .add_simple_and_run_idle(
            &format!("{tag}.nzb"),
            nzb_xml,
            &format!("Case_{tag}"),
            pp_level,
        )
        .await;
    (engine, nzo_id)
}

fn assert_failed_empty_complete(engine: &TestEngine, nzo_id: &str, tag: &str) -> JobRecord {
    let done = engine.assert_failed(nzo_id);
    assert!(
        !done.fail_message.is_empty(),
        "{tag}: failed job must record a fail_message"
    );
    assert!(!done.published, "{tag}: failed job must not be published");
    let complete_dir = engine.complete_dir();
    assert!(
        !complete_dir.exists() || std::fs::read_dir(complete_dir).unwrap().next().is_none(),
        "{tag}: complete_dir must remain empty on failed job"
    );
    done
}

fn assert_single_extracted_bin(final_dir: &Path, expected_payload: &[u8], tag: &str) {
    let bin_files: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    assert_eq!(
        bin_files.len(),
        1,
        "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {bin_files:?}"
    );
    assert_eq!(
        std::fs::read(&bin_files[0]).unwrap(),
        expected_payload,
        "{tag}: extracted payload must be byte-exact"
    );
}

fn assert_rar5_4vol_published_for_pp(
    tag: &str,
    final_dir: &Path,
    pp_level: PostProcessLevel,
    vols: &[&[u8]; 4],
    payload: &[u8],
) {
    assert!(
        !final_dir.join("nr.part2.1.rar").exists(),
        "{tag}: published dir must NOT contain stray nr.part2.1.rar"
    );
    let entries: Vec<PathBuf> = std::fs::read_dir(final_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let bin_files: Vec<&PathBuf> = entries
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("bin"))
        .collect();
    let mut published_rars: Vec<String> = entries
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|name| name.ends_with(".rar"))
        .collect();
    published_rars.sort();

    let canonical_rars = [
        "nr.part1.rar",
        "nr.part2.rar",
        "nr.part3.rar",
        "nr.part4.rar",
    ];
    let assert_vols_intact = || {
        assert_eq!(
            published_rars.as_slice(),
            canonical_rars.as_slice(),
            "{tag}: {pp_level:?} must publish only the 4 canonical RAR volumes"
        );
        for (vol_name, expected_bytes) in [
            ("nr.part1.rar", vols[0]),
            ("nr.part2.rar", vols[1]),
            ("nr.part3.rar", vols[2]),
            ("nr.part4.rar", vols[3]),
        ] {
            assert_eq!(
                std::fs::read(final_dir.join(vol_name)).unwrap(),
                expected_bytes,
                "{tag}: published {vol_name} must match intact original byte-for-byte"
            );
        }
    };

    match pp_level {
        PostProcessLevel::Repair => {
            assert!(
                bin_files.is_empty(),
                "{tag}: pp=Repair must not unpack .bin files, got {bin_files:?}"
            );
            assert_vols_intact();
        }
        PostProcessLevel::Unpack => {
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
            );
            assert_eq!(
                std::fs::read(bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            assert_vols_intact();
        }
        PostProcessLevel::Delete => {
            assert_eq!(
                bin_files.len(),
                1,
                "{tag}: expected 1 extracted .bin file in {final_dir:?}, got {entries:?}"
            );
            assert_eq!(
                std::fs::read(bin_files[0]).unwrap(),
                payload,
                "{tag}: extracted payload must be byte-exact"
            );
            assert!(
                published_rars.is_empty(),
                "{tag}: pp=Delete must remove all .rar files, got {published_rars:?}"
            );
        }
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn test_sfv_absent_primary_and_all_zero_verified_primary_recovery_f2_f2b() {
    // F2 (`v_dm_miss`): non-archive `x.bin` posted twice (8 segments each); ALL 8/8 segments of
    // primary `x.bin` return 430 (absent on disk), `x.1.bin` intact + `x.sfv` listing `x.bin <crc>`
    // -> Completed at Repair, Unpack, and Delete with canonical `x.bin` byte-exact and NO `x.1.bin`.
    let x_data = deterministic_payload(0x5346_1911, 32 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Non-archive SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for pp_level in [
        PostProcessLevel::Repair,
        PostProcessLevel::Unpack,
        PostProcessLevel::Delete,
    ] {
        let tag = format!("v_dm_miss_{}", pp_tag(pp_level));
        let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
            &tag,
            &[
                ("x.bin", &x_data, 4096),
                ("x.bin", &x_data, 4096),
                ("x.sfv", &x_sfv, 4096),
            ],
        );
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        for mid in &file_mids[0] {
            assert!(
                bodies.remove(mid).is_some(),
                "{tag}: missing expected segment {mid} for primary x.bin"
            );
        }

        let (engine, nzo_id) = run_sfv_case(&tag, bodies, &nzb_xml, pp_level, false, None).await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(
            std::fs::read(final_dir.join("x.bin")).unwrap(),
            x_data,
            "{tag}: published canonical x.bin must match byte-for-byte"
        );
        assert!(
            !final_dir.join("x.1.bin").exists(),
            "{tag}: published dir must NOT contain stray x.1.bin"
        );
    }

    // F2 negative (`o_dm_miss_nosfv`): same absent primary `x.bin` + intact `x.1.bin` WITHOUT
    // `x.sfv` (and no PAR2) at `pp=Delete` -> MUST FAIL and publish nothing.
    {
        let tag = "o_dm_miss_nosfv";
        let (nzb_xml, mut bodies, file_mids) =
            build_yenc_nzb(tag, &[("x.bin", &x_data, 4096), ("x.bin", &x_data, 4096)]);
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        for mid in &file_mids[0] {
            assert!(bodies.remove(mid).is_some());
        }
        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Delete, false, None).await;
        assert_failed_empty_complete(&engine, &nzo_id, tag);
    }

    // F2 (`v_miss`, `v_case_miss`, `v_sub_miss`): 4-vol RAR5 with ALL segments of primary
    // `nr.part2.rar` returning 430 (absent on disk), `nr.part2.1.rar` intact + `nr.sfv` listing
    // `nr.part2.rar` / `NR.PART2.RAR` / `sub\nr.part2.rar` -> Completed across Repair/Unpack/Delete
    // with direct_unpack off and on.
    {
        let (payload, [v1, v2, v3, v4]) = make_rar5_4vol_set(0x5346_1912);
        let (c1, c2, c3, c4) = (
            crc32fast::hash(&v1),
            crc32fast::hash(&v2),
            crc32fast::hash(&v3),
            crc32fast::hash(&v4),
        );
        let sfv_miss = format!(
            "; RAR5 exact SFV\r\n\
             nr.part1.rar {c1:08x}\r\n\
             nr.part2.rar {c2:08x}\r\n\
             nr.part3.rar {c3:08x}\r\n\
             nr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();
        let sfv_case_miss = format!(
            "; RAR5 uppercase SFV\r\n\
             NR.PART1.RAR {c1:08x}\r\n\
             NR.PART2.RAR {c2:08x}\r\n\
             NR.PART3.RAR {c3:08x}\r\n\
             NR.PART4.RAR {c4:08x}\r\n"
        )
        .into_bytes();
        let sfv_sub_miss = format!(
            "; RAR5 subpath SFV\r\n\
             sub\\nr.part1.rar {c1:08x}\r\n\
             sub\\nr.part2.rar {c2:08x}\r\n\
             sub\\nr.part3.rar {c3:08x}\r\n\
             sub\\nr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();

        for (sfv_tag, sfv_bytes) in [
            ("v_miss", sfv_miss.as_slice()),
            ("v_case_miss", sfv_case_miss.as_slice()),
            ("v_sub_miss", sfv_sub_miss.as_slice()),
        ] {
            for pp_level in [
                PostProcessLevel::Repair,
                PostProcessLevel::Unpack,
                PostProcessLevel::Delete,
            ] {
                for direct_unpack in [false, true] {
                    let du_tag = if direct_unpack { "du_on" } else { "du_off" };
                    let tag = format!("{sfv_tag}_{}_{du_tag}", pp_tag(pp_level));
                    let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
                        &tag,
                        &[
                            ("nr.part1.rar", &v1, 4096),
                            ("nr.part2.rar", &v2, 4096),
                            ("nr.part2.rar", &v2, 4096),
                            ("nr.part3.rar", &v3, 4096),
                            ("nr.part4.rar", &v4, 4096),
                            ("nr.sfv", sfv_bytes, 4096),
                        ],
                    );
                    assert!(
                        file_mids[1].len() >= 3,
                        "{tag}: expected >= 3 segments in primary nr.part2.rar"
                    );
                    for mid in &file_mids[1] {
                        assert!(bodies.remove(mid).is_some());
                    }

                    let (engine, nzo_id) =
                        run_sfv_case(&tag, bodies, &nzb_xml, pp_level, true, Some(direct_unpack))
                            .await;
                    let (_done, final_dir) = engine.assert_published(&nzo_id);
                    assert_rar5_4vol_published_for_pp(
                        &tag,
                        &final_dir,
                        pp_level,
                        &[&v1, &v2, &v3, &v4],
                        &payload,
                    );
                }
            }
        }
    }

    // F2b (`x_zz0` & `x_zz1`): 8-segment `x.bin` whose first 4 segments (0..16 KiB) are ALL ZERO
    // bytes and last 4 segments (16..32 KiB) are non-zero, posted twice + `x.sfv` listing
    // `x.bin <crc>`. When primary `x.bin` drops segs 4..7 (`x_zz0`) or segs 3..7 (`x_zz1`), all
    // verified segments on disk are all-zero yet match SFV-verified `x.1.bin` -> Completed with
    // canonical `x.bin` byte-exact and NO `x.1.bin`.
    let mut zz_data = vec![0u8; 32 * 1024];
    let zz_tail = deterministic_payload(0x5346_192b, 16 * 1024);
    assert!(zz_tail.iter().any(|&b| b != 0));
    zz_data[16 * 1024..].copy_from_slice(&zz_tail);
    let zz_crc = crc32fast::hash(&zz_data);
    let zz_sfv = format!("; Zero-prefix SFV\r\nx.bin {zz_crc:08x}\r\n").into_bytes();

    for (case_tag, drop_range) in [("x_zz0", 4..8), ("x_zz1", 3..8)] {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let tag = format!("{case_tag}_{}", pp_tag(pp_level));
            let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
                &tag,
                &[
                    ("x.bin", &zz_data, 4096),
                    ("x.bin", &zz_data, 4096),
                    ("x.sfv", &zz_sfv, 4096),
                ],
            );
            assert_eq!(file_mids[0].len(), 8);
            assert_eq!(file_mids[1].len(), 8);
            for sidx in drop_range.clone() {
                assert!(bodies.remove(&file_mids[0][sidx]).is_some());
            }

            let (engine, nzo_id) =
                run_sfv_case(&tag, bodies, &nzb_xml, pp_level, false, None).await;
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_eq!(
                std::fs::read(final_dir.join("x.bin")).unwrap(),
                zz_data,
                "{tag}: published canonical x.bin must match byte-for-byte"
            );
            assert!(
                !final_dir.join("x.1.bin").exists(),
                "{tag}: published dir must NOT contain stray x.1.bin"
            );
        }
    }

    // F2b negative controls:
    // - `o_zab0_nosfv`: same `x_zz0` layout WITHOUT `x.sfv` -> MUST FAIL.
    // - `w_zab_mismatch_with_sfv`: primary `x.bin` drops segs 4..7 and has different bytes in
    //   verified segment 0 than `x.1.bin`, plus `x.sfv` matching `x.1.bin` -> MUST FAIL.
    let mut zz_primary_mismatch = zz_data.clone();
    zz_primary_mismatch[128] = 0x5a;
    assert_ne!(&zz_primary_mismatch[..4096], &zz_data[..4096]);
    assert_ne!(crc32fast::hash(&zz_primary_mismatch), zz_crc);

    for (base_tag, primary_bytes, with_sfv) in [
        ("o_zab0_nosfv", zz_data.as_slice(), false),
        (
            "w_zab_mismatch_with_sfv",
            zz_primary_mismatch.as_slice(),
            true,
        ),
    ] {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let tag = format!("{base_tag}_{}", pp_tag(pp_level));
            let mut specs: Vec<(&str, &[u8], usize)> =
                vec![("x.bin", primary_bytes, 4096), ("x.bin", &zz_data, 4096)];
            if with_sfv {
                specs.push(("x.sfv", &zz_sfv, 4096));
            }
            let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(&tag, &specs);
            assert_eq!(file_mids[0].len(), 8);
            assert_eq!(file_mids[1].len(), 8);
            for mid in file_mids[0].iter().skip(4) {
                assert!(bodies.remove(mid).is_some());
            }

            let (engine, nzo_id) =
                run_sfv_case(&tag, bodies, &nzb_xml, pp_level, false, None).await;
            assert_failed_empty_complete(&engine, &nzo_id, &tag);
        }
    }
}

#[tokio::test]
async fn test_sfv_round19_p2_1_rar5_rr_zero_hole_drop_and_omit() {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // 64 KiB payload with a 32 KiB all-zero interior region so a 4096-byte segment falls cleanly
    // inside all-zero bytes in the stored RAR5 volume.
    let mut payload = vec![0u8; 64 * 1024];
    payload[..16 * 1024].copy_from_slice(&deterministic_payload(0x5231_9001, 16 * 1024));
    payload[48 * 1024..].copy_from_slice(&deterministic_payload(0x5231_9002, 16 * 1024));

    let vols = create_rar5_volumes(
        &[("zpayload.bin", &payload)],
        &src_dir,
        &["rr.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    append_rar5_recovery_record(&vols[0], 6).unwrap();
    let rr_bytes = std::fs::read(&vols[0]).unwrap();
    let rr_crc = crc32fast::hash(&rr_bytes);
    let rr_sfv = format!("; RAR5 RR SFV\r\nrr.rar {rr_crc:08x}\r\n").into_bytes();

    let seg_sz = 4096usize;
    let num_segs = rr_bytes.len().div_ceil(seg_sz);
    let zero_seg_idx = (1..(num_segs - 1))
        .find(|&sidx| {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(rr_bytes.len());
            rr_bytes[start..end].iter().all(|&b| b == 0)
        })
        .expect("expected an interior all-zero 4096-byte segment in stored RAR5-RR volume");

    // `y_zrr_drop` (missing 430 segment in zero-padding zone) and `y_zrr_omit` (segment omitted
    // from NZB XML completely) across `PostProcessLevel::Unpack` and `PostProcessLevel::Delete`.
    for (mode_tag, omit_from_nzb) in [("y_zrr_drop", false), ("y_zrr_omit", true)] {
        for pp_level in [PostProcessLevel::Unpack, PostProcessLevel::Delete] {
            let tag = format!("{mode_tag}_{}", pp_tag(pp_level));
            let mut rr_spec =
                NzbFileSpec::new("rr.rar", &rr_bytes, seg_sz).drop_articles(&[zero_seg_idx]);
            if omit_from_nzb {
                rr_spec = rr_spec.omit_segments(&[zero_seg_idx]);
            }
            let (nzb_xml, bodies) = NzbFixtureBuilder::new(&tag)
                .add_file(rr_spec)
                .file("rr.sfv", &rr_sfv, seg_sz)
                .build()
                .into_xml_and_bodies();

            let (engine, nzo_id) =
                run_sfv_case(&tag, bodies, &nzb_xml, pp_level, true, Some(false)).await;
            let (done, final_dir) = engine.assert_published(&nzo_id);
            assert!(
                done.stage_log.iter().any(|s| {
                    s.name == "Verify" && s.actions.iter().any(|a| a.contains("SFV verified 1"))
                }),
                "{tag}: expected Verify stage confirming SFV verified 1 file, got {:?}",
                done.stage_log
            );
            assert_single_extracted_bin(&final_dir, &payload, &tag);
            if pp_level == PostProcessLevel::Delete {
                assert!(
                    !final_dir.join("rr.rar").exists(),
                    "{tag}: pp=Delete must remove rr.rar"
                );
            } else {
                assert_eq!(
                    std::fs::read(final_dir.join("rr.rar")).unwrap(),
                    rr_bytes,
                    "{tag}: pp=Unpack must preserve byte-exact rr.rar"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_sfv_round19_p2_2_flat_and_subpath_multi_sfv_any_order() {
    let x_data = deterministic_payload(0x5231_9201, 12 * 1024);
    let y_data = deterministic_payload(0x5231_9202, 12 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let y_crc = crc32fast::hash(&y_data);

    let sfv_cd1 = format!("x.bin {x_crc:08x}\r\n").into_bytes();
    let sfv_cd2 = format!("y.bin {y_crc:08x}\r\n").into_bytes();
    let sfv_rel_mcd = format!("CD1\\x.bin {x_crc:08x}\r\nCD2\\y.bin {y_crc:08x}\r\n").into_bytes();
    let sfv_sub_x = format!("CD1\\x.bin {x_crc:08x}\r\n").into_bytes();

    // 1. `z_mcd` (multi-CD flat + subpath SFVs in BOTH filename orderings) and
    // 2. `y_2form_x` / `y_2formr_x` (flat + subpath SFVs for `x.bin` in both orders)
    //    across Repair & Delete.
    #[allow(clippy::type_complexity)]
    let multi_sfv_pass_cases: Vec<(&str, Vec<(&str, &[u8])>, Vec<(&str, &[u8])>)> = vec![
        (
            "z_mcd_flat_first",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("cd1.sfv", &sfv_cd1),
                ("cd2.sfv", &sfv_cd2),
                ("release.sfv", &sfv_rel_mcd),
            ],
            vec![("x.bin", &x_data), ("y.bin", &y_data)],
        ),
        (
            "z_mcd_sub_first",
            vec![
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("cd1.sfv", &sfv_cd1),
                ("cd2.sfv", &sfv_cd2),
                ("00_release.sfv", &sfv_rel_mcd),
            ],
            vec![("x.bin", &x_data), ("y.bin", &y_data)],
        ),
        (
            "y_2form_x",
            vec![
                ("x.bin", &x_data),
                ("a_flat.sfv", &sfv_cd1),
                ("z_sub.sfv", &sfv_sub_x),
            ],
            vec![("x.bin", &x_data)],
        ),
        (
            "y_2formr_x",
            vec![
                ("x.bin", &x_data),
                ("a_sub.sfv", &sfv_sub_x),
                ("z_flat.sfv", &sfv_cd1),
            ],
            vec![("x.bin", &x_data)],
        ),
    ];

    for (order_tag, files, expected_outputs) in multi_sfv_pass_cases {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let tag = format!("{order_tag}_{}", pp_tag(pp_level));
            let specs: Vec<(&str, &[u8], usize)> = files
                .iter()
                .map(|&(name, data)| (name, data, 4096))
                .collect();
            let (nzb_xml, bodies, _mids) = build_yenc_nzb(&tag, &specs);
            let (engine, nzo_id) =
                run_sfv_case(&tag, bodies, &nzb_xml, pp_level, false, None).await;
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            for &(out_name, expected_bytes) in &expected_outputs {
                assert_eq!(
                    std::fs::read(final_dir.join(out_name)).unwrap(),
                    expected_bytes
                );
            }
        }
    }

    // 3. `y_2form_d2` and `z_2formr_d2`: 4-volume RAR5 where primary `nr.part2.rar` drops
    //    segment 1 while duplicate `nr.part2.1.rar` is intact, with BOTH flat & subpath SFVs in
    //    BOTH filename orders across Repair, Unpack, and Delete.
    {
        let (payload, [v1, v2, v3, v4]) = make_rar5_4vol_set(0x5231_9203);
        let (c1, c2, c3, c4) = (
            crc32fast::hash(&v1),
            crc32fast::hash(&v2),
            crc32fast::hash(&v3),
            crc32fast::hash(&v4),
        );
        let flat_sfv = format!(
            "nr.part1.rar {c1:08x}\r\nnr.part2.rar {c2:08x}\r\nnr.part3.rar {c3:08x}\r\nnr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();
        let sub_sfv = format!(
            "sub\\nr.part1.rar {c1:08x}\r\nsub\\nr.part2.rar {c2:08x}\r\nsub\\nr.part3.rar {c3:08x}\r\nsub\\nr.part4.rar {c4:08x}\r\n"
        )
        .into_bytes();

        for (order_tag, s1_name, s1_bytes, s2_name, s2_bytes) in [
            (
                "y_2form_d2",
                "a_flat.sfv",
                flat_sfv.as_slice(),
                "z_sub.sfv",
                sub_sfv.as_slice(),
            ),
            (
                "z_2formr_d2",
                "a_sub.sfv",
                sub_sfv.as_slice(),
                "z_flat.sfv",
                flat_sfv.as_slice(),
            ),
        ] {
            for pp_level in [
                PostProcessLevel::Repair,
                PostProcessLevel::Unpack,
                PostProcessLevel::Delete,
            ] {
                let tag = format!("{order_tag}_{}", pp_tag(pp_level));
                let (nzb_xml, mut bodies, file_mids) = build_yenc_nzb(
                    &tag,
                    &[
                        ("nr.part1.rar", &v1, 4096),
                        ("nr.part2.rar", &v2, 4096),
                        ("nr.part2.rar", &v2, 4096),
                        ("nr.part3.rar", &v3, 4096),
                        ("nr.part4.rar", &v4, 4096),
                        (s1_name, s1_bytes, 4096),
                        (s2_name, s2_bytes, 4096),
                    ],
                );
                assert!(file_mids[1].len() >= 3);
                assert!(bodies.remove(&file_mids[1][1]).is_some());

                let (engine, nzo_id) =
                    run_sfv_case(&tag, bodies, &nzb_xml, pp_level, true, Some(false)).await;
                let (_done, final_dir) = engine.assert_published(&nzo_id);
                assert_rar5_4vol_published_for_pp(
                    &tag,
                    &final_dir,
                    pp_level,
                    &[&v1, &v2, &v3, &v4],
                    &payload,
                );
            }
        }
    }

    // 4. Negative `z_mcd_missing_cd2_same_crc`: `cd1.sfv` has `x.bin`, `release.sfv` has
    //    `CD1\x.bin` AND `CD2\x.bin` with IDENTICAL CRC, only 1 `x.bin` on disk -> MUST FAIL
    //    in BOTH SFV filename orderings and publish nothing.
    let sfv_rel_same_crc =
        format!("CD1\\x.bin {x_crc:08x}\r\nCD2\\x.bin {x_crc:08x}\r\n").into_bytes();
    for (order_tag, cd1_name, rel_name) in [
        (
            "z_mcd_missing_cd2_same_crc_flat_first",
            "a_cd1.sfv",
            "z_release.sfv",
        ),
        (
            "z_mcd_missing_cd2_same_crc_sub_first",
            "z_cd1.sfv",
            "a_release.sfv",
        ),
    ] {
        let (nzb_xml, bodies, _mids) = build_yenc_nzb(
            order_tag,
            &[
                ("x.bin", &x_data, 4096),
                (cd1_name, &sfv_cd1, 4096),
                (rel_name, &sfv_rel_same_crc, 4096),
            ],
        );
        let (engine, nzo_id) = run_sfv_case(
            order_tag,
            bodies,
            &nzb_xml,
            PostProcessLevel::Repair,
            false,
            None,
        )
        .await;
        let done = assert_failed_empty_complete(&engine, &nzo_id, order_tag);
        assert!(
            done.fail_message.contains("SFV target missing: CD2\\x.bin"),
            "{order_tag}: unexpected fail_message: {:?}",
            done.fail_message
        );
    }
}

#[tokio::test]
async fn test_sfv_round19_p3_bad_yenc_file_crc_with_valid_pcrc32() {
    // Helper for non-standard yEnc trailers where non-final segments emit a whole-file `crc32=`
    // alongside valid `pcrc32=`. (Last-part overrides use `NzbFileSpec::last_part_file_crc`.)
    let encode_part_with_file_crc =
        |raw: &[u8], fname: &str, seg_sz: usize, sidx: usize, file_crc: Option<u32>| -> Vec<u8> {
            let num_segs = raw.len().div_ceil(seg_sz).max(1);
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(raw.len());
            encode_yenc(
                &raw[start..end],
                fname,
                128,
                Some((
                    (sidx + 1) as u32,
                    num_segs as u32,
                    (start + 1) as u64,
                    end as u64,
                    raw.len() as u64,
                    file_crc,
                )),
            )
        };

    // Buggy poster emitting each part's CRC32 as the whole-file `crc32=` trailer on EVERY part.
    let apply_per_part_file_crc = |bodies: &mut HashMap<String, Vec<u8>>,
                                   mids: &[String],
                                   raw: &[u8],
                                   fname: &str,
                                   seg_sz: usize| {
        assert!(
            mids.len() >= 2,
            "{fname}: z_pc1 fixture requires multi-part file"
        );
        for (sidx, mid) in mids.iter().enumerate() {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(raw.len());
            let part_crc = crc32fast::hash(&raw[start..end]);
            bodies.insert(
                mid.clone(),
                encode_part_with_file_crc(raw, fname, seg_sz, sidx, Some(part_crc)),
            );
        }
    };

    let x_data = deterministic_payload(0x5231_9301, 12 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("x.bin {x_crc:08x}\r\n").into_bytes();

    // 1. `z_pc1_x` (multi-part `x.bin` where every part sets `crc32=<part_crc>`, no SFV)
    //    and `z_pc1_xs` (same with `x.sfv`).
    for (tag, with_sfv) in [("z_pc1_x", false), ("z_pc1_xs", true)] {
        let mut builder = NzbFixtureBuilder::new(tag).file("x.bin", &x_data, 4096);
        if with_sfv {
            builder = builder.file("x.sfv", &x_sfv, 4096);
        }
        let (nzb_xml, mut bodies, file_mids) = builder.build().into_parts();
        apply_per_part_file_crc(&mut bodies, &file_mids[0], &x_data, "x.bin", 4096);

        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    }

    // 2. `z_pc2_x` (multi-part `x.bin`, non-final part has valid `pcrc32=` and bad `crc32=`,
    //    tested both when the final part has the true `crc32=` AND when it omits `crc32=`).
    for (tag, final_crc) in [
        ("z_pc2_x_good_final", Some(x_crc)),
        ("z_pc2_x_no_final", None),
    ] {
        let (nzb_xml, mut bodies, file_mids) = NzbFixtureBuilder::new(tag)
            .add_file(NzbFileSpec::new("x.bin", &x_data, 4096).last_part_file_crc(final_crc))
            .build()
            .into_parts();
        assert_eq!(file_mids[0].len(), 3);
        let bogus_crc = x_crc ^ 0xBAD1_0001;
        bodies.insert(
            file_mids[0][0].clone(),
            encode_part_with_file_crc(&x_data, "x.bin", 4096, 0, Some(bogus_crc)),
        );

        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    }

    // 3. `z_pc1_nr` (4-volume RAR5, multi-part `nr.part2.rar` with per-part `crc32=<part_crc>`)
    //    and `y_bcrc_nr` (4-volume RAR5, multi-part `nr.part2.rar` with bad last-part `crc32=`
    //    and valid per-part `pcrc32=`).
    {
        let (payload, [v1, v2, v3, v4]) = make_rar5_4vol_set(0x5231_9302);
        let bogus_v2_crc = crc32fast::hash(&v2) ^ 0xA5A5_5A5A;

        for (tag, per_part_mode) in [("z_pc1_nr", true), ("y_bcrc_nr", false)] {
            let mut part2_spec = NzbFileSpec::new("nr.part2.rar", &v2, 4096);
            if !per_part_mode {
                part2_spec = part2_spec.last_part_file_crc(Some(bogus_v2_crc));
            }
            let (nzb_xml, mut bodies, file_mids) = NzbFixtureBuilder::new(tag)
                .file("nr.part1.rar", &v1, 4096)
                .add_file(part2_spec)
                .file("nr.part3.rar", &v3, 4096)
                .file("nr.part4.rar", &v4, 4096)
                .build()
                .into_parts();
            if per_part_mode {
                apply_per_part_file_crc(&mut bodies, &file_mids[1], &v2, "nr.part2.rar", 4096);
            }

            let (engine, nzo_id) = run_sfv_case(
                tag,
                bodies,
                &nzb_xml,
                PostProcessLevel::Delete,
                true,
                Some(false),
            )
            .await;
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_single_extracted_bin(&final_dir, &payload, tag);
        }
    }

    // 4. `z_pc1_rr` and `y_bcrc_rr` (RAR5 with embedded RR + SFV, multi-part per-part
    //    `crc32=<part_crc>` and bad last-part `crc32=` with valid per-part `pcrc32=`).
    {
        let tmp_src = tempfile::tempdir().unwrap();
        let src_dir = tmp_src.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let payload = deterministic_payload(0x5231_9303, 64 * 1024);
        let vols = create_rar5_volumes(
            &[("rr_payload.bin", &payload)],
            &src_dir,
            &["rr.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        append_rar5_recovery_record(&vols[0], 6).unwrap();
        let rr_bytes = std::fs::read(&vols[0]).unwrap();
        let rr_crc = crc32fast::hash(&rr_bytes);
        let rr_sfv = format!("rr.rar {rr_crc:08x}\r\n").into_bytes();
        let bogus_rr_crc = rr_crc ^ 0xA5A5_5A5A;

        for (case_tag, per_part_mode) in [("z_pc1_rr", true), ("y_bcrc_rr", false)] {
            for pp_level in [PostProcessLevel::Unpack, PostProcessLevel::Delete] {
                let tag = format!("{case_tag}_{}", pp_tag(pp_level));
                let mut rr_spec = NzbFileSpec::new("rr.rar", &rr_bytes, 4096);
                if !per_part_mode {
                    rr_spec = rr_spec.last_part_file_crc(Some(bogus_rr_crc));
                }
                let (nzb_xml, mut bodies, file_mids) = NzbFixtureBuilder::new(&tag)
                    .add_file(rr_spec)
                    .file("rr.sfv", &rr_sfv, 4096)
                    .build()
                    .into_parts();
                if per_part_mode {
                    apply_per_part_file_crc(&mut bodies, &file_mids[0], &rr_bytes, "rr.rar", 4096);
                }

                let (engine, nzo_id) =
                    run_sfv_case(&tag, bodies, &nzb_xml, pp_level, true, Some(false)).await;
                let (_done, final_dir) = engine.assert_published(&nzo_id);
                assert_single_extracted_bin(&final_dir, &payload, &tag);
            }
        }
    }
}
