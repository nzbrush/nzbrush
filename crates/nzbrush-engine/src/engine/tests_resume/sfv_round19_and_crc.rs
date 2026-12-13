use super::*;
use nzbrush_core::archive::create_rar5_volumes;
use nzbrush_core::rar_recovery::append_rar5_recovery_record;
use nzbrush_core::yenc::encode_yenc;

fn assert_canonical_x_only(final_dir: &Path, expected_bytes: &[u8], tag: &str) {
    assert_eq!(
        std::fs::read(final_dir.join("x.bin")).unwrap(),
        expected_bytes,
        "{tag}: published canonical x.bin must match byte-for-byte"
    );
    assert!(
        !final_dir.join("x.1.bin").exists(),
        "{tag}: published dir must NOT contain stray x.1.bin"
    );
}

fn make_single_rar5_rr_with_payload(payload: &[u8], entry_name: &str) -> (Vec<u8>, Vec<u8>) {
    let tmp_src = tempfile::tempdir().unwrap();
    let src_dir = tmp_src.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let vols = create_rar5_volumes(
        &[(entry_name, payload)],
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
    (rr_bytes, rr_sfv)
}

#[tokio::test]
async fn test_sfv_absent_primary_and_all_zero_verified_primary_recovery_f2_f2b() {
    // F2 (`v_dm_miss`): non-archive `x.bin` posted twice (8 segments each); ALL 8/8 segments of
    // primary `x.bin` return 430 (absent on disk), `x.1.bin` intact + `x.sfv` listing `x.bin <crc>`.
    let x_data = deterministic_payload(0x5346_1911, 32 * 1024);
    let x_crc = crc32fast::hash(&x_data);
    let x_sfv = format!("; Non-archive SFV\r\nx.bin {x_crc:08x}\r\n").into_bytes();

    for pp_level in [
        PostProcessLevel::Repair,
        PostProcessLevel::Unpack,
        PostProcessLevel::Delete,
    ] {
        let tag = format!("v_dm_miss_{}", pp_tag(pp_level));
        let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
            &tag,
            &[("x.bin", &x_data), ("x.bin", &x_data), ("x.sfv", &x_sfv)],
            SfvDrop::All(0),
            pp_level,
            false,
            None,
        )
        .await;
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_canonical_x_only(&final_dir, &x_data, &tag);
    }

    // F2 negative (`o_dm_miss_nosfv`): same absent primary `x.bin` + intact `x.1.bin` WITHOUT `x.sfv`.
    {
        let tag = "o_dm_miss_nosfv";
        let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
            tag,
            &[("x.bin", &x_data), ("x.bin", &x_data)],
            SfvDrop::All(0),
            PostProcessLevel::Delete,
            false,
            None,
        )
        .await;
        assert_eq!(file_mids[0].len(), 8);
        assert_eq!(file_mids[1].len(), 8);
        assert_failed_empty_complete(&engine, &nzo_id, tag);
    }

    // F2 (`v_miss`, `v_case_miss`, `v_sub_miss`): 4-vol RAR5 with ALL segments of primary
    // `nr.part2.rar` returning 430, `nr.part2.1.rar` intact + `nr.sfv` in exact/upper/subpath forms.
    {
        let (payload, vols) = make_rar5_4vol_set(0x5346_1912);
        let sfv_miss = format_rar5_4vol_sfv(Some("; RAR5 exact SFV"), "", false, &vols);
        let sfv_case_miss = format_rar5_4vol_sfv(Some("; RAR5 uppercase SFV"), "", true, &vols);
        let sfv_sub_miss = format_rar5_4vol_sfv(Some("; RAR5 subpath SFV"), "sub\\", false, &vols);
        let [v1, v2, v3, v4] = &vols;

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
                    let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
                        &tag,
                        &[
                            ("nr.part1.rar", v1),
                            ("nr.part2.rar", v2),
                            ("nr.part2.rar", v2),
                            ("nr.part3.rar", v3),
                            ("nr.part4.rar", v4),
                            ("nr.sfv", sfv_bytes),
                        ],
                        SfvDrop::All(1),
                        pp_level,
                        true,
                        Some(direct_unpack),
                    )
                    .await;
                    assert!(
                        file_mids[1].len() >= 3,
                        "{tag}: expected >= 3 segments in primary nr.part2.rar"
                    );
                    let (_done, final_dir) = engine.assert_published(&nzo_id);
                    assert_rar5_4vol_published_for_pp(
                        &tag,
                        &final_dir,
                        pp_level,
                        &[v1, v2, v3, v4],
                        &payload,
                    );
                }
            }
        }
    }

    // F2b (`x_zz0` & `x_zz1`): 8-segment `x.bin` whose first 4 segments (0..16 KiB) are ALL ZERO
    // bytes and last 4 segments (16..32 KiB) are non-zero, posted twice + `x.sfv`.
    let mut zz_data = vec![0u8; 32 * 1024];
    let zz_tail = deterministic_payload(0x5346_192b, 16 * 1024);
    assert!(zz_tail.iter().any(|&b| b != 0));
    zz_data[16 * 1024..].copy_from_slice(&zz_tail);
    let zz_crc = crc32fast::hash(&zz_data);
    let zz_sfv = format!("; Zero-prefix SFV\r\nx.bin {zz_crc:08x}\r\n").into_bytes();

    for (case_tag, drop_range) in [("x_zz0", 4..8), ("x_zz1", 3..8)] {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let tag = format!("{case_tag}_{}", pp_tag(pp_level));
            let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
                &tag,
                &[("x.bin", &zz_data), ("x.bin", &zz_data), ("x.sfv", &zz_sfv)],
                SfvDrop::Range(0, drop_range.clone()),
                pp_level,
                false,
                None,
            )
            .await;
            assert_eq!(file_mids[0].len(), 8);
            assert_eq!(file_mids[1].len(), 8);
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            assert_canonical_x_only(&final_dir, &zz_data, &tag);
        }
    }

    // F2b negative controls (`o_zab0_nosfv` and `w_zab_mismatch_with_sfv`).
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
            let mut files: Vec<(&str, &[u8])> = vec![("x.bin", primary_bytes), ("x.bin", &zz_data)];
            if with_sfv {
                files.push(("x.sfv", &zz_sfv));
            }
            let (engine, nzo_id, file_mids) =
                run_4k_sfv_files_case(&tag, &files, SfvDrop::Range(0, 4..8), pp_level, false, None)
                    .await;
            assert_eq!(file_mids[0].len(), 8);
            assert_eq!(file_mids[1].len(), 8);
            assert_failed_empty_complete(&engine, &nzo_id, &tag);
        }
    }
}

#[tokio::test]
async fn test_sfv_round19_p2_1_rar5_rr_zero_hole_drop_and_omit() {
    // 64 KiB payload with a 32 KiB all-zero interior region so a 4096-byte segment falls cleanly
    // inside all-zero bytes in the stored RAR5 volume.
    let mut payload = vec![0u8; 64 * 1024];
    payload[..16 * 1024].copy_from_slice(&deterministic_payload(0x5231_9001, 16 * 1024));
    payload[48 * 1024..].copy_from_slice(&deterministic_payload(0x5231_9002, 16 * 1024));

    let (rr_bytes, rr_sfv) = make_single_rar5_rr_with_payload(&payload, "zpayload.bin");
    let seg_sz = 4096usize;
    let num_segs = rr_bytes.len().div_ceil(seg_sz);
    let zero_seg_idx = (1..(num_segs - 1))
        .find(|&sidx| {
            let start = sidx * seg_sz;
            let end = ((sidx + 1) * seg_sz).min(rr_bytes.len());
            rr_bytes[start..end].iter().all(|&b| b == 0)
        })
        .expect("expected an interior all-zero 4096-byte segment in stored RAR5-RR volume");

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

    #[allow(clippy::type_complexity)]
    let multi_sfv_pass_cases: &[(&str, &[(&str, &[u8])], &[(&str, &[u8])])] = &[
        (
            "z_mcd_flat_first",
            &[
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("cd1.sfv", &sfv_cd1),
                ("cd2.sfv", &sfv_cd2),
                ("release.sfv", &sfv_rel_mcd),
            ],
            &[("x.bin", &x_data), ("y.bin", &y_data)],
        ),
        (
            "z_mcd_sub_first",
            &[
                ("x.bin", &x_data),
                ("y.bin", &y_data),
                ("cd1.sfv", &sfv_cd1),
                ("cd2.sfv", &sfv_cd2),
                ("00_release.sfv", &sfv_rel_mcd),
            ],
            &[("x.bin", &x_data), ("y.bin", &y_data)],
        ),
        (
            "y_2form_x",
            &[
                ("x.bin", &x_data),
                ("a_flat.sfv", &sfv_cd1),
                ("z_sub.sfv", &sfv_sub_x),
            ],
            &[("x.bin", &x_data)],
        ),
        (
            "y_2formr_x",
            &[
                ("x.bin", &x_data),
                ("a_sub.sfv", &sfv_sub_x),
                ("z_flat.sfv", &sfv_cd1),
            ],
            &[("x.bin", &x_data)],
        ),
    ];

    for &(order_tag, files, expected_outputs) in multi_sfv_pass_cases {
        for pp_level in [PostProcessLevel::Repair, PostProcessLevel::Delete] {
            let tag = format!("{order_tag}_{}", pp_tag(pp_level));
            let (engine, nzo_id, _) =
                run_4k_sfv_files_case(&tag, files, SfvDrop::None, pp_level, false, None).await;
            let (_done, final_dir) = engine.assert_published(&nzo_id);
            for &(out_name, expected_bytes) in expected_outputs {
                assert_eq!(
                    std::fs::read(final_dir.join(out_name)).unwrap(),
                    expected_bytes
                );
            }
        }
    }

    // 3. `y_2form_d2` and `z_2formr_d2`: 4-volume RAR5 where primary `nr.part2.rar` drops seg 1
    //    while duplicate `nr.part2.1.rar` is intact, with BOTH flat & subpath SFVs in BOTH orders.
    {
        let (payload, vols) = make_rar5_4vol_set(0x5231_9203);
        let flat_sfv = format_rar5_4vol_sfv(None, "", false, &vols);
        let sub_sfv = format_rar5_4vol_sfv(None, "sub\\", false, &vols);
        let [v1, v2, v3, v4] = &vols;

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
                let (engine, nzo_id, file_mids) = run_4k_sfv_files_case(
                    &tag,
                    &[
                        ("nr.part1.rar", v1),
                        ("nr.part2.rar", v2),
                        ("nr.part2.rar", v2),
                        ("nr.part3.rar", v3),
                        ("nr.part4.rar", v4),
                        (s1_name, s1_bytes),
                        (s2_name, s2_bytes),
                    ],
                    SfvDrop::One(1, 1),
                    pp_level,
                    true,
                    Some(false),
                )
                .await;
                assert!(file_mids[1].len() >= 3);
                let (_done, final_dir) = engine.assert_published(&nzo_id);
                assert_rar5_4vol_published_for_pp(
                    &tag,
                    &final_dir,
                    pp_level,
                    &[v1, v2, v3, v4],
                    &payload,
                );
            }
        }
    }

    // 4. Negative `z_mcd_missing_cd2_same_crc`: `cd1.sfv` has `x.bin`, `release.sfv` has
    //    `CD1\x.bin` AND `CD2\x.bin` with IDENTICAL CRC, only 1 `x.bin` on disk -> MUST FAIL.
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
        let (engine, nzo_id, _) = run_4k_sfv_files_case(
            order_tag,
            &[
                ("x.bin", &x_data),
                (cd1_name, &sfv_cd1),
                (rel_name, &sfv_rel_same_crc),
            ],
            SfvDrop::None,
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

    // 1. `z_pc1_x` and `z_pc1_xs`: every part sets `crc32=<part_crc>`.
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

    // 2. `z_pc2_x`: non-final part has valid `pcrc32=` and bad `crc32=`.
    for (tag, final_crc) in [
        ("z_pc2_x_good_final", Some(x_crc)),
        ("z_pc2_x_no_final", None),
    ] {
        let (nzb_xml, mut bodies, file_mids) = NzbFixtureBuilder::new(tag)
            .add_file(NzbFileSpec::new("x.bin", &x_data, 4096).last_part_file_crc(final_crc))
            .build()
            .into_parts();
        assert_eq!(file_mids[0].len(), 3);
        bodies.insert(
            file_mids[0][0].clone(),
            encode_part_with_file_crc(&x_data, "x.bin", 4096, 0, Some(x_crc ^ 0xBAD1_0001)),
        );

        let (engine, nzo_id) =
            run_sfv_case(tag, bodies, &nzb_xml, PostProcessLevel::Repair, false, None).await;
        let (_done, final_dir) = engine.assert_published(&nzo_id);
        assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_data);
    }

    // 3. `z_pc1_nr` and `y_bcrc_nr`: 4-volume RAR5 with per-part or bad last-part `crc32=`.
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

    // 4. `z_pc1_rr` and `y_bcrc_rr`: RAR5 with embedded RR + SFV.
    {
        let payload = deterministic_payload(0x5231_9303, 64 * 1024);
        let (rr_bytes, rr_sfv) = make_single_rar5_rr_with_payload(&payload, "rr_payload.bin");
        let bogus_rr_crc = crc32fast::hash(&rr_bytes) ^ 0xA5A5_5A5A;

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
