use super::*;
use nzbrush_core::par2::create_par2_set;

#[tokio::test]
async fn supplemental_retry_direct_posted_mkv_evicts_stale_par2_and_publishes_v2() {
    // Codex Round 6 P1-01A: Direct-posted `movie.mkv` (65536 bytes, 1-byte diff V1 vs V2,
    // real PAR2 with 5 recovery blocks) tested WITH new PAR2, WITHOUT new PAR2, and with
    // independently named `check.par2`. Stale V1 PAR2 must be evicted so PAR2 never reverts
    // V2 back to V1!
    for (par2_base, include_v2_par2) in [("movie", true), ("movie", false), ("check", false)] {
        let tmp = tempfile::tempdir().unwrap();
        let v1_dir = tmp.path().join("v1");
        let v2_dir = tmp.path().join("v2");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::create_dir_all(&v2_dir).unwrap();

        let v1_payload = synth_bytes(65_536, 31, 17);
        let mut v2_payload = v1_payload.clone();
        v2_payload[4096 + 13] ^= 0xFF;
        assert_ne!(v1_payload, v2_payload);

        let v1_path = v1_dir.join("movie.mkv");
        let v2_path = v2_dir.join("movie.mkv");
        std::fs::write(&v1_path, &v1_payload).unwrap();
        std::fs::write(&v2_path, &v2_payload).unwrap();

        let par2_v1 = create_par2_set(
            std::slice::from_ref(&v1_path),
            &v1_dir,
            par2_base,
            4096,
            &[(0, 5)],
        )
        .unwrap();
        let par2_v2 = create_par2_set(
            std::slice::from_ref(&v2_path),
            &v2_dir,
            "movie",
            4096,
            &[(0, 5)],
        )
        .unwrap();

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();
        let (par2_v1_frags, _) =
            par2_set_frags(&par2_v1, now - 600, "v1-par@r6p101a.test", &mut articles);
        let orig_xml = wrap_nzb(
            None,
            &format!(
                "{}{par2_v1_frags}",
                chunked_file_frag(
                    "movie.mkv",
                    now - 600,
                    &v1_payload,
                    2,
                    "v1-mkv@r6p101a.test",
                    &[1],
                    &mut articles
                ),
            ),
        );

        let mut sup_frags = chunked_file_frag(
            "movie.mkv",
            now - 120,
            &v2_payload,
            2,
            "v2-mkv@r6p101a.test",
            &[],
            &mut articles,
        );
        if include_v2_par2 {
            let (par2_v2_frags, _) =
                par2_set_frags(&par2_v2, now - 120, "v2-par@r6p101a.test", &mut articles);
            sup_frags.push_str(&par2_v2_frags);
        }
        let sup_xml = wrap_nzb(None, &sup_frags);

        let h = SupplementalHarness::run_initial_failure(articles, "r6_p101a.nzb", &orig_xml).await;
        let hist = h.retry_to_completed(&sup_xml).await;
        assert_eq!(
            read_published_single_file(&hist.storage, "mkv"),
            v2_payload,
            "published movie.mkv must match V2 byte-for-byte (not reverted to V1 by stale PAR2)"
        );
    }
}

#[tokio::test]
async fn supplemental_retry_shared_part1_msgid_with_republished_part2_evicts_stale_par2() {
    // Codex Round 6 P1-01B: 2-volume RAR4 set where `movie.part1.rar` is byte-identical and
    // shares its Message-ID between V1 and V2, while ONLY `movie.part2.rar` is republished.
    let tmp = tempfile::tempdir().unwrap();
    let v1_dir = tmp.path().join("v1");
    let v2_dir = tmp.path().join("v2");

    let movie_v1 = synth_bytes(8192, 19, 5);
    let mut movie_v2 = movie_v1.clone();
    movie_v2[4096 + 100] ^= 0xFF;

    let vol_names = ["movie.part1.rar", "movie.part2.rar"];
    let (vols_v1, v1_bytes) = make_rar4_vols(&v1_dir, "movie.mkv", &movie_v1, &vol_names, None);
    let (_, v2_bytes) = make_rar4_vols(&v2_dir, "movie.mkv", &movie_v2, &vol_names, None);
    assert_eq!(
        v1_bytes[0], v2_bytes[0],
        "part1.rar must be byte-identical across V1 and V2"
    );
    assert_ne!(
        v1_bytes[1], v2_bytes[1],
        "part2.rar must differ between V1 and V2"
    );

    let par2_v1 = create_par2_set(&vols_v1, &v1_dir, "movie", 512, &[(0, 5)]).unwrap();

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let shared_p1_frag = chunked_file_frag(
        "movie.part1.rar",
        now - 600,
        &v1_bytes[0],
        2,
        "shared-p1@r6p101b.test",
        &[],
        &mut articles,
    );
    let (par2_v1_frags, _) =
        par2_set_frags(&par2_v1, now - 600, "v1-par@r6p101b.test", &mut articles);
    let orig_xml = wrap_nzb(
        None,
        &format!(
            "{shared_p1_frag}{}{par2_v1_frags}",
            chunked_file_frag(
                "movie.part2.rar",
                now - 600,
                &v1_bytes[1],
                2,
                "v1-p2@r6p101b.test",
                &[0, 1],
                &mut articles
            ),
        ),
    );
    let sup_xml = wrap_nzb(
        None,
        &format!(
            "{shared_p1_frag}{}",
            chunked_file_frag(
                "movie.part2.rar",
                now - 120,
                &v2_bytes[1],
                2,
                "v2-p2@r6p101b.test",
                &[],
                &mut articles
            ),
        ),
    );

    let h = SupplementalHarness::run_initial_failure(articles, "r6_p101b.nzb", &orig_xml).await;
    let hist = h.retry_to_completed(&sup_xml).await;

    let retry_fetches = h.srv.requested_mids();
    assert!(
        !retry_fetches.iter().any(|m| m.starts_with("<shared-p1-")),
        "retry must not re-fetch shared part1.rar: {retry_fetches:?}"
    );
    assert_eq!(
        read_published_single_file(&hist.storage, "mkv"),
        movie_v2,
        "movie.mkv must match V2 byte-exact (not reverted to V1 by stale PAR2)"
    );
}

#[tokio::test]
async fn supplemental_retry_independent_extensionless_rars_and_cbz_preserve_siblings() {
    struct SiblingCase<'a> {
        nzb_name: &'a str,
        domain: &'a str,
        f1_nzb_name: &'a str,
        f1_wire: &'a [u8],
        f1_out_name: &'a str,
        f1_expected: &'a [u8],
        f2_nzb_name: &'a str,
        f2_v1_path: &'a Path,
        f2_v1_wire: &'a [u8],
        f2_v2_path: &'a Path,
        f2_v2_wire: &'a [u8],
        f2_out_name: &'a str,
        f2_expected: &'a [u8],
        par2_base: &'a str,
    }

    async fn run_sibling_case(c: SiblingCase<'_>) {
        let par2_v1 = create_par2_set(
            std::slice::from_ref(&c.f2_v1_path.to_path_buf()),
            c.f2_v1_path.parent().unwrap(),
            c.par2_base,
            512,
            &[(0, 2)],
        )
        .unwrap();
        let par2_v2 = create_par2_set(
            std::slice::from_ref(&c.f2_v2_path.to_path_buf()),
            c.f2_v2_path.parent().unwrap(),
            c.par2_base,
            512,
            &[(0, 2)],
        )
        .unwrap();

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();
        let (p1_frags, _) = par2_set_frags(
            &par2_v1,
            now - 600,
            &format!("f2a-p@{}", c.domain),
            &mut articles,
        );
        let (p2_frags, _) = par2_set_frags(
            &par2_v2,
            now - 120,
            &format!("f2b-p@{}", c.domain),
            &mut articles,
        );
        let f1_stem = format!("f1@{}", c.domain);
        let f2a_stem = format!("f2a@{}", c.domain);
        let f2b_stem = format!("f2b@{}", c.domain);
        let orig_body = chunked_files_body(
            now - 600,
            &[
                (c.f1_nzb_name, c.f1_wire, 2, &f1_stem, &[]),
                (c.f2_nzb_name, c.f2_v1_wire, 2, &f2a_stem, &[1]),
            ],
            &mut articles,
        );
        let sup_body = chunked_files_body(
            now - 120,
            &[(c.f2_nzb_name, c.f2_v2_wire, 2, &f2b_stem, &[])],
            &mut articles,
        );
        let orig_xml = wrap_nzb(None, &format!("{orig_body}{p1_frags}"));
        let sup_xml = wrap_nzb(None, &format!("{sup_body}{p2_frags}"));

        let h = SupplementalHarness::run_initial_failure(articles, c.nzb_name, &orig_xml).await;
        let new_id = h.begin_retry(&sup_xml);
        assert!(
            h.work_dir.join(c.f1_nzb_name).exists(),
            "independent sibling {} must survive on disk",
            c.f1_nzb_name
        );

        let hist = h.finish_retry(&new_id).await;
        let retry_fetches = h.srv.requested_mids();
        assert!(
            !retry_fetches.iter().any(|m| m.starts_with("<f1-")),
            "retry must not re-fetch {}: {retry_fetches:?}",
            c.f1_nzb_name
        );
        let published = read_published_files_map(&hist.storage);
        assert_eq!(
            published.get(c.f1_out_name).map(Vec::as_slice),
            Some(c.f1_expected)
        );
        assert_eq!(
            published.get(c.f2_out_name).map(Vec::as_slice),
            Some(c.f2_expected)
        );
    }

    // Codex Round 6 P1-02A: Two independent extensionless RAR4 archives.
    {
        let tmp = tempfile::tempdir().unwrap();
        let ep1_payload = synth_bytes(4096, 3, 11);
        let ep2_v1_payload = synth_bytes(4096, 13, 7);
        let mut ep2_v2_payload = ep2_v1_payload.clone();
        ep2_v2_payload[200] ^= 0xFF;

        let ep1_name = "ab8cf7440c63eb7e291f1";
        let ep2_name = "ab8cf7440c63eb7e291f2";
        let (_, ep1_vols) = make_rar4_vols(
            &tmp.path().join("ep1"),
            "ep1.mkv",
            &ep1_payload,
            &[ep1_name],
            None,
        );
        let (ep2_v1_paths, ep2_v1_vols) = make_rar4_vols(
            &tmp.path().join("ep2_v1"),
            "ep2.mkv",
            &ep2_v1_payload,
            &[ep2_name],
            None,
        );
        let (ep2_v2_paths, ep2_v2_vols) = make_rar4_vols(
            &tmp.path().join("ep2_v2"),
            "ep2.mkv",
            &ep2_v2_payload,
            &[ep2_name],
            None,
        );

        run_sibling_case(SiblingCase {
            nzb_name: "r6_p102a.nzb",
            domain: "r6p102a.test",
            f1_nzb_name: ep1_name,
            f1_wire: &ep1_vols[0],
            f1_out_name: "ep1.mkv",
            f1_expected: &ep1_payload,
            f2_nzb_name: ep2_name,
            f2_v1_path: &ep2_v1_paths[0],
            f2_v1_wire: &ep2_v1_vols[0],
            f2_v2_path: &ep2_v2_paths[0],
            f2_v2_wire: &ep2_v2_vols[0],
            f2_out_name: "ep2.mkv",
            f2_expected: &ep2_v2_payload,
            par2_base: "episode2",
        })
        .await;
    }

    // Codex Round 6 P1-02B: Two deliverable `.cbz` ZIP files.
    {
        let tmp = tempfile::tempdir().unwrap();
        let b2_v1_dir = tmp.path().join("b2_v1");
        let b2_v2_dir = tmp.path().join("b2_v2");
        std::fs::create_dir_all(&b2_v1_dir).unwrap();
        std::fs::create_dir_all(&b2_v2_dir).unwrap();

        let page1 = synth_bytes(4096, 5, 1);
        let page2_v1 = synth_bytes(4096, 9, 2);
        let mut page2_v2 = page2_v1.clone();
        page2_v2[512] ^= 0xFF;

        let book1_bytes = build_stored_zip_single("001.jpg", &page1);
        let book2_v1_bytes = build_stored_zip_single("001.jpg", &page2_v1);
        let book2_v2_bytes = build_stored_zip_single("001.jpg", &page2_v2);

        let b2_v1_path = b2_v1_dir.join("book2.cbz");
        let b2_v2_path = b2_v2_dir.join("book2.cbz");
        std::fs::write(&b2_v1_path, &book2_v1_bytes).unwrap();
        std::fs::write(&b2_v2_path, &book2_v2_bytes).unwrap();

        run_sibling_case(SiblingCase {
            nzb_name: "r6_p102b.nzb",
            domain: "r6p102b.test",
            f1_nzb_name: "book1.cbz",
            f1_wire: &book1_bytes,
            f1_out_name: "book1.cbz",
            f1_expected: &book1_bytes,
            f2_nzb_name: "book2.cbz",
            f2_v1_path: &b2_v1_path,
            f2_v1_wire: &book2_v1_bytes,
            f2_v2_path: &b2_v2_path,
            f2_v2_wire: &book2_v2_bytes,
            f2_out_name: "book2.cbz",
            f2_expected: &book2_v2_bytes,
            par2_base: "book2",
        })
        .await;
    }
}

#[tokio::test]
async fn supplemental_retry_par2_overlap_preserves_completed_part1_and_completes() {
    // Codex Round 6 P2-01: `movie.part1.rar` done, `movie.part2.rar` missing, `movie.par2` +
    // `movie.vol00+01.par2` done. Supplement supplies `movie.part2.rar` + re-posted PAR2.
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let payload = synth_bytes(6144, 29, 13);
    let (vols, vol_bytes) = make_rar4_vols(
        &src,
        "movie.mkv",
        &payload,
        &["movie.part1.rar", "movie.part2.rar"],
        None,
    );
    let par2 = create_par2_set(&vols, &src, "movie", 512, &[(0, 1)]).unwrap();

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let (orig_p_frags, _) = par2_set_frags(&par2, now - 600, "orig-p@r6p201.test", &mut articles);
    let (sup_p_frags, _) = par2_set_frags(&par2, now - 120, "sup-p@r6p201.test", &mut articles);
    let orig_body = chunked_files_body(
        now - 600,
        &[
            (
                "movie.part1.rar",
                &vol_bytes[0],
                2,
                "orig-p1@r6p201.test",
                &[],
            ),
            (
                "movie.part2.rar",
                &vol_bytes[1],
                2,
                "orig-p2@r6p201.test",
                &[0, 1],
            ),
        ],
        &mut articles,
    );
    let sup_body = chunked_files_body(
        now - 120,
        &[(
            "movie.part2.rar",
            &vol_bytes[1],
            2,
            "sup-p2@r6p201.test",
            &[],
        )],
        &mut articles,
    );
    let orig_xml = wrap_nzb(None, &format!("{orig_body}{orig_p_frags}"));
    let sup_xml = wrap_nzb(None, &format!("{sup_body}{sup_p_frags}"));

    let h = SupplementalHarness::run_initial_failure(articles, "r6_p201.nzb", &orig_xml).await;
    assert!(h.work_dir.join("movie.part1.rar").exists());

    let new_id = h.begin_retry(&sup_xml);
    assert!(
        h.work_dir.join("movie.part1.rar").exists(),
        "completed movie.part1.rar must NOT be deleted when supplementing part2 + PAR2"
    );

    let hist = h.finish_retry(&new_id).await;
    let retry_fetches = h.srv.requested_mids();
    assert!(
        !retry_fetches.iter().any(|m| m.contains("p1-")),
        "retry must not re-fetch completed movie.part1.rar: {retry_fetches:?}"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload);
}

#[tokio::test]
async fn supplemental_retry_zero_padding_change_evicts_old_volumes_without_stale_fetches() {
    // Codex Round 6 P2-02: `movie.part1.rar` + `movie.part2.rar` (missing) retried with
    // `movie.part01.rar` + `movie.part02.rar` (Release B).
    let tmp = tempfile::tempdir().unwrap();
    let payload_a = synth_bytes(4096, 11, 3);
    let payload_b = synth_bytes(4096, 37, 59);
    assert_ne!(payload_a, payload_b);

    let (_, a_vols) = make_rar4_vols(
        &tmp.path().join("a"),
        "movie.mkv",
        &payload_a,
        &["movie.part1.rar", "movie.part2.rar"],
        None,
    );
    let (_, b_vols) = make_rar4_vols(
        &tmp.path().join("b"),
        "movie.mkv",
        &payload_b,
        &["movie.part01.rar", "movie.part02.rar"],
        None,
    );

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = chunked_files_nzb(
        None,
        now - 600,
        &[
            ("movie.part1.rar", &a_vols[0], 2, "old-p1@r6p202.test", &[]),
            ("movie.part2.rar", &a_vols[1], 2, "old-p2@r6p202.test", &[1]),
        ],
        &mut articles,
    );
    let sup_xml = chunked_files_nzb(
        None,
        now - 120,
        &[
            (
                "movie.part01.rar",
                &b_vols[0],
                2,
                "new-p01@r6p202.test",
                &[],
            ),
            (
                "movie.part02.rar",
                &b_vols[1],
                2,
                "new-p02@r6p202.test",
                &[],
            ),
        ],
        &mut articles,
    );

    let h = SupplementalHarness::run_initial_failure(articles, "r6_p202.nzb", &orig_xml).await;
    assert!(h.work_dir.join("movie.part1.rar").exists());

    let new_id = h.begin_retry(&sup_xml);
    assert!(
        !h.work_dir.join("movie.part1.rar").exists(),
        "stale movie.part1.rar must be deleted on zero-padded replacement"
    );
    let db_names: Vec<String> = h
        .eng
        .store
        .get_job_files(&new_id)
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(
        db_names,
        vec![
            "movie.part01.rar".to_string(),
            "movie.part02.rar".to_string()
        ]
    );

    let hist = h.finish_retry(&new_id).await;
    let retry_fetches = h.srv.requested_mids();
    assert!(
        !retry_fetches.iter().any(|m| m.starts_with("<old-")),
        "retry must send ZERO NNTP requests for stale movie.part1/part2: {retry_fetches:?}"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload_b);
}

#[tokio::test]
async fn supplemental_retry_password_only_same_msgids_syncs_nzb_and_completes() {
    // P3-2 E2E: Encrypted RAR4 job fails with wrong OLDPW from original NZB; retrying with
    // an identical-segment NZB carrying NEWPW must sync work_dir/__nzbrush_job.nzb and unpack.
    let tmp = tempfile::tempdir().unwrap();
    let payload = synth_bytes(4096, 29, 11);
    let (_, vols) = make_rar4_vols(
        &tmp.path().join("enc"),
        "movie.mkv",
        &payload,
        &["secret.part01.rar", "secret.part02.rar"],
        Some("NEWPW"),
    );

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let file_frags = chunked_files_body(
        now - 300,
        &[
            ("secret.part01.rar", &vols[0], 2, "p32-1@pwonly.test", &[]),
            ("secret.part02.rar", &vols[1], 2, "p32-2@pwonly.test", &[]),
        ],
        &mut articles,
    );
    let orig_xml = wrap_nzb(Some("OLDPW"), &file_frags);
    let sup_xml = wrap_nzb(Some("NEWPW"), &file_frags);

    let h = SupplementalHarness::run_initial_failure(articles, "p32_pwonly.nzb", &orig_xml).await;
    let new_id = h.begin_retry(&sup_xml);

    let saved_nzb = std::fs::read_to_string(h.work_dir.join("__nzbrush_job.nzb")).unwrap();
    assert_eq!(
        nzbrush_core::nzb::extract_nzb_meta_passwords(&saved_nzb),
        vec!["OLDPW".to_string(), "NEWPW".to_string()],
        "work_dir/__nzbrush_job.nzb must be synced with NEWPW on password-only retry"
    );

    let hist = h.finish_retry(&new_id).await;
    assert!(
        h.srv.requested_mids().is_empty(),
        "password-only retry with identical Message-IDs should make zero NNTP fetches"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload);
}

#[tokio::test]
async fn supplemental_retry_direct_posted_multifile_within_10pct_replaces_completed_v1_with_v2() {
    // P2 regression: Direct-posted multi-file V1 (`movie.mkv` 65,536 B completes 100% +
    // `sample.mkv` 4,096 B fails on seg 2 with 430, both without and with real V1 `release.par2`)
    // retried with incompatible V2 (`movie.mkv` 64,000 B within <=10% + `sample.mkv` 4,096 B).
    for with_par2 in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let v1_dir = tmp.path().join("v1");
        let v2_dir = tmp.path().join("v2");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::create_dir_all(&v2_dir).unwrap();

        let v1_movie = synth_bytes(65_536, 31, 17);
        let v1_sample = synth_bytes(4_096, 19, 5);
        let v2_movie = synth_bytes(64_000, 43, 91);
        let v2_sample = synth_bytes(4_096, 53, 23);
        assert_ne!(v1_movie, v2_movie);
        assert_ne!(v1_sample, v2_sample);

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();
        let mut orig_frags = chunked_files_body(
            now - 600,
            &[
                ("movie.mkv", &v1_movie, 2, "v1-movie@p2multi.test", &[]),
                ("sample.mkv", &v1_sample, 2, "v1-sample@p2multi.test", &[1]),
            ],
            &mut articles,
        );
        let mut sup_frags = chunked_files_body(
            now - 120,
            &[
                ("movie.mkv", &v2_movie, 2, "v2-movie@p2multi.test", &[]),
                ("sample.mkv", &v2_sample, 2, "v2-sample@p2multi.test", &[]),
            ],
            &mut articles,
        );

        if with_par2 {
            for (dir, movie, sample, date, stem, target) in [
                (
                    &v1_dir,
                    &v1_movie,
                    &v1_sample,
                    now - 600,
                    "v1-par@p2multi.test",
                    &mut orig_frags,
                ),
                (
                    &v2_dir,
                    &v2_movie,
                    &v2_sample,
                    now - 120,
                    "v2-par@p2multi.test",
                    &mut sup_frags,
                ),
            ] {
                let m_path = dir.join("movie.mkv");
                let s_path = dir.join("sample.mkv");
                std::fs::write(&m_path, movie).unwrap();
                std::fs::write(&s_path, sample).unwrap();
                let par2 =
                    create_par2_set(&[m_path, s_path], dir, "release", 1_024, &[(0, 1)]).unwrap();
                let (p_frags, _) = par2_set_frags(&par2, date, stem, &mut articles);
                target.push_str(&p_frags);
            }
        }

        let orig_xml = wrap_nzb(None, &orig_frags);
        let sup_xml = wrap_nzb(None, &sup_frags);

        let h =
            SupplementalHarness::run_initial_failure(articles, "p2_direct_multi.nzb", &orig_xml)
                .await;
        let v1_files = h.eng.store.get_job_files(&h.orig_id).unwrap();
        assert!(
            v1_files
                .iter()
                .find(|f| f.filename == "movie.mkv")
                .unwrap()
                .completed,
            "V1 movie.mkv must have completed 100% before retry (with_par2={with_par2})"
        );

        let hist = h.retry_to_completed(&sup_xml).await;

        let retry_fetches = h.srv.requested_mids();
        for expected_mid in [
            "<v2-movie-1@p2multi.test>",
            "<v2-movie-2@p2multi.test>",
            "<v2-sample-1@p2multi.test>",
            "<v2-sample-2@p2multi.test>",
        ] {
            assert!(
                retry_fetches.iter().any(|m| m == expected_mid),
                "retry must fetch {expected_mid} (with_par2={with_par2}); got {retry_fetches:?}"
            );
        }
        if with_par2 {
            assert!(
                retry_fetches
                    .iter()
                    .any(|m| m == "<v2-par-idx@p2multi.test>"),
                "retry must fetch V2 release.par2 index; got {retry_fetches:?}"
            );
        }
        assert!(
            !retry_fetches.iter().any(|m| m.starts_with("<v1-")),
            "retry must not fetch any stale V1 article (with_par2={with_par2}): {retry_fetches:?}"
        );

        let published = read_published_files_map(&hist.storage);
        let mut published_names: Vec<&str> = published.keys().map(String::as_str).collect();
        published_names.sort_unstable();
        assert_eq!(
            published_names,
            vec!["movie.mkv", "sample.mkv"],
            "published dir must contain ONLY movie.mkv and sample.mkv (no .1.mkv, with_par2={with_par2})"
        );
        assert_eq!(
            published.get("movie.mkv").map(Vec::as_slice),
            Some(v2_movie.as_slice())
        );
        assert_eq!(
            published.get("sample.mkv").map(Vec::as_slice),
            Some(v2_sample.as_slice())
        );
    }
}
