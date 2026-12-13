use super::*;
use nzbrush_core::par2::create_par2_set;

fn synth_bytes(len: usize, mul: usize, add: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * mul + add) & 0xFF) as u8).collect()
}

fn wrap_nzb(password: Option<&str>, body: &str) -> String {
    let head = match password {
        Some(pw) => format!("  <head><meta type=\"password\">{pw}</meta></head>\n"),
        None => String::new(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <nzb xmlns=\"http://www.newzbin.com/DTD/2003/nzb\">\n{head}{body}</nzb>"
    )
}

fn single_file_frag(
    filename: &str,
    date: i64,
    data: &[u8],
    mid: &str,
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    build_multipart_file_xml_fragment(filename, date, &[(mid, data)], &[], articles)
}

fn chunked_file_frag(
    filename: &str,
    date: i64,
    data: &[u8],
    num_parts: usize,
    mid_stem: &str,
    skip_articles: &[usize],
    articles: &mut HashMap<String, Vec<u8>>,
) -> String {
    let (prefix, domain) = mid_stem.split_once('@').expect("mid_stem must contain '@'");
    let chunks = split_chunks(data, num_parts);
    let mids: Vec<String> = (1..=num_parts)
        .map(|i| format!("{prefix}-{i}@{domain}"))
        .collect();
    let parts: Vec<(&str, &[u8])> = mids
        .iter()
        .zip(chunks)
        .map(|(m, c)| (m.as_str(), c))
        .collect();
    build_multipart_file_xml_fragment(filename, date, &parts, skip_articles, articles)
}

fn par2_set_frags(
    par2_paths: &[PathBuf],
    date: i64,
    mid_stem: &str,
    articles: &mut HashMap<String, Vec<u8>>,
) -> (String, Vec<String>) {
    let (prefix, domain) = mid_stem.split_once('@').expect("mid_stem must contain '@'");
    let mut xml = String::new();
    let mut names = Vec::with_capacity(par2_paths.len());
    for (idx, p) in par2_paths.iter().enumerate() {
        let fname = p.file_name().unwrap().to_string_lossy().into_owned();
        let raw = std::fs::read(p).unwrap();
        let suffix = match idx {
            0 => "idx".to_string(),
            1 => "vol".to_string(),
            n => format!("vol{n}"),
        };
        let mid = format!("{prefix}-{suffix}@{domain}");
        xml.push_str(&single_file_frag(&fname, date, &raw, &mid, articles));
        names.push(fname);
    }
    (xml, names)
}

fn make_rar5_vols(
    dir: &Path,
    inner_name: &str,
    payload: &[u8],
    vol_names: &[&str],
) -> (Vec<PathBuf>, Vec<Vec<u8>>) {
    let names: Vec<String> = vol_names.iter().map(|&s| s.to_string()).collect();
    let paths = nzbrush_core::archive::create_rar5_volumes(
        &[(inner_name, payload)],
        dir,
        &names,
        false,
        None,
    )
    .unwrap();
    let bytes = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    (paths, bytes)
}

fn make_rar4_vols(
    dir: &Path,
    inner_name: &str,
    payload: &[u8],
    vol_names: &[&str],
    password: Option<&str>,
) -> (Vec<PathBuf>, Vec<Vec<u8>>) {
    let names: Vec<String> = vol_names.iter().map(|&s| s.to_string()).collect();
    let paths = nzbrush_core::archive::create_rar4_volumes_real(
        &[(inner_name, payload)],
        dir,
        &names,
        false,
        password,
    )
    .unwrap();
    let bytes = paths.iter().map(|p| std::fs::read(p).unwrap()).collect();
    (paths, bytes)
}

struct SupplementalHarness {
    srv: MockNntpTestServer,
    eng: TestEngine,
    orig_id: String,
    work_dir: PathBuf,
}

impl SupplementalHarness {
    async fn run_initial_failure(
        articles: HashMap<String, Vec<u8>>,
        nzb_name: &str,
        orig_xml: &str,
    ) -> Self {
        let srv = MockNntpTestServer::spawn(articles).await;
        let eng = TestEngine::builder()
            .server(&srv, 1)
            .configure(|c| c.fail_hopeless_jobs = false)
            .build();
        let orig_id = eng
            .add_nzb(nzb_name, orig_xml.as_bytes(), AddJobOptions::default())
            .await;
        tokio::time::timeout(Duration::from_secs(10), eng.run_until_idle())
            .await
            .expect("initial failing attempt should finish")
            .unwrap();
        eng.assert_history_failed(&orig_id);
        let work_dir = eng.job(&orig_id).work_dir;
        srv.clear_requested_mids();
        Self {
            srv,
            eng,
            orig_id,
            work_dir,
        }
    }

    fn begin_retry(&self, sup_xml: &str) -> String {
        self.eng
            .retry_job(&self.orig_id, Some(sup_xml.as_bytes()), None)
            .unwrap()
            .started()
            .expect("retry must start")
            .to_string()
    }

    async fn finish_retry(&self, new_id: &str) -> HistoryRecord {
        tokio::time::timeout(Duration::from_secs(10), self.eng.run_until_idle())
            .await
            .expect("retried attempt should finish")
            .unwrap();
        self.eng.assert_history_completed(new_id)
    }

    async fn retry_to_completed(&self, sup_xml: &str) -> HistoryRecord {
        let new_id = self.begin_retry(sup_xml);
        self.finish_retry(&new_id).await
    }
}

#[tokio::test]
async fn supplemental_retry_replaces_completed_rar_volume_from_incompatible_release_without_mixing()
{
    // Codex P1-02: two genuine 2-volume RAR5 archives with identical volume filenames
    // (`pack.part01.rar`, `pack.part02.rar`) and identical volume byte sizes (within 10%)
    // but different inner file contents (Release A vs Release B).
    // Original NZB (Release A) downloads `pack.part01.rar` completely and gets 430 on
    // `pack.part02.rar` seg 2 -> Failed. Retrying with supplemental NZB (Release B,
    // different Message-IDs) must replace BOTH volumes, delete stale Release A
    // `pack.part01.rar`, unpack cleanly, and publish exact Release B extracted bytes.
    let tmp = tempfile::tempdir().unwrap();
    let payload_a = synth_bytes(4096, 17, 3);
    let payload_b = synth_bytes(4096, 29, 71);
    assert_ne!(payload_a, payload_b);

    let vol_names = ["pack.part01.rar", "pack.part02.rar"];
    let (_, a_vols) = make_rar5_vols(
        &tmp.path().join("rel_a"),
        "movie.mkv",
        &payload_a,
        &vol_names,
    );
    let (_, b_vols) = make_rar5_vols(
        &tmp.path().join("rel_b"),
        "movie.mkv",
        &payload_b,
        &vol_names,
    );
    assert_eq!(
        a_vols[0].len(),
        b_vols[0].len(),
        "volume 1 sizes must match"
    );
    assert_eq!(
        a_vols[1].len(),
        b_vols[1].len(),
        "volume 2 sizes must match"
    );

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = wrap_nzb(
        None,
        &format!(
            "{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 600,
                &a_vols[0],
                2,
                "relA-p1@p102.test",
                &[],
                &mut articles,
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 600,
                &a_vols[1],
                2,
                "relA-p2@p102.test",
                &[1],
                &mut articles,
            ),
        ),
    );
    let sup_xml = wrap_nzb(
        None,
        &format!(
            "{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 120,
                &b_vols[0],
                2,
                "relB-p1@p102.test",
                &[],
                &mut articles,
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 120,
                &b_vols[1],
                2,
                "relB-p2@p102.test",
                &[],
                &mut articles,
            ),
        ),
    );

    let h =
        SupplementalHarness::run_initial_failure(articles, "p102_rar_pack.nzb", &orig_xml).await;
    let hist = h.retry_to_completed(&sup_xml).await;

    let mut retry_fetches = h.srv.requested_mids();
    retry_fetches.sort();
    assert_eq!(
        retry_fetches,
        vec![
            "<relB-p1-1@p102.test>".to_string(),
            "<relB-p1-2@p102.test>".to_string(),
            "<relB-p2-1@p102.test>".to_string(),
            "<relB-p2-2@p102.test>".to_string(),
        ],
        "retry must download BOTH Release B volumes instead of reusing stale Release A part01.rar"
    );

    let published = read_published_files_map(&hist.storage);
    assert_eq!(published.len(), 1);
    assert_eq!(
        published.get("movie.mkv").map(Vec::as_slice),
        Some(payload_b.as_slice()),
        "extracted payload must match Release B byte-for-byte"
    );
}

#[tokio::test]
async fn supplemental_retry_replaces_stale_par2_without_reverting_release_b_to_release_a() {
    // Codex P1-01A & P1-01B: two real 2-volume RAR5 sets of identical size (65536-byte inner
    // payload differing by 1 byte: Release A vs Release B), each with real PAR2 index + 5-block
    // recovery volume. Release A downloads part01 + PAR2 completely and fails on part02 (>5
    // missing blocks). Retrying with Release B (both WITH Release B's PAR2 and WITHOUT PAR2)
    // must discard Release A's PAR2 so PAR2 never reverts Release B back to Release A or fails.
    for with_new_par2 in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let src_a = tmp.path().join("rel_a");
        let src_b = tmp.path().join("rel_b");

        let payload_a = synth_bytes(65_536, 31, 17);
        let mut payload_b = payload_a.clone();
        payload_b[100] ^= 0xFF;
        assert_ne!(payload_a, payload_b);

        let vol_names = ["pack.part01.rar", "pack.part02.rar"];
        let (vols_a, a_bytes) = make_rar5_vols(&src_a, "movie.mkv", &payload_a, &vol_names);
        let (vols_b, b_bytes) = make_rar5_vols(&src_b, "movie.mkv", &payload_b, &vol_names);
        assert_eq!(a_bytes[0].len(), b_bytes[0].len());
        assert_eq!(a_bytes[1].len(), b_bytes[1].len());

        let par2_a = create_par2_set(&vols_a, &src_a, "movie", 4096, &[(0, 5)]).unwrap();
        let par2_b = create_par2_set(&vols_b, &src_b, "movie", 4096, &[(0, 5)]).unwrap();

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();

        let mut orig_body = chunked_file_frag(
            "pack.part01.rar",
            now - 600,
            &a_bytes[0],
            2,
            "relA-p1@p101.test",
            &[],
            &mut articles,
        );
        // Omit 3 of 4 segments (~24KB = 6-7 PAR2 slices > 5 recovery blocks) -> unrepairable fail.
        orig_body.push_str(&chunked_file_frag(
            "pack.part02.rar",
            now - 600,
            &a_bytes[1],
            4,
            "relA-p2@p101.test",
            &[1, 2, 3],
            &mut articles,
        ));
        let (par2_a_frags, old_par2_names) =
            par2_set_frags(&par2_a, now - 600, "relA-par2@p101.test", &mut articles);
        orig_body.push_str(&par2_a_frags);
        let orig_xml = wrap_nzb(None, &orig_body);

        let mut sup_body = format!(
            "{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 120,
                &b_bytes[0],
                2,
                "relB-p1@p101.test",
                &[],
                &mut articles,
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 120,
                &b_bytes[1],
                2,
                "relB-p2@p101.test",
                &[],
                &mut articles,
            ),
        );
        if with_new_par2 {
            let (par2_b_frags, _) =
                par2_set_frags(&par2_b, now - 120, "relB-par2@p101.test", &mut articles);
            sup_body.push_str(&par2_b_frags);
        }
        let sup_xml = wrap_nzb(None, &sup_body);

        let h = SupplementalHarness::run_initial_failure(articles, "p101_par2_pack.nzb", &orig_xml)
            .await;
        let new_id = h.begin_retry(&sup_xml);

        // Immediately after retry_job, every stale Release A PAR2 file must be gone from work_dir.
        for par_name in &old_par2_names {
            assert!(
                !h.work_dir.join(par_name).exists(),
                "stale Release A PAR2 file {par_name} must be deleted before retry download (with_new_par2={with_new_par2})"
            );
        }
        let retry_files: Vec<String> = h
            .eng
            .store
            .get_job_files(&new_id)
            .unwrap()
            .into_iter()
            .map(|f| f.filename)
            .collect();
        if with_new_par2 {
            assert!(
                !retry_files.iter().any(|n| n.contains(".1.par2")),
                "must not allocate deduped .1.par2 alongside stale PAR2: {retry_files:?}"
            );
            assert_eq!(retry_files.len(), 2 + par2_b.len());
        } else {
            assert_eq!(
                retry_files,
                vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()],
                "Release B without PAR2 must have zero stale PAR2 files in DB"
            );
        }

        let hist = h.finish_retry(&new_id).await;
        let retry_fetches = h.srv.requested_mids();
        assert!(
            !retry_fetches.iter().any(|mid| mid.contains("relA-")),
            "retry must fetch zero Release A articles: {retry_fetches:?}"
        );
        if !with_new_par2 && h.work_dir.exists() {
            let leftover_par2: Vec<String> = std::fs::read_dir(&h.work_dir)
                .unwrap()
                .filter_map(|e| {
                    let name = e.ok()?.file_name().to_string_lossy().into_owned();
                    name.to_ascii_lowercase().ends_with(".par2").then_some(name)
                })
                .collect();
            assert!(
                leftover_par2.is_empty(),
                "zero stale .par2 files may remain in work_dir: {leftover_par2:?}"
            );
        }
        assert_eq!(
            read_published_single_file(&hist.storage, "mkv"),
            payload_b,
            "extracted movie.mkv must equal Release B byte-for-byte (with_new_par2={with_new_par2})"
        );
    }
}

#[tokio::test]
async fn supplemental_retry_replaces_three_volume_rar_with_two_volume_release_without_fetching_obsolete_part3(
) {
    // Codex P2-01: Release A is a 3-volume RAR5 set (part01 & part02 complete, part03 missing
    // seg -> Failed). Supplemental Release B is a 2-volume RAR5 set (different Message-IDs).
    // Retry must drop obsolete part03.rar, fetch 0 segments for it, and publish Release B.
    let tmp = tempfile::tempdir().unwrap();
    let payload_a = synth_bytes(6144, 13, 5);
    let payload_b = synth_bytes(6144, 37, 91);
    assert_ne!(payload_a, payload_b);

    let (_, a_vols) = make_rar5_vols(
        &tmp.path().join("rel_a"),
        "movie.mkv",
        &payload_a,
        &["pack.part01.rar", "pack.part02.rar", "pack.part03.rar"],
    );
    let (_, b_vols) = make_rar5_vols(
        &tmp.path().join("rel_b"),
        "movie.mkv",
        &payload_b,
        &["pack.part01.rar", "pack.part02.rar"],
    );

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = wrap_nzb(
        None,
        &format!(
            "{}{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 600,
                &a_vols[0],
                2,
                "a3-p1@p201.test",
                &[],
                &mut articles,
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 600,
                &a_vols[1],
                2,
                "a3-p2@p201.test",
                &[],
                &mut articles,
            ),
            chunked_file_frag(
                "pack.part03.rar",
                now - 600,
                &a_vols[2],
                2,
                "a3-p3@p201.test",
                &[1],
                &mut articles,
            ),
        ),
    );
    let sup_xml = wrap_nzb(
        None,
        &format!(
            "{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 120,
                &b_vols[0],
                2,
                "b2-p1@p201.test",
                &[],
                &mut articles,
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 120,
                &b_vols[1],
                2,
                "b2-p2@p201.test",
                &[],
                &mut articles,
            ),
        ),
    );

    let h = SupplementalHarness::run_initial_failure(articles, "p201_3to2.nzb", &orig_xml).await;
    let new_id = h.begin_retry(&sup_xml);

    assert!(
        !h.work_dir.join("pack.part03.rar").exists(),
        "obsolete pack.part03.rar must be deleted from work_dir"
    );
    let retry_files: Vec<String> = h
        .eng
        .store
        .get_job_files(&new_id)
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert_eq!(
        retry_files,
        vec!["pack.part01.rar".to_string(), "pack.part02.rar".to_string()]
    );

    let hist = h.finish_retry(&new_id).await;
    let mut retry_fetches = h.srv.requested_mids();
    retry_fetches.sort();
    assert_eq!(
        retry_fetches,
        vec![
            "<b2-p1-1@p201.test>".to_string(),
            "<b2-p1-2@p201.test>".to_string(),
            "<b2-p2-1@p201.test>".to_string(),
            "<b2-p2-2@p201.test>".to_string(),
        ],
        "retry must fetch zero segments for obsolete part03.rar"
    );
    assert_eq!(read_published_single_file(&hist.storage, "mkv"), payload_b);
}

#[tokio::test]
async fn supplemental_retry_handles_obfuscated_case_changed_and_missing_trailing_volume_rar() {
    // Codex P2-02a/b/c:
    // (a) extensionless obfuscated RAR5 volumes (`obf_vol_a`, `obf_vol_b`);
    // (b) case-changed `PACK.PART01.RAR`/`PACK.PART02.RAR` against `pack.part01.rar`/`pack.part02.rar`;
    // (c) original NZB listing ONLY `pack.part01.rar` (fails in postproc) retried with full Release B.
    enum Variant {
        ObfuscatedExtensionless,
        CaseChanged,
        MissingTrailingVolumePostproc,
    }

    for variant in [
        Variant::ObfuscatedExtensionless,
        Variant::CaseChanged,
        Variant::MissingTrailingVolumePostproc,
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let payload_a = synth_bytes(4096, 19, 7);
        let payload_b = synth_bytes(4096, 41, 53);
        assert_ne!(payload_a, payload_b);

        let vol_names = ["pack.part01.rar", "pack.part02.rar"];
        let (_, a_vols) = make_rar5_vols(
            &tmp.path().join("rel_a"),
            "movie.mkv",
            &payload_a,
            &vol_names,
        );
        let (_, b_vols) = make_rar5_vols(
            &tmp.path().join("rel_b"),
            "movie.mkv",
            &payload_b,
            &vol_names,
        );

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();

        let (label, orig_body, sup_body) = match variant {
            Variant::ObfuscatedExtensionless => (
                "obfuscated",
                format!(
                    "{}{}",
                    chunked_file_frag(
                        "obf_vol_a",
                        now - 600,
                        &a_vols[0],
                        2,
                        "a-obf1@p202.test",
                        &[],
                        &mut articles
                    ),
                    chunked_file_frag(
                        "obf_vol_b",
                        now - 600,
                        &a_vols[1],
                        2,
                        "a-obf2@p202.test",
                        &[1],
                        &mut articles
                    ),
                ),
                format!(
                    "{}{}",
                    chunked_file_frag(
                        "obf_vol_a",
                        now - 120,
                        &b_vols[0],
                        2,
                        "b-obf1@p202.test",
                        &[],
                        &mut articles
                    ),
                    chunked_file_frag(
                        "obf_vol_b",
                        now - 120,
                        &b_vols[1],
                        2,
                        "b-obf2@p202.test",
                        &[],
                        &mut articles
                    ),
                ),
            ),
            Variant::CaseChanged => (
                "case_changed",
                format!(
                    "{}{}",
                    chunked_file_frag(
                        "pack.part01.rar",
                        now - 600,
                        &a_vols[0],
                        2,
                        "a-case1@p202.test",
                        &[],
                        &mut articles
                    ),
                    chunked_file_frag(
                        "pack.part02.rar",
                        now - 600,
                        &a_vols[1],
                        2,
                        "a-case2@p202.test",
                        &[1],
                        &mut articles
                    ),
                ),
                format!(
                    "{}{}",
                    chunked_file_frag(
                        "PACK.PART01.RAR",
                        now - 120,
                        &b_vols[0],
                        2,
                        "b-case1@p202.test",
                        &[],
                        &mut articles
                    ),
                    chunked_file_frag(
                        "PACK.PART02.RAR",
                        now - 120,
                        &b_vols[1],
                        2,
                        "b-case2@p202.test",
                        &[],
                        &mut articles
                    ),
                ),
            ),
            Variant::MissingTrailingVolumePostproc => (
                "missing_trailing_vol",
                chunked_file_frag(
                    "pack.part01.rar",
                    now - 600,
                    &a_vols[0],
                    2,
                    "a-miss1@p202.test",
                    &[],
                    &mut articles,
                ),
                format!(
                    "{}{}",
                    chunked_file_frag(
                        "pack.part01.rar",
                        now - 120,
                        &b_vols[0],
                        2,
                        "b-miss1@p202.test",
                        &[],
                        &mut articles
                    ),
                    chunked_file_frag(
                        "pack.part02.rar",
                        now - 120,
                        &b_vols[1],
                        2,
                        "b-miss2@p202.test",
                        &[],
                        &mut articles
                    ),
                ),
            ),
        };
        let orig_xml = wrap_nzb(None, &orig_body);
        let sup_xml = wrap_nzb(None, &sup_body);

        let h = SupplementalHarness::run_initial_failure(
            articles,
            &format!("p202_{label}.nzb"),
            &orig_xml,
        )
        .await;
        let new_id = h.begin_retry(&sup_xml);

        let retry_files = h.eng.store.get_job_files(&new_id).unwrap();
        assert_eq!(
            retry_files.len(),
            2,
            "retry for {label} must have exactly 2 clean replacement volumes: {retry_files:?}"
        );

        let hist = h.finish_retry(&new_id).await;
        let retry_fetches = h.srv.requested_mids();
        assert_eq!(
            retry_fetches.len(),
            4,
            "retry for {label} must download all 4 Release B segments: {retry_fetches:?}"
        );
        assert!(
            !retry_fetches.iter().any(|mid| mid.starts_with("<a-")),
            "retry for {label} must fetch zero Release A segments: {retry_fetches:?}"
        );
        assert_eq!(
            read_published_single_file(&hist.storage, "mkv"),
            payload_b,
            "extracted payload for {label} must match Release B byte-for-byte"
        );
    }
}

#[tokio::test]
async fn supplemental_retry_partial_multi_volume_and_nfo_preserves_completed_part1() {
    // Codex Round 5 P1-01A:
    // (a) 3-vol RAR4 (`part1` done, `part2`+`part3` missing), retry supplies ONLY `part2`+`part3`;
    // (b) 2-vol RAR4 (`part1` done, `part2` missing), retry supplies ONLY `part2`+`movie.nfo`.
    // Neither may delete completed `part1.rar`; both must preserve `part1.rar` and unpack cleanly.
    enum Variant {
        Part2AndPart3,
        Part2AndNfo,
    }

    for variant in [Variant::Part2AndPart3, Variant::Part2AndNfo] {
        let tmp = tempfile::tempdir().unwrap();
        let payload = synth_bytes(6144, 23, 11);

        let vol_names: &[&str] = match variant {
            Variant::Part2AndPart3 => &["movie.part1.rar", "movie.part2.rar", "movie.part3.rar"],
            Variant::Part2AndNfo => &["movie.part1.rar", "movie.part2.rar"],
        };
        let (_, vol_bytes) = make_rar4_vols(
            &tmp.path().join("src"),
            "movie.mkv",
            &payload,
            vol_names,
            None,
        );

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();
        let mut orig_frags = String::new();
        for (i, (&name, bytes)) in vol_names.iter().zip(&vol_bytes).enumerate() {
            let missing: &[usize] = if i == 0 { &[] } else { &[1] };
            orig_frags.push_str(&chunked_file_frag(
                name,
                now - 600,
                bytes,
                2,
                &format!("orig-v{i}@p101a.test"),
                missing,
                &mut articles,
            ));
        }
        let mut sup_frags = String::new();
        for (i, (&name, bytes)) in vol_names.iter().zip(&vol_bytes).enumerate().skip(1) {
            sup_frags.push_str(&chunked_file_frag(
                name,
                now - 120,
                bytes,
                2,
                &format!("sup-v{i}@p101a.test"),
                &[],
                &mut articles,
            ));
        }
        if matches!(variant, Variant::Part2AndNfo) {
            sup_frags.push_str(&single_file_frag(
                "movie.nfo",
                now - 120,
                b"release info\n",
                "sup-nfo-1@p101a.test",
                &mut articles,
            ));
        }

        let orig_xml = wrap_nzb(None, &orig_frags);
        let sup_xml = wrap_nzb(None, &sup_frags);

        let h = SupplementalHarness::run_initial_failure(articles, "p101a.nzb", &orig_xml).await;
        assert!(h.work_dir.join("movie.part1.rar").exists());

        let new_id = h.begin_retry(&sup_xml);
        assert!(
            h.work_dir.join("movie.part1.rar").exists(),
            "completed movie.part1.rar must NOT be deleted on partial supplement"
        );

        let hist = h.finish_retry(&new_id).await;
        let retry_fetches = h.srv.requested_mids();
        assert!(
            !retry_fetches.iter().any(|mid| mid.contains("v0-")),
            "retry must not re-fetch completed movie.part1.rar: {retry_fetches:?}"
        );
        let published = read_published_files_map(&hist.storage);
        assert_eq!(
            published.get("movie.mkv").map(Vec::as_slice),
            Some(payload.as_slice())
        );
    }
}

#[tokio::test]
async fn supplemental_retry_multi_episode_pack_preserves_untouched_episode1_and_replaces_episode2()
{
    // Codex Round 5 P1-01B: Multi-episode pack (`show.s01e01.rar` done, `show.s01e02.part1.rar`
    // done, `show.s01e02.part2.rar` missing). Retrying with ONLY Episode 2 must preserve
    // Episode 1 on disk and in DB, replace ONLY Episode 2, and publish BOTH episodes byte-exact.
    let tmp = tempfile::tempdir().unwrap();
    let ep1_payload = synth_bytes(3072, 7, 13);
    let ep2_a_payload = synth_bytes(4096, 19, 5);
    let ep2_b_payload = synth_bytes(4096, 31, 47);

    let (_, ep1_vols) = make_rar4_vols(
        &tmp.path().join("ep1"),
        "ep1.mkv",
        &ep1_payload,
        &["show.s01e01.rar"],
        None,
    );
    let ep2_names = ["show.s01e02.part1.rar", "show.s01e02.part2.rar"];
    let (_, ep2_a) = make_rar4_vols(
        &tmp.path().join("ep2_a"),
        "ep2.mkv",
        &ep2_a_payload,
        &ep2_names,
        None,
    );
    let (_, ep2_b) = make_rar4_vols(
        &tmp.path().join("ep2_b"),
        "ep2.mkv",
        &ep2_b_payload,
        &ep2_names,
        None,
    );

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = wrap_nzb(
        None,
        &format!(
            "{}{}{}",
            chunked_file_frag(
                "show.s01e01.rar",
                now - 600,
                &ep1_vols[0],
                2,
                "ep1@p101b.test",
                &[],
                &mut articles
            ),
            chunked_file_frag(
                "show.s01e02.part1.rar",
                now - 600,
                &ep2_a[0],
                2,
                "ep2a-1@p101b.test",
                &[],
                &mut articles
            ),
            chunked_file_frag(
                "show.s01e02.part2.rar",
                now - 600,
                &ep2_a[1],
                2,
                "ep2a-2@p101b.test",
                &[1],
                &mut articles
            ),
        ),
    );
    let sup_xml = wrap_nzb(
        None,
        &format!(
            "{}{}",
            chunked_file_frag(
                "show.s01e02.part1.rar",
                now - 120,
                &ep2_b[0],
                2,
                "ep2b-1@p101b.test",
                &[],
                &mut articles
            ),
            chunked_file_frag(
                "show.s01e02.part2.rar",
                now - 120,
                &ep2_b[1],
                2,
                "ep2b-2@p101b.test",
                &[],
                &mut articles
            ),
        ),
    );

    let h = SupplementalHarness::run_initial_failure(articles, "p101b.nzb", &orig_xml).await;
    let new_id = h.begin_retry(&sup_xml);

    assert!(
        h.work_dir.join("show.s01e01.rar").exists(),
        "untouched show.s01e01.rar must survive on disk"
    );
    assert!(
        !h.work_dir.join("show.s01e02.part1.rar").exists(),
        "replaced show.s01e02.part1.rar must be removed from disk"
    );

    let hist = h.finish_retry(&new_id).await;
    let retry_fetches = h.srv.requested_mids();
    assert!(
        !retry_fetches.iter().any(|mid| mid.starts_with("<ep1-")),
        "retry must not re-fetch Episode 1: {retry_fetches:?}"
    );
    let published = read_published_files_map(&hist.storage);
    assert_eq!(
        published.get("ep1.mkv").map(Vec::as_slice),
        Some(ep1_payload.as_slice()),
        "Episode 1 must be published byte-exact"
    );
    assert_eq!(
        published.get("ep2.mkv").map(Vec::as_slice),
        Some(ep2_b_payload.as_slice()),
        "Episode 2 must be published byte-exact from replacement source"
    );
}

#[tokio::test]
async fn supplemental_retry_replaces_republished_episode_despite_shared_nfo_and_episode1_msgids() {
    // Codex Round 5 P1-02: Pack shares `show.s01e01.rar` AND `release.nfo` Message-IDs while
    // `show.s01e02` is republished (Version B -> Version C with 1-byte diff + real PAR2 sets).
    // Test both high recovery (stale PAR2 would revert C -> B) and low recovery (stale PAR2
    // would fail repair). Both must preserve Episode 1/NFO and publish Version C byte-exact!
    for (label, old_rec_slices) in [
        ("high_recovery_revert_trap", 4u32),
        ("low_recovery_fail_trap", 1u32),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let ep1_payload = synth_bytes(3072, 5, 9);
        let ep2_b_payload = synth_bytes(4096, 11, 21);
        let mut ep2_c_payload = ep2_b_payload.clone();
        if old_rec_slices >= 4 {
            ep2_c_payload[128] ^= 0xFF;
        } else {
            for b in ep2_c_payload.iter_mut().take(3000) {
                *b ^= 0xA5;
            }
        }
        assert_ne!(ep2_b_payload, ep2_c_payload);

        let (_, ep1_vols) = make_rar4_vols(
            &tmp.path().join("ep1"),
            "ep1.mkv",
            &ep1_payload,
            &["show.s01e01.rar"],
            None,
        );
        let ep2_b_dir = tmp.path().join("ep2_b");
        let ep2_c_dir = tmp.path().join("ep2_c");
        let ep2_names = ["show.s01e02.part1.rar", "show.s01e02.part2.rar"];
        let (ep2_b_paths, ep2_b) =
            make_rar4_vols(&ep2_b_dir, "ep2.mkv", &ep2_b_payload, &ep2_names, None);
        let (ep2_c_paths, ep2_c) =
            make_rar4_vols(&ep2_c_dir, "ep2.mkv", &ep2_c_payload, &ep2_names, None);

        let par2_b = create_par2_set(
            &ep2_b_paths,
            &ep2_b_dir,
            "show.s01e02",
            512,
            &[(0, old_rec_slices)],
        )
        .unwrap();
        let par2_c =
            create_par2_set(&ep2_c_paths, &ep2_c_dir, "show.s01e02", 512, &[(0, 2)]).unwrap();

        let mut articles = HashMap::new();
        let now = Timestamp::now().as_second();
        let shared_ep1_frag = chunked_file_frag(
            "show.s01e01.rar",
            now - 600,
            &ep1_vols[0],
            2,
            "shared-ep1@p102.test",
            &[],
            &mut articles,
        );
        let shared_nfo_frag = single_file_frag(
            "release.nfo",
            now - 600,
            b"shared pack nfo\n",
            "shared-nfo-1@p102.test",
            &mut articles,
        );
        let (par2_b_frags, _) =
            par2_set_frags(&par2_b, now - 600, "b-par@p102.test", &mut articles);
        let (par2_c_frags, _) =
            par2_set_frags(&par2_c, now - 120, "c-par@p102.test", &mut articles);

        let orig_xml = wrap_nzb(
            None,
            &format!(
                "{shared_ep1_frag}{shared_nfo_frag}{}{}{par2_b_frags}",
                chunked_file_frag(
                    "show.s01e02.part1.rar",
                    now - 600,
                    &ep2_b[0],
                    2,
                    "b-ep2-1@p102.test",
                    &[],
                    &mut articles
                ),
                chunked_file_frag(
                    "show.s01e02.part2.rar",
                    now - 600,
                    &ep2_b[1],
                    2,
                    "b-ep2-2@p102.test",
                    &[0, 1],
                    &mut articles
                ),
            ),
        );
        // Revised pack keeps SAME shared Episode 1 & NFO Message-IDs, replaces Episode 2 + PAR2.
        let sup_xml = wrap_nzb(
            None,
            &format!(
                "{shared_ep1_frag}{shared_nfo_frag}{}{}{par2_c_frags}",
                chunked_file_frag(
                    "show.s01e02.part1.rar",
                    now - 120,
                    &ep2_c[0],
                    2,
                    "c-ep2-1@p102.test",
                    &[],
                    &mut articles
                ),
                chunked_file_frag(
                    "show.s01e02.part2.rar",
                    now - 120,
                    &ep2_c[1],
                    2,
                    "c-ep2-2@p102.test",
                    &[],
                    &mut articles
                ),
            ),
        );

        let h = SupplementalHarness::run_initial_failure(
            articles,
            &format!("p102_{label}.nzb"),
            &orig_xml,
        )
        .await;
        let hist = h.retry_to_completed(&sup_xml).await;

        let retry_fetches = h.srv.requested_mids();
        assert!(
            !retry_fetches.iter().any(|mid| mid.starts_with("<shared-")),
            "retry ({label}) must not re-fetch shared Episode 1 or NFO: {retry_fetches:?}"
        );
        let published = read_published_files_map(&hist.storage);
        assert_eq!(
            published.get("ep1.mkv").map(Vec::as_slice),
            Some(ep1_payload.as_slice()),
            "Episode 1 ({label}) must be intact"
        );
        assert_eq!(
            published.get("ep2.mkv").map(Vec::as_slice),
            Some(ep2_c_payload.as_slice()),
            "Episode 2 ({label}) must match Version C byte-exact (not reverted to Version B)"
        );
    }
}

#[tokio::test]
async fn supplemental_retry_replacement_updates_auto_password_and_saved_job_nzb() {
    // Codex Round 5 P2-01: Two real AES-encrypted RAR4 releases with DIFFERENT
    // `<meta type="password">` (`oldpass` vs `newpass`), user retries with `new_password = None`.
    // Retry must update DB `jobs.password` to `newpass`, update `work_dir/__nzbrush_job.nzb`,
    // and decrypt/publish Release B byte-exact.
    let tmp = tempfile::tempdir().unwrap();
    let payload_a = synth_bytes(4096, 13, 7);
    let payload_b = synth_bytes(4096, 37, 83);
    assert_ne!(payload_a, payload_b);

    let vol_names = ["pack.part01.rar", "pack.part02.rar"];
    let (_, a_vols) = make_rar4_vols(
        &tmp.path().join("enc_a"),
        "movie.mkv",
        &payload_a,
        &vol_names,
        Some("oldpass"),
    );
    let (_, b_vols) = make_rar4_vols(
        &tmp.path().join("enc_b"),
        "movie.mkv",
        &payload_b,
        &vol_names,
        Some("newpass"),
    );

    let mut articles = HashMap::new();
    let now = Timestamp::now().as_second();
    let orig_xml = wrap_nzb(
        Some("oldpass"),
        &format!(
            "{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 600,
                &a_vols[0],
                2,
                "old-p1@p201pw.test",
                &[],
                &mut articles
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 600,
                &a_vols[1],
                2,
                "old-p2@p201pw.test",
                &[1],
                &mut articles
            ),
        ),
    );
    let sup_xml = wrap_nzb(
        Some("newpass"),
        &format!(
            "{}{}",
            chunked_file_frag(
                "pack.part01.rar",
                now - 120,
                &b_vols[0],
                2,
                "new-p1@p201pw.test",
                &[],
                &mut articles
            ),
            chunked_file_frag(
                "pack.part02.rar",
                now - 120,
                &b_vols[1],
                2,
                "new-p2@p201pw.test",
                &[],
                &mut articles
            ),
        ),
    );

    let h = SupplementalHarness::run_initial_failure(articles, "p201_enc.nzb", &orig_xml).await;
    assert_eq!(h.eng.job(&h.orig_id).password.as_deref(), Some("oldpass"));

    let new_id = h.begin_retry(&sup_xml);
    assert_eq!(
        h.eng.job(&new_id).password.as_deref(),
        Some("newpass"),
        "DB password must update from auto oldpass to replacement newpass"
    );
    let saved_nzb = std::fs::read_to_string(h.work_dir.join("__nzbrush_job.nzb")).unwrap();
    assert_eq!(
        nzbrush_core::nzb::extract_nzb_meta_password(&saved_nzb).as_deref(),
        Some("newpass"),
        "work_dir/__nzbrush_job.nzb must be synced to replacement NZB password"
    );

    let hist = h.finish_retry(&new_id).await;
    assert_eq!(
        read_published_single_file(&hist.storage, "mkv"),
        payload_b,
        "decrypted payload must match Release B byte-exact"
    );
}
