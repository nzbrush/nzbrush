use super::*;

#[test]
fn sanitize_error_paths_strips_local_paths_and_preserves_messages() {
    assert_eq!(
        sanitize_error_paths("Failed opening '/private/tmp/nzb_test/work/sample.bin': denied"),
        "Failed opening 'sample.bin': denied"
    );
    assert_eq!(
        sanitize_error_paths("Download failed - Not on your server(s)"),
        "Download failed - Not on your server(s)"
    );
    assert_eq!(
        sanitize_error_paths("Unpacking failed, archive requires a password"),
        "Unpacking failed, archive requires a password"
    );
    assert_eq!(
        sanitize_error_paths("Fetch failed from https://indexer.local/api/nzb/123"),
        "Fetch failed from https://indexer.local/api/nzb/123"
    );
}

#[test]
fn sanitize_error_paths_with_spaces_leaks_zero_path_prefix() {
    let root = Path::new("/Users/alice/My Downloads/incomplete");
    let quoted =
        "Unpack failed on '/Users/alice/My Downloads/incomplete/job 1/part 01.rar': corrupt";
    let clean_quoted = sanitize_error_paths_with_roots(quoted, &[root]);
    assert_eq!(clean_quoted, "Unpack failed on 'part 01.rar': corrupt");
    assert!(!clean_quoted.contains("Users"));
    assert!(!clean_quoted.contains("Downloads"));
    assert!(!clean_quoted.contains("incomplete"));
    assert!(!clean_quoted.contains("job 1"));

    let unquoted =
        "Cannot open /Users/alice/My Downloads/incomplete/job 1/part 01.rar: permission denied";
    let clean_unquoted = sanitize_error_paths_with_roots(unquoted, &[root]);
    assert_eq!(clean_unquoted, "Cannot open part 01.rar: permission denied");
    assert!(!clean_unquoted.contains("Downloads"));
    assert!(!clean_unquoted.contains("incomplete"));

    // Even without passing the root explicitly, heuristic fallback must strip space-containing prefixes!
    let clean_fallback_quoted = sanitize_error_paths(quoted);
    assert_eq!(
        clean_fallback_quoted,
        "Unpack failed on 'part 01.rar': corrupt"
    );
    let clean_fallback_unquoted = sanitize_error_paths(unquoted);
    assert_eq!(
        clean_fallback_unquoted,
        "Cannot open part 01.rar: permission denied"
    );
    assert!(!clean_fallback_unquoted.contains("Downloads"));
    assert!(!clean_fallback_unquoted.contains("incomplete"));
}

#[test]
fn stage_file_hardlink_or_copy_shares_inode_and_preserves_source_on_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("orig.bin");
    let staged = dir.path().join("staging").join("dest.bin");
    let payload = b"hardlink-zero-copy-publish-payload";
    std::fs::write(&src, payload).unwrap();
    std::fs::create_dir_all(staged.parent().unwrap()).unwrap();

    stage_file_hardlink_or_copy(&src, &staged).unwrap();
    assert_eq!(std::fs::read(&staged).unwrap(), payload);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m_src = std::fs::metadata(&src).unwrap();
        let m_dst = std::fs::metadata(&staged).unwrap();
        assert_eq!(
            m_src.ino(),
            m_dst.ino(),
            "staged file should hard-link same inode"
        );
        assert_eq!(
            m_dst.nlink(),
            2,
            "hard-linked file should have link count 2"
        );
    }

    // Removing staging leaves original intact for safe retry.
    std::fs::remove_dir_all(staged.parent().unwrap()).unwrap();
    assert_eq!(std::fs::read(&src).unwrap(), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&src).unwrap().nlink(), 1);
    }
}

#[test]
fn cross_device_publish_cancels_cleanly_without_partial_or_duplicate_output() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let complete = dir.path().join("complete");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&complete).unwrap();

    let payload = vec![0x5Au8; 16 * 1024 * 1024];
    std::fs::write(src.join("big.bin"), &payload).unwrap();

    // 1) Pre-cancelled cross-device publish must abort immediately and leave zero artifacts.
    let cancel = AtomicBool::new(true);
    let dest = complete.join("xdev_job");
    let err = publish_directory(&src, &dest, true, &cancel).unwrap_err();
    assert!(matches!(err, NzbError::Cancelled));
    assert!(!dest.exists(), "cancelled publish must not create dest");
    assert!(
        !complete.join("._nzbrush_tmp_xdev_job").exists(),
        "cancelled publish must remove sibling temp dir"
    );
    assert!(
        src.join("big.bin").exists(),
        "source must remain intact for retry"
    );

    // 2) Subsequent uncancelled publish succeeds cleanly to the exact original name (no `.1`).
    cancel.store(false, Ordering::Relaxed);
    publish_directory(&src, &dest, true, &cancel).unwrap();
    assert!(dest.join("big.bin").exists());
    assert!(!complete.join("xdev_job.1").exists());
    assert_eq!(
        std::fs::read(dest.join("big.bin")).unwrap().len(),
        payload.len()
    );
}

#[test]
fn move_dir_contents_removes_orphaned_job_temp_dir_from_prior_crash() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    let dest = dir.path().join("complete_flat");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dest).unwrap();

    let nzo_id = "nzo_crash_retry_43";
    let orphan_tmp = dest.join(format!("._nzbrush_tmp_flat_{nzo_id}"));
    std::fs::create_dir_all(&orphan_tmp).unwrap();
    std::fs::write(orphan_tmp.join("partial.bin"), b"stale-partial-data").unwrap();
    assert!(orphan_tmp.exists());

    std::fs::write(src.join("movie.mkv"), b"complete-payload").unwrap();

    let cancel = AtomicBool::new(false);
    let published = move_dir_contents(&src, &dest, nzo_id, true, &cancel).unwrap();
    assert!(
        !orphan_tmp.exists(),
        "stale deterministic flat temp dir must be cleaned up on retry"
    );
    assert_eq!(published, vec![dest.join("movie.mkv")]);
    assert_eq!(
        std::fs::read(dest.join("movie.mkv")).unwrap(),
        b"complete-payload"
    );
}

#[test]
fn move_dir_contents_cleans_temp_dir_on_rename_error_and_preserves_empty_subdirs() {
    // 1) Error during final rename loop cleans up temp dir cleanly.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src_err");
    let dest = dir.path().join("dest_err");
    std::fs::create_dir_all(src.join("blocked")).unwrap();
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(src.join("blocked").join("item.bin"), b"payload").unwrap();
    // Regular file at `dest/blocked` forces `create_dir_all(dest/blocked)` to fail.
    std::fs::write(dest.join("blocked"), b"not-a-dir").unwrap();

    let nzo_id = "nzo_err_44";
    let cancel = AtomicBool::new(false);
    let res = move_dir_contents(&src, &dest, nzo_id, true, &cancel);
    assert!(res.is_err());
    assert!(
        !dest.join(format!("._nzbrush_tmp_flat_{nzo_id}")).exists(),
        "temp dir must be removed on final-loop failure"
    );

    // 2) Empty subdirectories in `src` are preserved in `dest` without polluting file list.
    let src2 = dir.path().join("src_empty_sub");
    let dest2 = dir.path().join("dest_empty_sub");
    std::fs::create_dir_all(src2.join("extras").join("empty_leaf")).unwrap();
    std::fs::create_dir_all(&dest2).unwrap();
    std::fs::write(src2.join("main.bin"), b"data").unwrap();

    let published = move_dir_contents(&src2, &dest2, "nzo_empty_44", true, &cancel).unwrap();
    assert_eq!(published, vec![dest2.join("main.bin")]);
    assert!(dest2.join("extras").join("empty_leaf").is_dir());
}

#[test]
fn move_dir_contents_returns_only_newly_published_files_excluding_existing() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("shared_category");
    std::fs::create_dir_all(dest.join("prior_job")).unwrap();
    std::fs::write(dest.join("unrelated.mkv"), b"other-job").unwrap();
    std::fs::write(dest.join("prior_job").join("old.nfo"), b"old-nfo").unwrap();
    std::fs::write(dest.join("dup.txt"), b"existing-dup").unwrap();

    // Cross-device mode (`force_cross_fs = true`)
    let src_xdev = dir.path().join("src_xdev");
    std::fs::create_dir_all(src_xdev.join("subs")).unwrap();
    std::fs::write(src_xdev.join("new_ep.mkv"), b"new-video").unwrap();
    std::fs::write(src_xdev.join("subs").join("en.srt"), b"subtitles").unwrap();
    std::fs::write(src_xdev.join("dup.txt"), b"incoming-dup").unwrap();

    let cancel = AtomicBool::new(false);
    let published = move_dir_contents(&src_xdev, &dest, "nzo_flat_45a", true, &cancel).unwrap();
    let mut expected = vec![
        dest.join("dup.1.txt"),
        dest.join("new_ep.mkv"),
        dest.join("subs").join("en.srt"),
    ];
    expected.sort();
    assert_eq!(published, expected);
    assert_eq!(
        std::fs::read(dest.join("unrelated.mkv")).unwrap(),
        b"other-job"
    );
    assert_eq!(
        std::fs::read(dest.join("dup.txt")).unwrap(),
        b"existing-dup"
    );
    assert_eq!(
        std::fs::read(dest.join("dup.1.txt")).unwrap(),
        b"incoming-dup"
    );

    // Same-filesystem mode (`force_cross_fs = false`)
    let src_same = dir.path().join("src_same");
    std::fs::create_dir_all(&src_same).unwrap();
    std::fs::write(src_same.join("same_fs.mkv"), b"same-fs-video").unwrap();

    let published_same =
        move_dir_contents(&src_same, &dest, "nzo_flat_45b", false, &cancel).unwrap();
    assert_eq!(published_same, vec![dest.join("same_fs.mkv")]);
}

#[test]
fn copy_file_cancellable_preserves_permissions_and_mtime() {
    use std::time::{Duration, UNIX_EPOCH};

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("source.sh");
    let dst = dir.path().join("copied.sh");
    std::fs::write(&src, b"#!/bin/sh\necho ok\n").unwrap();

    let target_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    {
        let f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
        f.set_modified(target_mtime).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o751))
                .unwrap();
        }
    }

    let cancel = AtomicBool::new(false);
    copy_file_cancellable(&src, &dst, &cancel).unwrap();

    assert_eq!(std::fs::read(&dst).unwrap(), b"#!/bin/sh\necho ok\n");
    let dst_meta = std::fs::metadata(&dst).unwrap();
    let dst_mtime = dst_meta.modified().unwrap();
    assert_eq!(
        dst_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
        target_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs(),
        "copied file must preserve modification time"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            dst_meta.permissions().mode() & 0o777,
            0o751,
            "copied file must preserve unix mode bits"
        );
    }
}

#[test]
fn work_dir_path_normalizer_case_sensitivity_unit() {
    assert_eq!(
        swap_first_ascii_case("work_dir"),
        Some("Work_dir".to_string())
    );
    assert_eq!(
        swap_first_ascii_case("Work_dir"),
        Some("work_dir".to_string())
    );
    assert_eq!(swap_first_ascii_case("12345"), None);
    assert_eq!(swap_first_ascii_case("99_aB"), Some("99_AB".to_string()));

    let tmp = tempfile::tempdir().unwrap();
    let work_dir = tmp.path().join("work_case_probe");
    std::fs::create_dir_all(&work_dir).unwrap();

    // Verify `dir_is_case_insensitive` matches the real behavior of this volume.
    let probe_lower = work_dir.join("case_probe_file.bin");
    let probe_upper = work_dir.join("CASE_PROBE_FILE.BIN");
    std::fs::write(&probe_lower, b"probe").unwrap();
    let actual_ci = paths_refer_to_same_file(&probe_lower, &probe_upper);
    let detected_ci = dir_is_case_insensitive(&work_dir);
    #[cfg(any(target_os = "macos", windows))]
    assert_eq!(
        detected_ci, actual_ci,
        "dir_is_case_insensitive must match actual volume case-sensitivity"
    );
    #[cfg(not(any(target_os = "macos", windows)))]
    assert!(!detected_ci);

    // Numeric-only leaf directory name must still detect the enclosing mount's case sensitivity.
    let numeric_dir = work_dir.join("123456");
    std::fs::create_dir_all(&numeric_dir).unwrap();
    assert_eq!(dir_is_case_insensitive(&numeric_dir), detected_ci);

    // Explicit case-sensitive mode MUST distinguish differing-case obfuscated filenames
    // (critical for case-sensitive APFS volumes and Linux).
    let cs_norm = WorkDirPathNormalizer::with_case_sensitivity(&work_dir, false);
    assert!(!cs_norm.is_case_insensitive());
    assert_ne!(
        cs_norm.key(&work_dir.join("obf_Alpha.bin")),
        cs_norm.key(&work_dir.join("obf_alpha.bin"))
    );
    assert_eq!(
        cs_norm.key(&work_dir.join("./sub/../obf_Alpha.bin")),
        cs_norm.key(&work_dir.join("obf_Alpha.bin"))
    );

    // Explicit case-insensitive mode folds differing ASCII case to the same LogicalPathKey.
    let ci_norm = WorkDirPathNormalizer::with_case_sensitivity(&work_dir, true);
    assert!(ci_norm.is_case_insensitive());
    assert_eq!(
        ci_norm.key(&work_dir.join("obf_Alpha.bin")),
        ci_norm.key(&work_dir.join("OBF_ALPHA.BIN"))
    );

    // Default constructor uses `dir_is_case_insensitive(&work_dir)`.
    let default_norm = WorkDirPathNormalizer::new(&work_dir);
    assert_eq!(default_norm.is_case_insensitive(), detected_ci);
    assert_eq!(
        default_norm.key(&work_dir.join("missing_a.bin"))
            == default_norm.key(&work_dir.join("MISSING_A.BIN")),
        detected_ci
    );
}

#[test]
fn path_match_index_o1_lookup_unit() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("idx_work");
    std::fs::create_dir_all(&dir).unwrap();

    let empty = PathMatchIndex::from_set(&HashSet::new());
    assert!(!empty.contains(&dir.join("anything.rar")));

    let vol1 = dir.join("release.part1.rar");
    let vol2 = dir.join("release.part2.rar");
    let distinct_same_bytes = dir.join("companion.nfo");
    std::fs::write(&vol1, b"archive-vol-1-bytes").unwrap();
    std::fs::write(&vol2, b"archive-vol-2-bytes").unwrap();
    std::fs::write(&distinct_same_bytes, b"archive-vol-1-bytes").unwrap();

    let mut set = HashSet::new();
    set.insert(vol1.clone());
    set.insert(vol2.clone());
    let index = PathMatchIndex::from_set(&set);

    // Exact path hit (0 syscalls).
    assert!(index.contains(&vol1));
    assert!(index.contains(&vol2));

    // Canonical path hit.
    let canon_vol1 = std::fs::canonicalize(&vol1).unwrap();
    assert!(index.contains(&canon_vol1));

    // Non-normalized path with `./` hit.
    assert!(index.contains(&dir.join(".").join("release.part1.rar")));

    // Hardlink & symlink hit on Unix via O(1) `(dev, ino)` lookup.
    #[cfg(unix)]
    {
        let hardlink = dir.join("hardlink_vol1.rar");
        std::fs::hard_link(&vol1, &hardlink).unwrap();
        assert!(
            index.contains(&hardlink),
            "PathMatchIndex must match hardlinks sharing the same (dev, ino)"
        );

        let symlink = dir.join("symlink_vol2.rar");
        std::os::unix::fs::symlink(&vol2, &symlink).unwrap();
        assert!(
            index.contains(&symlink),
            "PathMatchIndex must match symlinks resolving to indexed file"
        );
    }

    // Distinct file (even with identical contents) and non-existent file MUST NOT match.
    assert!(!index.contains(&distinct_same_bytes));
    assert!(!index.contains(&dir.join("missing.rar")));
    assert!(!index.contains(&dir));
}

#[test]
fn staging_dir_guard_and_stage_file_for_publish_unit() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. `StagingDirGuard`: removes tracked dirs on drop, preserves disarmed dirs.
    let kept = tmp.path().join(".nzbrush_kept");
    let dropped_a = tmp.path().join(".nzbrush_drop_a");
    let dropped_b = tmp.path().join(".nzbrush_drop_b");
    std::fs::create_dir_all(&kept).unwrap();
    std::fs::create_dir_all(&dropped_a).unwrap();
    std::fs::create_dir_all(&dropped_b).unwrap();
    std::fs::write(kept.join("a.bin"), b"keep").unwrap();
    std::fs::write(dropped_a.join("b.bin"), b"drop-a").unwrap();
    std::fs::write(dropped_b.join("c.bin"), b"drop-b").unwrap();

    {
        let mut guard = StagingDirGuard::new();
        guard.track(kept.clone());
        guard.track(dropped_a.clone());
        guard.track(dropped_b.clone());
        guard.disarm(&kept);
    }
    assert!(kept.is_dir(), "disarmed path must be preserved");
    assert!(
        !dropped_a.exists(),
        "tracked path A must be cleaned on drop"
    );
    assert!(
        !dropped_b.exists(),
        "tracked path B must be cleaned on drop"
    );

    // 2. `disarm_all` preserves every tracked dir.
    let all_kept = tmp.path().join(".nzbrush_all_kept");
    std::fs::create_dir_all(&all_kept).unwrap();
    {
        let mut guard = StagingDirGuard::new();
        guard.track(all_kept.clone());
        guard.disarm_all();
    }
    assert!(all_kept.is_dir());

    // 3. `stage_file_for_publish` hardlinks on same FS (0-copy, preserves source).
    let src = tmp.path().join("src.bin");
    let dst = tmp.path().join("dst.bin");
    std::fs::write(&src, b"opt4-stage-payload").unwrap();
    stage_file_for_publish(&src, &dst, true).unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"opt4-stage-payload");
    assert!(src.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&src).unwrap().ino(),
            std::fs::metadata(&dst).unwrap().ino()
        );
    }

    // 4. `paths_on_different_filesystems`: same FS returns false, missing path returns false.
    assert!(!paths_on_different_filesystems(&kept, &all_kept));
    assert!(!paths_on_different_filesystems(
        &kept,
        &tmp.path().join("does_not_exist")
    ));
}

#[test]
fn split_leading_category_prefix_and_password_utf8_no_panic() {
    // Multi-byte UTF-8 remainders where `s.len() - ext.len()` falls inside a char must not panic.
    assert_eq!(
        split_leading_category_prefix("{{movies}}测试电影"),
        (Some("movies".into()), "测试电影".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{movies}}测试电影"),
        None
    );

    assert_eq!(
        split_leading_category_prefix("{{movies}}测试{{秘密123}}.nzb"),
        (Some("movies".into()), "测试{{秘密123}}.nzb".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{movies}}测试{{秘密123}}.nzb"),
        Some("秘密123".into())
    );

    assert_eq!(
        split_leading_category_prefix("{{movies}}测试.gz"),
        (Some("movies".into()), "测试.gz".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{movies}}测试.gz"),
        None
    );

    assert_eq!(
        split_leading_category_prefix("{{movies}}🎬剧集{{口令}}.NZB.GZ"),
        (Some("movies".into()), "🎬剧集{{口令}}.NZB.GZ".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{movies}}🎬剧集{{口令}}.NZB.GZ"),
        Some("口令".into())
    );

    assert_eq!(
        split_leading_category_prefix("{{电影}}测试.nzb"),
        (Some("电影".into()), "测试.nzb".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{电影}}测试.nzb"),
        None
    );

    // Extension-only remainders must not be misclassified as category prefixes.
    assert_eq!(
        split_leading_category_prefix("{{OnlyPass}}.nzb"),
        (None, "{{OnlyPass}}.nzb".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{OnlyPass}}.nzb"),
        Some("OnlyPass".into())
    );

    assert_eq!(
        split_leading_category_prefix("{{movies}}.nzb.gz"),
        (None, "{{movies}}.nzb.gz".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{movies}}.nzb.gz"),
        Some("movies".into())
    );

    assert_eq!(
        split_leading_category_prefix("{{秘密}}.NZB.GZ"),
        (None, "{{秘密}}.NZB.GZ".into())
    );
    assert_eq!(
        extract_braced_password_after_cat_prefix("{{秘密}}.NZB.GZ"),
        Some("秘密".into())
    );
}

#[tokio::test]
async fn multi_file_direct_work_dir_fast_publish_preserves_inodes_and_cleans_stash() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let tag = "opt1_direct_workdir_64files";

    let mut rel_names: Vec<String> = Vec::with_capacity(64);
    for idx in 0..48 {
        rel_names.push(format!("track_{idx:02}.flac"));
    }
    for idx in 48..64 {
        rel_names.push(format!("Artwork/cover_{idx:02}.jpg"));
    }

    // Build real PAR2 set over first 4 payload files in a scratch builder dir first so we know exact
    // `.par2` filenames to register in the NZB manifest.
    let par2_build_dir = tmp.path().join("par2_build");
    std::fs::create_dir_all(&par2_build_dir).unwrap();
    let mut par2_inputs = Vec::new();
    for name in rel_names.iter().take(4) {
        let p = par2_build_dir.join(name);
        let bytes: Vec<u8> = (0..4096)
            .map(|b| ((b * 31 + name.len()) & 0xff) as u8)
            .collect();
        std::fs::write(&p, bytes).unwrap();
        par2_inputs.push(p);
    }
    let built_par2 =
        create_par2_set(&par2_inputs, &par2_build_dir, "album", 1024, &[(0, 2)]).unwrap();
    let par2_names: Vec<String> = built_par2
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();

    let mut all_nzb_names: Vec<String> = rel_names.clone();
    all_nzb_names.extend(par2_names.iter().cloned());
    all_nzb_names.push("release.nfo".into());
    all_nzb_names.push("Sample/album-sample.mkv".into());
    let nzb_refs: Vec<&str> = all_nzb_names.iter().map(String::as_str).collect();

    let (mut cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_refs);
    cfg.deobfuscate_final_filenames = false;
    cfg.cleanup_list = vec![".nfo".into()];
    cfg.ignore_samples = 1;

    std::fs::create_dir_all(job.work_dir.join("Artwork")).unwrap();
    std::fs::create_dir_all(job.work_dir.join("Sample")).unwrap();

    #[cfg(unix)]
    let orig_work_dir_ino = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&job.work_dir).unwrap().ino()
    };
    #[cfg(unix)]
    let mut orig_file_inos: std::collections::HashMap<String, (u64, u64)> =
        std::collections::HashMap::new();

    let mut total_bytes = 0u64;
    for name in &rel_names {
        let p = job.work_dir.join(name);
        let bytes: Vec<u8> = (0..4096)
            .map(|b| ((b * 31 + name.len()) & 0xff) as u8)
            .collect();
        total_bytes += bytes.len() as u64;
        std::fs::write(&p, &bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(&p).unwrap();
            orig_file_inos.insert(name.clone(), (m.dev(), m.ino()));
        }
    }
    for (built, pname) in built_par2.iter().zip(par2_names.iter()) {
        std::fs::copy(built, job.work_dir.join(pname)).unwrap();
    }
    std::fs::write(job.work_dir.join("release.nfo"), b"cleanup-me-nfo").unwrap();
    std::fs::write(
        job.work_dir.join("Sample").join("album-sample.mkv"),
        b"sample-clip-to-prune",
    )
    .unwrap();
    // Internal metadata files inside `work_dir` that must be stashed & cleaned, never published.
    std::fs::write(job.work_dir.join("__nzbrush_job.nzb"), b"<nzb/>").unwrap();
    std::fs::write(job.work_dir.join("._nzbrush_meta"), b"internal-meta").unwrap();

    // Also pre-seed a stale `.nzbrush_pubstash_<id>` to prove prior crash leftovers are wiped.
    let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
    let stash_dir = cfg
        .download_dir
        .join(format!(".nzbrush_pubstash_{safe_id}"));
    std::fs::create_dir_all(&stash_dir).unwrap();
    std::fs::write(stash_dir.join("stale_s0"), b"stale").unwrap();

    mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_refs);

    let faults = FaultInjector::new();
    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.lossless",
        1,
        10,
        total_bytes,
        None,
        None,
        None,
        &NoopPar2Fetcher,
        &faults,
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Completed {
            final_dir,
            final_files,
            ..
        } => {
            assert_eq!(final_dir, cfg.complete_dir.join(tag));
            assert_eq!(final_files.len(), 64);

            let mut expected_paths: Vec<PathBuf> =
                rel_names.iter().map(|r| final_dir.join(r)).collect();
            expected_paths.sort();
            assert_eq!(final_files, expected_paths);

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(
                    std::fs::metadata(&final_dir).unwrap().ino(),
                    orig_work_dir_ino,
                    "same-FS Path B must rename work_dir directly to final_dir"
                );
                for name in &rel_names {
                    let m = std::fs::metadata(final_dir.join(name)).unwrap();
                    assert_eq!(
                        (m.dev(), m.ino()),
                        orig_file_inos[name],
                        "published file {name} must preserve exact original inode"
                    );
                    assert_eq!(
                        m.nlink(),
                        1,
                        "published file {name} must have link count 1 (no leftover hardlink)"
                    );
                }
            }

            for pname in &par2_names {
                assert!(
                    !final_dir.join(pname).exists(),
                    "PAR2 must not be published"
                );
            }
            assert!(!final_dir.join("release.nfo").exists());
            assert!(!final_dir.join("Sample").exists());
            assert!(!final_dir.join("__nzbrush_job.nzb").exists());
            assert!(!final_dir.join("._nzbrush_meta").exists());
            assert!(!job.work_dir.exists(), "work_dir must be gone after rename");
            assert!(
                !stash_dir.exists(),
                "pubstash dir must be removed after commit"
            );
            assert!(
                job.stage_log.iter().any(|s| s.name == "Cleanup"),
                "job.stage_log must record Cleanup stage for removed .nfo and sample"
            );
            assert!(
                job.stage_log.iter().any(|s| s.name == "Move"),
                "job.stage_log must record Move stage"
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

#[tokio::test]
async fn multi_file_direct_work_dir_fallbacks_and_unwanted_ext_keep_work_dir_intact() {
    use crate::postproc::fs_ops::{restore_work_dir_stash, stash_unretained_work_dir_entries};
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();

    // 1. `unwanted_extensions` (both Pause and Fail) with `cleanup_list` active MUST NOT delete
    //    `.nfo` or `.par2` or `__nzbrush_job.nzb` from `work_dir` and must leave zero stash/staging!
    for (mode, tag) in [
        (UnwantedExtAction::Pause, "opt1_wd_unwanted_pause"),
        (UnwantedExtAction::Fail, "opt1_wd_unwanted_fail"),
    ] {
        let mut names: Vec<String> = (0..16).map(|i| format!("page_{i:02}.cbz")).collect();
        names.push("payload_dropper.exe".into());
        names.push("info.nfo".into());

        let par2_build = tmp.path().join(format!("{tag}_par2"));
        std::fs::create_dir_all(&par2_build).unwrap();
        let p0 = par2_build.join(&names[0]);
        std::fs::write(&p0, vec![0x33u8; 2048]).unwrap();
        let par2s = create_par2_set(
            std::slice::from_ref(&p0),
            &par2_build,
            "comic",
            1024,
            &[(0, 1)],
        )
        .unwrap();
        let par2_names: Vec<String> = par2s
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        let mut all_nzb = names.clone();
        all_nzb.extend(par2_names.iter().cloned());
        let nzb_refs: Vec<&str> = all_nzb.iter().map(String::as_str).collect();

        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_refs);
        cfg.deobfuscate_final_filenames = false;
        cfg.cleanup_list = vec![".nfo".into()];
        cfg.unwanted_extensions = vec!["exe".into()];
        cfg.unwanted_extensions_mode = mode;

        for idx in 0..16 {
            std::fs::write(
                job.work_dir.join(format!("page_{idx:02}.cbz")),
                vec![0x33u8; 2048],
            )
            .unwrap();
        }
        std::fs::write(job.work_dir.join("payload_dropper.exe"), b"MZ-unwanted").unwrap();
        std::fs::write(job.work_dir.join("info.nfo"), b"keep-in-workdir-on-pause").unwrap();
        std::fs::write(job.work_dir.join("__nzbrush_job.nzb"), b"<nzb/>").unwrap();
        for (built, pname) in par2s.iter().zip(par2_names.iter()) {
            std::fs::copy(built, job.work_dir.join(pname)).unwrap();
        }
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_refs);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.comics",
            1,
            10,
            32 * 1024,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match mode {
            UnwantedExtAction::Pause => assert!(matches!(res, PostProcResult::Paused { .. })),
            UnwantedExtAction::Fail => assert!(matches!(res, PostProcResult::Failed { .. })),
            UnwantedExtAction::Off => unreachable!(),
        }
        assert!(!cfg.complete_dir.join(tag).exists());
        assert!(
            job.work_dir.join("info.nfo").is_file(),
            "{tag}: non-mutating cleanup must keep info.nfo untouched in work_dir on Pause/Fail"
        );
        assert!(job.work_dir.join("__nzbrush_job.nzb").is_file());
        for pname in &par2_names {
            assert!(job.work_dir.join(pname).is_file());
        }
        for idx in 0..16 {
            assert!(job.work_dir.join(format!("page_{idx:02}.cbz")).is_file());
        }
        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        assert!(!cfg
            .download_dir
            .join(format!(".nzbrush_pubstash_{safe_id}"))
            .exists());
        assert!(!job
            .work_dir
            .join(format!("_PUBLISH_{}", job.nzo_id))
            .exists());
    }

    // 2. `force_cross_device_copy = true` falls back cleanly to cross-device copy (distinct inodes),
    //    still applies `cleanup_list`, and removes `work_dir` after commit.
    {
        let tag = "opt1_wd_force_xdev";
        let mut names: Vec<String> = (0..24).map(|i| format!("img_{i:02}.png")).collect();
        names.push("readme.nfo".into());
        let nzb_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_refs);
        cfg.deobfuscate_final_filenames = false;
        cfg.cleanup_list = vec![".nfo".into()];

        #[cfg(unix)]
        let mut src_inos = Vec::new();
        for i in 0..24 {
            let p = job.work_dir.join(format!("img_{i:02}.png"));
            std::fs::write(&p, format!("png-payload-{i}").as_bytes()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                src_inos.push(std::fs::metadata(&p).unwrap().ino());
            }
        }
        std::fs::write(job.work_dir.join("readme.nfo"), b"nfo").unwrap();
        std::fs::write(job.work_dir.join("__nzbrush_job.nzb"), b"<nzb/>").unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_refs);

        let faults = FaultInjector::new();
        faults.force_cross_device_copy.store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.pictures",
            1,
            10,
            24 * 1024,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 24);
                assert!(!final_dir.join("readme.nfo").exists());
                assert!(!job.work_dir.exists());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    for (i, orig_ino) in src_inos.into_iter().enumerate() {
                        let dst_ino = std::fs::metadata(final_dir.join(format!("img_{i:02}.png")))
                            .unwrap()
                            .ino();
                        assert_ne!(
                            dst_ino, orig_ino,
                            "force_cross_device_copy must copy to a distinct inode"
                        );
                    }
                }
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // 3. Direct `stash_unretained_work_dir_entries` + `restore_work_dir_stash` rollback unit check
    //    (verifies exact restoration when `rename(&work_dir, &dest)` fails with `EXDEV`/`EEXIST`).
    {
        let wd = tmp.path().join("rollback_wd");
        let stash = tmp.path().join(".nzbrush_pubstash_rollback");
        std::fs::create_dir_all(wd.join("BDMV").join("STREAM")).unwrap();
        std::fs::create_dir_all(wd.join("Sample")).unwrap();
        std::fs::write(wd.join("BDMV").join("index.bdmv"), b"idx").unwrap();
        std::fs::write(wd.join("BDMV").join("STREAM").join("00000.m2ts"), b"stream").unwrap();
        std::fs::write(wd.join("BDMV").join("info.nfo"), b"bdmv-nfo").unwrap();
        std::fs::write(wd.join("Sample").join("sample.m2ts"), b"sample").unwrap();
        std::fs::write(wd.join("disc.par2"), b"par2").unwrap();
        std::fs::write(wd.join("__nzbrush_job.nzb"), b"<nzb/>").unwrap();

        let retained = vec![
            PathBuf::from("BDMV/index.bdmv"),
            PathBuf::from("BDMV/STREAM/00000.m2ts"),
        ];
        let moves = stash_unretained_work_dir_entries(&wd, &stash, &retained).unwrap();
        assert_eq!(moves.len(), 4);
        assert!(wd.join("BDMV/index.bdmv").is_file());
        assert!(wd.join("BDMV/STREAM/00000.m2ts").is_file());
        assert!(!wd.join("BDMV/info.nfo").exists());
        assert!(!wd.join("Sample").exists());
        assert!(!wd.join("disc.par2").exists());
        assert!(!wd.join("__nzbrush_job.nzb").exists());

        // Simulate rename(&wd, &dest) failing -> restore stash and verify 100% intact!
        restore_work_dir_stash(&moves, &stash);
        assert!(!stash.exists());
        assert_eq!(
            std::fs::read(wd.join("BDMV/info.nfo")).unwrap(),
            b"bdmv-nfo"
        );
        assert_eq!(
            std::fs::read(wd.join("Sample/sample.m2ts")).unwrap(),
            b"sample"
        );
        assert_eq!(std::fs::read(wd.join("disc.par2")).unwrap(), b"par2");
        assert_eq!(
            std::fs::read(wd.join("__nzbrush_job.nzb")).unwrap(),
            b"<nzb/>"
        );
    }
}

#[tokio::test]
async fn multi_file_unpack_staging_fast_publish_root_and_unwrapped_wrapper_preserve_inodes() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 53 + 19) & 0xff) as u8)
        .collect();

    // Case 1: Direct root in `unpack_staging` (32 files + `__MACOSX` junk + `.rev` file)
    {
        let tag = "opt1_unpack_direct_root";
        let nzb_files = ["pack.part1.rar", "pack.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let entry_names: Vec<String> = (0..32).map(|i| format!("ep_{i:02}.mkv")).collect();
        let entry_refs: Vec<(&str, &[u8])> = entry_names
            .iter()
            .map(|n| (n.as_str(), payload.as_slice()))
            .collect();
        let vols = create_rar5_volumes(
            &entry_refs,
            &job.work_dir,
            &["pack.part1.rar".to_string(), "pack.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let local_unpack = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(local_unpack.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du.finish().unwrap();

        // Inject skipped AppleDouble + `.rev` inside `local_unpack` to prove junk pruning before rename.
        std::fs::create_dir_all(local_unpack.join("__MACOSX")).unwrap();
        std::fs::write(
            local_unpack.join("__MACOSX").join("._ep_00.mkv"),
            b"\x00\x05\x16\x07appledouble",
        )
        .unwrap();
        std::fs::write(local_unpack.join("pack.part1.rev"), b"rar-rev-junk").unwrap();

        #[cfg(unix)]
        let (orig_unpack_dir_ino, orig_inos) = {
            use std::os::unix::fs::MetadataExt;
            let dir_ino = std::fs::metadata(&local_unpack).unwrap().ino();
            let mut inos = Vec::new();
            for name in &entry_names {
                let m = std::fs::metadata(local_unpack.join(name)).unwrap();
                inos.push((name.clone(), m.dev(), m.ino()));
            }
            (dir_ino, inos)
        };

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.tv",
            1,
            10,
            (payload.len() * 32) as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                used_direct_unpack,
                ..
            } => {
                assert!(used_direct_unpack);
                assert_eq!(final_files.len(), 32);
                assert!(!final_dir.join("__MACOSX").exists());
                assert!(!final_dir.join("pack.part1.rev").exists());
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);

                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    assert_eq!(
                        std::fs::metadata(&final_dir).unwrap().ino(),
                        orig_unpack_dir_ino,
                        "Path A must rename unpack_staging -> publish_staging -> final_dir directly"
                    );
                    for (name, dev, ino) in orig_inos {
                        let m = std::fs::metadata(final_dir.join(&name)).unwrap();
                        assert_eq!((m.dev(), m.ino()), (dev, ino));
                        assert_eq!(m.nlink(), 1);
                    }
                }
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // Case 2: Unwrapped single wrapper directory (`Release.Boxset.2026/Season 1/ep_XX.mkv`)
    {
        let tag = "opt1_unpack_unwrapped_wrapper";
        let nzb_files = ["box.part1.rar", "box.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.flat_unpack = false;

        let archive_names: Vec<String> = (0..24)
            .map(|i| format!("Release.Boxset.2026/Season 1/ep_{i:02}.mkv"))
            .collect();
        let entry_refs: Vec<(&str, &[u8])> = archive_names
            .iter()
            .map(|n| (n.as_str(), payload.as_slice()))
            .collect();
        let vols = create_rar5_volumes(
            &entry_refs,
            &job.work_dir,
            &["box.part1.rar".to_string(), "box.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let local_unpack = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(local_unpack.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du.finish().unwrap();

        let wrapper_dir = local_unpack.join("Release.Boxset.2026");
        std::fs::create_dir_all(local_unpack.join("__MACOSX")).unwrap();
        std::fs::write(
            local_unpack.join("__MACOSX").join("._Release.Boxset.2026"),
            b"\x00\x05\x16\x07outer",
        )
        .unwrap();
        std::fs::write(
            wrapper_dir.join("._Season 1"),
            b"\x00\x05\x16\x07inner-appledouble",
        )
        .unwrap();

        #[cfg(unix)]
        let (orig_wrapper_ino, orig_inos) = {
            use std::os::unix::fs::MetadataExt;
            let dir_ino = std::fs::metadata(&wrapper_dir).unwrap().ino();
            let mut inos = Vec::new();
            for i in 0..24 {
                let rel = format!("Season 1/ep_{i:02}.mkv");
                let m = std::fs::metadata(wrapper_dir.join(&rel)).unwrap();
                inos.push((rel, m.dev(), m.ino()));
            }
            (dir_ino, inos)
        };

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.tv",
            1,
            10,
            (payload.len() * 24) as u64,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed {
                final_dir,
                final_files,
                ..
            } => {
                assert_eq!(final_files.len(), 24);
                assert!(!final_dir.join("Release.Boxset.2026").exists());
                assert!(!final_dir.join("__MACOSX").exists());
                assert!(!final_dir.join("._Season 1").exists());
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);

                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    assert_eq!(
                        std::fs::metadata(&final_dir).unwrap().ino(),
                        orig_wrapper_ino,
                        "Path A must rename unwrapped wrapper dir directly to publish_staging -> final_dir"
                    );
                    for (rel, dev, ino) in orig_inos {
                        let m = std::fs::metadata(final_dir.join(&rel)).unwrap();
                        assert_eq!((m.dev(), m.ino()), (dev, ino));
                        assert_eq!(m.nlink(), 1);
                    }
                }
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }
}

#[test]
fn copy_file_cancellable_large_chunked_cancel_cleanup_and_range_fallback_unit() {
    use crate::postproc::fs_ops::{
        copy_remaining_read_write, try_copy_via_range_fn, RangeCopyOutcome,
    };
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::time::{Duration, UNIX_EPOCH};

    let tmp = tempfile::tempdir().unwrap();

    // 1. Multi-chunk (> 8 MiB) full `copy_file_cancellable`: content, mode, and mtime preserved;
    //    pre-cancelled and mid-stream cancelled clean up `dst`.
    let src = tmp.path().join("multi_chunk_src.bin");
    let dst = tmp.path().join("multi_chunk_dst.bin");
    let total_len: usize = 9 * 1024 * 1024 + 17_777;
    let src_bytes: Vec<u8> = (0..total_len)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 9)) & 0xff) as u8)
        .collect();
    std::fs::write(&src, &src_bytes).unwrap();

    let target_mtime = UNIX_EPOCH + Duration::from_secs(1_710_123_456);
    {
        let f = std::fs::OpenOptions::new().write(true).open(&src).unwrap();
        f.set_modified(target_mtime).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o750))
                .unwrap();
        }
    }

    // Pre-cancelled must not leave `dst` on disk.
    let cancel_true = AtomicBool::new(true);
    let err = copy_file_cancellable(&src, &dst, &cancel_true).unwrap_err();
    assert!(matches!(err, NzbError::Cancelled));
    assert!(!dst.exists());

    // Normal multi-chunk copy succeeds and preserves permissions & mtime.
    let cancel_false = AtomicBool::new(false);
    copy_file_cancellable(&src, &dst, &cancel_false).unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), src_bytes);
    let dst_meta = std::fs::metadata(&dst).unwrap();
    assert_eq!(
        dst_meta
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        target_mtime.duration_since(UNIX_EPOCH).unwrap().as_secs()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dst_meta.permissions().mode() & 0o777, 0o750);
    }

    // 2. `copy_file_range` loop unit tests:
    //    a) `Eof` (0) on first call when `src_len > 0` -> falls back cleanly from offset 0.
    {
        let dst_eof0 = tmp.path().join("fallback_eof0.bin");
        let mut r = std::fs::File::open(&src).unwrap();
        let mut w = std::fs::File::create(&dst_eof0).unwrap();
        let done = try_copy_via_range_fn(
            &mut r,
            &mut w,
            total_len as u64,
            &cancel_false,
            |_r, _w, _len| RangeCopyOutcome::Eof,
        )
        .unwrap();
        assert!(
            !done,
            "0 return on non-empty first call must request fallback"
        );
        copy_remaining_read_write(&mut r, &mut w, &cancel_false).unwrap();
        drop(w);
        assert_eq!(std::fs::read(&dst_eof0).unwrap(), src_bytes);
    }

    //    b) `Interrupted` (`EINTR`) retry + partial 1.5 MiB transfer + `Unsupported` (`EXDEV`)
    //       with skewed fd offsets -> seeks both fds defensively to `copied` and finishes via
    //       userspace read+write without losing or duplicating a single byte!
    {
        let dst_partial = tmp.path().join("fallback_partial.bin");
        let mut r = std::fs::File::open(&src).unwrap();
        let mut w = std::fs::File::create(&dst_partial).unwrap();
        let mut step = 0usize;
        let done = try_copy_via_range_fn(
            &mut r,
            &mut w,
            total_len as u64,
            &cancel_false,
            |rf, wf, _len| {
                step += 1;
                match step {
                    1 => RangeCopyOutcome::Interrupted,
                    2 => {
                        let partial = 1_500_000usize;
                        let mut chunk = vec![0u8; partial];
                        rf.read_exact(&mut chunk).unwrap();
                        wf.write_all(&chunk).unwrap();
                        RangeCopyOutcome::Transferred(partial)
                    }
                    _ => {
                        // Deliberately perturb offsets to verify defensive seek-to-`copied`.
                        rf.seek(SeekFrom::Start(99)).unwrap();
                        wf.seek(SeekFrom::Start(42)).unwrap();
                        RangeCopyOutcome::Unsupported
                    }
                }
            },
        )
        .unwrap();
        assert!(!done);
        copy_remaining_read_write(&mut r, &mut w, &cancel_false).unwrap();
        drop(w);
        assert_eq!(std::fs::read(&dst_partial).unwrap(), src_bytes);
    }

    //    c) Mid-stream cancellation between range chunks aborts with `NzbError::Cancelled`.
    {
        let dst_mid_cancel = tmp.path().join("mid_cancel.bin");
        let mut r = std::fs::File::open(&src).unwrap();
        let mut w = std::fs::File::create(&dst_mid_cancel).unwrap();
        let cancel_mid = AtomicBool::new(false);
        let res = try_copy_via_range_fn(
            &mut r,
            &mut w,
            total_len as u64,
            &cancel_mid,
            |_rf, _wf, _len| {
                cancel_mid.store(true, Ordering::Relaxed);
                RangeCopyOutcome::Transferred(1024)
            },
        );
        assert!(matches!(res, Err(NzbError::Cancelled)));
    }

    //    d) Non-fallback fatal OS error (`EIO` / `ENOSPC`) propagates immediately without fallback.
    {
        let dst_fatal = tmp.path().join("fatal_err.bin");
        let mut r = std::fs::File::open(&src).unwrap();
        let mut w = std::fs::File::create(&dst_fatal).unwrap();
        let res = try_copy_via_range_fn(
            &mut r,
            &mut w,
            total_len as u64,
            &cancel_false,
            |_rf, _wf, _len| RangeCopyOutcome::Fatal(std::io::Error::other("simulated EIO")),
        );
        assert!(res.is_err() && !matches!(res, Err(NzbError::Cancelled)));
    }
}

#[test]
fn evaluate_cleanup_plan_non_mutating_matches_core_cleanup_and_checks() {
    use crate::postproc::publish::evaluate_cleanup_plan_non_mutating;
    use nzbrush_core::sorting::run_cleanup_and_checks;

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = Config::with_base_dir(tmp.path());
    cfg.cleanup_list = vec![
        ".nfo".into(),
        "sfv".into(),
        "*.url".into(),
        "extras/*.txt".into(),
        "thumbs.db".into(),
    ];
    cfg.ignore_samples = 1;
    cfg.unwanted_extensions = vec!["exe".into(), ".bat".into()];
    cfg.unwanted_extensions_mode = UnwantedExtAction::Pause;

    let rel_entries = [
        "movie.mkv",
        "movie.nfo",
        "movie.sfv",
        "tracker.URL",
        "Thumbs.db",
        "Extras/notes.txt",
        "Extras/behind_scenes.mkv",
        "Sample/movie-sample.mkv",
        "setup.exe",
    ];

    let work_dir = cfg.download_dir.join("non_mutating_job");
    let virtual_staging = work_dir.join("_PUBLISH_non_mutating");
    let real_staging = cfg.download_dir.join("real_mutating_staging");

    let mut candidates = Vec::new();
    for rel in rel_entries {
        let wp = work_dir.join(rel);
        let sp = real_staging.join(rel);
        std::fs::create_dir_all(wp.parent().unwrap()).unwrap();
        std::fs::create_dir_all(sp.parent().unwrap()).unwrap();
        std::fs::write(&wp, b"data").unwrap();
        std::fs::write(&sp, b"data").unwrap();
        candidates.push((wp, PathBuf::from(rel)));
    }

    let (dry_rep, retained_rels) =
        evaluate_cleanup_plan_non_mutating(&virtual_staging, &candidates, &cfg).unwrap();
    let real_rep = run_cleanup_and_checks(&real_staging, &cfg).unwrap();

    let to_rels = |paths: &[PathBuf], root: &Path| -> Vec<PathBuf> {
        paths
            .iter()
            .map(|p| p.strip_prefix(root).unwrap().to_path_buf())
            .collect()
    };

    assert_eq!(
        to_rels(&dry_rep.retained_files, &virtual_staging),
        to_rels(&real_rep.retained_files, &real_staging)
    );
    assert_eq!(
        retained_rels,
        to_rels(&real_rep.retained_files, &real_staging)
    );
    assert_eq!(
        to_rels(&dry_rep.removed_files, &virtual_staging),
        to_rels(&real_rep.removed_files, &real_staging)
    );
    assert_eq!(
        to_rels(&dry_rep.unwanted_matches, &virtual_staging),
        to_rels(&real_rep.unwanted_matches, &real_staging)
    );
    // All files in `work_dir` must still exist untouched after non-mutating evaluation!
    for rel in rel_entries {
        assert!(
            work_dir.join(rel).is_file(),
            "{rel} must stay intact in work_dir"
        );
    }
}
