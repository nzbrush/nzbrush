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
