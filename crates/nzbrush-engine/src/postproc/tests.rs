use super::fs_ops::{
    copy_file_cancellable, move_dir_contents, sanitize_error_paths,
    sanitize_error_paths_with_roots, stage_file_hardlink_or_copy,
};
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
fn par2_detection_sniffs_split_volume_extensions_but_skips_named_media() {
    let dir = tempfile::tempdir().unwrap();
    let mut par2_like = b"PAR2\0PKT".to_vec();
    par2_like.resize(128, 0);
    let mut plain = b"Rar!\x1a\x07\x01\x00".to_vec();
    plain.resize(128, 0);

    for name in [
        "obf.001", "obf.r41", "obf.s00", "obf.t99", "a1b2c3d4", "obf.bin",
    ] {
        let p = dir.path().join(name);
        std::fs::write(&p, &par2_like).unwrap();
        assert!(
            is_par2_file_path(&p),
            "{name}: PAR2 magic behind an obfuscated/split-volume name must be detected"
        );
        std::fs::write(&p, &plain).unwrap();
        assert!(
            !is_par2_file_path(&p),
            "{name}: non-PAR2 payload must not be detected"
        );
    }

    // Named media/archive extensions are trusted by name and never sniffed.
    let mkv = dir.path().join("movie.mkv");
    std::fs::write(&mkv, &par2_like).unwrap();
    assert!(!is_par2_file_path(&mkv));

    // `.par2` is accepted by name alone.
    let idx = dir.path().join("set.PAR2");
    std::fs::write(&idx, b"x").unwrap();
    assert!(is_par2_file_path(&idx));
}

#[test]
fn legacy_rar_rollover_candidates_entrypoints_and_pre_unpack_recovery() {
    use super::archive_ops::{
        collect_rar_candidates, find_archive_entrypoints, needs_pre_unpack_rar_recovery,
    };
    use nzbrush_core::archive::create_rar4_volumes;

    let dir = tempfile::tempdir().unwrap();
    let names: Vec<String> = ["rel.rar", "rel.r00", "rel.r99", "rel.s00", "rel.u81"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let vols =
        create_rar4_volumes(&[("rel.bin", &[0x5Au8; 80][..])], dir.path(), &names, None).unwrap();

    // Rolled-over names are RAR candidates by name, even with an unreadable signature.
    let junk_t05 = dir.path().join("rel.t05");
    std::fs::write(&junk_t05, [0u8; 64]).unwrap();
    let candidates = collect_rar_candidates(&[vols[3].clone(), vols[4].clone(), junk_t05.clone()]);
    assert_eq!(candidates.len(), 3);

    // Only the `.rar` volume is an entrypoint.
    assert_eq!(find_archive_entrypoints(&vols), vec![vols[0].clone()]);

    // A healthy set needs no pre-unpack recovery.
    let entrypoints = find_archive_entrypoints(&vols);
    assert!(!needs_pre_unpack_rar_recovery(&vols, &entrypoints));

    // A rolled-over volume whose signature is damaged triggers recovery.
    let mut with_damaged = vols.clone();
    with_damaged.push(junk_t05.clone());
    assert!(needs_pre_unpack_rar_recovery(&with_damaged, &entrypoints));

    // PAR2 data behind a rolled-over suffix, or junk without a recognizable set, does not.
    let mut par2_like = b"PAR2\0PKT".to_vec();
    par2_like.resize(128, 0);
    std::fs::write(&junk_t05, &par2_like).unwrap();
    assert!(!needs_pre_unpack_rar_recovery(&with_damaged, &entrypoints));
    let orphan = dir.path().join("orphan.s01");
    std::fs::write(&orphan, [0u8; 64]).unwrap();
    let mut with_orphan = vols.clone();
    with_orphan.push(orphan);
    assert!(!needs_pre_unpack_rar_recovery(&with_orphan, &entrypoints));
}

#[test]
fn sevenz_multivolume_entrypoints_cover_complete_and_missing_first_sets() {
    use super::archive_ops::find_archive_entrypoints;
    use nzbrush_core::archive::create_7z_volumes;

    let dir = tempfile::tempdir().unwrap();
    let mut s = 0x1234_5678u64;
    let payload: Vec<u8> = (0..10_240)
        .map(|_| {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            (s >> 33) as u8
        })
        .collect();
    let vols = create_7z_volumes(
        &[("item.bin", &payload)],
        dir.path(),
        "movie",
        2048,
        None,
        false,
    )
    .unwrap();
    assert!(vols.len() >= 3);

    // Complete split set yields only `.001`.
    assert_eq!(find_archive_entrypoints(&vols), vec![vols[0].clone()]);

    // Missing `.001` still yields a single entrypoint (`.002`) so unpack reports missing first volume
    // instead of publishing raw `.002`..`.00N`.
    let without_first = &vols[1..];
    assert_eq!(
        find_archive_entrypoints(without_first),
        vec![vols[1].clone()]
    );
}
