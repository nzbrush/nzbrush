use super::fs_ops::{
    copy_file_cancellable, move_dir_contents, paths_on_different_filesystems, sanitize_error_paths,
    sanitize_error_paths_with_roots, stage_file_for_publish, stage_file_hardlink_or_copy,
    StagingDirGuard,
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
fn par2_detection_scans_zero_prefixed_extensionless_files_but_skips_named_and_non_par2() {
    let dir = tempfile::tempdir().unwrap();

    let make_par2_pkt = |pkt_len: u64, pkt_type: &[u8; 16]| -> Vec<u8> {
        let mut pkt = vec![0u8; pkt_len.max(64) as usize];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&pkt_len.to_le_bytes());
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };
    let valid_pkt = make_par2_pkt(128, b"PAR 2.0\0Main\0\0\0\0");

    // (a) Extensionless zero-prefixed PAR2 file with valid `PAR2\0PKT` + `PAR 2.0\0` after a
    // multi-chunk zero hole (exercises the 64 KiB all-zero fast skip).
    let mut multi_chunk = vec![0u8; 128 * 1024 + 32];
    multi_chunk.extend_from_slice(&valid_pkt);
    let p_multi = dir.path().join("m5n6b7v8");
    std::fs::write(&p_multi, &multi_chunk).unwrap();
    assert!(
        is_par2_file_path(&p_multi),
        "zero-prefixed extensionless PAR2 file with valid packet after zero hole must be detected"
    );

    // (a2) 4-byte-aligned header straddling a 64 KiB read boundary (8-byte prefix + 64 KiB chunk - 12 bytes).
    let mut boundary = vec![0u8; 8 + 64 * 1024 - 12];
    boundary.extend_from_slice(&valid_pkt);
    let p_boundary = dir.path().join("a9b8c7d6");
    std::fs::write(&p_boundary, &boundary).unwrap();
    assert!(
        is_par2_file_path(&p_boundary),
        "zero-prefixed extensionless PAR2 header straddling 64 KiB chunk boundary must be detected"
    );

    // Unaligned `PAR2\0PKT` offset (`pkt_off % 4 != 0`) cannot be a real PAR2 packet and must be rejected.
    let mut unaligned_off = vec![0u8; 8 + 64 * 1024 - 10];
    unaligned_off.extend_from_slice(&valid_pkt);
    let p_unaligned_off = dir.path().join("u9n8a7l6");
    std::fs::write(&p_unaligned_off, &unaligned_off).unwrap();
    assert!(
        !is_par2_file_path(&p_unaligned_off),
        "non-4-byte-aligned PAR2 packet offset must be rejected"
    );

    // (a3) Exact 64-byte packet ending right at EOF.
    let mut at_eof = vec![0u8; 4096];
    at_eof.extend_from_slice(&make_par2_pkt(64, b"PAR 2.0\0Creator\0"));
    let p_eof = dir.path().join("e0f1a2b3");
    std::fs::write(&p_eof, &at_eof).unwrap();
    assert!(is_par2_file_path(&p_eof));

    // (a4) Bogus `PAR2\0PKT` candidates (unaligned length, out-of-bounds length, wrong type prefix)
    // must be rejected, unless followed by a genuine valid packet.
    let mut bogus_only = vec![0u8; 4096];
    let mut unaligned = vec![0u8; 68];
    unaligned[0..8].copy_from_slice(b"PAR2\0PKT");
    unaligned[8..16].copy_from_slice(&65u64.to_le_bytes());
    unaligned[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");
    bogus_only.extend_from_slice(&unaligned);
    let mut oob = vec![0u8; 64];
    oob[0..8].copy_from_slice(b"PAR2\0PKT");
    oob[8..16].copy_from_slice(&4096u64.to_le_bytes());
    oob[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");
    bogus_only.extend_from_slice(&oob);
    let wrong_type = make_par2_pkt(64, b"NOTPAR20Main\0\0\0\0");
    bogus_only.extend_from_slice(&wrong_type);
    let p_bogus = dir.path().join("boguspar2");
    std::fs::write(&p_bogus, &bogus_only).unwrap();
    assert!(
        !is_par2_file_path(&p_bogus),
        "malformed zero-prefixed PAR2 magic headers must not trigger false positive"
    );

    bogus_only.extend_from_slice(&valid_pkt);
    std::fs::write(&p_bogus, &bogus_only).unwrap();
    assert!(
        is_par2_file_path(&p_bogus),
        "valid PAR2 packet following bogus magic bytes must still be detected"
    );

    // (b) Extensionless zero-prefixed RAR/random data and all-zeros files -> false.
    let mut zero_rar = vec![0u8; 16 * 1024];
    zero_rar.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
    for i in 0..8192u32 {
        zero_rar.push(((i.wrapping_mul(2654435761) >> 24) & 0xff) as u8);
    }
    let p_zero_rar = dir.path().join("c1d2e3f4");
    std::fs::write(&p_zero_rar, &zero_rar).unwrap();
    assert!(!is_par2_file_path(&p_zero_rar));

    let p_all_zeros = dir.path().join("00000000");
    std::fs::write(&p_all_zeros, vec![0u8; 96 * 1024]).unwrap();
    assert!(!is_par2_file_path(&p_all_zeros));

    // (c) Named `.rar` / `.mkv` zero-prefixed files are rejected by extension without scanning.
    for named in ["release.part1.rar", "movie.mkv"] {
        let p_named = dir.path().join(named);
        std::fs::write(&p_named, &multi_chunk).unwrap();
        assert!(
            !is_par2_file_path(&p_named),
            "{named} must be excluded by known non-PAR2 extension without scanning"
        );
    }

    // (d) Extensionless zero-prefixed `-m0` stored RAR archive containing an uncompressed `.par2`
    // file inside it: embedded `PAR2\0PKT` is followed by RAR HEAD_ENDARC (not PAR2/EOF), so
    // `is_par2_file_path` MUST reject it and never misclassify a damaged RAR volume as PAR2.
    {
        let mut inner_par2 = Vec::new();
        inner_par2.extend_from_slice(&valid_pkt);
        inner_par2.extend_from_slice(&make_par2_pkt(256, b"PAR 2.0\0RecvSlic"));
        let rar_vols = nzbrush_core::archive::create_rar5_volumes(
            &[("nested.par2", inner_par2.as_slice())],
            dir.path(),
            &["stored_rar_with_par2".to_string()],
            false,
            None,
        )
        .unwrap();
        let mut rar_bytes = std::fs::read(&rar_vols[0]).unwrap();
        // Zero-fill segment 0 prefix (wiping RAR5 signature & HEAD_MAIN while leaving nested.par2 intact).
        for b in &mut rar_bytes[..16] {
            *b = 0;
        }
        let obf_rar = dir.path().join("obfrar_m0_nested_par2");
        std::fs::write(&obf_rar, &rar_bytes).unwrap();
        assert!(
            !is_par2_file_path(&obf_rar),
            "zero-prefixed stored RAR containing an embedded .par2 must NOT be misclassified as PAR2"
        );
    }

    // (e) Zero-prefixed extensionless PAR2 file with an interior missing-segment hole AND with a
    // trailing missing-segment hole still chains cleanly and returns `true`.
    let mut two_holes = vec![0u8; 4096];
    two_holes.extend_from_slice(&valid_pkt);
    two_holes.extend_from_slice(&vec![0u8; 8192]); // interior missing segment
    two_holes.extend_from_slice(&make_par2_pkt(192, b"PAR 2.0\0RecvSlic"));
    let p_two_holes = dir.path().join("par2_two_holes");
    std::fs::write(&p_two_holes, &two_holes).unwrap();
    assert!(is_par2_file_path(&p_two_holes));

    let mut trailing_hole = vec![0u8; 4096];
    trailing_hole.extend_from_slice(&valid_pkt);
    trailing_hole.extend_from_slice(&vec![0u8; 4096]); // missing final segment
    let p_trailing = dir.path().join("par2_trailing_hole");
    std::fs::write(&p_trailing, &trailing_hole).unwrap();
    assert!(is_par2_file_path(&p_trailing));
}

fn build_test_tar_archive(entries: &[(&str, &[u8])], ustar: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"14530000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        if ustar {
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
        }
        let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let csum_oct = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_oct.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    // Standard 1024-byte all-zero TAR end-of-archive blocks.
    out.resize(out.len() + 1024, 0);
    out
}

fn build_test_stored_zip_archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let local_off = out.len() as u32;
        let crc = crc32fast::hash(data);
        let nb = name.as_bytes();
        // Local file header (`PK\x03\x04`)
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method 0 = store
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(nb);
        out.extend_from_slice(data);

        // Central directory entry (`PK\x01\x02`)
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = out.len() as u32;
    let cd_len = cd.len() as u32;
    out.extend_from_slice(&cd);
    // End of central directory (`PK\x05\x06`)
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn par2_detection_accepts_zero_prefixed_truncated_tail_variants() {
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload: Vec<u8> = (0..24 * 1024)
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();
    let data_file = src_dir.join("movie.bin");
    std::fs::write(&data_file, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_file),
        &src_dir,
        "trunc_set",
        4096,
        &[(0, 6)],
    )
    .unwrap();
    let rec_bytes = std::fs::read(&par2_paths[1]).unwrap();

    // Parse exact packet start offsets from the real PAR2 recovery volume.
    let mut pkt_offsets = Vec::new();
    let mut off = 0usize;
    while off + 64 <= rec_bytes.len() && &rec_bytes[off..off + 8] == b"PAR2\0PKT" {
        pkt_offsets.push(off);
        let len = u64::from_le_bytes(rec_bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        assert!(len >= 64 && len.is_multiple_of(4));
        off += len;
    }
    assert!(
        pkt_offsets.len() >= 6,
        "real recovery volume must have >= 6 packets: {pkt_offsets:?}"
    );

    // (1) Missing seg 0 (first packet header zeroed) AND truncated mid-packet body after >= 1 complete packet.
    let mut trunc_mid_body = rec_bytes[..pkt_offsets[4] + 512].to_vec();
    trunc_mid_body[..2048].fill(0);
    let p_mid_body = dir.path().join("trunc_mid_body");
    std::fs::write(&p_mid_body, &trunc_mid_body).unwrap();
    assert!(
        is_par2_file_path(&p_mid_body),
        "zero-prefixed PAR2 truncated mid-packet body must be detected"
    );

    // (2) Missing seg 0 AND truncated mid-64-byte header at various cut lengths (1..63 bytes).
    for cut in [1usize, 4, 8, 12, 20, 48, 52, 56, 60] {
        let mut trunc_hdr = rec_bytes[..pkt_offsets[4] + cut].to_vec();
        trunc_hdr[..2048].fill(0);
        let p = dir.path().join(format!("trunc_hdr_{cut}"));
        std::fs::write(&p, &trunc_hdr).unwrap();
        assert!(
            is_par2_file_path(&p),
            "zero-prefixed PAR2 truncated {cut} bytes into next packet header must be detected"
        );
    }

    // (3) Post-`set_len` zero-padded truncated 64-byte header (header split across penultimate and
    // missing final segment, then zero-filled to full size).
    let mut zero_padded_hdr = rec_bytes.clone();
    zero_padded_hdr[..2048].fill(0);
    zero_padded_hdr[pkt_offsets[4] + 20..].fill(0);
    let p_padded_hdr = dir.path().join("zero_padded_trunc_hdr");
    std::fs::write(&p_padded_hdr, &zero_padded_hdr).unwrap();
    assert!(
        is_par2_file_path(&p_padded_hdr),
        "zero-prefixed PAR2 with zero-padded truncated final header must be detected"
    );

    // (4) Single surviving packet after seg 0 that is ITSELF truncated mid-body by missing final
    // segment (real non-zero MD5 + set_id -> accepted).
    let mut single_trunc = rec_bytes[..pkt_offsets[1] + 512].to_vec();
    single_trunc[..pkt_offsets[1]].fill(0);
    let p_single_trunc = dir.path().join("single_trunc_real");
    std::fs::write(&p_single_trunc, &single_trunc).unwrap();
    assert!(
        is_par2_file_path(&p_single_trunc),
        "zero-prefixed PAR2 whose sole surviving packet is truncated mid-body must be detected"
    );

    // Same shape but with zeroed MD5/set_id (synthetic bogus header) must be rejected.
    let mut single_trunc_bogus = single_trunc.clone();
    single_trunc_bogus[pkt_offsets[1] + 16..pkt_offsets[1] + 48].fill(0);
    let p_single_bogus = dir.path().join("single_trunc_bogus");
    std::fs::write(&p_single_bogus, &single_trunc_bogus).unwrap();
    assert!(
        !is_par2_file_path(&p_single_bogus),
        "truncated single packet with zeroed MD5/set_id must be rejected"
    );

    // (5) Interior missing-segment hole + truncated final packet after the hole.
    let mut hole_and_trunc = rec_bytes[..pkt_offsets[5] + 256].to_vec();
    hole_and_trunc[..2048].fill(0);
    hole_and_trunc[pkt_offsets[2]..pkt_offsets[2] + 1024].fill(0);
    let p_hole_trunc = dir.path().join("hole_and_trunc");
    std::fs::write(&p_hole_trunc, &hole_and_trunc).unwrap();
    assert!(
        is_par2_file_path(&p_hole_trunc),
        "zero-prefixed PAR2 with interior hole AND truncated final packet must be detected"
    );

    // (6) Negative controls: invalid `< 64`-byte tails or unknown `PAR 2.0\0` packet type after a
    // valid packet must still be rejected.
    let mut valid_prefix = rec_bytes[..pkt_offsets[2]].to_vec();
    valid_prefix[..2048].fill(0);

    let mut bad_tail_1 = valid_prefix.clone();
    bad_tail_1.extend_from_slice(b"X");
    let p_bad1 = dir.path().join("bad_tail_1");
    std::fs::write(&p_bad1, &bad_tail_1).unwrap();
    assert!(!is_par2_file_path(&p_bad1));

    let mut bad_tail_2 = valid_prefix.clone();
    bad_tail_2.extend_from_slice(b"PAR2\0PKT");
    bad_tail_2.extend_from_slice(&65u64.to_le_bytes()); // unaligned length
    let p_bad2 = dir.path().join("bad_tail_2");
    std::fs::write(&p_bad2, &bad_tail_2).unwrap();
    assert!(!is_par2_file_path(&p_bad2));

    let mut bad_type = valid_prefix;
    let mut bogus_pkt = vec![0u8; 64];
    bogus_pkt[0..8].copy_from_slice(b"PAR2\0PKT");
    bogus_pkt[8..16].copy_from_slice(&64u64.to_le_bytes());
    bogus_pkt[16..48].fill(0xAB);
    bogus_pkt[48..64].copy_from_slice(b"PAR 2.0\0BogusTyp");
    bad_type.extend_from_slice(&bogus_pkt);
    let p_bad_type = dir.path().join("bad_pkt_type");
    std::fs::write(&p_bad_type, &bad_type).unwrap();
    assert!(!is_par2_file_path(&p_bad_type));
}

#[test]
fn par2_detection_accepts_interior_hole_ending_inside_packet_magic() {
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload: Vec<u8> = (0..24 * 1024)
        .map(|i| ((i * 37 + 11) & 0xFF) as u8)
        .collect();
    let data_file = src_dir.join("movie.bin");
    std::fs::write(&data_file, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_file),
        &src_dir,
        "hole_magic_set",
        4096,
        &[(0, 6)],
    )
    .unwrap();
    let rec_bytes = std::fs::read(&par2_paths[1]).unwrap();

    // Parse exact packet start offsets from the real PAR2 recovery volume.
    let mut pkt_offsets = Vec::new();
    let mut off = 0usize;
    while off + 64 <= rec_bytes.len() && &rec_bytes[off..off + 8] == b"PAR2\0PKT" {
        pkt_offsets.push(off);
        let len = u64::from_le_bytes(rec_bytes[off + 8..off + 16].try_into().unwrap()) as usize;
        assert!(len >= 64 && len.is_multiple_of(4));
        off += len;
    }
    assert!(
        pkt_offsets.len() >= 6,
        "real recovery volume must have >= 6 packets: {pkt_offsets:?}"
    );

    // Pick a target packet whose predecessor has a body (len > 64) and which itself has a body
    // (len > 128) so we can test both full-packet chaining and truncated-final-packet EOF.
    let target_idx = (2..pkt_offsets.len() - 1)
        .find(|&i| {
            pkt_offsets[i] - pkt_offsets[i - 1] > 64 && pkt_offsets[i + 1] - pkt_offsets[i] > 128
        })
        .expect("recovery volume must have two consecutive packets with bodies");
    let prev_off = pkt_offsets[target_idx - 1];
    let target_off = pkt_offsets[target_idx];
    let next_off = pkt_offsets[target_idx + 1];

    // Base slice ends right at `next_off` so `prev_off` is the ONLY intact `PAR2\0PKT` header
    // in the file (ensuring `scan_zero_prefixed_par2_file` cannot bypass `target_off` by
    // resynchronizing on a later intact packet).
    let base_exact = &rec_bytes[..next_off];

    // (1) Interior missing segment starts inside `prev`'s body and ends `k` bytes (1..=7,
    // including k=4 where PAR2_MAGIC[4] is also 0, and k=7 where only 'T' survives) into
    // `target`'s 64-byte header -> must be accepted.
    for k in 1usize..=7 {
        let mut bytes = base_exact.to_vec();
        bytes[..prev_off].fill(0);
        bytes[prev_off + 64..target_off + k].fill(0);
        let p = dir.path().join(format!("masked_magic_k{k}"));
        std::fs::write(&p, &bytes).unwrap();
        assert!(
            is_par2_file_path(&p),
            "interior missing segment ending {k} bytes into PAR2 packet header must be detected"
        );

        // Same leading-zero-masked header followed by a trailing missing-segment hole must also
        // chain past `target` via `next_pos <= file_len`.
        let mut with_trailing_hole = bytes;
        with_trailing_hole.extend_from_slice(&[0u8; 4096]);
        let p_trail = dir.path().join(format!("masked_magic_k{k}_trailing_hole"));
        std::fs::write(&p_trail, &with_trailing_hole).unwrap();
        assert!(
            is_par2_file_path(&p_trail),
            "leading-zero-masked header (k={k}) followed by trailing zero hole must be detected"
        );
    }

    // (2) Truncated final packet at EOF when the final packet's magic is also leading-zero-masked.
    for k in [1usize, 4, 7] {
        let mut trunc = rec_bytes[..target_off + 128].to_vec();
        trunc[..prev_off].fill(0);
        trunc[prev_off + 64..target_off + k].fill(0);
        let p = dir.path().join(format!("masked_magic_trunc_k{k}"));
        std::fs::write(&p, &trunc).unwrap();
        assert!(
            is_par2_file_path(&p),
            "truncated final packet with {k}-byte leading-zero-masked magic must be detected"
        );
    }

    // (3) Negative controls: corrupted non-PAR2 byte sequences at `target_off` must still be rejected.
    for (tag, k, corrupt_idx, bad_byte) in [
        ("bad_suffix_k3", 3usize, 3usize, b'X'),
        ("bad_suffix_k7", 7, 7, b'X'),
        ("bad_zero_slot_k1", 1, 4, 0x01),
    ] {
        let mut bad = base_exact.to_vec();
        bad[..prev_off].fill(0);
        bad[prev_off + 64..target_off + k].fill(0);
        bad[target_off + corrupt_idx] = bad_byte;
        let p = dir.path().join(format!("masked_magic_{tag}"));
        std::fs::write(&p, &bad).unwrap();
        assert!(
            !is_par2_file_path(&p),
            "{tag}: corrupted byte inside partially masked PAR2 magic must be rejected"
        );
    }

    let mut non_par2 = base_exact.to_vec();
    non_par2[..prev_off].fill(0);
    non_par2[target_off..target_off + 64].fill(0xDE);
    let p_non_par2 = dir.path().join("masked_magic_non_par2");
    std::fs::write(&p_non_par2, &non_par2).unwrap();
    assert!(
        !is_par2_file_path(&p_non_par2),
        "corrupted non-PAR2 sequence at next packet offset must be rejected"
    );

    let mut bad_type = base_exact.to_vec();
    bad_type[..prev_off].fill(0);
    bad_type[prev_off + 64..target_off + 4].fill(0);
    bad_type[target_off + 48..target_off + 64].copy_from_slice(b"PAR 2.0\0BogusTyp");
    let p_bad_type = dir.path().join("masked_magic_bad_type");
    std::fs::write(&p_bad_type, &bad_type).unwrap();
    assert!(
        !is_par2_file_path(&p_bad_type),
        "leading-zero-masked header with unknown packet type must be rejected"
    );

    let mut bad_len = base_exact.to_vec();
    bad_len[..prev_off].fill(0);
    bad_len[prev_off + 64..target_off + 4].fill(0);
    bad_len[target_off + 8..target_off + 16].copy_from_slice(&65u64.to_le_bytes());
    let p_bad_len = dir.path().join("masked_magic_bad_len");
    std::fs::write(&p_bad_len, &bad_len).unwrap();
    assert!(
        !is_par2_file_path(&p_bad_len),
        "leading-zero-masked header with unaligned pkt_len must be rejected"
    );

    let mut trailing_junk = base_exact.to_vec();
    trailing_junk[..prev_off].fill(0);
    trailing_junk[prev_off + 64..target_off + 4].fill(0);
    trailing_junk.extend_from_slice(&[0xDEu8; 64]);
    let p_junk = dir.path().join("masked_magic_trailing_junk");
    std::fs::write(&p_junk, &trailing_junk).unwrap();
    assert!(
        !is_par2_file_path(&p_junk),
        "non-PAR2 data after leading-zero-masked packet must still be rejected"
    );
}

#[test]
fn par2_detection_rejects_zero_prefixed_containers_with_embedded_par2() {
    use nzbrush_core::archive::{create_rar4_volumes_real, create_rar5_volumes};
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Real multi-packet PAR2 recovery volume (>= 6 packets) so packet 1+ bypass bugs are exposed.
    let inner_payload: Vec<u8> = (0..16 * 1024)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let inner_src = src_dir.join("inner.bin");
    std::fs::write(&inner_src, &inner_payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&inner_src),
        &src_dir,
        "inner_set",
        2048,
        &[(0, 4)],
    )
    .unwrap();
    let inner_par2 = std::fs::read(&par2_paths[1]).unwrap();
    let filler = vec![0x5Au8; 12 * 1024];

    // (1) Zero-prefixed extensionless `.tar` (both POSIX ustar and v7/old) containing an
    // uncompressed multi-packet `.par2` followed by TAR's 1024-byte all-zero EOF blocks!
    for (tag, ustar) in [("ustar", true), ("v7", false)] {
        let mut tar_bytes = build_test_tar_archive(
            &[("movie.bin", &filler), ("nested.par2", &inner_par2)],
            ustar,
        );
        let par2_off = tar_bytes
            .windows(8)
            .position(|w| w == b"PAR2\0PKT")
            .unwrap();
        assert_eq!(par2_off % 512, 0);
        // Zero-fill segment 0 (wiping first TAR entry's header + start of movie.bin).
        tar_bytes[..8192].fill(0);
        let p_tar = dir.path().join(format!("obftar_{tag}_seg0"));
        std::fs::write(&p_tar, &tar_bytes).unwrap();
        assert!(
            !is_par2_file_path(&p_tar),
            "{tag}: zero-prefixed .tar with embedded multi-packet .par2 must NOT be misclassified"
        );

        // Also missing final segment (truncating embedded .par2 + wiping TAR zero EOF).
        let trunc_len = par2_off + inner_par2.len() - 512;
        let p_tar_trunc = dir.path().join(format!("obftar_{tag}_seg0_last"));
        std::fs::write(&p_tar_trunc, &tar_bytes[..trunc_len]).unwrap();
        assert!(
            !is_par2_file_path(&p_tar_trunc),
            "{tag}: zero-prefixed .tar missing seg 0 + last must NOT be misclassified"
        );
    }

    // Helper to align `nested.par2` to a 4-byte boundary inside RAR5/RAR4/ZIP so container header
    // detection (not accidental offset misalignment) is strictly exercised.
    let align_archive = |build: &dyn Fn(&[u8]) -> Vec<u8>| -> (Vec<u8>, usize) {
        let probe = build(&filler);
        let off = probe.windows(8).position(|w| w == b"PAR2\0PKT").unwrap();
        let pad = (4 - (off % 4)) % 4;
        let mut adjusted = filler.clone();
        adjusted.resize(adjusted.len() + pad, 0x5A);
        let bytes = build(&adjusted);
        let aligned_off = bytes.windows(8).position(|w| w == b"PAR2\0PKT").unwrap();
        assert_eq!(
            aligned_off % 4,
            0,
            "embedded .par2 must be 4-byte aligned to exercise container header detection"
        );
        (bytes, aligned_off)
    };

    // (2) Zero-prefixed `-m0` RAR5 containing 4-byte-aligned multi-packet `.par2` with trailing
    // bytes zeroed AND truncated (simulating seg 0 + seg last both missing!).
    let (rar5_bytes, rar5_par2_off) = align_archive(&|lead| {
        let vols = create_rar5_volumes(
            &[("movie.bin", lead), ("nested.par2", inner_par2.as_slice())],
            dir.path(),
            &["tmp_m0_rar5".to_string()],
            false,
            None,
        )
        .unwrap();
        std::fs::read(&vols[0]).unwrap()
    });
    let mut rar5_zero_tail = rar5_bytes.clone();
    rar5_zero_tail[..8192].fill(0);
    rar5_zero_tail[rar5_par2_off + inner_par2.len() - 256..].fill(0);
    let p_rar5_zt = dir.path().join("obfrar5_m0_seg0_last_zero");
    std::fs::write(&p_rar5_zt, &rar5_zero_tail).unwrap();
    assert!(
        !is_par2_file_path(&p_rar5_zt),
        "zero-prefixed -m0 RAR5 missing seg 0 + last (zero-padded) must NOT be misclassified"
    );
    let p_rar5_tr = dir.path().join("obfrar5_m0_seg0_last_trunc");
    std::fs::write(
        &p_rar5_tr,
        &rar5_zero_tail[..rar5_par2_off + inner_par2.len() - 256],
    )
    .unwrap();
    assert!(
        !is_par2_file_path(&p_rar5_tr),
        "zero-prefixed -m0 RAR5 missing seg 0 + last (truncated) must NOT be misclassified"
    );

    // Single-file `-m0` RAR5 where `inner.par2` starts right after `HEAD_FILE` at a 4-byte-aligned
    // offset, with sig+HEAD_MAIN zeroed and HEAD_ENDARC wiped.
    let single_vols = create_rar5_volumes(
        &[("inner.par2", inner_par2.as_slice())],
        dir.path(),
        &["tmp_m0_rar5_single".to_string()],
        false,
        None,
    )
    .unwrap();
    let mut single_rar5 = std::fs::read(&single_vols[0]).unwrap();
    let single_off = single_rar5
        .windows(8)
        .position(|w| w == b"PAR2\0PKT")
        .unwrap();
    single_rar5[..16].fill(0);
    single_rar5[single_off + inner_par2.len()..].fill(0);
    let p_rar5_single = dir.path().join("obfrar5_m0_single_seg0_last");
    std::fs::write(&p_rar5_single, &single_rar5).unwrap();
    assert!(!is_par2_file_path(&p_rar5_single));

    // (3) Zero-prefixed `-m0` RAR4 containing 4-byte-aligned multi-packet `.par2` with trailing
    // bytes zeroed AND truncated.
    let (rar4_bytes, rar4_par2_off) = align_archive(&|lead| {
        let vols = create_rar4_volumes_real(
            &[("movie.bin", lead), ("nested.par2", inner_par2.as_slice())],
            dir.path(),
            &["tmp_m0_rar4".to_string()],
            false,
            None,
        )
        .unwrap();
        std::fs::read(&vols[0]).unwrap()
    });
    let mut rar4_zero_tail = rar4_bytes;
    rar4_zero_tail[..8192].fill(0);
    rar4_zero_tail[rar4_par2_off + inner_par2.len() - 256..].fill(0);
    let p_rar4_zt = dir.path().join("obfrar4_m0_seg0_last_zero");
    std::fs::write(&p_rar4_zt, &rar4_zero_tail).unwrap();
    assert!(
        !is_par2_file_path(&p_rar4_zt),
        "zero-prefixed -m0 RAR4 missing seg 0 + last (zero-padded) must NOT be misclassified"
    );
    let p_rar4_tr = dir.path().join("obfrar4_m0_seg0_last_trunc");
    std::fs::write(
        &p_rar4_tr,
        &rar4_zero_tail[..rar4_par2_off + inner_par2.len() - 256],
    )
    .unwrap();
    assert!(
        !is_par2_file_path(&p_rar4_tr),
        "zero-prefixed -m0 RAR4 missing seg 0 + last (truncated) must NOT be misclassified"
    );

    // (4) Zero-prefixed `-0` stored ZIP containing 4-byte-aligned multi-packet `.par2` with
    // central directory zeroed AND truncated.
    let (zip_bytes, zip_par2_off) = align_archive(&|lead| {
        build_test_stored_zip_archive(&[
            ("movie.bin", lead),
            ("nested.par2", inner_par2.as_slice()),
        ])
    });
    let mut zip_zero_tail = zip_bytes;
    zip_zero_tail[..8192].fill(0);
    zip_zero_tail[zip_par2_off + inner_par2.len() - 256..].fill(0);
    let p_zip_zt = dir.path().join("obfzip_m0_seg0_last_zero");
    std::fs::write(&p_zip_zt, &zip_zero_tail).unwrap();
    assert!(
        !is_par2_file_path(&p_zip_zt),
        "zero-prefixed stored ZIP missing seg 0 + last (zero-padded) must NOT be misclassified"
    );
    let p_zip_tr = dir.path().join("obfzip_m0_seg0_last_trunc");
    std::fs::write(
        &p_zip_tr,
        &zip_zero_tail[..zip_par2_off + inner_par2.len() - 256],
    )
    .unwrap();
    assert!(
        !is_par2_file_path(&p_zip_tr),
        "zero-prefixed stored ZIP missing seg 0 + last (truncated) must NOT be misclassified"
    );
}

#[test]
fn par2_detection_supports_big_slice_over_32mib_zero_prefixed_gap() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().unwrap();
    let p_big = dir.path().join("big_slice_40mib");

    let seg0_zeros: u64 = 64 * 1024;
    let nonzero_gap: u64 = 40 * 1024 * 1024; // 40 MiB > old 32 MiB cap
    let pkt_off: u64 = seg0_zeros + nonzero_gap;
    let slice_pkt_len: u64 = 40 * 1024 * 1024 + 68;

    let mut hdr = [0u8; 64];
    hdr[0..8].copy_from_slice(b"PAR2\0PKT");
    hdr[8..16].copy_from_slice(&slice_pkt_len.to_le_bytes());
    hdr[16..32].fill(0x11);
    hdr[32..48].fill(0x22);
    hdr[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");

    {
        let mut f = std::fs::File::create(&p_big).unwrap();
        // Leading 64 KiB sparse zero hole (missing seg 0), then 40 MiB non-zero slice 0 tail.
        f.seek(SeekFrom::Start(seg0_zeros)).unwrap();
        let chunk = vec![0xA5u8; 1024 * 1024];
        for _ in 0..40 {
            f.write_all(&chunk).unwrap();
        }
        // Intact 40 MiB RecvSlic packet header at 40 MiB + 64 KiB, with fast sparse slice body.
        f.write_all(&hdr).unwrap();
        f.set_len(pkt_off + slice_pkt_len).unwrap();
    }

    assert!(
        is_par2_file_path(&p_big),
        "zero-prefixed extensionless PAR2 with a 40 MiB non-zero gap before first intact header must be detected"
    );

    // Also verify interior zero hole followed by a 5 MiB non-zero gap (> old 4 MiB hole resync cap).
    let p_hole = dir.path().join("big_hole_resync_5mib");
    let pkt1_len: u64 = 128;
    let mut pkt1 = [0u8; 128];
    pkt1[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt1[8..16].copy_from_slice(&pkt1_len.to_le_bytes());
    pkt1[16..32].fill(0x33);
    pkt1[32..48].fill(0x44);
    pkt1[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");

    let hole_len: u64 = 64 * 1024;
    let mid_nonzero: u64 = 5 * 1024 * 1024;
    let pkt2_off = 4096 + pkt1_len + hole_len + mid_nonzero;
    let pkt2_len: u64 = 128;
    let mut pkt2 = [0u8; 128];
    pkt2[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt2[8..16].copy_from_slice(&pkt2_len.to_le_bytes());
    pkt2[16..32].fill(0x55);
    pkt2[32..48].fill(0x44);
    pkt2[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");

    {
        let mut f = std::fs::File::create(&p_hole).unwrap();
        f.seek(SeekFrom::Start(4096)).unwrap();
        f.write_all(&pkt1).unwrap();
        f.seek(SeekFrom::Start(4096 + pkt1_len + hole_len)).unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..5 {
            f.write_all(&chunk).unwrap();
        }
        f.write_all(&pkt2).unwrap();
        f.set_len(pkt2_off + pkt2_len).unwrap();
    }

    assert!(
        is_par2_file_path(&p_hole),
        "zero-prefixed extensionless PAR2 with a 5 MiB non-zero interior hole resync gap must be detected"
    );
}

#[test]
fn par2_detection_rejects_intact_extensionless_iso_and_udf_with_embedded_par2() {
    use nzbrush_core::par2::create_par2_set;
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Real multi-packet PAR2 recovery volume (> 64 KiB so it spans well past 0x9800 for the
    // positive control test too).
    let payload: Vec<u8> = (0..64 * 1024)
        .map(|i| ((i * 31 + 17) & 0xFF) as u8)
        .collect();
    let data_file = src_dir.join("archive.bin");
    std::fs::write(&data_file, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&data_file),
        &src_dir,
        "iso_udf_set",
        16 * 1024,
        &[(0, 4)],
    )
    .unwrap();
    let par2_bytes = std::fs::read(&par2_paths[1]).unwrap();
    assert!(
        par2_bytes.len() > 0x10000,
        "test PAR2 recovery volume should exceed 64 KiB (got {})",
        par2_bytes.len()
    );

    // Helper to build a synthetic extensionless disc image with 32 KiB+ leading zeros, a volume
    // descriptor signature at `sig_off`, embedded real PAR2 bytes at `0x10000`, and trailing zeros.
    let write_disc_image = |name: &str, sig_off: usize, sig: &[u8; 7]| -> PathBuf {
        let par2_off = 0x10000usize;
        let total_len = par2_off + par2_bytes.len() + 0x10000;
        let mut img = vec![0u8; total_len];
        img[sig_off..sig_off + 7].copy_from_slice(sig);
        img[par2_off..par2_off + par2_bytes.len()].copy_from_slice(&par2_bytes);
        let p = dir.path().join(name);
        std::fs::write(&p, &img).unwrap();
        p
    };

    // (1) Intact extensionless ISO 9660 images at 2048-byte sector offsets and raw 2352-byte CD
    // sector offsets (Mode 1 `0x9310` and Mode 2 Form 1 `0x9318`).
    let iso_cases: &[(&str, usize, [u8; 7])] = &[
        ("extless_iso_pvd_8000", 0x8000, *b"\x01CD001\x01"),
        ("extless_iso_boot_8000", 0x8000, *b"\x00CD001\x01"),
        ("extless_iso_svd_8800", 0x8800, *b"\x02CD001\x01"),
        ("extless_iso_term_9000", 0x9000, *b"\xFFCD001\x01"),
        ("extless_iso_raw_m1_9310", 0x9310, *b"\x01CD001\x01"),
        ("extless_iso_raw_m2_9318", 0x9318, *b"\x01CD001\x01"),
    ];
    for &(name, sig_off, ref sig) in iso_cases {
        let p = write_disc_image(name, sig_off, sig);
        let start = Instant::now();
        let detected = is_par2_file_path(&p);
        let elapsed = start.elapsed();
        assert!(
            !detected,
            "{name}: intact extensionless ISO 9660 image with embedded PAR2 must NOT be classified as PAR2"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "{name}: ISO 9660 rejection must be O(1), took {elapsed:?}"
        );
    }

    // (2) Intact extensionless ISO 9660 image with a multi-MiB (4 MiB) non-PAR2 gap between two
    // embedded PAR2 files plus trailing zero padding — must reject in O(1) without scanning.
    let p_iso_gap = dir.path().join("extless_iso_4mib_gap");
    {
        let mut f = std::fs::File::create(&p_iso_gap).unwrap();
        f.seek(SeekFrom::Start(0x8000)).unwrap();
        f.write_all(b"\x01CD001\x01").unwrap();
        f.seek(SeekFrom::Start(0x10000)).unwrap();
        f.write_all(&par2_bytes).unwrap();
        let non_par2_chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..4 {
            f.write_all(&non_par2_chunk).unwrap();
        }
        // Align second embedded PAR2 to a 2048-byte sector boundary, followed by trailing zeros.
        let cur = f.stream_position().unwrap();
        let aligned = (cur + 2047) & !2047;
        f.seek(SeekFrom::Start(aligned)).unwrap();
        f.write_all(&par2_bytes).unwrap();
        f.set_len(aligned + par2_bytes.len() as u64 + 65536)
            .unwrap();
    }
    let start = Instant::now();
    assert!(
        !is_par2_file_path(&p_iso_gap),
        "extensionless ISO 9660 with 4 MiB non-PAR2 gap between embedded PAR2 files must NOT be classified as PAR2"
    );
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "ISO 9660 with 4 MiB gap must reject in O(1), took {:?}",
        start.elapsed()
    );

    // (3) Intact extensionless UDF / ECMA-167 disc images (`BEA01`, `NSR02`, `NSR03`, `BOOT2`, `TEA01`).
    let udf_cases: &[(&str, usize, [u8; 7])] = &[
        ("extless_udf_bea01_8000", 0x8000, *b"\x00BEA01\x01"),
        ("extless_udf_nsr02_8000", 0x8000, *b"\x00NSR02\x01"),
        ("extless_udf_nsr02_8800", 0x8800, *b"\x00NSR02\x01"),
        ("extless_udf_nsr03_9000", 0x9000, *b"\x00NSR03\x01"),
        ("extless_udf_tea01_9800", 0x9800, *b"\x00TEA01\x01"),
        ("extless_udf_boot2_8800", 0x8800, *b"\x00BOOT2\x01"),
    ];
    for &(name, sig_off, ref sig) in udf_cases {
        let p = write_disc_image(name, sig_off, sig);
        let start = Instant::now();
        let detected = is_par2_file_path(&p);
        let elapsed = start.elapsed();
        assert!(
            !detected,
            "{name}: intact extensionless UDF image with embedded PAR2 must NOT be classified as PAR2"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "{name}: UDF rejection must be O(1), took {elapsed:?}"
        );
    }

    // (4) Positive control: a real zero-prefixed PAR2 recovery volume (missing seg 0 across the
    // first 32 KiB, without any ISO/UDF signature) must still be detected as PAR2.
    let mut real_zero_par2 = par2_bytes;
    real_zero_par2[..0x8000].fill(0);
    let p_real = dir.path().join("real_zero_prefixed_par2");
    std::fs::write(&p_real, &real_zero_par2).unwrap();
    assert!(
        is_par2_file_path(&p_real),
        "real zero-prefixed PAR2 recovery volume (without ISO/UDF magic) must still be detected"
    );
}

#[test]
fn par2_detection_rejects_large_header_rar5_and_zip_containers() {
    use nzbrush_core::par2::create_par2_set;

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let inner_payload: Vec<u8> = (0..16 * 1024)
        .map(|i| ((i * 29 + 7) & 0xFF) as u8)
        .collect();
    let inner_src = src_dir.join("inner.bin");
    std::fs::write(&inner_src, &inner_payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&inner_src),
        &src_dir,
        "large_hdr_set",
        2048,
        &[(0, 4)],
    )
    .unwrap();
    let inner_par2 = std::fs::read(&par2_paths[1]).unwrap();

    fn push_rar5_vint(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut b = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn build_rar5_head_file(name: &[u8], extra_len: usize, data_len: u64) -> Vec<u8> {
        let mut body = Vec::new();
        push_rar5_vint(&mut body, 2); // HEAD_FILE
        let head_flags = if extra_len > 0 { 0x0003 } else { 0x0002 }; // HFL_DATA | optional HFL_EXTRA
        push_rar5_vint(&mut body, head_flags);
        if extra_len > 0 {
            push_rar5_vint(&mut body, extra_len as u64);
        }
        push_rar5_vint(&mut body, data_len); // data size
        push_rar5_vint(&mut body, 0); // file flags
        push_rar5_vint(&mut body, data_len); // unpacked size
        push_rar5_vint(&mut body, 0); // attributes
        push_rar5_vint(&mut body, 0); // compression info (-m0 store)
        push_rar5_vint(&mut body, 1); // host OS (Unix)
        push_rar5_vint(&mut body, name.len() as u64);
        body.extend_from_slice(name);
        body.resize(body.len() + extra_len, 0xA5);

        let mut after_crc = Vec::new();
        push_rar5_vint(&mut after_crc, body.len() as u64);
        after_crc.extend_from_slice(&body);

        let crc = crc32fast::hash(&after_crc);
        let mut hdr = Vec::with_capacity(4 + after_crc.len());
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&after_crc);
        hdr
    }

    fn build_rar4_head_file(name: &[u8], extra_len: usize, data_len: u32) -> Vec<u8> {
        let head_size = 32 + name.len() + extra_len;
        assert!(head_size <= u16::MAX as usize);
        let mut hdr = vec![0u8; head_size];
        hdr[2] = 0x74; // HEAD_FILE
        hdr[3..5].copy_from_slice(&0x8000u16.to_le_bytes()); // LHD_LONG_BLOCK
        hdr[5..7].copy_from_slice(&(head_size as u16).to_le_bytes());
        hdr[7..11].copy_from_slice(&data_len.to_le_bytes()); // pack size
        hdr[11..15].copy_from_slice(&data_len.to_le_bytes()); // unp size
        hdr[25] = 0x30; // method = store (-m0)
        hdr[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        hdr[32..32 + name.len()].copy_from_slice(name);
        hdr[32 + name.len()..].fill(0x5A);
        let crc16 = (crc32fast::hash(&hdr[2..]) & 0xFFFF) as u16;
        hdr[0..2].copy_from_slice(&crc16.to_le_bytes());
        hdr
    }

    fn build_zip_local_header(name: &[u8], extra_len: usize, data: &[u8]) -> Vec<u8> {
        let crc = crc32fast::hash(data);
        let mut hdr = Vec::with_capacity(30 + name.len() + extra_len);
        hdr.extend_from_slice(b"PK\x03\x04");
        hdr.extend_from_slice(&20u16.to_le_bytes()); // version needed
        hdr.extend_from_slice(&0u16.to_le_bytes()); // flags
        hdr.extend_from_slice(&0u16.to_le_bytes()); // method 0 = store
        hdr.extend_from_slice(&0u16.to_le_bytes()); // mod time
        hdr.extend_from_slice(&0u16.to_le_bytes()); // mod date
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&(extra_len as u16).to_le_bytes());
        hdr.extend_from_slice(name);
        hdr.resize(hdr.len() + extra_len, 0xCC);
        hdr
    }

    let long_rar5_name = format!("{}nested.par2", "subdir/".repeat(360)); // ~2.5 KiB path
    let rar5_2k5 = build_rar5_head_file(long_rar5_name.as_bytes(), 512, inner_par2.len() as u64);
    assert!(rar5_2k5.len() > 2048);

    let rar5_70k = build_rar5_head_file(b"nested.par2", 70 * 1024, inner_par2.len() as u64);
    assert!(rar5_70k.len() > 64 * 1024);

    let rar4_4k = build_rar4_head_file(
        format!("{}nested.par2", "dir/".repeat(512)).as_bytes(),
        2048,
        inner_par2.len() as u32,
    );
    assert!(rar4_4k.len() > 4096);

    let zip_8k = build_zip_local_header(b"nested.par2", 8 * 1024, &inner_par2);
    assert!(zip_8k.len() > 8192);

    let long_zip_name = format!("{}nested.par2", "nested/".repeat(1400)); // ~9.8 KiB path
    let zip_70k = build_zip_local_header(long_zip_name.as_bytes(), 60 * 1024, &inner_par2);
    assert!(zip_70k.len() > 65 * 1024);

    for (tag, hdr) in [
        ("rar5_2k5", rar5_2k5),
        ("rar5_70k", rar5_70k),
        ("rar4_4k", rar4_4k),
        ("zip_8k", zip_8k),
        ("zip_70k", zip_70k),
    ] {
        // Choose zero-prefix length >= 8192 so `par2_off` is strictly 4-byte aligned, ensuring
        // rejection exercises the 132 KiB container header lookback rather than alignment failure.
        let pad = (4 - (hdr.len() % 4)) % 4;
        let lead_zeros = 8192 + pad;
        let par2_off = lead_zeros + hdr.len();
        assert_eq!(par2_off % 4, 0);

        let mut base = vec![0u8; lead_zeros];
        base.extend_from_slice(&hdr);
        base.extend_from_slice(&inner_par2);

        // (a) Zero-padded tail (missing final segment after embedded PAR2).
        let mut zero_tail = base.clone();
        zero_tail.resize(zero_tail.len() + 4096, 0);
        let p_zero = dir.path().join(format!("large_hdr_{tag}_zero"));
        std::fs::write(&p_zero, &zero_tail).unwrap();
        assert!(
            !is_par2_file_path(&p_zero),
            "{tag}: zero-prefixed container with {}-byte header before PAR2 (zero tail) must be rejected",
            hdr.len()
        );

        // (b) Truncated tail (missing final segment before `set_len`).
        let p_trunc = dir.path().join(format!("large_hdr_{tag}_trunc"));
        std::fs::write(&p_trunc, &base[..base.len() - 256]).unwrap();
        assert!(
            !is_par2_file_path(&p_trunc),
            "{tag}: zero-prefixed container with {}-byte header before PAR2 (truncated tail) must be rejected",
            hdr.len()
        );

        // (c) Negative control: corrupt the header's CRC / magic so it is no longer a valid
        // container header; the exact same 4-byte-aligned PAR2 chain must then be detected.
        let mut corrupted = zero_tail;
        corrupted[lead_zeros] ^= 0xFF;
        let p_ctrl = dir.path().join(format!("large_hdr_{tag}_corrupted_ctrl"));
        std::fs::write(&p_ctrl, &corrupted).unwrap();
        assert!(
            is_par2_file_path(&p_ctrl),
            "{tag}: control with invalidated container header must be accepted as PAR2"
        );
    }
}

#[test]
fn par2_detection_bounds_multi_packet_rescan_linear_time() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();

    let make_pkt = |pkt_len: usize, pkt_type: &[u8; 16], fill: u8| -> Vec<u8> {
        let mut pkt = vec![fill; pkt_len];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&(pkt_len as u64).to_le_bytes());
        pkt[16..32].fill(fill.max(1));
        pkt[32..48].fill(0x42);
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };

    // (1) Zero-prefixed non-ISO file containing 600 chained `PAR2\0PKT` packets followed by a
    // 64 KiB zero hole and 16 MiB of non-PAR2 data. Without `dead_chain_offsets`, verifying each
    // chained packet rescans the 16 MiB tail 600 times (9.6 GiB); with memoization + shared
    // budget it completes linearly well under 1s even in debug builds.
    let p_many = dir.path().join("many_chained_par2_then_16mib_junk");
    {
        let mut f = std::fs::File::create(&p_many).unwrap();
        f.seek(SeekFrom::Start(0x10000)).unwrap();
        let pkt = make_pkt(128, b"PAR 2.0\0FileDesc", 0x33);
        for _ in 0..600 {
            f.write_all(&pkt).unwrap();
        }
        // 64 KiB interior zero hole followed by 16 MiB non-PAR2 payload.
        let hole_end = f.stream_position().unwrap() + 64 * 1024;
        f.seek(SeekFrom::Start(hole_end)).unwrap();
        let junk_chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..16 {
            f.write_all(&junk_chunk).unwrap();
        }
    }
    let start = Instant::now();
    let detected = is_par2_file_path(&p_many);
    let elapsed = start.elapsed();
    assert!(
        !detected,
        "zero-prefixed non-PAR2 file with 600 embedded PAR2 packets + hole + 16 MiB junk must return false"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "multi-packet rescan must stay linear (well under 2s), took {elapsed:?}"
    );

    // (2) Distinct candidate merging mid-chain into an already-failed packet suffix must abort in
    // O(1) via `dead_chain_offsets.contains(&pos)` without re-walking the suffix or tail.
    let p_merge = dir.path().join("merged_dead_chain_suffix");
    {
        let mut f = std::fs::File::create(&p_merge).unwrap();
        // `P_a` at 0x10000 jumps over `P_b` (at 0x20000) directly to shared suffix at 0x30000.
        let mut pa_hdr = make_pkt(0x20000, b"PAR 2.0\0RecvSlic", 0x11);
        pa_hdr.truncate(64);
        let mut pb_hdr = make_pkt(0x10000, b"PAR 2.0\0RecvSlic", 0x22);
        pb_hdr.truncate(64);
        f.seek(SeekFrom::Start(0x10000)).unwrap();
        f.write_all(&pa_hdr).unwrap();
        f.write_all(&vec![0x77u8; 0x10000 - 64]).unwrap();
        f.write_all(&pb_hdr).unwrap();
        f.write_all(&vec![0x88u8; 0x10000 - 64]).unwrap();
        // Shared dead suffix of 200 chained packets at 0x30000 -> 64 KiB hole -> 8 MiB junk.
        let pkt = make_pkt(128, b"PAR 2.0\0FileDesc", 0x44);
        for _ in 0..200 {
            f.write_all(&pkt).unwrap();
        }
        let hole_end = f.stream_position().unwrap() + 64 * 1024;
        f.seek(SeekFrom::Start(hole_end)).unwrap();
        let junk_chunk = vec![0x6Bu8; 1024 * 1024];
        for _ in 0..8 {
            f.write_all(&junk_chunk).unwrap();
        }
    }
    let start = Instant::now();
    assert!(
        !is_par2_file_path(&p_merge),
        "merged dead chain suffix must return false"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "merged dead chain must exit in O(1), took {:?}",
        start.elapsed()
    );

    // (3) Real large-slice PAR2 volume (8 MiB slices, missing seg 0 + interior hole at 40 MiB)
    // must still pass cleanly within the shared 256 MiB non-zero scan budget.
    let p_large_ok = dir.path().join("real_8mib_slices_seg0_and_hole_40mib");
    {
        let slice_pkt_len: u64 = 8 * 1024 * 1024 + 68;
        let mut slice_hdr = make_pkt(64, b"PAR 2.0\0RecvSlic", 0x55);
        slice_hdr[8..16].copy_from_slice(&slice_pkt_len.to_le_bytes());

        let mut f = std::fs::File::create(&p_large_ok).unwrap();
        let mib_chunk = vec![0x99u8; 1024 * 1024];

        // Slice 0: missing first 64 KiB (seg 0), remaining non-zero tail up to Slice 1.
        let tail_len = (slice_pkt_len - 64 * 1024) as usize;
        let write_nonzero_span = |f: &mut std::fs::File, mut rem: usize| {
            while rem > 0 {
                let n = rem.min(mib_chunk.len());
                f.write_all(&mib_chunk[..n]).unwrap();
                rem -= n;
            }
        };
        f.seek(SeekFrom::Start(64 * 1024)).unwrap();
        write_nonzero_span(&mut f, tail_len);
        // Slices 1..=4: intact headers, sparse bodies (jump directly via `pkt_len`).
        for idx in 1u64..=4 {
            f.seek(SeekFrom::Start(idx * slice_pkt_len)).unwrap();
            f.write_all(&slice_hdr).unwrap();
        }
        // Slice 5 (at ~40 MiB): interior missing-segment zero hole wipes its first 64 KiB,
        // leaving ~8 MiB non-zero tail before Slice 6.
        let slice5_off = 5 * slice_pkt_len;
        f.seek(SeekFrom::Start(slice5_off + 64 * 1024)).unwrap();
        write_nonzero_span(&mut f, tail_len);
        // Slice 6: intact header to EOF.
        let slice6_off = 6 * slice_pkt_len;
        f.seek(SeekFrom::Start(slice6_off)).unwrap();
        f.write_all(&slice_hdr).unwrap();
        f.set_len(slice6_off + slice_pkt_len).unwrap();
    }
    assert!(
        is_par2_file_path(&p_large_ok),
        "real 8 MiB slice PAR2 volume with missing seg 0 + interior hole at 40 MiB must still pass"
    );
}

#[test]
fn par2_detection_handles_over_131072_packets_linear_fast() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let p_many = dir.path().join("par2_140k_packets");

    const PKT_LEN: usize = 136;
    const PKT_COUNT: usize = 140_000;
    let mut pkt = [0u8; PKT_LEN];
    pkt[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt[8..16].copy_from_slice(&(PKT_LEN as u64).to_le_bytes());
    pkt[16..32].fill(0x3C);
    pkt[32..48].fill(0xA7);
    pkt[48..64].copy_from_slice(b"PAR 2.0\0FileDesc");

    let mut batch = Vec::with_capacity(PKT_LEN * 512);
    for _ in 0..512 {
        batch.extend_from_slice(&pkt);
    }

    {
        let mut f = std::fs::File::create(&p_many).unwrap();
        // Leading 4 KiB zero hole (missing seg 0) followed by 140,000 chained packets (~19 MiB).
        f.seek(SeekFrom::Start(4096)).unwrap();
        let mut remaining = PKT_COUNT;
        while remaining > 0 {
            let n = remaining.min(512);
            f.write_all(&batch[..n * PKT_LEN]).unwrap();
            remaining -= n;
        }
    }

    let start = Instant::now();
    let detected = is_par2_file_path(&p_many);
    let elapsed = start.elapsed();
    assert!(
        detected,
        "zero-prefixed PAR2 volume with {PKT_COUNT} (> 131,072) chained packets must be detected"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "140k-packet valid PAR2 chain must complete in < 2s (debug), took {elapsed:?}"
    );

    // Append non-PAR2 garbage at EOF so the entire 140,000-packet chain is dead; dead-chain
    // memoization must still record all visited offsets past 131,072 so rejection stays linear.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&p_many)
            .unwrap();
        f.write_all(&[0xDEu8; 64]).unwrap();
    }

    let start_dead = Instant::now();
    let detected_dead = is_par2_file_path(&p_many);
    let elapsed_dead = start_dead.elapsed();
    assert!(
        !detected_dead,
        "140k chained PAR2 packets followed by non-PAR2 EOF garbage must be rejected"
    );
    assert!(
        elapsed_dead < Duration::from_secs(2),
        "140k-packet dead chain must memoize past 131,072 and reject in < 2s (debug), took {elapsed_dead:?}"
    );
}

#[test]
fn par2_detection_accepts_multi_hole_large_slice_beyond_256mib_total() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let chunk = vec![0x99u8; 4 * 1024 * 1024];
    let write_nonzero_span = |f: &mut std::fs::File, mut rem: u64| {
        while rem > 0 {
            let n = rem.min(chunk.len() as u64) as usize;
            f.write_all(&chunk[..n]).unwrap();
            rem -= n as u64;
        }
    };

    // (1) Valid 64 MiB-slice PAR2 volume with missing seg 0 (~64 MiB outer scan) PLUS 4 separate
    // interior header holes (~64 MiB each = ~256 MiB successful hole resyncs; ~320 MiB total
    // non-zero scanned > 256 MiB). Separated outer/wasted/total budgets must accept it.
    let p_multi_hole = dir.path().join("bigslice_64mib_5_holes_320mib");
    let slice_pkt_len: u64 = 64 * 1024 * 1024 + 68;
    let hole_len: u64 = 64 * 1024;
    let tail_len: u64 = slice_pkt_len - hole_len;

    let mut slice_hdr = [0u8; 64];
    slice_hdr[0..8].copy_from_slice(b"PAR2\0PKT");
    slice_hdr[8..16].copy_from_slice(&slice_pkt_len.to_le_bytes());
    slice_hdr[16..32].fill(0x21);
    slice_hdr[32..48].fill(0x63);
    slice_hdr[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");

    {
        let mut f = std::fs::File::create(&p_multi_hole).unwrap();
        // Slice 0: missing seg 0 (64 KiB zeros) + ~64 MiB non-zero tail (~64 MiB outer scan).
        f.seek(SeekFrom::Start(hole_len)).unwrap();
        write_nonzero_span(&mut f, tail_len);
        // Alternating intact slices (1, 3, 5, 7) with sparse bodies and 4 separate interior header
        // holes (slices 2, 4, 6, 8), each followed by ~64 MiB non-zero tail (~256 MiB resyncs).
        for hole_idx in [2u64, 4, 6, 8] {
            let intact_off = (hole_idx - 1) * slice_pkt_len;
            f.seek(SeekFrom::Start(intact_off)).unwrap();
            f.write_all(&slice_hdr).unwrap();

            let hole_off = hole_idx * slice_pkt_len;
            f.seek(SeekFrom::Start(hole_off + hole_len)).unwrap();
            write_nonzero_span(&mut f, tail_len);
        }
        // Slice 9: intact final slice to EOF.
        let slice9_off = 9 * slice_pkt_len;
        f.seek(SeekFrom::Start(slice9_off)).unwrap();
        f.write_all(&slice_hdr).unwrap();
        f.set_len(slice9_off + slice_pkt_len).unwrap();
    }

    let start_ok = Instant::now();
    let detected_ok = is_par2_file_path(&p_multi_hole);
    let elapsed_ok = start_ok.elapsed();
    assert!(
        detected_ok,
        "valid 64 MiB-slice PAR2 volume with seg0 + 4 interior header holes (~320 MiB total) must be accepted"
    );
    assert!(
        elapsed_ok < Duration::from_secs(3),
        "320 MiB multi-hole large-slice PAR2 scan should stay fast (< 3s), took {elapsed_ok:?}"
    );

    // (2) `pkmany`-style non-PAR2 file with 500 non-chaining aligned PAR2 headers each jumping
    // into a zero hole followed by 16 MiB of non-PAR2 garbage to EOF (8 GiB uncapped). Wasted
    // hole-resync budget (256 MiB) must abort cleanly after 16 failed resyncs and return false.
    let p_pkmany = dir.path().join("pkmany_failed_resync_abort");
    {
        let mut f = std::fs::File::create(&p_pkmany).unwrap();
        let hdr_base: u64 = 0x10000;
        let hole_base: u64 = 0x20000;
        let count: u64 = 500;
        let junk_start: u64 = hole_base + count * 4096;
        f.seek(SeekFrom::Start(hdr_base)).unwrap();
        for i in 0..count {
            let hdr_off = hdr_base + i * 64;
            let target_hole = hole_base + i * 4096;
            let pkt_len = target_hole - hdr_off;
            let mut h = [0u8; 64];
            h[0..8].copy_from_slice(b"PAR2\0PKT");
            h[8..16].copy_from_slice(&pkt_len.to_le_bytes());
            h[16..32].fill(0x41);
            h[32..48].fill(0x77);
            h[48..64].copy_from_slice(b"PAR 2.0\0RecvSlic");
            f.write_all(&h).unwrap();
        }
        f.seek(SeekFrom::Start(junk_start)).unwrap();
        write_nonzero_span(&mut f, 16 * 1024 * 1024);
    }

    let start_bad = Instant::now();
    let detected_bad = is_par2_file_path(&p_pkmany);
    let elapsed_bad = start_bad.elapsed();
    assert!(
        !detected_bad,
        "pkmany-style file with 500 failed hole resyncs must be rejected"
    );
    assert!(
        elapsed_bad < Duration::from_secs(3),
        "pkmany-style failed resyncs must abort at 256 MiB budget (< 3s), took {elapsed_bad:?}"
    );
}

#[test]
fn par2_detection_enforces_consistent_recovery_set_id_and_caps_unaligned_flood() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();

    let make_pkt = |pkt_len: usize, set_byte: u8, pkt_type: &[u8; 16]| -> Vec<u8> {
        let mut pkt = vec![0x11u8; pkt_len];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&(pkt_len as u64).to_le_bytes());
        pkt[16..32].fill(0x22);
        pkt[32..48].fill(set_byte);
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };

    let set_a = 0xAAu8;
    let set_b = 0xBBu8;
    let pkt_a1 = make_pkt(128, set_a, b"PAR 2.0\0Main\0\0\0\0");
    let pkt_a2 = make_pkt(128, set_a, b"PAR 2.0\0RecvSlic");
    let pkt_b1 = make_pkt(128, set_b, b"PAR 2.0\0RecvSlic");
    let pkt_b2 = make_pkt(128, set_b, b"PAR 2.0\0FileDesc");

    // (1) Mid-chain `recovery_set_id` switch must be rejected; consistent set ID passes.
    let mut mid_switch = vec![0u8; 4096];
    mid_switch.extend_from_slice(&pkt_a1);
    mid_switch.extend_from_slice(&pkt_a2);
    mid_switch.extend_from_slice(&pkt_b1);
    mid_switch.extend_from_slice(&pkt_b2);
    let p_mid = dir.path().join("set_id_switch_mid_chain");
    std::fs::write(&p_mid, &mid_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_mid),
        "zero-prefixed PAR2 chain switching recovery_set_id mid-chain must be rejected"
    );

    let mut mid_ok = vec![0u8; 4096];
    mid_ok.extend_from_slice(&pkt_a1);
    mid_ok.extend_from_slice(&pkt_a2);
    let p_mid_ok = dir.path().join("set_id_consistent_mid_chain");
    std::fs::write(&p_mid_ok, &mid_ok).unwrap();
    assert!(is_par2_file_path(&p_mid_ok));

    // (2) `recovery_set_id` switch across an interior hole (both pure-zero and zero+nonzero)
    // must be rejected; matching set ID across the same hole passes.
    for (tag, gap_nonzero) in [("pure_zero", false), ("nonzero_tail", true)] {
        let mut hole_switch = vec![0u8; 4096];
        hole_switch.extend_from_slice(&pkt_a1);
        hole_switch.extend_from_slice(&[0u8; 4096]);
        if gap_nonzero {
            hole_switch.extend_from_slice(&[0x5Au8; 4096]);
        }
        hole_switch.extend_from_slice(&pkt_b1);
        let p_hole = dir.path().join(format!("set_id_switch_hole_{tag}"));
        std::fs::write(&p_hole, &hole_switch).unwrap();
        assert!(
            !is_par2_file_path(&p_hole),
            "{tag}: switching recovery_set_id across an interior hole must be rejected"
        );

        let mut hole_ok = vec![0u8; 4096];
        hole_ok.extend_from_slice(&pkt_a1);
        hole_ok.extend_from_slice(&[0u8; 4096]);
        if gap_nonzero {
            hole_ok.extend_from_slice(&[0x5Au8; 4096]);
        }
        hole_ok.extend_from_slice(&pkt_a2);
        let p_hole_ok = dir.path().join(format!("set_id_consistent_hole_{tag}"));
        std::fs::write(&p_hole_ok, &hole_ok).unwrap();
        assert!(is_par2_file_path(&p_hole_ok));
    }

    // (3) Leading-zero-masked packet and truncated header (>= 48 bytes) with mismatched set ID
    // must also be rejected.
    let mut masked_switch = vec![0u8; 4096];
    masked_switch.extend_from_slice(&pkt_a1);
    let mut pkt_b_masked = pkt_b1.clone();
    pkt_b_masked[..4].fill(0);
    masked_switch.extend_from_slice(&pkt_b_masked);
    let p_masked = dir.path().join("set_id_switch_masked");
    std::fs::write(&p_masked, &masked_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_masked),
        "leading-zero-masked packet with mismatched recovery_set_id must be rejected"
    );

    let mut trunc_switch = vec![0u8; 4096];
    trunc_switch.extend_from_slice(&pkt_a1);
    trunc_switch.extend_from_slice(&pkt_b1[..52]);
    let p_trunc = dir.path().join("set_id_switch_trunc_hdr");
    std::fs::write(&p_trunc, &trunc_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_trunc),
        "truncated PAR2 header (>= 48 bytes) with mismatched recovery_set_id must be rejected"
    );

    let mut split_switch = vec![0u8; 4096];
    split_switch.extend_from_slice(&pkt_a1);
    let mut split_b = [0u8; 64];
    split_b[..52].copy_from_slice(&pkt_b1[..52]);
    split_switch.extend_from_slice(&split_b);
    split_switch.extend_from_slice(&[0u8; 4096]);
    split_switch.extend_from_slice(&pkt_b2);
    let p_split = dir.path().join("set_id_switch_split_hdr");
    std::fs::write(&p_split, &split_switch).unwrap();
    assert!(
        !is_par2_file_path(&p_split),
        "zero-padded split PAR2 header with mismatched recovery_set_id must be rejected"
    );

    // (4) Flood of 2,000 unaligned (`pkt_off % 4 != 0`) `PAR2\0PKT` headers positioned past 128 KiB
    // so every hit would otherwise trigger a full 132 KiB container lookback scan. Container probe
    // budgeting + buffer reuse must reject it in well under 1s even in debug mode.
    let p_flood = dir.path().join("unaligned_par2_flood_2000");
    {
        let mut f = std::fs::File::create(&p_flood).unwrap();
        // Start at 0x20001 (128 KiB + 1 byte) so every 64-byte header sits at offset % 4 == 1.
        f.seek(SeekFrom::Start(0x20001)).unwrap();
        let hdr = make_pkt(64, set_a, b"PAR 2.0\0Main\0\0\0\0");
        let mut flood = Vec::with_capacity(64 * 2000);
        for _ in 0..2000 {
            flood.extend_from_slice(&hdr);
        }
        f.write_all(&flood).unwrap();
    }

    let start_flood = Instant::now();
    let detected_flood = is_par2_file_path(&p_flood);
    let elapsed_flood = start_flood.elapsed();
    assert!(
        !detected_flood,
        "flood of 2,000 unaligned PAR2 headers must be rejected"
    );
    assert!(
        elapsed_flood < Duration::from_secs(1),
        "2,000 unaligned PAR2 header flood must finish in < 1s (debug), took {elapsed_flood:?}"
    );
}

#[test]
fn par2_detection_rejects_ext4_gpt_btrfs_disk_images() {
    use super::fs_ops::is_primary_par2_file_path;
    use std::io::{Seek, SeekFrom, Write};

    let dir = tempfile::tempdir().unwrap();

    let make_pkt = |pkt_len: usize, pkt_type: &[u8; 16]| -> Vec<u8> {
        let mut pkt = vec![0x33u8; pkt_len];
        pkt[0..8].copy_from_slice(b"PAR2\0PKT");
        pkt[8..16].copy_from_slice(&(pkt_len as u64).to_le_bytes());
        pkt[16..32].fill(0x44);
        pkt[32..48].fill(0x55);
        pkt[48..64].copy_from_slice(pkt_type);
        pkt
    };
    let pkt1 = make_pkt(128, b"PAR 2.0\0Main\0\0\0\0");
    let pkt2 = make_pkt(256, b"PAR 2.0\0RecvSlic");

    let build_zero_prefixed_with_par2 = |name: &str, patch: &dyn Fn(&mut [u8])| -> PathBuf {
        let mut data = vec![0u8; 0x20000];
        patch(&mut data);
        data.extend_from_slice(&pkt1);
        data.extend_from_slice(&pkt2);
        let p = dir.path().join(name);
        std::fs::write(&p, &data).unwrap();
        p
    };

    // Control: pure zero-prefixed file with valid PAR2 chain at 0x20000 is detected as PAR2
    // by `is_par2_file_path`, and rejected by `is_primary_par2_file_path`.
    let p_ctrl = build_zero_prefixed_with_par2("real_zero_par2", &|_| {});
    assert!(
        is_par2_file_path(&p_ctrl),
        "control zero-prefixed PAR2 must return true"
    );
    assert!(
        !is_primary_par2_file_path(&p_ctrl),
        "zero-prefixed PAR2 must NOT match is_primary_par2_file_path"
    );

    // Primary PAR2 check accepts explicit `.par2` and offset-0 `PAR2\0PKT` extensionless files,
    // while rejecting known non-PAR2 extensions even with offset-0 magic.
    let p_primary_extless = dir.path().join("obf_primary_par2");
    {
        let mut f = std::fs::File::create(&p_primary_extless).unwrap();
        f.write_all(&pkt1).unwrap();
        f.write_all(&pkt2).unwrap();
    }
    assert!(is_primary_par2_file_path(&p_primary_extless));
    let p_img_ext = dir.path().join("disk.img");
    std::fs::write(&p_img_ext, &pkt1).unwrap();
    assert!(!is_primary_par2_file_path(&p_img_ext));
    let p_dot_par2 = dir.path().join("explicit.PAR2");
    std::fs::write(&p_dot_par2, [0u8; 64]).unwrap();
    assert!(is_primary_par2_file_path(&p_dot_par2));

    // (1) ext2/3/4 superblock at 0x400 with valid geometry -> rejected in O(1).
    let p_ext4 = build_zero_prefixed_with_par2("ext4_image_noext", &|buf| {
        let sb = &mut buf[0x400..0x460];
        sb[0x00..0x04].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_count
        sb[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes()); // s_blocks_count_lo
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size (4 KiB)
        sb[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes()); // s_blocks_per_group
        sb[0x28..0x2C].copy_from_slice(&1024u32.to_le_bytes()); // s_inodes_per_group
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes()); // s_magic
    });
    assert!(
        !is_par2_file_path(&p_ext4),
        "zero-prefixed ext4 disk image containing valid PAR2 packets must be rejected"
    );

    // Collision guard: stray 0xEF53 at 0x438 without valid ext4 geometry must NOT reject real PAR2.
    let p_ext4_bogus_geom = build_zero_prefixed_with_par2("par2_stray_ef53", &|buf| {
        let sb = &mut buf[0x400..0x460];
        sb[0x00..0x04].copy_from_slice(&1024u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&4096u32.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&99u32.to_le_bytes()); // invalid s_log_block_size > 6
        sb[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&1024u32.to_le_bytes());
        sb[0x38..0x3A].copy_from_slice(&0xEF53u16.to_le_bytes());
    });
    assert!(
        is_par2_file_path(&p_ext4_bogus_geom),
        "stray 0xEF53 with invalid ext4 geometry must still allow real zero-prefixed PAR2"
    );

    // (2) GPT headers at 0x200 (512B LBA1) and 0x1000 (4096B LBA1) -> rejected in O(1).
    for (tag, gpt_off) in [("gpt_512", 0x200usize), ("gpt_4096", 0x1000usize)] {
        let p_gpt = build_zero_prefixed_with_par2(tag, &|buf| {
            buf[gpt_off..gpt_off + 8].copy_from_slice(b"EFI PART");
            buf[gpt_off + 8..gpt_off + 12].copy_from_slice(b"\x00\x00\x01\x00");
        });
        assert!(
            !is_par2_file_path(&p_gpt),
            "{tag}: zero-prefixed GPT disk image containing valid PAR2 packets must be rejected"
        );
    }

    // (3) Btrfs superblock magic at 0x10040 -> rejected in O(1).
    let p_btrfs = build_zero_prefixed_with_par2("btrfs_image_noext", &|buf| {
        buf[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    });
    assert!(
        !is_par2_file_path(&p_btrfs),
        "zero-prefixed Btrfs image containing valid PAR2 packets must be rejected"
    );

    // (4) HFS+/HFSX volume header at 0x400 -> rejected in O(1), while bogus block size is ignored.
    for (tag, sig, ver) in [("hfsplus_noext", b"H+", 4u16), ("hfsx_noext", b"HX", 5u16)] {
        let p_hfs = build_zero_prefixed_with_par2(tag, &|buf| {
            buf[0x400..0x402].copy_from_slice(sig);
            buf[0x402..0x404].copy_from_slice(&ver.to_be_bytes());
            buf[0x428..0x42C].copy_from_slice(&4096u32.to_be_bytes());
            buf[0x42C..0x430].copy_from_slice(&1024u32.to_be_bytes());
        });
        assert!(
            !is_par2_file_path(&p_hfs),
            "{tag}: zero-prefixed HFS+/HFSX image containing valid PAR2 packets must be rejected"
        );
    }
    let p_hfs_bogus = build_zero_prefixed_with_par2("par2_stray_hfs_magic", &|buf| {
        buf[0x400..0x402].copy_from_slice(b"H+");
        buf[0x402..0x404].copy_from_slice(&4u16.to_be_bytes());
        buf[0x428..0x42C].copy_from_slice(&300u32.to_be_bytes()); // non-power-of-two < 512
        buf[0x42C..0x430].copy_from_slice(&1024u32.to_be_bytes());
    });
    assert!(
        is_par2_file_path(&p_hfs_bogus),
        "stray H+ magic with invalid block size must still allow real zero-prefixed PAR2"
    );

    // Ensure seek-back works properly even when file is shorter than 0x10048.
    let p_short_real = dir.path().join("short_real_zero_par2");
    {
        let mut f = std::fs::File::create(&p_short_real).unwrap();
        f.seek(SeekFrom::Start(64)).unwrap();
        f.write_all(&pkt1).unwrap();
        f.write_all(&pkt2).unwrap();
    }
    assert!(is_par2_file_path(&p_short_real));
}

#[test]
fn par2_detection_bounds_over_2m_chained_packets_linear_time() {
    use std::io::{Seek, SeekFrom, Write};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let p_2m = dir.path().join("dc_2m_plus_60000");

    const PKT_LEN: usize = 64;
    const PKT_COUNT: usize = 2_060_000;
    const BATCH_PKTS: usize = 16_384; // 1 MiB write batch

    let mut pkt = [0u8; PKT_LEN];
    pkt[0..8].copy_from_slice(b"PAR2\0PKT");
    pkt[8..16].copy_from_slice(&(PKT_LEN as u64).to_le_bytes());
    pkt[16..32].fill(0x2B);
    pkt[32..48].fill(0x91);
    pkt[48..64].copy_from_slice(b"PAR 2.0\0Main\0\0\0\0");

    let mut batch = Vec::with_capacity(PKT_LEN * BATCH_PKTS);
    for _ in 0..BATCH_PKTS {
        batch.extend_from_slice(&pkt);
    }

    let valid_end_len: u64 = 4096 + (PKT_COUNT as u64) * (PKT_LEN as u64);
    {
        let mut f = std::fs::File::create(&p_2m).unwrap();
        f.seek(SeekFrom::Start(4096)).unwrap();
        let mut remaining = PKT_COUNT;
        while remaining > 0 {
            let n = remaining.min(BATCH_PKTS);
            f.write_all(&batch[..n * PKT_LEN]).unwrap();
            remaining -= n;
        }
        // Non-PAR2 garbage at EOF invalidates the entire 2,060,000-packet chain.
        f.write_all(&[0xDEu8; 64]).unwrap();
    }

    let start_dead = Instant::now();
    let detected_dead = is_par2_file_path(&p_2m);
    let elapsed_dead = start_dead.elapsed();
    assert!(
        !detected_dead,
        "2,060,000 chained 64-byte PAR2 packets ending in garbage must be rejected"
    );
    assert!(
        elapsed_dead < Duration::from_secs(3),
        "2,060,000-packet dead chain must reject in linear time (< 3s debug), took {elapsed_dead:?}"
    );

    // Truncate off the trailing garbage: a valid 2,060,000-packet chain must still be accepted
    // cleanly within the `file_len / 32` step budget.
    {
        let f = std::fs::OpenOptions::new().write(true).open(&p_2m).unwrap();
        f.set_len(valid_end_len).unwrap();
    }
    let start_valid = Instant::now();
    let detected_valid = is_par2_file_path(&p_2m);
    let elapsed_valid = start_valid.elapsed();
    assert!(
        detected_valid,
        "valid 2,060,000-packet zero-prefixed PAR2 chain must still be accepted"
    );
    assert!(
        elapsed_valid < Duration::from_secs(3),
        "valid 2,060,000-packet PAR2 chain must complete in < 3s (debug), took {elapsed_valid:?}"
    );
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

struct NoopPar2Fetcher;

impl Par2VolumeFetcher for NoopPar2Fetcher {
    async fn fetch_recovery_volumes(
        &self,
        _target_set_id: [u8; 16],
        _needed_slices: usize,
    ) -> Result<Par2RecoveryFetchReport> {
        Ok(Par2RecoveryFetchReport::default())
    }
}

fn make_postproc_test_env(
    base: &Path,
    name: &str,
    nzb_filenames: &[&str],
) -> (Config, Arc<StateStore>, JobRecord) {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::JobSource;

    let mut cfg = Config::with_base_dir(base);
    cfg.recursive_unpack = true;
    cfg.flat_unpack = false;
    let work_dir = cfg.download_dir.join(name);
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::create_dir_all(&cfg.admin_dir).unwrap();

    let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
    let nzo_id = format!("nzo_{name}");
    let job = JobRecord {
        nzo_id: nzo_id.clone(),
        name: name.to_string(),
        source: JobSource {
            kind: "local".into(),
            origin: "test".into(),
            original_filename: Some(format!("{name}.nzb")),
        },
        category: "Default".to_string(),
        priority: Priority::Normal,
        pp_level: PostProcessLevel::Delete,
        script: "None".into(),
        password: None,
        status: JobStatus::Verifying,
        paused: false,
        fail_message: String::new(),
        recovered_incomplete: false,
        recovered_files: 0,
        recovered_segments: 0,
        warnings: Vec::new(),
        content_hash: format!("hash_{name}"),
        failure_url: None,
        work_dir,
        final_dir: None,
        queue_order: 0,
        created_at: 1_700_000_000,
        completed_at: None,
        bytes_total: 0,
        bytes_downloaded: 0,
        post_date: None,
        retry_count: 0,
        pre_check_done: false,
        duplicate_of: None,
        published: false,
        stage_log: Vec::new(),
    };
    let files: Vec<NzbFile> = nzb_filenames
        .iter()
        .enumerate()
        .map(|(idx, fname)| NzbFile {
            poster: "test@example.com".into(),
            date: 1_700_000_000,
            subject: format!("{name} - \"{fname}\" yEnc (1/1)"),
            filename: (*fname).to_string(),
            groups: vec!["alt.binaries.test".into()],
            segments: vec![NzbSegment {
                number: 1,
                bytes: 1024,
                message_id: format!("{name}_f{idx}@postproc.test"),
            }],
        })
        .collect();
    let nzb = NzbDocument {
        meta: NzbMeta::default(),
        files,
        content_hash: format!("hash_{name}"),
    };
    store.insert_job(&job, &nzb).unwrap();
    (cfg, store, job)
}

#[tokio::test]
async fn par2_verify_does_not_delete_independent_file_with_identical_bytes() {
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let payload =
        b"Release NFO payload shared verbatim by an independent preview file\n".repeat(64);
    let named_src = src_dir.join("named.nfo");
    std::fs::write(&named_src, &payload).unwrap();
    let par2_paths = create_par2_set(
        std::slice::from_ref(&named_src),
        &src_dir,
        "release",
        2048,
        &[(0, 1)],
    )
    .unwrap();
    let par2_name = par2_paths[0].file_name().unwrap().to_str().unwrap();

    // `job_files` has an obfuscated entry for the PAR2-covered file (`obf_named.bin`, not
    // `named.nfo`) alongside an independent user file (`preview.nfo`) whose bytes happen to match
    // `named.nfo`. Post-PAR2 processing must NEVER heuristically delete `preview.nfo` or rename
    // its `job_files` row to `named.nfo`.
    let (cfg, store, mut job) = make_postproc_test_env(
        tmp.path(),
        "identical_nfo_job",
        &[par2_name, "obf_named.bin", "preview.nfo"],
    );
    std::fs::copy(&par2_paths[0], job.work_dir.join(par2_name)).unwrap();
    std::fs::write(job.work_dir.join("named.nfo"), &payload).unwrap();
    std::fs::write(job.work_dir.join("preview.nfo"), &payload).unwrap();

    let faults = FaultInjector::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        (payload.len() * 2) as u64,
        None,
        None,
        None,
        &NoopPar2Fetcher,
        &faults,
        cancel,
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Completed {
            final_dir,
            final_files,
            ..
        } => {
            assert_eq!(
                final_files.len(),
                2,
                "both named.nfo and preview.nfo must be published: {final_files:?}"
            );
            assert_eq!(std::fs::read(final_dir.join("named.nfo")).unwrap(), payload);
            assert_eq!(
                std::fs::read(final_dir.join("preview.nfo")).unwrap(),
                payload
            );
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    let job_files: Vec<String> = store
        .get_job_files(&job.nzo_id)
        .unwrap()
        .into_iter()
        .filter(|f| !f.deleted)
        .map(|f| f.filename)
        .collect();
    assert!(
        job_files.iter().any(|n| n == "preview.nfo"),
        "preview.nfo must never be deleted or renamed in job_files: {job_files:?}"
    );
    assert!(
        !job_files.iter().any(|n| n == "named.nfo"),
        "preview.nfo must not have been reassigned to named.nfo: {job_files:?}"
    );
}

#[tokio::test]
async fn par2_verify_preserves_unicode_nfd_and_non_ascii_case_files() {
    use nzbrush_core::par2::create_par2_set;

    let canonical_nfc = "\u{00e9}t\u{00e9}.mkv"; // "été.mkv" (NFC)
    let nfd_variant = "e\u{0301}te\u{0301}.mkv"; // "été.mkv" (NFD)
    let upper_variant = "\u{00c9}T\u{00c9}.mkv"; // "ÉTÉ.mkv" (non-ASCII uppercase)
    let payload: Vec<u8> = (0..12_288).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();

    for (tag, disk_name) in [("nfd", nfd_variant), ("upper", upper_variant)] {
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let canon_src = src_dir.join(canonical_nfc);
        std::fs::write(&canon_src, &payload).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&canon_src),
            &src_dir,
            "unicode_set",
            2048,
            &[(0, 1)],
        )
        .unwrap();
        let par2_name = par2_paths[0].file_name().unwrap().to_str().unwrap();

        let (cfg, store, mut job) = make_postproc_test_env(
            tmp.path(),
            &format!("unicode_{tag}"),
            &[par2_name, disk_name],
        );
        std::fs::copy(&par2_paths[0], job.work_dir.join(par2_name)).unwrap();
        std::fs::write(job.work_dir.join(disk_name), &payload).unwrap();

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_files, .. } => {
                assert_eq!(
                    final_files.len(),
                    1,
                    "{tag}: Unicode file must be published intact (never deleted as duplicate): {final_files:?}"
                );
                assert_eq!(
                    std::fs::read(&final_files[0]).unwrap(),
                    payload,
                    "{tag}: published Unicode file bytes must match"
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[test]
fn sync_par2_renamed_job_files_checks_same_inode_and_skips_distinct_files() {
    use nzbrush_core::par2::{Par2FileVerifyStatus, Par2VerifyReport};
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let (_cfg, store, job) = make_postproc_test_env(
        tmp.path(),
        "sync_inode_job",
        &["distinct_src.bin", "alias_src.bin", "moved_src.bin"],
    );

    // 1. Distinct files on disk at both `src_path` and `target_path` -> MUST skip syncing.
    let distinct_src = job.work_dir.join("distinct_src.bin");
    let distinct_dst = job.work_dir.join("distinct_dst.bin");
    std::fs::write(&distinct_src, b"payload-distinct").unwrap();
    std::fs::write(&distinct_dst, b"payload-distinct").unwrap();
    assert!(!paths_refer_to_same_file(&distinct_src, &distinct_dst));

    // 2. Same underlying file (hardlink / case- or NFD/NFC-alias) -> MUST sync safely.
    let alias_src = job.work_dir.join("alias_src.bin");
    let alias_dst = job.work_dir.join("alias_dst.bin");
    std::fs::write(&alias_src, b"payload-alias").unwrap();
    #[cfg(unix)]
    std::fs::hard_link(&alias_src, &alias_dst).unwrap();
    #[cfg(not(unix))]
    std::fs::write(&alias_dst, b"payload-alias").unwrap();

    // 3. Source already renamed away (`!src_path.exists()`) -> MUST sync.
    let moved_src = job.work_dir.join("moved_src.bin");
    let moved_dst = job.work_dir.join("moved_dst.bin");
    std::fs::write(&moved_dst, b"payload-moved").unwrap();

    let mk_status = |filename: &str, src: PathBuf| Par2FileVerifyStatus {
        filename: filename.to_string(),
        present: true,
        total_slices: 1,
        valid_slices: 1,
        damaged_slices: Vec::new(),
        verified_without_reread: false,
        matched_source_path: Some(src),
        relocated_slices: BTreeMap::new(),
        needs_reconstruction: false,
        unsafe_path: false,
        ignored: false,
    };
    let vrep = Par2VerifyReport {
        set_id: "0123456789abcdef0123456789abcdef".into(),
        total_slices: 3,
        valid_slices: 3,
        missing_or_damaged_slices: 0,
        available_recovery_slices: 0,
        repairable: true,
        needs_repair: false,
        disk_reread_bytes: 0,
        files: vec![
            mk_status("distinct_dst.bin", distinct_src.clone()),
            mk_status("alias_dst.bin", alias_src.clone()),
            mk_status("moved_dst.bin", moved_src.clone()),
        ],
        full_md5_verified: true,
    };

    sync_par2_renamed_job_files(&store, &job.nzo_id, &job.work_dir, &vrep);

    let names: Vec<String> = store
        .get_job_files(&job.nzo_id)
        .unwrap()
        .into_iter()
        .map(|f| f.filename)
        .collect();
    assert!(
        names.iter().any(|n| n == "distinct_src.bin")
            && !names.iter().any(|n| n == "distinct_dst.bin"),
        "distinct existing src_path must not be synced away: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "moved_dst.bin"),
        "renamed-away src_path must sync to canonical name: {names:?}"
    );
    #[cfg(unix)]
    {
        assert!(paths_refer_to_same_file(&alias_src, &alias_dst));
        assert!(
            names.iter().any(|n| n == "alias_dst.bin"),
            "same-inode alias must sync to canonical name: {names:?}"
        );
        assert!(alias_src.is_file() && alias_dst.is_file());
    }

    // 4. On normalization- or case-insensitive filesystems (e.g. macOS APFS), NFD/NFC and
    //    non-ASCII case aliases resolve to the same file and sync safely without deleting anything.
    let nfd_path = job.work_dir.join("e\u{0301}te\u{0301}.mkv");
    let nfc_path = job.work_dir.join("\u{00e9}t\u{00e9}.mkv");
    std::fs::write(&nfd_path, b"unicode-inode-check").unwrap();
    if nfc_path.exists() {
        assert!(
            paths_refer_to_same_file(&nfd_path, &nfc_path),
            "NFD and NFC paths resolving to the same entry must report same file"
        );
    }
    let upper_path = job.work_dir.join("\u{00c9}T\u{00c9}_case.mkv");
    let lower_path = job.work_dir.join("\u{00e9}t\u{00e9}_case.mkv");
    std::fs::write(&upper_path, b"unicode-case-inode-check").unwrap();
    if lower_path.exists() {
        assert!(
            paths_refer_to_same_file(&upper_path, &lower_path),
            "non-ASCII case-alias paths resolving to the same entry must report same file"
        );
    }
}

#[tokio::test]
async fn recursive_unpack_propagates_truncated_inner_multivolume_7z_errors() {
    use nzbrush_core::archive::create_7z_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_src");
    let mut seed: u64 = 0x51A7_9901_0000_0001;
    let inner_payload: Vec<u8> = (0..18_000)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    let inner_vols = create_7z_volumes(
        &[("episode.mkv", &inner_payload)],
        &inner_dir,
        "inner",
        4096,
        None,
        false,
    )
    .unwrap();
    assert!(
        inner_vols.len() >= 4,
        "need >= 4 inner volumes, got {}",
        inner_vols.len()
    );

    // Omit the final inner volume (`inner.7z.00N`) so the nested 7z has a truncated tail.
    let truncated_entries_owned: Vec<(String, Vec<u8>)> = inner_vols[..inner_vols.len() - 1]
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let truncated_entries: Vec<(&str, &[u8])> = truncated_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // (a) keep_broken_archives = false -> MUST return Failed (not Completed) with truncation detail.
    {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("fail_case"),
            "nested_trunc_fail",
            &["outer.7z"],
        );
        cfg.keep_broken_archives = false;
        create_7z_volumes(&truncated_entries, &job.work_dir, "outer", 0, None, false).unwrap();

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            10_000,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("truncated") || reason.contains("incomplete"),
                    "expected truncated/incomplete tail detail, got {reason:?}"
                );
                assert_eq!(job.fail_message, reason);
            }
            other => panic!("expected Failed for truncated inner 7z, got {other:?}"),
        }
        assert!(
            !job.work_dir
                .join(format!("_UNPACK_{}", job.nzo_id))
                .exists(),
            "_UNPACK_ staging must be cleaned up on recursive unpack failure"
        );
        assert!(
            std::fs::read_dir(&cfg.complete_dir)
                .unwrap()
                .next()
                .is_none(),
            "nothing may be published to complete_dir on failure"
        );
    }

    // (b) keep_broken_archives = true -> MUST return CompletedPartial (not plain Completed).
    {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("partial_case"),
            "nested_trunc_partial",
            &["outer.7z"],
        );
        cfg.keep_broken_archives = true;
        create_7z_volumes(&truncated_entries, &job.work_dir, "outer", 0, None, false).unwrap();

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            10_000,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

        match res {
            PostProcResult::CompletedPartial {
                final_files,
                reason,
                ..
            } => {
                assert!(
                    reason.contains("truncated") || reason.contains("incomplete"),
                    "expected truncated/incomplete tail detail in CompletedPartial, got {reason:?}"
                );
                assert!(
                    final_files.iter().any(|p| p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.ends_with(".broken"))),
                    "corrupt inner archive entrypoint should be marked .broken: {final_files:?}"
                );
            }
            other => {
                panic!("expected CompletedPartial when keep_broken_archives=true, got {other:?}")
            }
        }
    }
}

#[tokio::test]
async fn recursive_unpack_propagates_wrong_password_inner_multivolume_7z() {
    use nzbrush_core::archive::create_7z_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let inner_dir = tmp.path().join("inner_enc_src");
    let mut seed: u64 = 0xBEEF_4242_0000_0001;
    let inner_payload: Vec<u8> = (0..18_000)
        .map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u8
        })
        .collect();
    let real_pw = "CorrectInner7zPass#2026";
    let wrong_pw = "WrongInner7zSecret#9999";
    let inner_vols = create_7z_volumes(
        &[("secret_movie.mkv", &inner_payload)],
        &inner_dir,
        "inner_enc",
        4096,
        Some(real_pw),
        true,
    )
    .unwrap();
    assert!(inner_vols.len() >= 4);

    let enc_entries_owned: Vec<(String, Vec<u8>)> = inner_vols
        .iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_str().unwrap().to_string(),
                std::fs::read(p).unwrap(),
            )
        })
        .collect();
    let enc_entries: Vec<(&str, &[u8])> = enc_entries_owned
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();

    // (a) pause_on_pwrar = Pause -> MUST return Paused, never leak password, mention source.
    {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("pause_case"),
            "nested_pw_pause",
            &["outer.7z"],
        );
        cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        job.password = Some(wrong_pw.into());
        create_7z_volumes(&enc_entries, &job.work_dir, "outer", 0, None, false).unwrap();

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            10_000,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Paused { reason, .. } => {
                assert!(
                    !reason.contains(wrong_pw) && !reason.contains(real_pw),
                    "Paused reason must NEVER leak password values: {reason:?}"
                );
                assert!(
                    reason.contains("manual"),
                    "Paused reason must mention password source: {reason:?}"
                );
            }
            other => {
                panic!("expected Paused for encrypted inner 7z with Pause policy, got {other:?}")
            }
        }
        assert!(
            !job.work_dir
                .join(format!("_UNPACK_{}", job.nzo_id))
                .exists(),
            "_UNPACK_ staging must be cleaned up when pausing on inner WrongPassword"
        );
        assert!(
            std::fs::read_dir(&cfg.complete_dir)
                .unwrap()
                .next()
                .is_none(),
            "nothing may be published to complete_dir when paused"
        );
    }

    // (b) pause_on_pwrar = Abort or Ignore (default) -> MUST return Failed (matching outer unpack).
    for (tag, policy) in [
        ("abort", EncryptedArchivePolicy::Abort),
        ("ignore", EncryptedArchivePolicy::Ignore),
    ] {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join(format!("{tag}_case")),
            &format!("nested_pw_{tag}"),
            &["outer.7z"],
        );
        cfg.pause_on_pwrar = policy;
        job.password = Some(wrong_pw.into());
        create_7z_volumes(&enc_entries, &job.work_dir, "outer", 0, None, false).unwrap();

        let faults = FaultInjector::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            10_000,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    !reason.contains(wrong_pw) && !reason.contains(real_pw),
                    "{tag}: Failed reason must NEVER leak password values: {reason:?}"
                );
                assert!(
                    reason.contains("manual"),
                    "{tag}: Failed reason must mention password source: {reason:?}"
                );
                assert_eq!(job.fail_message, reason);
            }
            other => panic!("{tag}: expected Failed for encrypted inner 7z, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn quick_check_ext_ignore_skips_missing_nfo_and_extracts_without_fetching_par2() {
    use nzbrush_core::archive::create_7z_volumes;
    use nzbrush_core::par2::create_par2_set;
    use std::sync::atomic::AtomicUsize;

    struct CountingFetcher {
        calls: AtomicUsize,
    }
    impl Par2VolumeFetcher for CountingFetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Par2RecoveryFetchReport::default())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let payload = b"synthetic-mp4-video-stream-payload-0123456789";

    // (a) Default quick_check_ext_ignore = ["nfo", "sfv", "srr"]: missing 479B .nfo is skipped
    //     BEFORE fetching extra PAR2 volumes, and the archive extracts cleanly.
    {
        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("ignore_on"),
            "missing_nfo_ok",
            &["release.7z", "release.par2"],
        );
        assert!(cfg.quick_check_ext_ignore.iter().any(|e| e == "nfo"));
        create_7z_volumes(
            &[("video.mp4", payload.as_slice())],
            &job.work_dir,
            "release",
            0,
            None,
            false,
        )
        .unwrap();
        let archive_path = job.work_dir.join("release.7z");
        let nfo_path = job.work_dir.join("release.nfo");
        std::fs::write(&nfo_path, vec![b'N'; 479]).unwrap();
        create_par2_set(
            &[archive_path, nfo_path.clone()],
            &job.work_dir,
            "release",
            1024,
            &[],
        )
        .unwrap();
        std::fs::remove_file(&nfo_path).unwrap();

        let fetcher = CountingFetcher {
            calls: AtomicUsize::new(0),
        };
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            4096,
            None,
            None,
            None,
            &fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert_eq!(
            fetcher.calls.load(Ordering::SeqCst),
            0,
            "must NOT fetch extra PAR2 volumes when only an ignored .nfo is missing"
        );
        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("video.mp4")).unwrap(), payload);
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains("quick_check_ext_ignore") && slog.contains("release.nfo"),
                    "stage log should document skipped .nfo: {slog}"
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    // (b) When quick_check_ext_ignore is explicitly cleared, missing .nfo still triggers recovery
    //     fetch and fails if no recovery blocks are available.
    {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("ignore_off"),
            "missing_nfo_fail",
            &["release.7z", "release.par2"],
        );
        cfg.quick_check_ext_ignore.clear();
        create_7z_volumes(
            &[("video.mp4", payload.as_slice())],
            &job.work_dir,
            "release",
            0,
            None,
            false,
        )
        .unwrap();
        let archive_path = job.work_dir.join("release.7z");
        let nfo_path = job.work_dir.join("release.nfo");
        std::fs::write(&nfo_path, vec![b'N'; 479]).unwrap();
        create_par2_set(
            &[archive_path, nfo_path.clone()],
            &job.work_dir,
            "release",
            1024,
            &[],
        )
        .unwrap();
        std::fs::remove_file(&nfo_path).unwrap();

        let fetcher = CountingFetcher {
            calls: AtomicUsize::new(0),
        };
        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            4096,
            None,
            None,
            None,
            &fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 1);
        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("need 1 blocks, only 0 available"),
                    "{reason}"
                );
            }
            other => panic!("expected Failed when quick_check_ext_ignore is empty, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn par2_recovery_fetch_log_distinguishes_partial_volumes_and_usable_blocks() {
    use nzbrush_core::par2::create_par2_set;

    struct PartialOnlyFetcher {
        work_dir: PathBuf,
        partial_bytes: Vec<u8>,
    }
    impl Par2VolumeFetcher for PartialOnlyFetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            for idx in 0..8 {
                let p = self.work_dir.join(format!("damaged.vol{idx:02}+01.par2"));
                std::fs::write(p, &self.partial_bytes).unwrap();
            }
            Ok(Par2RecoveryFetchReport {
                complete_volumes: 0,
                partial_volumes: 8,
                failed_volumes: 0,
                bytes_downloaded: (self.partial_bytes.len() * 8) as u64,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let (cfg, store, mut job) = make_postproc_test_env(
        &tmp.path().join("partial_log"),
        "partial_vols",
        &["payload.bin", "damaged.par2"],
    );
    let data_path = job.work_dir.join("payload.bin");
    let orig = vec![0x42u8; 8192];
    std::fs::write(&data_path, &orig).unwrap();

    // Generate index + 1 vol in a staging dir so we can grab a real truncated vol prefix (no
    // complete recovery packet) and keep only the index in work_dir.
    let stage = tmp.path().join("par2_stage");
    std::fs::create_dir_all(&stage).unwrap();
    let created = create_par2_set(
        std::slice::from_ref(&data_path),
        &stage,
        "damaged",
        2048,
        &[(0, 1)],
    )
    .unwrap();
    let index_src = created
        .iter()
        .find(|p| !p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    let vol_src = created
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    std::fs::copy(index_src, job.work_dir.join("damaged.par2")).unwrap();
    let full_vol = std::fs::read(vol_src).unwrap();
    let trunc_vol = full_vol[..512].to_vec();

    // Corrupt 1 slice of payload.bin so repair requires 1 recovery block.
    let mut bad = orig;
    bad[100] ^= 0xFF;
    std::fs::write(&data_path, &bad).unwrap();

    let fetcher = PartialOnlyFetcher {
        work_dir: job.work_dir.clone(),
        partial_bytes: trunc_vol,
    };
    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        8192,
        None,
        None,
        None,
        &fetcher,
        &FaultInjector::new(),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Failed { reason, stages, .. } => {
            assert!(
                reason.contains("need 1 blocks, only 0 available"),
                "{reason}"
            );
            let slog = serde_json::to_string(&stages).unwrap();
            assert!(
                slog.contains(
                    "PAR2 recovery fetch: 0 complete volume(s), 8 partial volume(s) on disk (0 usable recovery block(s) added)"
                ),
                "Stage log must distinguish partial files on disk from usable blocks: {slog}"
            );
            assert!(
                !slog.contains("Fetched 8 additional PAR2 recovery volume"),
                "Stage log must not falsely claim 8 full volumes were fetched: {slog}"
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[tokio::test]
async fn completeness_gate_fails_uncovered_incomplete_file_and_respects_quick_check_ext_ignore() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::SegmentState;

    let tmp = tempfile::tempdir().unwrap();
    let x_bytes = vec![0x5Au8; 8192];
    let y_bytes = vec![0xA5u8; 8192];

    // (a) Uncovered `y.bin` with a missing segment fails post-processing even when `x.par2` passes.
    {
        let (cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join("uncovered_bin"),
            "uncovered_bin",
            &["x.bin", "y.bin", "x.par2"],
        );
        let x_path = job.work_dir.join("x.bin");
        let y_path = job.work_dir.join("y.bin");
        std::fs::write(&x_path, &x_bytes).unwrap();
        std::fs::write(&y_path, &y_bytes).unwrap();
        create_par2_set(std::slice::from_ref(&x_path), &job.work_dir, "x", 2048, &[]).unwrap();
        // Mark `x.bin` verified and `y.bin` missing its segment.
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            16_384,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("y.bin") && reason.contains("not covered by PAR2"),
                    "unexpected failure reason: {reason}"
                );
            }
            other => panic!("expected Failed for uncovered incomplete y.bin, got {other:?}"),
        }
    }

    // (b) Missing `.nfo` (ignored by default `quick_check_ext_ignore`) alongside intact `x.bin`
    //     completes when `quick_check_ext_ignore` includes `nfo`, and fails when cleared.
    for (tag, clear_ignore, expect_completed) in [
        ("nfo_ignored", false, true),
        ("nfo_not_ignored", true, false),
    ] {
        let (mut cfg, store, mut job) = make_postproc_test_env(
            &tmp.path().join(tag),
            tag,
            &["x.bin", "notes.nfo", "x.par2"],
        );
        if clear_ignore {
            cfg.quick_check_ext_ignore.clear();
        }
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &x_bytes).unwrap();
        create_par2_set(std::slice::from_ref(&x_path), &job.work_dir, "x", 2048, &[]).unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 8192, 0)], 8192)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        if expect_completed {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bytes);
                }
                other => panic!("{tag}: expected Completed, got {other:?}"),
            }
        } else {
            match res {
                PostProcResult::Failed { reason, .. } => {
                    assert!(reason.contains("notes.nfo"), "{tag}: {reason}");
                }
                other => panic!("{tag}: expected Failed when ignore cleared, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn missing_index_bootstrap_invokes_fetcher_and_repairs_when_initial_par2_missing() {
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::SegmentState;
    use std::sync::atomic::AtomicUsize;

    struct BootstrapMockFetcher {
        work_dir: PathBuf,
        vol_name: String,
        vol_bytes: Vec<u8>,
        bootstrap_calls: AtomicUsize,
    }
    impl Par2VolumeFetcher for BootstrapMockFetcher {
        async fn fetch_recovery_volumes(
            &self,
            _target_set_id: [u8; 16],
            _needed_slices: usize,
        ) -> Result<Par2RecoveryFetchReport> {
            Ok(Par2RecoveryFetchReport::default())
        }

        async fn fetch_missing_index_volumes(
            &self,
            discovered_set_ids: &HashSet<[u8; 16]>,
        ) -> Result<Par2RecoveryFetchReport> {
            assert!(
                discovered_set_ids.is_empty(),
                "no PAR2 sets should be discovered before bootstrap"
            );
            self.bootstrap_calls.fetch_add(1, Ordering::SeqCst);
            std::fs::write(self.work_dir.join(&self.vol_name), &self.vol_bytes).unwrap();
            Ok(Par2RecoveryFetchReport {
                complete_volumes: 1,
                partial_volumes: 0,
                failed_volumes: 0,
                bytes_downloaded: self.vol_bytes.len() as u64,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let (cfg, store, mut job) = make_postproc_test_env(
        &tmp.path().join("bootstrap_unit"),
        "bootstrap_unit",
        &["y.bin", "y.par2", "y.vol0+4.par2"],
    );
    let orig: Vec<u8> = (0..16_384).map(|i| ((i * 73 + 11) & 0xFF) as u8).collect();
    let y_path = job.work_dir.join("y.bin");
    std::fs::write(&y_path, &orig).unwrap();

    let stage = tmp.path().join("par2_stage");
    std::fs::create_dir_all(&stage).unwrap();
    let created =
        create_par2_set(std::slice::from_ref(&y_path), &stage, "y", 2048, &[(0, 4)]).unwrap();
    let vol_src = created
        .iter()
        .find(|p| p.file_name().unwrap().to_string_lossy().contains(".vol"))
        .unwrap();
    let vol_bytes = std::fs::read(vol_src).unwrap();

    // Corrupt 1 slice of `y.bin` and mark its segment missing in DB; leave ZERO `.par2` in work_dir.
    let mut damaged = orig.clone();
    damaged[2048..4096].fill(0);
    std::fs::write(&y_path, &damaged).unwrap();
    store
        .mark_segments_state_batch(&job.nzo_id, 0, &[(1, SegmentState::Missing, 1)])
        .unwrap();

    let fetcher = BootstrapMockFetcher {
        work_dir: job.work_dir.clone(),
        vol_name: "y.vol0+4.par2".into(),
        vol_bytes,
        bootstrap_calls: AtomicUsize::new(0),
    };
    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        orig.len() as u64,
        None,
        None,
        None,
        &fetcher,
        &FaultInjector::new(),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    assert_eq!(fetcher.bootstrap_calls.load(Ordering::SeqCst), 1);
    match res {
        PostProcResult::Completed {
            final_dir,
            par2_repair,
            ..
        } => {
            assert_eq!(par2_repair.len(), 1);
            assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), orig);
            assert!(!final_dir.join("y.vol0+4.par2").exists());
            let slog = serde_json::to_string(&job.stage_log).unwrap();
            assert!(
                slog.contains("PAR2 missing-index bootstrap: 1 complete volume(s)"),
                "stage log should record bootstrap fetch: {slog}"
            );
        }
        other => panic!("expected Completed after missing-index bootstrap, got {other:?}"),
    }
}

#[test]
fn dedup_suffix_stripping_content_verification_and_reconstructed_spec_matching() {
    use nzbrush_core::state::{JobSegmentRecord, SegmentState};

    // 1. Positive decimal dedup suffix stripping matches `deduplicate_job_filename` conventions.
    assert_eq!(
        strip_dedup_filename_suffix("x.1.bin").as_deref(),
        Some("x.bin")
    );
    assert_eq!(
        strip_dedup_filename_suffix("sub/a.b.12.rar").as_deref(),
        Some("sub/a.b.rar")
    );
    assert_eq!(
        strip_dedup_filename_suffix("payload.1").as_deref(),
        Some("payload")
    );
    assert_eq!(
        strip_dedup_filename_suffix(".hidden.2").as_deref(),
        Some(".hidden")
    );
    // Reject leading zeros, zero, non-numeric, and unsuffixed names.
    assert_eq!(strip_dedup_filename_suffix("x.0.bin"), None);
    assert_eq!(strip_dedup_filename_suffix("x.01.bin"), None);
    assert_eq!(strip_dedup_filename_suffix("release.001"), None);
    assert_eq!(strip_dedup_filename_suffix("archive.part1.rar"), None);
    assert_eq!(strip_dedup_filename_suffix(".1"), None);
    assert_eq!(strip_dedup_filename_suffix("x.bin"), None);

    // 2. Content verification requires matching verified segments & bounds, never different bytes.
    let tmp = tempfile::tempdir().unwrap();
    let content_a: Vec<u8> = (0..16_384).map(|i| ((i * 37 + 5) & 0xFF) as u8).collect();
    let content_b: Vec<u8> = (0..16_384).map(|i| ((i * 91 + 17) & 0xFF) as u8).collect();
    let base_path = tmp.path().join("x.bin");
    let dup_ok = tmp.path().join("x.1.bin");
    let dup_diff = tmp.path().join("x.2.bin");
    std::fs::write(&base_path, &content_a).unwrap();

    let mut damaged_a = content_a.clone();
    damaged_a[8192..12_288].fill(0);
    std::fs::write(&dup_ok, &damaged_a).unwrap();

    let mut damaged_b = content_b.clone();
    damaged_b[8192..12_288].fill(0);
    std::fs::write(&dup_diff, &damaged_b).unwrap();

    let make_seg =
        |num: u32, state: SegmentState, off: Option<u64>, len: Option<u64>| JobSegmentRecord {
            nzo_id: "nzo".into(),
            file_index: 1,
            seg_number: num,
            message_id: format!("<m{num}>"),
            declared_bytes: 4096,
            state,
            offset: off,
            decoded_len: len,
            crc32: None,
            attempts: 1,
        };
    let segs = vec![
        make_seg(1, SegmentState::Verified, Some(0), Some(4096)),
        make_seg(2, SegmentState::Verified, Some(4096), Some(4096)),
        make_seg(3, SegmentState::Missing, None, None),
        make_seg(4, SegmentState::Verified, Some(12_288), Some(4096)),
    ];

    assert!(is_content_verified_duplicate_of_base(
        &dup_ok,
        &base_path,
        Some(16_384),
        &segs
    ));
    assert!(!is_content_verified_duplicate_of_base(
        &dup_diff,
        &base_path,
        Some(16_384),
        &segs
    ));
    assert!(!is_content_verified_duplicate_of_base(
        &dup_ok,
        &base_path,
        Some(12_288),
        &segs
    ));
    assert!(!is_content_verified_duplicate_of_base(
        &base_path,
        &base_path,
        Some(16_384),
        &segs
    ));

    // 3. Reconstructed spec matching enforces BOTH name compatibility AND realistic yEnc wire size.
    let mut specs = vec![("nr.part4.rar".to_string(), 65_536u64)];
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "y.jpg", 65_536, 16
    ));
    assert!(!consume_matching_reconstructed_spec(
        &mut specs,
        "cover.jpg",
        65_536,
        16
    ));
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "deadbeef", 2_048, 1
    ));
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "deadbeef", 2_000_000, 16
    ));
    assert_eq!(specs.len(), 1);
    assert!(consume_matching_reconstructed_spec(
        &mut specs, "k5f6g7h8", 65_536, 16
    ));
    assert!(specs.is_empty());
    assert!(!consume_matching_reconstructed_spec(
        &mut specs, "k5f6g7h8", 65_536, 16
    ));

    let mut exact_specs = vec![("nr.part4.rar".to_string(), 65_536u64)];
    assert!(consume_matching_reconstructed_spec(
        &mut exact_specs,
        "NR.PART4.RAR",
        67_000,
        16
    ));
    assert!(exact_specs.is_empty());
}

#[test]
fn content_verified_duplicate_rejects_zero_only_verified_segments() {
    use nzbrush_core::state::{JobSegmentRecord, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    // Two distinct files that happen to share an all-zero segment at offset 12_288..16_384 (`e26z_z1`).
    let mut base_bytes: Vec<u8> = (0..16_384).map(|i| ((i * 53 + 7) & 0xFF) as u8).collect();
    base_bytes[12_288..16_384].fill(0);

    // Distinct file `same.1.bin` lost segs 1..=3 (sparse zeros on disk) and only verified seg 4 (all zeros).
    let zero_only_dup = vec![0u8; 16_384];
    let base_path = tmp.path().join("same.bin");
    let dup_zero_path = tmp.path().join("same.1.bin");
    std::fs::write(&base_path, &base_bytes).unwrap();
    std::fs::write(&dup_zero_path, &zero_only_dup).unwrap();

    let make_seg =
        |num: u32, state: SegmentState, off: Option<u64>, len: Option<u64>| JobSegmentRecord {
            nzo_id: "nzo_z1".into(),
            file_index: 1,
            seg_number: num,
            message_id: format!("<z{num}>"),
            declared_bytes: 4096,
            state,
            offset: off,
            decoded_len: len,
            crc32: None,
            attempts: 1,
        };
    let segs_only_zero_verified = vec![
        make_seg(1, SegmentState::Missing, None, None),
        make_seg(2, SegmentState::Missing, None, None),
        make_seg(3, SegmentState::Missing, None, None),
        make_seg(4, SegmentState::Verified, Some(12_288), Some(4096)),
    ];

    assert!(
        !is_content_verified_duplicate_of_base(
            &dup_zero_path,
            &base_path,
            Some(16_384),
            &segs_only_zero_verified
        ),
        "all-zero verified segment alone must never prove duplicate identity"
    );

    // Real partial duplicate (`r4`) with at least one verified non-zero segment still passes.
    let mut real_partial_dup = base_bytes.clone();
    real_partial_dup[4096..12_288].fill(0);
    let dup_real_path = tmp.path().join("same.2.bin");
    std::fs::write(&dup_real_path, &real_partial_dup).unwrap();

    let segs_with_nonzero_verified = vec![
        make_seg(1, SegmentState::Verified, Some(0), Some(4096)),
        make_seg(2, SegmentState::Missing, None, None),
        make_seg(3, SegmentState::Missing, None, None),
        make_seg(4, SegmentState::Verified, Some(12_288), Some(4096)),
    ];
    assert!(
        is_content_verified_duplicate_of_base(
            &dup_real_path,
            &base_path,
            Some(16_384),
            &segs_with_nonzero_verified
        ),
        "partial duplicate with verified non-zero bytes matching base must still pass"
    );
}

#[test]
fn absent_multivolume_archive_dedup_sibling_exempts_only_safe_multivolume_cases() {
    // 1. w4 / v8: absent `nr.part2.rar` replaced by extracted `nr.part2.1.rar`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.rar"),
            w.join("nr.part2.1.rar"),
            w.join("nr.part3.rar"),
            w.join("nr.part4.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar-vol").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part2.rar",
            &sources
        ));
        // On-disk file must NEVER be exempted even if damaged/empty.
        std::fs::write(w.join("nr.part2.rar"), b"").unwrap();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part2.rar",
            &sources
        ));
    }

    // 2. w5 / v7: absent `nr.part4.rar` replaced by extracted `nr.part4.1.rar`.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.rar"),
            w.join("nr.part2.rar"),
            w.join("nr.part3.rar"),
            w.join("nr.part4.1.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar-vol").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part4.rar",
            &sources
        ));
    }

    // 3. v14: absent redundant `nr.part4.1.rar` alongside extracted `nr.part1..4.rar`,
    //    even with unrelated `.1.` non-archive file on disk; must reject once an unextracted
    //    `nr.part1.1.rar` (distinct 2nd archive set B) sits on disk.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.rar"),
            w.join("nr.part2.rar"),
            w.join("nr.part3.rar"),
            w.join("nr.part4.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar-vol").unwrap();
        }
        std::fs::write(w.join("readme.1.txt"), b"unrelated").unwrap();
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part4.1.rar",
            &sources
        ));

        // Add unextracted `nr.part1.1.rar` belonging to an incomplete distinct 2nd set B.
        std::fs::write(w.join("nr.part1.1.rar"), b"set-b-vol1").unwrap();
        assert!(
            !is_absent_multivolume_archive_dedup_sibling(w, "nr.part4.1.rar", &sources),
            "absent volume of incomplete 2nd set B must never be exempted"
        );
    }

    // 4. Mirror incomplete set A: set B (`nr.part1.1..4.1.rar`) extracted while unextracted
    //    `nr.part1.rar` sits on disk and `nr.part4.rar` is absent -> must reject.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("nr.part1.1.rar"),
            w.join("nr.part2.1.rar"),
            w.join("nr.part3.1.rar"),
            w.join("nr.part4.1.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"set-b").unwrap();
        }
        std::fs::write(w.join("nr.part1.rar"), b"set-a-vol1").unwrap();
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "nr.part4.rar",
            &sources
        ));
    }

    // 5. svd6 / standalone single-volume RAR: `pack.rar` vs `pack.1.rar` must NEVER be exempted,
    //    even if an unrelated multi-volume RAR set was also extracted in the same directory.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let extracted = [
            w.join("pack.1.rar"),
            w.join("other.part1.rar"),
            w.join("other.part2.rar"),
        ];
        for p in &extracted {
            std::fs::write(p, b"rar").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w, "pack.rar", &sources
        ));
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "pack.2.rar",
            &sources
        ));
    }

    // 6. Legacy multi-volume RAR (`.rar` + `.r00` + `.r01`) and subdirectory isolation.
    {
        let tmp = tempfile::tempdir().unwrap();
        let w = tmp.path();
        let cd1 = w.join("CD1");
        let cd2 = w.join("CD2");
        std::fs::create_dir_all(&cd1).unwrap();
        std::fs::create_dir_all(&cd2).unwrap();
        let extracted = [
            cd1.join("foo.1.rar"),
            cd1.join("foo.r00"),
            cd1.join("foo.r01"),
        ];
        for p in &extracted {
            std::fs::write(p, b"legacy-rar").unwrap();
        }
        let sources: HashSet<PathBuf> = extracted.into_iter().collect();
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "CD1/foo.rar",
            &sources
        ));
        assert!(is_absent_multivolume_archive_dedup_sibling(
            w,
            "CD1/foo.1.r00",
            &sources
        ));
        // Sibling directory must not cross-exempt.
        assert!(!is_absent_multivolume_archive_dedup_sibling(
            w,
            "CD2/foo.rar",
            &sources
        ));
    }
}

#[tokio::test]
async fn completeness_gate_enforces_zero_only_dup_and_absent_multivolume_rar_rules() {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();

    // 1. e26z_z1: `same.bin` (PAR2-covered) and distinct `same.1.bin` share an all-zero segment 2,
    //    while `same.1.bin` is missing segment 1 -> must FAIL and preserve `same.1.bin`.
    {
        let base = tmp.path().join("e26z_z1_e2e");
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join("e26z_z1");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let mut job = JobRecord {
            nzo_id: "nzo_e26z_z1".into(),
            name: "e26z_z1".into(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some("e26z_z1.nzb".into()),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Delete,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: "hash_e26z_z1".into(),
            failure_url: None,
            work_dir: work_dir.clone(),
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files: vec![
                NzbFile {
                    poster: "t@e".into(),
                    date: 1_700_000_000,
                    subject: "\"same.bin\" yEnc (1/2)".into(),
                    filename: "same.bin".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![
                        NzbSegment {
                            number: 1,
                            bytes: 4096,
                            message_id: "z1_f0_s1@test".into(),
                        },
                        NzbSegment {
                            number: 2,
                            bytes: 4096,
                            message_id: "z1_f0_s2@test".into(),
                        },
                    ],
                },
                NzbFile {
                    poster: "t@e".into(),
                    date: 1_700_000_000,
                    subject: "\"same.bin\" yEnc (1/2)".into(),
                    filename: "same.bin".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![
                        NzbSegment {
                            number: 1,
                            bytes: 4096,
                            message_id: "z1_f1_s1@test".into(),
                        },
                        NzbSegment {
                            number: 2,
                            bytes: 4096,
                            message_id: "z1_f1_s2@test".into(),
                        },
                    ],
                },
                NzbFile {
                    poster: "t@e".into(),
                    date: 1_700_000_000,
                    subject: "\"same.par2\" yEnc (1/1)".into(),
                    filename: "same.par2".into(),
                    groups: vec!["alt.binaries.test".into()],
                    segments: vec![NzbSegment {
                        number: 1,
                        bytes: 1024,
                        message_id: "z1_par2@test".into(),
                    }],
                },
            ],
            content_hash: "hash_e26z_z1".into(),
        };
        store.insert_job(&job, &nzb).unwrap();

        let mut base_bytes = vec![0x42u8; 8192];
        base_bytes[4096..8192].fill(0);
        let base_path = work_dir.join("same.bin");
        let dup_path = work_dir.join("same.1.bin");
        std::fs::write(&base_path, &base_bytes).unwrap();
        std::fs::write(&dup_path, vec![0u8; 8192]).unwrap();
        create_par2_set(
            std::slice::from_ref(&base_path),
            &work_dir,
            "same",
            2048,
            &[],
        )
        .unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 1, &[(2, 4096, 4096, 0)], 8192)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            16_384,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("same.1.bin"),
                    "expected same.1.bin in failure reason: {reason}"
                );
                assert!(
                    dup_path.is_file(),
                    "zero-only verified file must not be deleted on failure"
                );
            }
            other => panic!("expected Failed for e26z_z1 zero-only dup, got {other:?}"),
        }
    }

    // 2. w4/v8 (absent `nr.part2.rar` rescued by `nr.part2.1.rar`), v14 (absent `nr.part4.1.rar`
    //    with `nr.part1..4.rar` extracted), and incomplete 2nd set B (`nr.part1.1.rar` unextracted
    //    on disk + absent `nr.part4.1.rar` -> must fail) via `run_post_processing`.
    let payload = b"extracted-multivolume-payload-exact";
    for (tag, nzb_files, extracted_names, absent_idx, extra_unextracted, expect_ok) in [
        (
            "w4_absent_part2",
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part2.1.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            vec![
                "nr.part1.rar",
                "nr.part2.1.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            1usize,
            None,
            true,
        ),
        (
            "v14_absent_part4_dup",
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
                "nr.part4.1.rar",
            ],
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            4usize,
            None,
            true,
        ),
        (
            "incomplete_set_b_rejected",
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
                "nr.part1.1.rar",
                "nr.part4.1.rar",
            ],
            vec![
                "nr.part1.rar",
                "nr.part2.rar",
                "nr.part3.rar",
                "nr.part4.rar",
            ],
            5usize,
            Some("nr.part1.1.rar"),
            false,
        ),
    ] {
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        let mut source_volumes = Vec::new();
        for name in &extracted_names {
            let p = job.work_dir.join(name);
            std::fs::write(&p, b"rar-vol-data").unwrap();
            source_volumes.push(p);
        }
        if let Some(extra) = extra_unextracted {
            std::fs::write(job.work_dir.join(extra), b"set-b-vol1").unwrap();
        }
        for (idx, _) in nzb_files.iter().enumerate() {
            if idx == absent_idx {
                store
                    .mark_segments_state_batch(&job.nzo_id, idx, &[(1, SegmentState::Missing, 1)])
                    .unwrap();
            } else {
                store
                    .mark_segments_verified_batch(&job.nzo_id, idx, &[(1, 0, 12, 0)], 12)
                    .unwrap();
                store
                    .update_job_file_meta(&job.nzo_id, idx, Some(12), None, true)
                    .unwrap();
            }
        }
        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        std::fs::create_dir_all(&unpack_staging).unwrap();
        let extracted_payload = unpack_staging.join("payload.bin");
        std::fs::write(&extracted_payload, payload).unwrap();
        let du_rep = ExtractReport {
            format: ArchiveFormat::Rar5,
            extracted_files: vec![extracted_payload],
            corrupt_files: Vec::new(),
            collision_renames: 0,
            source_volumes,
            used_password_source: None,
            encrypted: false,
        };

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            4096,
            None,
            Some(du_rep),
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        if expect_ok {
            match res {
                PostProcResult::Completed { final_dir, .. } => {
                    assert_eq!(
                        std::fs::read(final_dir.join("payload.bin")).unwrap(),
                        payload
                    );
                }
                other => panic!("{tag}: expected Completed, got {other:?}"),
            }
        } else {
            match res {
                PostProcResult::Failed { reason, .. } => {
                    assert!(
                        reason.contains(nzb_files[absent_idx]),
                        "{tag}: expected absent volume in failure reason: {reason}"
                    );
                }
                other => panic!("{tag}: expected Failed, got {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn file_has_incomplete_assembly_and_step1b_rar5_rr_unit_coverage() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;
    use nzbrush_core::state::{JobFileRecord, JobSegmentRecord, SegmentState};

    let make_file = |completed: bool| JobFileRecord {
        nzo_id: "nzo_inc_asm".into(),
        file_index: 0,
        filename: "y.bin".into(),
        subject: "\"y.bin\" yEnc (1/2)".into(),
        poster: "test@example.com".into(),
        post_date: 1_700_000_000,
        declared_bytes: 8192,
        actual_total_size: Some(12_288),
        declared_crc32: None,
        groups: vec!["alt.binaries.test".into()],
        is_par2: false,
        is_par2_recovery: false,
        deleted: false,
        completed,
    };
    let make_seg = |num: u32, state: SegmentState| JobSegmentRecord {
        nzo_id: "nzo_inc_asm".into(),
        file_index: 0,
        seg_number: num,
        message_id: format!("<inc_{num}@test>"),
        declared_bytes: 4096,
        state,
        offset: (state == SegmentState::Verified).then_some((num as u64 - 1) * 4096),
        decoded_len: (state == SegmentState::Verified).then_some(4096),
        crc32: None,
        attempts: 1,
    };

    // Truth table for `file_has_incomplete_assembly`.
    assert!(file_has_incomplete_assembly(
        &make_file(false),
        &[
            make_seg(1, SegmentState::Verified),
            make_seg(3, SegmentState::Verified),
        ]
    ));
    assert!(!file_has_incomplete_assembly(
        &make_file(true),
        &[
            make_seg(1, SegmentState::Verified),
            make_seg(2, SegmentState::Verified),
        ]
    ));
    assert!(!file_has_incomplete_assembly(&make_file(false), &[]));
    assert!(!file_has_incomplete_assembly(
        &make_file(false),
        &[
            make_seg(1, SegmentState::Pending),
            make_seg(2, SegmentState::Pending),
        ]
    ));
    assert!(!file_has_incomplete_assembly(
        &make_file(false),
        &[
            make_seg(1, SegmentState::Verified),
            make_seg(2, SegmentState::Missing),
        ]
    ));

    // Step 1b RAR5 RR triggers at `pp=Repair` when every listed segment is `Verified`
    // (`count_incomplete_segments == 0`) yet `completed == false` (omitted NZB segment hole).
    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(48 * 1024))
        .map(|i| ((i * 67 + 13) & 0xFF) as u8)
        .collect();
    let (cfg, store, mut job) = make_postproc_test_env(
        &tmp.path().join("rr5_step1b"),
        "rr5_step1b",
        &["rr.part1.rar", "rr.part2.rar"],
    );
    job.pp_level = PostProcessLevel::Repair;
    store.update_job(&job).unwrap();

    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &job.work_dir,
        &["rr.part1.rar".to_string(), "rr.part2.rar".to_string()],
        false,
        None,
    )
    .unwrap();
    for v in &vols {
        append_rar5_recovery_record(v, 6).unwrap();
    }
    let intact_v2 = std::fs::read(&vols[1]).unwrap();
    let mut damaged_v2 = intact_v2.clone();
    damaged_v2[4096..8192].fill(0);
    std::fs::write(&vols[1], &damaged_v2).unwrap();

    let v1_len = std::fs::metadata(&vols[0]).unwrap().len();
    let v2_len = intact_v2.len() as u64;
    store
        .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, v1_len, 0)], v1_len)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 0, Some(v1_len), None, true)
        .unwrap();
    // `rr.part2.rar` has all listed segments Verified, but `completed == false` (omitted NZB seg).
    store
        .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, 4096, 0)], 4096)
        .unwrap();
    store
        .update_job_file_meta(&job.nzo_id, 1, Some(v2_len), None, false)
        .unwrap();

    let res = run_post_processing(
        &cfg,
        &store,
        &mut job,
        "alt.binaries.test",
        1,
        10,
        v1_len + v2_len,
        None,
        None,
        None,
        &NoopPar2Fetcher,
        &FaultInjector::new(),
        Arc::new(AtomicBool::new(false)),
    )
    .await
    .unwrap();

    match res {
        PostProcResult::Completed { final_dir, .. } => {
            assert_eq!(
                std::fs::read(final_dir.join("rr.part2.rar")).unwrap(),
                intact_v2,
                "Step 1b must repair RAR5 RR volume with incomplete assembly at pp=Repair"
            );
        }
        other => panic!("expected Completed after Step 1b RAR5 RR repair, got {other:?}"),
    }
}

#[tokio::test]
async fn completeness_gate_blocks_incomplete_files_at_pp_download() {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let orig: Vec<u8> = (0..12_288).map(|i| ((i * 59 + 19) & 0xFF) as u8).collect();

    let make_env = |tag: &str, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Download,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    // 1. Missing NNTP segment at `pp=Download` MUST fail even when PAR2 index + recovery exist,
    //    and MUST NOT repair, delete, or mutate files in `work_dir`.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_missing_seg",
            &[
                ("x.bin", &[1, 2, 3]),
                ("x.par2", &[1]),
                ("x.vol0+4.par2", &[1]),
            ],
        );
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&x_path),
            &job.work_dir,
            "x",
            2048,
            &[(0, 4)],
        )
        .unwrap();
        let mut damaged = orig.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(&x_path, &damaged).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("x.bin") && reason.contains("1/3 segments missing"),
                    "unexpected failure reason: {reason}"
                );
                assert_eq!(
                    std::fs::read(&x_path).unwrap(),
                    damaged,
                    "pp=Download must not mutate or repair x.bin"
                );
                assert!(job.work_dir.join("x.par2").is_file());
            }
            other => panic!("expected Failed at pp=Download for missing segment, got {other:?}"),
        }
    }

    // 2. Incomplete assembly (`!completed && all_listed_segs_verified`) at `pp=Download` MUST fail
    //    even when PAR2 files exist in `work_dir`, and preserve files untouched.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_incomplete_asm",
            &[
                ("x.bin", &[1, 3]),
                ("x.par2", &[1]),
                ("x.vol0+4.par2", &[1]),
            ],
        );
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &orig).unwrap();
        create_par2_set(
            std::slice::from_ref(&x_path),
            &job.work_dir,
            "x",
            2048,
            &[(0, 4)],
        )
        .unwrap();
        let mut damaged = orig.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(&x_path, &damaged).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("x.bin") && reason.contains("incomplete assembly"),
                    "unexpected failure reason: {reason}"
                );
                assert_eq!(
                    std::fs::read(&x_path).unwrap(),
                    damaged,
                    "pp=Download must not mutate x.bin on incomplete assembly"
                );
            }
            other => {
                panic!("expected Failed at pp=Download for incomplete assembly, got {other:?}")
            }
        }
    }

    // 3. At `pp=Download`, damaged duplicate `x.1.bin` alongside intact `x.bin` MUST FAIL without
    //    deleting or renaming either file (no repair/dup-cleanup mutations at `pp=Download`).
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_no_dup_mutation",
            &[("x.bin", &[1, 2, 3]), ("x.bin", &[1, 2, 3])],
        );
        let base_path = job.work_dir.join("x.bin");
        let dup_path = job.work_dir.join("x.1.bin");
        let mut damaged = orig.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(&base_path, &orig).unwrap();
        std::fs::write(&dup_path, &damaged).unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (3, 8192, 4096, 0)],
                orig.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, true)
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(orig.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (orig.len() * 2) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(reason.contains("x.1.bin"), "unexpected reason: {reason}");
                assert_eq!(std::fs::read(&base_path).unwrap(), orig);
                assert_eq!(
                    std::fs::read(&dup_path).unwrap(),
                    damaged,
                    "pp=Download must never delete or mutate duplicate files"
                );
            }
            other => panic!("expected Failed at pp=Download for damaged duplicate, got {other:?}"),
        }
    }

    // 4. Intact completed data file alongside missing ignored `.nfo` and missing `.par2`
    //    succeeds cleanly at `pp=Download`.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_intact_ok",
            &[("x.bin", &[1, 2, 3]), ("notes.nfo", &[1]), ("x.par2", &[1])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (3, 8192, 4096, 0)],
                orig.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(orig.len() as u64), None, true)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 2, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => panic!("expected Completed at pp=Download for intact x.bin, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn completeness_gate_recovers_intact_dedup_duplicate_without_par2_dm10_dm11_dm12() {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let content_a: Vec<u8> = (0..16_384).map(|i| ((i * 43 + 7) & 0xFF) as u8).collect();
    let content_b: Vec<u8> = (0..16_384).map(|i| ((i * 97 + 29) & 0xFF) as u8).collect();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_4seg = |store: &StateStore, nzo_id: &str, file_index: usize| {
        store
            .mark_segments_verified_batch(
                nzo_id,
                file_index,
                &[
                    (1, 0, 4096, 0),
                    (2, 4096, 4096, 0),
                    (3, 8192, 4096, 0),
                    (4, 12_288, 4096, 0),
                ],
                16_384,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, file_index, Some(16_384), None, true)
            .unwrap();
    };

    // 1. dm10: `x.bin` intact completed, `x.1.bin` missing seg 3, NO PAR2 -> removes damaged
    //    `x.1.bin` and publishes clean `x.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "dm10_no_par2",
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[8192..12_288].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &content_a).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged).unwrap();
        mark_intact_4seg(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(3, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains("Removed damaged duplicate 'x.1.bin'"),
                    "stage log should record dm10 cleanup: {slog}"
                );
            }
            other => panic!("dm10: expected Completed, got {other:?}"),
        }
    }

    // 2. dm11: `x.bin` missing seg 2, `x.1.bin` intact completed, NO PAR2 (at `pp=Repair`) ->
    //    replaces damaged `x.bin` with intact `x.1.bin` and publishes byte-exact `x.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "dm11_no_par2",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[4096..8192].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &damaged).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &content_a).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(16_384), None, false)
            .unwrap();
        mark_intact_4seg(&store, &job.nzo_id, 1);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains(
                        "Replaced damaged 'x.bin' with verified intact duplicate 'x.1.bin'"
                    ),
                    "stage log should record dm11 replacement: {slog}"
                );
            }
            other => panic!("dm11: expected Completed, got {other:?}"),
        }
    }

    // 3. dm12: `x.bin` intact completed, `x.1.bin` incomplete assembly (omitted NZB seg 3, all
    //    listed segs Verified, `completed=false`), NO PAR2 -> removes damaged `x.1.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "dm12_no_par2",
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 4])],
        );
        let mut damaged = content_a.clone();
        damaged[8192..12_288].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &content_a).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged).unwrap();
        mark_intact_4seg(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains(
                        "Removed damaged duplicate 'x.1.bin' (incomplete assembly / missing NZB segment; verified base 'x.bin')"
                    ),
                    "stage log should record dm12 cleanup: {slog}"
                );
            }
            other => panic!("dm12: expected Completed, got {other:?}"),
        }
    }

    // 4. 3-copy case: `x.bin` damaged, `x.1.bin` damaged, `x.2.bin` intact -> removes `x.1.bin`,
    //    renames `x.2.bin -> x.bin`, and publishes a single clean `x.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "three_copy_no_par2",
            PostProcessLevel::Delete,
            &[
                ("x.bin", &[1, 2, 3, 4]),
                ("x.bin", &[1, 2, 3, 4]),
                ("x.bin", &[1, 2, 3, 4]),
            ],
        );
        let mut damaged_primary = content_a.clone();
        damaged_primary[4096..8192].fill(0);
        let mut damaged_dup = content_a.clone();
        damaged_dup[8192..12_288].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &damaged_primary).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged_dup).unwrap();
        std::fs::write(job.work_dir.join("x.2.bin"), &content_a).unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(16_384), None, false)
            .unwrap();

        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                12_288,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(3, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
            .unwrap();

        mark_intact_4seg(&store, &job.nzo_id, 2);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            49_152,
            None,
            None,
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
                assert_eq!(final_files.len(), 1, "must publish exactly one clean file");
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), content_a);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(!final_dir.join("x.2.bin").exists());
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains("Removed damaged duplicate 'x.1.bin'"),
                    "stage log should record Case A removal of x.1.bin: {slog}"
                );
                assert!(
                    slog.contains(
                        "Replaced damaged 'x.bin' with verified intact duplicate 'x.2.bin'"
                    ),
                    "stage log should record Case B replacement with x.2.bin: {slog}"
                );
            }
            other => panic!("3-copy: expected Completed, got {other:?}"),
        }
    }

    // 5a. Negative control (`dm5` without PAR2, Case A & Case B): different content -> MUST FAIL
    //     and preserve BOTH files untouched.
    for (tag, primary_damaged) in [("dm5_no_par2_case_a", false), ("dm5_no_par2_case_b", true)] {
        let (cfg, store, mut job) = make_env(
            tag,
            PostProcessLevel::Delete,
            &[("x.bin", &[1, 2, 3, 4]), ("x.bin", &[1, 2, 3, 4])],
        );
        let base_path = job.work_dir.join("x.bin");
        let dup_path = job.work_dir.join("x.1.bin");
        if primary_damaged {
            let mut damaged_a = content_a.clone();
            damaged_a[4096..8192].fill(0);
            std::fs::write(&base_path, &damaged_a).unwrap();
            std::fs::write(&dup_path, &content_b).unwrap();
            store
                .mark_segments_verified_batch(
                    &job.nzo_id,
                    0,
                    &[(1, 0, 4096, 0), (3, 8192, 4096, 0), (4, 12_288, 4096, 0)],
                    12_288,
                )
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 0, Some(16_384), None, false)
                .unwrap();
            mark_intact_4seg(&store, &job.nzo_id, 1);
        } else {
            let mut damaged_b = content_b.clone();
            damaged_b[8192..12_288].fill(0);
            std::fs::write(&base_path, &content_a).unwrap();
            std::fs::write(&dup_path, &damaged_b).unwrap();
            mark_intact_4seg(&store, &job.nzo_id, 0);
            store
                .mark_segments_verified_batch(
                    &job.nzo_id,
                    1,
                    &[(1, 0, 4096, 0), (2, 4096, 4096, 0), (4, 12_288, 4096, 0)],
                    12_288,
                )
                .unwrap();
            store
                .mark_segments_state_batch(&job.nzo_id, 1, &[(3, SegmentState::Missing, 1)])
                .unwrap();
            store
                .update_job_file_meta(&job.nzo_id, 1, Some(16_384), None, false)
                .unwrap();
        }

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                let expected = if primary_damaged { "x.bin" } else { "x.1.bin" };
                assert!(reason.contains(expected), "{tag}: {reason}");
                assert!(base_path.is_file(), "{tag}: x.bin must be preserved");
                assert!(dup_path.is_file(), "{tag}: x.1.bin must be preserved");
            }
            other => panic!("{tag}: expected Failed for distinct content, got {other:?}"),
        }
    }

    // 5b. Negative control (`z1` without PAR2, Case A & Case B): zero-only verified segment ->
    //     MUST FAIL and preserve BOTH files untouched.
    let mut base_with_zero_tail = content_a.clone();
    base_with_zero_tail[12_288..16_384].fill(0);
    let all_zero_file = vec![0u8; 16_384];
    for (tag, primary_damaged) in [("z1_no_par2_case_a", false), ("z1_no_par2_case_b", true)] {
        let (cfg, store, mut job) = make_env(
            tag,
            PostProcessLevel::Delete,
            &[("same.bin", &[1, 2, 3, 4]), ("same.bin", &[1, 2, 3, 4])],
        );
        let base_path = job.work_dir.join("same.bin");
        let dup_path = job.work_dir.join("same.1.bin");
        let (intact_idx, damaged_idx) = if primary_damaged { (1, 0) } else { (0, 1) };
        if primary_damaged {
            std::fs::write(&base_path, &all_zero_file).unwrap();
            std::fs::write(&dup_path, &base_with_zero_tail).unwrap();
        } else {
            std::fs::write(&base_path, &base_with_zero_tail).unwrap();
            std::fs::write(&dup_path, &all_zero_file).unwrap();
        }
        mark_intact_4seg(&store, &job.nzo_id, intact_idx);
        store
            .mark_segments_state_batch(
                &job.nzo_id,
                damaged_idx,
                &[
                    (1, SegmentState::Missing, 1),
                    (2, SegmentState::Missing, 1),
                    (3, SegmentState::Missing, 1),
                ],
            )
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, damaged_idx, &[(4, 12_288, 4096, 0)], 4096)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, damaged_idx, Some(16_384), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            32_768,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                let expected = if primary_damaged {
                    "same.bin"
                } else {
                    "same.1.bin"
                };
                assert!(reason.contains(expected), "{tag}: {reason}");
                assert!(base_path.is_file(), "{tag}: same.bin must be preserved");
                assert!(dup_path.is_file(), "{tag}: same.1.bin must be preserved");
            }
            other => panic!("{tag}: expected Failed for zero-only verified seg, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn completeness_gate_pp_download_obfuscated_par2_and_guards() {
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::par2::create_par2_set;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let orig: Vec<u8> = (0..(24 * 1024))
        .map(|i| ((i * 53 + 17) & 0xFF) as u8)
        .collect();

    // Generate a real multi-packet PAR2 recovery volume (> 20 KiB) in a scratch directory.
    let par2_src_dir = tmp.path().join("par2_src");
    std::fs::create_dir_all(&par2_src_dir).unwrap();
    let par2_target = par2_src_dir.join("x.bin");
    std::fs::write(&par2_target, &orig).unwrap();
    let generated_par2 = create_par2_set(
        std::slice::from_ref(&par2_target),
        &par2_src_dir,
        "x",
        4096,
        &[(0, 6)],
    )
    .unwrap();
    let rec_bytes = std::fs::read(&generated_par2[1]).unwrap();
    assert!(
        rec_bytes.len() > 12_288 && &rec_bytes[..8] == b"PAR2\0PKT",
        "expected multi-segment recovery volume >= 12 KiB starting with PAR2 magic, got {} bytes",
        rec_bytes.len()
    );
    let rec_len = rec_bytes.len() as u64;
    let rec_tail_len = rec_len - 8192;

    let mut rec_mid_hole = rec_bytes.clone();
    rec_mid_hole[4096..8192].fill(0);

    let mut rec_zero_prefix = rec_bytes.clone();
    rec_zero_prefix[..4096].fill(0);

    let make_env = |tag: &str, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Download,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_x_bin = |store: &StateStore, nzo_id: &str, file_index: usize| {
        store
            .mark_segments_verified_batch(
                nzo_id,
                file_index,
                &[(1, 0, 8192, 0), (2, 8192, 8192, 0), (3, 16_384, 8192, 0)],
                orig.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, file_index, Some(orig.len() as u64), None, true)
            .unwrap();
    };

    // 1a. p6/p8/p13 (missing middle segment): intact `x.bin` + obfuscated extensionless PAR2
    //     `rec_blob` starting with `PAR2\0PKT` missing segment 2 -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_mid_seg_missing",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[1, 2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_mid_hole).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p6/p8/p13 missing middle seg: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 1b. p6/p8/p13 (omitted NZB segment / incomplete_assembly): intact `x.bin` + obfuscated
    //     extensionless PAR2 `rec_blob` starting with `PAR2\0PKT` whose NZB omits segment 2
    //     (all listed segs Verified, `completed=false`) -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_mid_seg_omitted",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[1, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_mid_hole).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p6/p8/p13 omitted seg: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 2a. p7 (missing segment 0, zero-prefixed PAR2): intact `x.bin` + obfuscated extensionless
    //     PAR2 `rec_blob` missing seg 1 (zero-prefixed on disk with genuine PAR2 packets after
    //     the zero hole, no verified seg at offset 0) -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_p7_zero_prefix",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[1, 2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_zero_prefix).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 4096, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p7 zero-prefixed PAR2: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 2b. p7o (omitted segment 0 / incomplete_assembly, zero-prefixed PAR2): intact `x.bin` +
    //     obfuscated extensionless PAR2 `rec_blob` whose NZB omits seg 1 (segs 2 & 3 Verified,
    //     zero-prefixed on disk) -> Completed, `x.bin` intact.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_obf_par2_p7o_zero_prefix_omitted",
            &[("x.bin", &[1, 2, 3]), ("rec_blob", &[2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        std::fs::write(job.work_dir.join("rec_blob"), &rec_zero_prefix).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 4096, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), orig);
            }
            other => {
                panic!("p7o zero-prefixed PAR2 omitted seg: expected Completed at pp=Download, got {other:?}")
            }
        }
    }

    // 3. Negative control (p9): intact `x.bin` + absent obfuscated 1-seg file (`!fpath.is_file()`)
    //    at `pp=Download` -> MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_p9_absent_obf",
            &[("x.bin", &[1, 2, 3]), ("c6f3e5b0a1d2", &[1])],
        );
        let x_path = job.work_dir.join("x.bin");
        std::fs::write(&x_path, &orig).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("c6f3e5b0a1d2") && reason.contains("1/1 segments missing"),
                    "p9 unexpected failure reason: {reason}"
                );
                assert_eq!(std::fs::read(&x_path).unwrap(), orig);
            }
            other => {
                panic!("p9 absent obfuscated file: expected Failed at pp=Download, got {other:?}")
            }
        }
    }

    // 4a. Negative control (k5obf): damaged obfuscated non-PAR2 data file (zero-prefixed on disk
    //     because seg 1 is missing, non-PAR2 bytes afterward) at `pp=Download` -> MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_k5obf_non_par2_data",
            &[("x.bin", &[1, 2, 3]), ("k5obf_blob", &[1, 2, 3])],
        );
        let mut damaged_non_par2 = orig[..12_288].to_vec();
        damaged_non_par2[..4096].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        let blob_path = job.work_dir.join("k5obf_blob");
        std::fs::write(&blob_path, &damaged_non_par2).unwrap();
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 4096, 4096, 0), (3, 8192, 4096, 0)],
                8192,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(12_288), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + 12_288,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("k5obf_blob"),
                    "k5obf unexpected failure reason: {reason}"
                );
                assert_eq!(std::fs::read(&blob_path).unwrap(), damaged_non_par2);
            }
            other => {
                panic!("k5obf non-PAR2 data file: expected Failed at pp=Download, got {other:?}")
            }
        }
    }

    // 4b. Negative control (intact-prefix zero-padded trap): damaged obfuscated file whose seg 1
    //     at offset 0 IS Verified (authentic leading zeros) and embeds genuine PAR2 packets later
    //     -> intact-prefix guard restricts detection to `is_primary_par2_file_path` so it MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_intact_prefix_zero_trap",
            &[("x.bin", &[1, 2, 3]), ("zero_trap", &[1, 2, 3])],
        );
        std::fs::write(job.work_dir.join("x.bin"), &orig).unwrap();
        let trap_path = job.work_dir.join("zero_trap");
        std::fs::write(&trap_path, &rec_zero_prefix).unwrap();
        assert!(
            is_par2_file_path(&trap_path) && !is_primary_par2_file_path(&trap_path),
            "test fixture must trigger zero-prefix heuristic unless intact-prefix guard applies"
        );
        mark_intact_x_bin(&store, &job.nzo_id, 0);
        // Seg 1 at offset 0 is Verified (authentic zero prefix), seg 2 is Missing!
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, rec_tail_len, 0)],
                4096 + rec_tail_len,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(rec_len), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            orig.len() as u64 + rec_len,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("zero_trap") && reason.contains("1/3 segments missing"),
                    "intact-prefix trap unexpected failure reason: {reason}"
                );
                assert_eq!(std::fs::read(&trap_path).unwrap(), rec_zero_prefix);
            }
            other => {
                panic!(
                    "intact-prefix zero-padded trap: expected Failed at pp=Download, got {other:?}"
                )
            }
        }
    }

    // 5. Negative control: job containing ONLY intact obfuscated PAR2 (`rec_blob`) + damaged
    //    `only.nfo` (no real data files) at `pp=Download` -> `non_par2_data_count == 0`, MUST FAIL.
    {
        let (cfg, store, mut job) = make_env(
            "pp_dl_only_obf_par2_and_damaged_nfo",
            &[("rec_blob", &[1, 2, 3]), ("only.nfo", &[1, 2])],
        );
        assert!(
            is_quick_check_ignored_file("only.nfo", &cfg.quick_check_ext_ignore),
            "only.nfo must be in quick_check_ext_ignore so test exercises non_par2_data_count == 0"
        );
        std::fs::write(job.work_dir.join("rec_blob"), &rec_bytes).unwrap();
        let nfo_path = job.work_dir.join("only.nfo");
        std::fs::write(&nfo_path, vec![b'A'; 4096]).unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                0,
                &[
                    (1, 0, 4096, 0),
                    (2, 4096, 4096, 0),
                    (3, 8192, rec_tail_len, 0),
                ],
                rec_len,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(rec_len), None, true)
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(8192), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            rec_len + 4096,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("only.nfo") && reason.contains("1/2 segments missing"),
                    "only-par2+damaged-nfo unexpected failure reason: {reason}"
                );
                assert!(nfo_path.is_file());
            }
            other => {
                panic!("only obfuscated PAR2 + damaged only.nfo: expected Failed at pp=Download, got {other:?}")
            }
        }
    }
}

#[tokio::test]
async fn sfv_fallback_exempts_ignored_aux_skips_incomplete_sfv_and_keeps_strict_data_checks() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let x_bin: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let x_bin_crc = crc32fast::hash(&x_bin);
    let x_nfo_intact = b"Release info line 1\r\nRelease info line 2\r\n".to_vec();
    let x_nfo_crc = crc32fast::hash(&x_nfo_intact);

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let cfg = Config::with_base_dir(&base);
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_complete_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };

    // 1. s1: intact x.bin + damaged x.nfo + complete x.sfv listing both x.bin and x.nfo at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s1_damaged_nfo",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.nfo", &[1, 2]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\nx.nfo {x_nfo_crc:08x}\r\n").into_bytes();
        let mut damaged_nfo = x_nfo_intact.clone();
        damaged_nfo[0..10].fill(0);
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.nfo"), &damaged_nfo).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 10, (damaged_nfo.len() - 10) as u64, 0)],
                damaged_nfo.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(damaged_nfo.len() as u64), None, false)
            .unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "expected SFV verified 1 file(s) in Verify stage, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("s1 damaged nfo: expected Completed, got {other:?}"),
        }
    }

    // 1b. s1 (missing x.nfo): intact x.bin + missing x.nfo + complete x.sfv at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s1_missing_nfo",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.nfo", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\nx.nfo {x_nfo_crc:08x}\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
            }
            other => panic!("s1 missing nfo: expected Completed, got {other:?}"),
        }
    }

    // 2. s3a: intact x.bin + incomplete x.sfv (missing seg 1 -> leading NUL hole) at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s3a_nul_hole",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1, 2])],
        );
        let mut sfv_hole = vec![0u8; 64];
        sfv_hole.extend_from_slice(b"corrupt_tail_no_hex_here\n");
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_hole).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(2, 64, (sfv_hole.len() - 64) as u64, 0)],
                sfv_hole.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(sfv_hole.len() as u64), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions
                            .iter()
                            .any(|a| a == "Skipped 1 incomplete SFV file(s)")),
                    "expected Skipped 1 incomplete SFV file(s), got {:?}",
                    job.stage_log
                );
            }
            other => {
                panic!("s3a incomplete sfv (missing seg 0): expected Completed, got {other:?}")
            }
        }
    }

    // 3. s6a: intact x.bin + incomplete x.sfv (omitted tail seg -> all listed segs Verified,
    //    `completed == false` / `incomplete_assembly`, truncated CRC line) at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_s6a_omitted_tail",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_trunc = b"x.bin deadbeef_trunc_badhex".to_vec();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_trunc).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, sfv_trunc.len() as u64, 0)],
                sfv_trunc.len() as u64,
            )
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(128), None, false)
            .unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions
                            .iter()
                            .any(|a| a == "Skipped 1 incomplete SFV file(s)")),
                    "expected Skipped 1 incomplete SFV file(s), got {:?}",
                    job.stage_log
                );
            }
            other => {
                panic!("s6a incomplete sfv (omitted tail seg): expected Completed, got {other:?}")
            }
        }
    }

    // 4. Complete x.sfv with UTF-8 BOM + non-UTF8 CP437/Latin-1 `;` comment line + exempted `.rev`
    //    + valid x.bin entry at pp=Repair -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_cp437_bom",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut sfv_bytes = Vec::new();
        sfv_bytes.extend_from_slice(b"\xEF\xBB\xBF; Scene \xB0\xB1\xB2\xDB caf\xE9\r\n");
        sfv_bytes.extend_from_slice(b"missing.rev BADHEX_EXEMPTED\r\n");
        sfv_bytes.extend_from_slice(format!("x.bin {x_bin_crc:08X}\r\n").as_bytes());
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("CP437/BOM sfv: expected Completed, got {other:?}"),
        }
    }

    // 5. Step 1b RAR5 RR runs BEFORE SFV fallback when no PAR2 exists:
    //    damaged rr.part2.rar + complete rr.sfv -> Step 1b repairs rr.part2.rar, then SFV passes.
    {
        let payload: Vec<u8> = (0..(48 * 1024))
            .map(|i| ((i * 61 + 23) & 0xFF) as u8)
            .collect();
        let (cfg, store, mut job) = make_env(
            "sfv_after_step1b_rar5_rr",
            PostProcessLevel::Repair,
            &[
                ("rr.part1.rar", &[1]),
                ("rr.part2.rar", &[1, 2]),
                ("rr.sfv", &[1]),
            ],
        );
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rr.part1.rar".to_string(), "rr.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        for v in &vols {
            append_rar5_recovery_record(v, 6).unwrap();
        }
        let intact_v1 = std::fs::read(&vols[0]).unwrap();
        let intact_v2 = std::fs::read(&vols[1]).unwrap();
        let sfv_bytes = format!(
            "rr.part1.rar {:08x}\r\nrr.part2.rar {:08x}\r\n",
            crc32fast::hash(&intact_v1),
            crc32fast::hash(&intact_v2)
        )
        .into_bytes();
        std::fs::write(job.work_dir.join("rr.sfv"), &sfv_bytes).unwrap();

        let mut damaged_v2 = intact_v2.clone();
        damaged_v2[4096..8192].fill(0);
        std::fs::write(&vols[1], &damaged_v2).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, intact_v1.len() as u64);
        store
            .mark_segments_verified_batch(&job.nzo_id, 1, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(intact_v2.len() as u64), None, false)
            .unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (intact_v1.len() + intact_v2.len()) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("rr.part2.rar")).unwrap(),
                    intact_v2,
                    "Step 1b must repair rr.part2.rar before SFV verification"
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "expected SFV verified 2 file(s) after Step 1b repair, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("Step 1b before SFV: expected Completed, got {other:?}"),
        }
    }

    // 6. Negative control 1: solo damaged only.nfo + complete only.sfv (NO non-aux data file) -> Failed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg1_solo_nfo",
            PostProcessLevel::Repair,
            &[("only.nfo", &[1]), ("only.sfv", &[1])],
        );
        let sfv_bytes = format!("only.nfo {x_nfo_crc:08x}\n").into_bytes();
        let mut damaged_nfo = x_nfo_intact.clone();
        damaged_nfo[0] ^= 0xFF;
        std::fs::write(job.work_dir.join("only.nfo"), &damaged_nfo).unwrap();
        std::fs::write(job.work_dir.join("only.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, damaged_nfo.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            damaged_nfo.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("SFV CRC mismatch for 'only.nfo'"),
                    "solo nfo negative control unexpected reason: {reason}"
                );
            }
            other => panic!("solo damaged only.nfo: expected Failed, got {other:?}"),
        }
    }

    // 7. Negative control 2: corrupt x.bin + complete x.sfv listing x.bin and x.nfo -> Failed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg2_corrupt_bin",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.nfo", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\nx.nfo {x_nfo_crc:08x}\n").into_bytes();
        let mut corrupt_bin = x_bin.clone();
        corrupt_bin[1024] ^= 0xAA;
        std::fs::write(job.work_dir.join("x.bin"), &corrupt_bin).unwrap();
        std::fs::write(job.work_dir.join("x.nfo"), &x_nfo_intact).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, corrupt_bin.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, x_nfo_intact.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            corrupt_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "corrupt x.bin negative control unexpected reason: {reason}"
                );
            }
            other => panic!("corrupt x.bin: expected Failed, got {other:?}"),
        }
    }

    // 8. Negative control 3: path traversal `../escape.bin` in x.sfv -> Failed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg3_traversal",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let escape_path = job.work_dir.parent().unwrap().join("escape.bin");
        std::fs::write(&escape_path, &x_bin).unwrap();
        let sfv_bytes = format!("../escape.bin {x_bin_crc:08x}\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_complete_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("Invalid SFV target path"),
                    "path traversal negative control unexpected reason: {reason}"
                );
            }
            other => panic!("path traversal in sfv: expected Failed, got {other:?}"),
        }
    }

    // 9. Direct `verify_sfv_files` unit assertions + `only_process_verified` guard when count == 0.
    {
        let d = tmp.path().join("sfv_direct");
        std::fs::create_dir_all(d.join("subdir")).unwrap();
        // Payload whose CRC32 has a leading zero or verify unpadded hex formatting works.
        let sample = b"hello sfv";
        let sample_crc = crc32fast::hash(sample);
        std::fs::write(d.join("sample.bin"), sample).unwrap();

        // Defense-in-depth NUL-byte line skipped + unpadded lowercase hex accepted.
        let sfv_ok = d.join("ok.sfv");
        let mut raw = Vec::new();
        raw.extend_from_slice(b"\0\0\0broken line\n");
        raw.extend_from_slice(format!("sample.bin {:x}\n", sample_crc).as_bytes());
        std::fs::write(&sfv_ok, &raw).unwrap();
        let ok_rep = verify_sfv_files(
            &d,
            std::slice::from_ref(&sfv_ok),
            &["nfo".into()],
            true,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(ok_rep.verified_count, 1);
        assert!(ok_rep.verified_sibling_matches.is_empty());

        // Absolute path rejected.
        let sfv_abs = d.join("abs.sfv");
        std::fs::write(&sfv_abs, format!("/etc/passwd {:08x}\n", sample_crc)).unwrap();
        let err = verify_sfv_files(
            &d,
            std::slice::from_ref(&sfv_abs),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("Invalid SFV target path"),
            "unexpected abs err: {err}"
        );

        // Directory target rejected as missing.
        let sfv_dir = d.join("dir.sfv");
        std::fs::write(&sfv_dir, format!("subdir {:08x}\n", sample_crc)).unwrap();
        let err = verify_sfv_files(
            &d,
            std::slice::from_ref(&sfv_dir),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing"),
            "unexpected dir target err: {err}"
        );

        // `only_process_verified = true` must NOT unpack when SFV verified 0 non-ignored files.
        let (mut cfg, store, mut job) = make_env(
            "sfv_zero_verified_only_process_verified",
            PostProcessLevel::Unpack,
            &[("pack.zip", &[1]), ("pack.nfo", &[1]), ("pack.sfv", &[1])],
        );
        cfg.only_process_verified = true;
        let zip_bytes = build_test_stored_zip_archive(&[("inner.txt", b"secret")]);
        let sfv_only_nfo = format!("pack.nfo {x_nfo_crc:08x}\n").into_bytes();
        std::fs::write(job.work_dir.join("pack.zip"), &zip_bytes).unwrap();
        std::fs::write(job.work_dir.join("pack.nfo"), &x_nfo_intact).unwrap();
        std::fs::write(job.work_dir.join("pack.sfv"), &sfv_only_nfo).unwrap();
        mark_complete_1seg(&store, &job.nzo_id, 0, zip_bytes.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 1, x_nfo_intact.len() as u64);
        mark_complete_1seg(&store, &job.nzo_id, 2, sfv_only_nfo.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            zip_bytes.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert!(
                    !final_dir.join("inner.txt").exists(),
                    "0 verified SFV entries must not satisfy only_process_verified"
                );
                assert!(final_dir.join("pack.zip").is_file());
            }
            other => panic!("only_process_verified count==0: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn completeness_gate_d2_unpack_cleans_damaged_duplicate_archive_volumes() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 59 + 31) & 0xFF) as u8)
        .collect();

    // Generate a 4-volume RAR5 archive so each volume is ~16 KiB (> 8 KiB for multi-segment holes).
    let src_dir = tmp.path().join("rar_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let vol_names = vec![
        "nr.part1.rar".to_string(),
        "nr.part2.rar".to_string(),
        "nr.part3.rar".to_string(),
        "nr.part4.rar".to_string(),
    ];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &src_dir,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
    assert!(
        v_bytes[1].len() > 8192,
        "expected part2 volume > 8 KiB, got {} bytes",
        v_bytes[1].len()
    );
    let mut damaged_v2 = v_bytes[1].clone();
    damaged_v2[..4096].fill(0);

    let make_env = |tag: &str, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let mut cfg = Config::with_base_dir(&base);
        cfg.deobfuscate_final_filenames = false;
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level: PostProcessLevel::Unpack,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };
    let mark_damaged_v2 = |store: &StateStore, nzo_id: &str, fidx: usize, total_len: u64| {
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                nzo_id,
                fidx,
                &[(2, 4096, total_len - 4096, 0)],
                total_len - 4096,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    };

    // 1. d2@Unpack (Case B): damaged primary `nr.part2.rar` (4 KiB hole in seg 1) + intact dedup
    //    sibling `nr.part2.1.rar` at `pp=Unpack` -> extracts `payload.bin` AND atomically replaces
    //    damaged `nr.part2.rar` with intact `nr.part2.1.rar` so ONLY intact `nr.part1..4.rar` +
    //    `payload.bin` are published.
    {
        let (cfg, store, mut job) = make_env(
            "d2_unpack_case_b",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_damaged_v2(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                let entries: Vec<String> = std::fs::read_dir(&final_dir)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert!(
                    final_dir.join("payload.bin").is_file(),
                    "d2@Unpack Case B missing payload.bin; final_dir={entries:?}, stage_log={:?}",
                    job.stage_log
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part1.rar")).unwrap(),
                    v_bytes[0]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1],
                    "d2@Unpack must publish intact nr.part2.rar instead of the 4 KiB-hole copy"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part3.rar")).unwrap(),
                    v_bytes[2]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part4.rar")).unwrap(),
                    v_bytes[3]
                );
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "d2@Unpack must not leave redundant nr.part2.1.rar behind after replacing nr.part2.rar"
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Replaced damaged 'nr.part2.rar'"))),
                    "d2@Unpack Case B must record replacement in Repair stage, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("d2@Unpack Case B: expected Completed, got {other:?}"),
        }
    }

    // 1b. d2@Unpack (Case B, middle 4 KiB hole in seg 2 while seg 1 header & seg 3 are intact):
    //     both `nr.part2.rar` and `nr.part2.1.rar` have valid RAR5 headers and land in
    //     `archive_source_files`; `pp=Unpack` must still replace damaged `nr.part2.rar` with
    //     intact `nr.part2.1.rar`.
    {
        let mut damaged_mid_v2 = v_bytes[1].clone();
        damaged_mid_v2[4096..8192].fill(0);
        let total_v2 = v_bytes[1].len() as u64;
        let (cfg, store, mut job) = make_env(
            "d2_unpack_case_b_mid_hole",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2, 3]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_mid_v2).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        store
            .mark_segments_verified_batch(
                &job.nzo_id,
                1,
                &[(1, 0, 4096, 0), (3, 8192, total_v2 - 8192, 0)],
                total_v2 - 4096,
            )
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 1, Some(total_v2), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 2, total_v2);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1],
                    "d2@Unpack mid-hole must publish intact nr.part2.rar"
                );
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "d2@Unpack mid-hole must not leave nr.part2.1.rar behind"
                );
            }
            other => panic!("d2@Unpack Case B mid-hole: expected Completed, got {other:?}"),
        }
    }

    // 2. d2@Unpack (Case A): intact primary `nr.part2.rar` + damaged dedup sibling `nr.part2.1.rar`
    //    at `pp=Unpack` -> extracts `payload.bin` AND deletes damaged `nr.part2.1.rar` so ONLY
    //    intact `nr.part1..4.rar` + `payload.bin` are published.
    {
        let (cfg, store, mut job) = make_env(
            "d2_unpack_case_a",
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &damaged_v2).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_damaged_v2(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part1.rar")).unwrap(),
                    v_bytes[0]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part3.rar")).unwrap(),
                    v_bytes[2]
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part4.rar")).unwrap(),
                    v_bytes[3]
                );
                assert!(
                    !final_dir.join("nr.part2.1.rar").exists(),
                    "d2@Unpack Case A must delete damaged nr.part2.1.rar before publishing"
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Removed damaged duplicate 'nr.part2.1.rar'"))),
                    "d2@Unpack Case A must record removal in Repair stage, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("d2@Unpack Case A: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn sfv_fallback_p3_dedup_siblings_encodings_resolution_and_cr_lines() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 53 + 17) & 0xFF) as u8)
        .collect();
    let x_bin: Vec<u8> = (0..(16 * 1024))
        .map(|i| ((i * 41 + 11) & 0xFF) as u8)
        .collect();
    let y_bin: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 89 + 5) & 0xFF) as u8)
        .collect();
    let x_bin_crc = crc32fast::hash(&x_bin);
    let y_bin_crc = crc32fast::hash(&y_bin);

    // Build a 4-volume RAR5 archive so each volume is > 8 KiB.
    let rar_src = tmp.path().join("rar_src");
    std::fs::create_dir_all(&rar_src).unwrap();
    let vol_names = vec![
        "nr.part1.rar".to_string(),
        "nr.part2.rar".to_string(),
        "nr.part3.rar".to_string(),
        "nr.part4.rar".to_string(),
    ];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &rar_src,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
    assert!(v_bytes[1].len() > 8192);
    let mut damaged_v2_head = v_bytes[1].clone();
    damaged_v2_head[..4096].fill(0);
    let mut damaged_v2_mid = v_bytes[1].clone();
    damaged_v2_mid[4096..8192].fill(0);
    let nr_sfv_bytes = format!(
        "nr.part1.rar {:08x}\r\nnr.part2.rar {:08x}\r\nnr.part3.rar {:08x}\r\nnr.part4.rar {:08x}\r\n",
        crc32fast::hash(&v_bytes[0]),
        crc32fast::hash(&v_bytes[1]),
        crc32fast::hash(&v_bytes[2]),
        crc32fast::hash(&v_bytes[3]),
    )
    .into_bytes();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let mut cfg = Config::with_base_dir(&base);
        cfg.deobfuscate_final_filenames = false;
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };
    let mark_damaged_head = |store: &StateStore, nzo_id: &str, fidx: usize, total_len: u64| {
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(
                nzo_id,
                fidx,
                &[(2, 4096, total_len - 4096, 0)],
                total_len - 4096,
            )
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    };
    let mark_damaged_mid = |store: &StateStore, nzo_id: &str, fidx: usize, total_len: u64| {
        store
            .mark_segments_verified_batch(
                nzo_id,
                fidx,
                &[(1, 0, 4096, 0), (3, 8192, total_len - 8192, 0)],
                total_len - 4096,
            )
            .unwrap();
        store
            .mark_segments_state_batch(nzo_id, fidx, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(total_len), None, false)
            .unwrap();
    };

    // 1. P3-1 (`o_d2s`): damaged primary `nr.part2.rar` + intact dedup sibling `nr.part2.1.rar`
    //    + complete `nr.sfv` (no PAR2) at `pp=Unpack` -> passes SFV, extracts payload, replaces
    //    `nr.part2.rar` cleanly in Completeness Gate.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_d2s",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2_head).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_damaged_head(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 4 file(s)")),
                    "o_d2s expected SFV verified 4 file(s), got {:?}",
                    job.stage_log
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Repair"
                        && s.actions
                            .iter()
                            .any(|a| a.contains("Replaced damaged 'nr.part2.rar'"))),
                    "o_d2s expected Repair replacement action, got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_d2s: expected Completed, got {other:?}"),
        }
    }

    // 1b. P3-1 (`o_d2s_absent_primary`): absent `nr.part2.rar` (0% downloaded) + intact
    //     `nr.part2.1.rar` + complete `nr.sfv` -> Pass 2 dedup sibling fallback passes SFV,
    //     unpacks `payload.bin`, Completeness Gate exempts absent multivolume dedup sibling.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_d2s_absent",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        // `nr.part2.rar` intentionally absent on disk
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 4 file(s)")),
                    "o_d2s_absent expected SFV verified 4 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_d2s_absent: expected Completed, got {other:?}"),
        }
    }

    // 2. P3-1 (`o_dm12s`): non-archive damaged primary `x.bin` + intact `x.1.bin` + complete
    //    `x.sfv` (no PAR2) at `pp=Repair` -> passes SFV and Completeness Gate replaces `x.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_dm12s",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2, 3]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut damaged_x = x_bin.clone();
        damaged_x[4096..8192].fill(0);
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &damaged_x).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_damaged_mid(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "o_dm12s expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_dm12s: expected Completed, got {other:?}"),
        }
    }

    // 3. P3-1 (`o_d2s_3copy`): 3 copies — damaged `nr.part2.rar`, damaged `nr.part2.1.rar`,
    //    intact `nr.part2.2.rar` + complete `nr.sfv` -> skips incomplete `.1`, matches `.2`,
    //    unpacks `payload.bin`, removes `.1`, replaces primary with `.2`.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_d2s_3copy",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1, 2]),
                ("nr.part2.rar", &[1, 2, 3]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2_head).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &damaged_v2_mid).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.2.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        mark_damaged_head(&store, &job.nzo_id, 1, v_bytes[1].len() as u64);
        mark_damaged_mid(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 6, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("nr.part2.rar")).unwrap(),
                    v_bytes[1]
                );
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                assert!(!final_dir.join("nr.part2.2.rar").exists());
            }
            other => panic!("o_d2s_3copy: expected Completed, got {other:?}"),
        }
    }

    // 4. P3-1 Negative control: COMPLETE primary with wrong bytes + intact dedup sibling with
    //    right CRC -> strictly FAILS SFV (`SFV CRC mismatch`).
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg_complete_primary_bad_bytes",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let mut corrupt_x = x_bin.clone();
        corrupt_x[128] ^= 0xFF;
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &corrupt_x).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        // Both primary and sibling are marked COMPLETE in DB.
        mark_intact_1seg(&store, &job.nzo_id, 0, corrupt_x.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "complete primary wrong bytes unexpected reason: {reason}"
                );
            }
            other => panic!("complete primary bad bytes: expected Failed, got {other:?}"),
        }
    }

    // 5. P3-1 Negative control: damaged primary + damaged sibling -> FAILS SFV.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_neg_both_damaged",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.bin", &[1, 2, 3]), ("x.sfv", &[1])],
        );
        let mut damaged_1 = x_bin.clone();
        damaged_1[..4096].fill(0);
        let mut damaged_2 = x_bin.clone();
        damaged_2[4096..8192].fill(0);
        let sfv_bytes = format!("x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &damaged_1).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &damaged_2).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_damaged_head(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_damaged_mid(&store, &job.nzo_id, 1, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("SFV CRC mismatch for 'x.bin'"),
                    "both damaged unexpected reason: {reason}"
                );
            }
            other => panic!("both damaged: expected Failed, got {other:?}"),
        }
    }

    // 6. P3-2 (`o_lat1`): Latin-1 (`caf\xe9.bin`) and Windows-1252 (`price_\x80.bin`) entries
    //    matching UTF-8 filenames (`café.bin`, `price_€.bin`) on disk -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_lat1",
            PostProcessLevel::Repair,
            &[
                ("caf\u{00e9}.bin", &[1]),
                ("price_\u{20ac}.bin", &[1]),
                ("x.sfv", &[1]),
            ],
        );
        let mut sfv_bytes = Vec::new();
        sfv_bytes.extend_from_slice(b"caf\xe9.bin ");
        sfv_bytes.extend_from_slice(format!("{x_bin_crc:08x}\r\n").as_bytes());
        sfv_bytes.extend_from_slice(b"price_\x80.bin ");
        sfv_bytes.extend_from_slice(format!("{y_bin_crc:08x}\r\n").as_bytes());
        std::fs::write(job.work_dir.join("caf\u{00e9}.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("price_\u{20ac}.bin"), &y_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, y_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (x_bin.len() + y_bin.len()) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("caf\u{00e9}.bin")).unwrap(),
                    x_bin
                );
                assert_eq!(
                    std::fs::read(final_dir.join("price_\u{20ac}.bin")).unwrap(),
                    y_bin
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "o_lat1 expected SFV verified 2 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_lat1: expected Completed, got {other:?}"),
        }
    }

    // 7. P3-2 (`o_sub`): SFV lists `sub\x.bin`, flattened `x.bin` lives directly in work_dir -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_sub",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("sub\\x.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "o_sub expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_sub: expected Completed, got {other:?}"),
        }
    }

    // 8. P3-2 (obfuscated filename CRC fallback): obfuscated file on disk matches SFV entry by CRC.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_obfuscated_crc_fallback",
            PostProcessLevel::Repair,
            &[("a8f3c910d4e2", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("release.part01.bin {x_bin_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("a8f3c910d4e2"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            x_bin.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("a8f3c910d4e2")).unwrap(),
                    x_bin
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "obfuscated CRC fallback expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("obfuscated CRC fallback: expected Completed, got {other:?}"),
        }
    }

    // 9. P3-3 (`o_cr`): CR-only (`\r`) line endings in `.sfv` -> Completed.
    {
        let (cfg, store, mut job) = make_env(
            "sfv_o_cr",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("y.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes =
            format!("; CR-only SFV\rx.bin {x_bin_crc:08x}\ry.bin {y_bin_crc:08x}\r").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &x_bin).unwrap();
        std::fs::write(job.work_dir.join("y.bin"), &y_bin).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, x_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, y_bin.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (x_bin.len() + y_bin.len()) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), x_bin);
                assert_eq!(std::fs::read(final_dir.join("y.bin")).unwrap(), y_bin);
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "o_cr expected SFV verified 2 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("o_cr: expected Completed, got {other:?}"),
        }
    }

    // 10. Direct `verify_sfv_files` + helper assertions (`o_case`, `o_extra`,
    //     `o_extra_before_real_same_crc`, unsafe Windows/Unix paths, incomplete Pass-2 guard,
    //     `split_sfv_lines`, `decode_cp1252`, `has_unsafe_sfv_path`, case-insensitive tie-break).
    {
        // `split_sfv_lines` unit checks
        assert_eq!(
            fs_ops::split_sfv_lines(b"a\r\nb\rc\nd\r"),
            vec![&b"a"[..], &b"b"[..], &b"c"[..], &b"d"[..]]
        );
        assert_eq!(
            fs_ops::split_sfv_lines(b"a\r\r\nb"),
            vec![&b"a"[..], &b""[..], &b"b"[..]]
        );
        // `decode_cp1252` unit checks (0x80..=0x9F + Latin-1 + undefined slots)
        assert_eq!(
            fs_ops::decode_cp1252(b"caf\xe9 \x80 \x96 \x81"),
            "caf\u{00e9} \u{20ac} \u{2013} \u{fffd}"
        );
        // `has_unsafe_sfv_path` unit checks
        assert!(fs_ops::has_unsafe_sfv_path("C:/x.bin"));
        assert!(fs_ops::has_unsafe_sfv_path("c:x.bin"));
        assert!(fs_ops::has_unsafe_sfv_path("../x.bin"));
        assert!(fs_ops::has_unsafe_sfv_path("/x.bin"));
        assert!(!fs_ops::has_unsafe_sfv_path("sub/x.bin"));
        assert!(!fs_ops::has_unsafe_sfv_path("x.bin"));

        // `o_case`: direct `verify_sfv_files` case-insensitive resolution + multi-match tie-break
        let case_dir = tmp.path().join("sfv_o_case");
        std::fs::create_dir_all(&case_dir).unwrap();
        std::fs::write(case_dir.join("X.BIN"), &x_bin).unwrap();
        let sfv_case = case_dir.join("case.sfv");
        std::fs::write(&sfv_case, format!("x.bin {x_bin_crc:08x}\n")).unwrap();
        let case_rep = verify_sfv_files(
            &case_dir,
            std::slice::from_ref(&sfv_case),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(case_rep.verified_count, 1);
        assert!(case_rep.verified_sibling_matches.is_empty());

        // Multi-match case-insensitive tie-break helper (exercises Linux case-sensitive branch
        // deterministically even on case-insensitive macOS APFS).
        let bad_cand = case_dir.join("cand_bad.bin");
        let good_cand = case_dir.join("cand_good.bin");
        std::fs::write(&bad_cand, &y_bin).unwrap();
        std::fs::write(&good_cand, &x_bin).unwrap();
        let mut cache = HashMap::new();
        let mut buf = vec![0u8; 64 * 1024];
        let picked = fs_ops::select_best_case_insensitive_match(
            &[bad_cand.clone(), good_cand.clone()],
            x_bin_crc,
            &HashSet::new(),
            &mut cache,
            &mut buf,
        )
        .unwrap();
        assert_eq!(picked.as_deref(), Some(good_cand.as_path()));

        // `o_extra`: missing `x.jpg` fails strictly.
        let extra_dir = tmp.path().join("sfv_o_extra");
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::write(extra_dir.join("x.bin"), &x_bin).unwrap();
        let sfv_extra = extra_dir.join("extra.sfv");
        std::fs::write(
            &sfv_extra,
            format!("x.bin {x_bin_crc:08x}\nx.jpg {y_bin_crc:08x}\n"),
        )
        .unwrap();
        let err = verify_sfv_files(
            &extra_dir,
            std::slice::from_ref(&sfv_extra),
            &["nfo".into(), "sfv".into()],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: x.jpg"),
            "o_extra unexpected err: {err}"
        );

        // `o_extra_before_real_same_crc`: `ghost.bin <crc_x>` BEFORE `x.bin <crc_x>` MUST fail
        // `SFV target missing: ghost.bin` because Pass 1 claims `x.bin` before Pass 2 runs.
        let sfv_ghost = extra_dir.join("ghost_before_real.sfv");
        std::fs::write(
            &sfv_ghost,
            format!("ghost.bin {x_bin_crc:08x}\nx.bin {x_bin_crc:08x}\n"),
        )
        .unwrap();
        let err = verify_sfv_files(
            &extra_dir,
            std::slice::from_ref(&sfv_ghost),
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: ghost.bin"),
            "o_extra_before_real_same_crc unexpected err: {err}"
        );

        // Pass 2 CRC fallback must NEVER accept an incomplete file.
        let obf_bad_dir = tmp.path().join("sfv_obf_incomplete");
        std::fs::create_dir_all(&obf_bad_dir).unwrap();
        let obf_path = obf_bad_dir.join("deadbeef0001");
        std::fs::write(&obf_path, &x_bin).unwrap();
        let sfv_obf_bad = obf_bad_dir.join("check.sfv");
        std::fs::write(&sfv_obf_bad, format!("real.bin {x_bin_crc:08x}\n")).unwrap();
        let mut incomplete_set = HashSet::new();
        insert_normalized_path(&mut incomplete_set, obf_path);
        let err = verify_sfv_files(
            &obf_bad_dir,
            std::slice::from_ref(&sfv_obf_bad),
            &[],
            true,
            &incomplete_set,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: real.bin"),
            "Pass 2 incomplete guard unexpected err: {err}"
        );

        // Unsafe target paths (`C:\x.bin`, `../x.bin`, `/x.bin`) all fail with `Invalid SFV target path`.
        for (idx, bad_target) in ["C:\\x.bin", "../x.bin", "/x.bin"].iter().enumerate() {
            let sfv_bad = extra_dir.join(format!("bad_path_{idx}.sfv"));
            std::fs::write(&sfv_bad, format!("{bad_target} {x_bin_crc:08x}\n")).unwrap();
            let err = verify_sfv_files(
                &extra_dir,
                std::slice::from_ref(&sfv_bad),
                &[],
                true,
                &HashSet::new(),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("Invalid SFV target path"),
                "unsafe path {bad_target} unexpected err: {err}"
            );
        }
    }
}

#[tokio::test]
async fn sfv_round18_f1_f2_f2b_f3_dedup_absent_zero_and_flattened_cd() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::state::{JobSource, SegmentState};

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 61 + 23) & 0xFF) as u8)
        .collect();
    let t1: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 37 + 9) & 0xFF) as u8)
        .collect();
    let t2: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let t1_crc = crc32fast::hash(&t1);
    let t2_crc = crc32fast::hash(&t2);

    let rar_src = tmp.path().join("rar_src");
    std::fs::create_dir_all(&rar_src).unwrap();
    let vol_names = vec![
        "nr.part1.rar".to_string(),
        "nr.part2.rar".to_string(),
        "nr.part3.rar".to_string(),
        "nr.part4.rar".to_string(),
    ];
    let vols = create_rar5_volumes(
        &[("payload.bin", payload.as_slice())],
        &rar_src,
        &vol_names,
        false,
        None,
    )
    .unwrap();
    let v_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
    let nr_sfv_bytes = format!(
        "nr.part1.rar {:08x}\r\nnr.part2.rar {:08x}\r\nnr.part3.rar {:08x}\r\nnr.part4.rar {:08x}\r\n",
        crc32fast::hash(&v_bytes[0]),
        crc32fast::hash(&v_bytes[1]),
        crc32fast::hash(&v_bytes[2]),
        crc32fast::hash(&v_bytes[3]),
    )
    .into_bytes();

    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let mut cfg = Config::with_base_dir(&base);
        cfg.deobfuscate_final_filenames = false;
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };

    // ==================== F1: Duplicate SFV entries ====================
    {
        let d = tmp.path().join("f1_dups");
        std::fs::create_dir_all(&d).unwrap();
        let obf = d.join("f00dbabe1234");
        std::fs::write(&obf, &t1).unwrap();

        // `v_obf2sfv` / `v_obf2name`: two SFVs with same entry (different case + repeated line)
        let sfv1 = d.join("a.sfv");
        let sfv2 = d.join("a.1.sfv");
        std::fs::write(
            &sfv1,
            format!("release.bin {t1_crc:08x}\r\nrelease.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();
        std::fs::write(&sfv2, format!("RELEASE.BIN {t1_crc:08X}\r\n")).unwrap();
        let rep = verify_sfv_files(&d, &[sfv1.clone(), sfv2], &[], true, &HashSet::new()).unwrap();
        assert_eq!(rep.verified_count, 1);
        assert!(rep.verified_sibling_matches.is_empty());

        // Conflicting CRCs across 2 SFVs for the same filename MUST still fail.
        let sfv_conflict = d.join("conflict.sfv");
        std::fs::write(&sfv_conflict, format!("release.bin {t2_crc:08x}\r\n")).unwrap();
        let err = verify_sfv_files(
            &d,
            &[sfv1.clone(), sfv_conflict],
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: release.bin"),
            "conflicting CRC across 2 SFVs (obf) unexpected err: {err}"
        );

        // Conflicting CRCs for a named file on disk MUST fail with CRC mismatch.
        let d_named = tmp.path().join("f1_named_conflict");
        std::fs::create_dir_all(&d_named).unwrap();
        std::fs::write(d_named.join("x.bin"), &t1).unwrap();
        let s1 = d_named.join("x.sfv");
        let s2 = d_named.join("x.1.sfv");
        std::fs::write(&s1, format!("x.bin {t1_crc:08x}\n")).unwrap();
        std::fs::write(&s2, format!("x.bin {t2_crc:08x}\n")).unwrap();
        let err = verify_sfv_files(&d_named, &[s1.clone(), s2], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV CRC mismatch for 'x.bin'"),
            "conflicting CRC named file unexpected err: {err}"
        );

        // Invalid path in second SFV is still validated and rejected.
        let s_unsafe = d_named.join("bad.sfv");
        std::fs::write(&s_unsafe, format!("../escape.bin {t1_crc:08x}\n")).unwrap();
        let err = verify_sfv_files(&d_named, &[s1, s_unsafe], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Invalid SFV target path"),
            "unsafe path in 2nd SFV unexpected err: {err}"
        );
    }

    // ==================== F2: Absent primary + intact dedup sibling ====================
    // 2a. `v_dm_miss` at Repair and Delete (plus 2 SFVs `v_dm_miss2sfv`): non-archive absent
    //     `x.bin` + intact `x.1.bin` + `x.sfv` (+ `x.1.sfv`) -> Completed, canonical `x.bin`.
    for (tag, pp_level, two_sfvs) in [
        ("f2_v_dm_miss_repair", PostProcessLevel::Repair, false),
        ("f2_v_dm_miss_delete", PostProcessLevel::Delete, true),
    ] {
        let mut specs: Vec<(&str, &[u32])> =
            vec![("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])];
        if two_sfvs {
            specs.push(("x.sfv", &[1]));
        }
        let (cfg, store, mut job) = make_env(tag, pp_level, &specs);
        let sfv_bytes = format!("x.bin {t1_crc:08x}\r\n").into_bytes();
        // `x.bin` absent on disk; `x.1.bin` intact.
        std::fs::write(job.work_dir.join("x.1.bin"), &t1).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();
        if two_sfvs {
            std::fs::write(job.work_dir.join("x.1.sfv"), &sfv_bytes).unwrap();
        }
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, t1.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);
        if two_sfvs {
            mark_intact_1seg(&store, &job.nzo_id, 3, sfv_bytes.len() as u64);
        }

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            t1.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), t1);
                assert!(!final_dir.join("x.1.bin").exists());
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "{tag}: expected SFV verified 1 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2b. `v_miss@R`, `v_miss@U`, `v_miss@X` (Delete): absent `nr.part2.rar` + intact
    //     `nr.part2.1.rar` + `nr.sfv`.
    for (tag, pp_level) in [
        ("f2_v_miss_repair", PostProcessLevel::Repair),
        ("f2_v_miss_unpack", PostProcessLevel::Unpack),
        ("f2_v_miss_delete", PostProcessLevel::Delete),
    ] {
        let (cfg, store, mut job) = make_env(
            tag,
            pp_level,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
                ("nr.sfv", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        // `nr.part2.rar` intentionally absent
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
        std::fs::write(job.work_dir.join("nr.sfv"), &nr_sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 5, nr_sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert!(!final_dir.join("nr.part2.1.rar").exists());
                match pp_level {
                    PostProcessLevel::Repair => {
                        for (i, name) in vol_names.iter().enumerate() {
                            assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), v_bytes[i]);
                        }
                    }
                    PostProcessLevel::Unpack => {
                        assert_eq!(
                            std::fs::read(final_dir.join("payload.bin")).unwrap(),
                            payload
                        );
                        for (i, name) in vol_names.iter().enumerate() {
                            assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), v_bytes[i]);
                        }
                    }
                    PostProcessLevel::Delete => {
                        assert_eq!(
                            std::fs::read(final_dir.join("payload.bin")).unwrap(),
                            payload
                        );
                        for name in &vol_names {
                            assert!(!final_dir.join(name).exists());
                        }
                    }
                    _ => unreachable!(),
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2c. `v_case_miss` & `v_sub_miss`: absent `X.BIN` + intact `x.1.bin` + SFV with
    //     `sub\x.bin <crc>` -> Completed, canonical `X.BIN` published, no `x.1.bin`.
    {
        let (cfg, store, mut job) = make_env(
            "f2_v_sub_case_miss",
            PostProcessLevel::Repair,
            &[("X.BIN", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("sub\\x.bin {t1_crc:08x}\r\n").into_bytes();
        // `X.BIN` absent; deduped second entry is `x.1.bin`.
        std::fs::write(job.work_dir.join("x.1.bin"), &t1).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, t1.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            t1.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("X.BIN")).unwrap(), t1);
                assert!(!final_dir.join("x.1.bin").exists());
            }
            other => panic!("v_sub_case_miss: expected Completed, got {other:?}"),
        }
    }

    // 2d. `d2b@Unpack`: absent `nr.part2.rar` + intact `nr.part2.1.rar` WITHOUT SFV at
    //     `pp=Unpack` -> extracts `payload.bin` AND publishes canonical `nr.part1..4.rar`.
    {
        let (cfg, store, mut job) = make_env(
            "f2_d2b_unpack_nosfv",
            PostProcessLevel::Unpack,
            &[
                ("nr.part1.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part2.rar", &[1]),
                ("nr.part3.rar", &[1]),
                ("nr.part4.rar", &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
        std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
        std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
        std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
        store
            .mark_segments_state_batch(&job.nzo_id, 1, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                for (i, name) in vol_names.iter().enumerate() {
                    assert_eq!(std::fs::read(final_dir.join(name)).unwrap(), v_bytes[i]);
                }
                assert!(!final_dir.join("nr.part2.1.rar").exists());
            }
            other => panic!("d2b@Unpack: expected Completed, got {other:?}"),
        }
    }

    // 2e. Negative control `o_dm_miss_nosfv`: absent non-archive `x.bin` + intact `x.1.bin`
    //     WITHOUT SFV -> MUST FAIL!
    {
        let (cfg, store, mut job) = make_env(
            "f2_neg_o_dm_miss_nosfv",
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.bin", &[1])],
        );
        std::fs::write(job.work_dir.join("x.1.bin"), &t1).unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, t1.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            t1.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Failed { .. }),
            "o_dm_miss_nosfv must fail without SFV, got {res:?}"
        );
    }

    // ==================== F2b: All-zero verified segments + SFV proof ====================
    // 3a. `x_zz0`: all-zero file (`[0u8; 8192]`) where seg 1 is missing (sparse zero hole so
    //     on-disk CRC matches!) and seg 2 is verified (all zeros) + intact `x.1.bin` + `x.sfv`.
    {
        let all_zero = vec![0u8; 8192];
        let all_zero_crc = crc32fast::hash(&all_zero);
        let (cfg, store, mut job) = make_env(
            "f2b_x_zz0",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {all_zero_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &all_zero).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &all_zero).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(2, 4096, 4096, 0)], 4096)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, 8192);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), all_zero);
                assert!(!final_dir.join("x.1.bin").exists());
            }
            other => panic!("x_zz0: expected Completed, got {other:?}"),
        }
    }

    // 3b. `x_zz1`: `[0u8; 4096] ++ non_zero_4096` where seg 1 (all zeros) is verified, seg 2 is
    //     missing + intact `x.1.bin` + `x.sfv` -> Completed, canonical `x.bin`.
    let mut half_zero = vec![0u8; 8192];
    half_zero[4096..].copy_from_slice(&t1[..4096]);
    let half_zero_crc = crc32fast::hash(&half_zero);
    {
        let (cfg, store, mut job) = make_env(
            "f2b_x_zz1",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {half_zero_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), vec![0u8; 4096]).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &half_zero).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, 8192);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), half_zero);
                assert!(!final_dir.join("x.1.bin").exists());
            }
            other => panic!("x_zz1: expected Completed, got {other:?}"),
        }
    }

    // 3c. Negative `o_zab0` (NO SFV): all-zero verified seg + missing seg + intact `x.1.bin`
    //     WITHOUT SFV -> MUST FAIL!
    {
        let (cfg, store, mut job) = make_env(
            "f2b_neg_o_zab0",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.bin", &[1])],
        );
        std::fs::write(job.work_dir.join("x.bin"), vec![0u8; 4096]).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &half_zero).unwrap();

        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, 8192);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Failed { .. }),
            "o_zab0 must fail without SFV, got {res:?}"
        );
    }

    // 3d. Negative `w_zab` (WITH SFV, mismatching verified byte): even when `x.sfv` confirms
    //     `x.1.bin`, ANY mismatching byte in `x.bin`'s verified segment MUST FAIL!
    {
        let (cfg, store, mut job) = make_env(
            "f2b_neg_w_zab",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {half_zero_crc:08x}\r\n").into_bytes();
        let mut wrong_seg1 = vec![0u8; 4096];
        wrong_seg1[100] = 0x55;
        std::fs::write(job.work_dir.join("x.bin"), &wrong_seg1).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), &half_zero).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(1, 0, 4096, 0)], 4096)
            .unwrap();
        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(2, SegmentState::Missing, 1)])
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, 8192);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Failed { .. }),
            "w_zab must fail when verified bytes differ from x.1.bin, got {res:?}"
        );
    }

    // 3e. Negative all-zero incomplete file with SFV and NO intact sibling MUST FAIL at the
    //     Completeness Gate (even though SFV passes on `actual == expected` so RAR5-RR volumes
    //     whose missing zero-padding segment leaves intact bytes can reach Unpack).
    {
        let all_zero = vec![0u8; 8192];
        let all_zero_crc = crc32fast::hash(&all_zero);
        let (cfg, store, mut job) = make_env(
            "f2b_neg_all_zero_no_sibling",
            PostProcessLevel::Repair,
            &[("x.bin", &[1, 2]), ("x.sfv", &[1])],
        );
        let sfv_bytes = format!("x.bin {all_zero_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), &all_zero).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        store
            .mark_segments_state_batch(&job.nzo_id, 0, &[(1, SegmentState::Missing, 1)])
            .unwrap();
        store
            .mark_segments_verified_batch(&job.nzo_id, 0, &[(2, 4096, 4096, 0)], 4096)
            .unwrap();
        store
            .update_job_file_meta(&job.nzo_id, 0, Some(8192), None, false)
            .unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 1, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            8192,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Failed { reason, stages, .. } => {
                assert!(
                    !reason.contains("SFV verification failed"),
                    "incomplete all-zero non-archive without sibling should pass SFV and fail at Completeness Gate, got: {reason}"
                );
                assert!(
                    reason.contains("incomplete file(s)") && reason.contains("x.bin"),
                    "expected Completeness Gate failure for x.bin, got: {reason}"
                );
                assert!(
                    stages.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                    "expected SFV to verify 1 file before Completeness Gate failed: {stages:?}"
                );
            }
            other => panic!("incomplete all-zero file without sibling must fail, got {other:?}"),
        }
    }

    // ==================== F3: Flattened basename CRC selection (`o_cd`, `o_cdr`) ====================
    // 4a. `o_cd` (normal order) and `o_cdr` (reversed order) both pass SFV and complete.
    for (tag, first_bytes, second_bytes) in [("f3_o_cd", &t1, &t2), ("f3_o_cdr", &t2, &t1)] {
        let (cfg, store, mut job) = make_env(
            tag,
            PostProcessLevel::Repair,
            &[("x.bin", &[1]), ("x.bin", &[1]), ("x.sfv", &[1])],
        );
        let sfv_bytes =
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t2_crc:08x}\r\n").into_bytes();
        std::fs::write(job.work_dir.join("x.bin"), first_bytes).unwrap();
        std::fs::write(job.work_dir.join("x.1.bin"), second_bytes).unwrap();
        std::fs::write(job.work_dir.join("x.sfv"), &sfv_bytes).unwrap();

        mark_intact_1seg(&store, &job.nzo_id, 0, first_bytes.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, second_bytes.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, sfv_bytes.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (first_bytes.len() + second_bytes.len()) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(
                    std::fs::read(final_dir.join("x.bin")).unwrap(),
                    *first_bytes
                );
                assert_eq!(
                    std::fs::read(final_dir.join("x.1.bin")).unwrap(),
                    *second_bytes
                );
                assert!(
                    job.stage_log.iter().any(|s| s.name == "Verify"
                        && s.actions.iter().any(|a| a == "SFV verified 2 file(s)")),
                    "{tag}: expected SFV verified 2 file(s), got {:?}",
                    job.stage_log
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 4b. Negative F3: missing `CD2\x.bin` with IDENTICAL CRC to `CD1\x.bin` (only `x.bin` on
    //     disk) MUST fail with `SFV target missing: CD2\x.bin`.
    {
        let d = tmp.path().join("f3_neg_missing_cd2_same_crc");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        let sfv = d.join("cd.sfv");
        std::fs::write(
            &sfv,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();
        let err = verify_sfv_files(&d, &[sfv], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV target missing: CD2\\x.bin"),
            "missing CD2 with same CRC unexpected err: {err}"
        );
    }

    // 4c. Negative F3: corrupt flattened sibling `x.1.bin` fails with `SFV CRC mismatch`.
    {
        let d = tmp.path().join("f3_neg_corrupt_cd2");
        std::fs::create_dir_all(&d).unwrap();
        let mut corrupt_t2 = t2.clone();
        corrupt_t2[64] ^= 0xFF;
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        std::fs::write(d.join("x.1.bin"), &corrupt_t2).unwrap();
        let sfv = d.join("cd.sfv");
        std::fs::write(
            &sfv,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t2_crc:08x}\r\n"),
        )
        .unwrap();
        let err = verify_sfv_files(&d, &[sfv], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV CRC mismatch for 'CD2\\x.bin'"),
            "corrupt CD2 sibling unexpected err: {err}"
        );
    }
}

#[tokio::test]
async fn sfv_round19_p2_1_rar5_rr_zero_hole_and_p2_2_flat_subpath_multi_sfv() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::Priority;
    use nzbrush_core::nzb::{NzbDocument, NzbFile, NzbMeta, NzbSegment};
    use nzbrush_core::rar_recovery::append_rar5_recovery_record;
    use nzbrush_core::state::{JobSource, SegmentState};

    // Helper unit assertions for `sfv_entry_subdir_lower`.
    assert_eq!(fs_ops::sfv_entry_subdir_lower("x.bin"), None);
    assert_eq!(fs_ops::sfv_entry_subdir_lower("./x.bin"), None);
    assert_eq!(fs_ops::sfv_entry_subdir_lower("././x.bin"), None);
    assert_eq!(
        fs_ops::sfv_entry_subdir_lower("CD1/x.bin").as_deref(),
        Some("cd1")
    );
    assert_eq!(
        fs_ops::sfv_entry_subdir_lower("./CD1/x.bin").as_deref(),
        Some("cd1")
    );
    assert_eq!(
        fs_ops::sfv_entry_subdir_lower("Sub/CD1/x.bin").as_deref(),
        Some("sub/cd1")
    );
    assert_eq!(
        fs_ops::sfv_entry_subdir_lower("CD1//x.bin").as_deref(),
        Some("cd1")
    );

    let tmp = tempfile::tempdir().unwrap();
    let make_env = |tag: &str, pp_level: PostProcessLevel, file_specs: &[(&str, &[u32])]| {
        let base = tmp.path().join(tag);
        let mut cfg = Config::with_base_dir(&base);
        cfg.deobfuscate_final_filenames = false;
        let work_dir = cfg.download_dir.join(tag);
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&cfg.complete_dir).unwrap();
        std::fs::create_dir_all(&cfg.admin_dir).unwrap();
        let store = Arc::new(StateStore::open(cfg.admin_dir.join("state.sqlite")).unwrap());
        let job = JobRecord {
            nzo_id: format!("nzo_{tag}"),
            name: tag.to_string(),
            source: JobSource {
                kind: "local".into(),
                origin: "test".into(),
                original_filename: Some(format!("{tag}.nzb")),
            },
            category: "Default".into(),
            priority: Priority::Normal,
            pp_level,
            script: "None".into(),
            password: None,
            status: JobStatus::Verifying,
            paused: false,
            fail_message: String::new(),
            recovered_incomplete: false,
            recovered_files: 0,
            recovered_segments: 0,
            warnings: Vec::new(),
            content_hash: format!("hash_{tag}"),
            failure_url: None,
            work_dir,
            final_dir: None,
            queue_order: 0,
            created_at: 1_700_000_000,
            completed_at: None,
            bytes_total: 0,
            bytes_downloaded: 0,
            post_date: None,
            retry_count: 0,
            pre_check_done: false,
            duplicate_of: None,
            published: false,
            stage_log: Vec::new(),
        };
        let files: Vec<NzbFile> = file_specs
            .iter()
            .enumerate()
            .map(|(fidx, (fname, seg_nums))| NzbFile {
                poster: "t@e".into(),
                date: 1_700_000_000,
                subject: format!("\"{fname}\" yEnc (1/{})", seg_nums.len()),
                filename: (*fname).to_string(),
                groups: vec!["alt.binaries.test".into()],
                segments: seg_nums
                    .iter()
                    .map(|&snum| NzbSegment {
                        number: snum,
                        bytes: 4096,
                        message_id: format!("{tag}_f{fidx}_s{snum}@test"),
                    })
                    .collect(),
            })
            .collect();
        let nzb = NzbDocument {
            meta: NzbMeta::default(),
            files,
            content_hash: format!("hash_{tag}"),
        };
        store.insert_job(&job, &nzb).unwrap();
        (cfg, store, job)
    };

    let mark_intact_1seg = |store: &StateStore, nzo_id: &str, fidx: usize, len: u64| {
        store
            .mark_segments_verified_batch(nzo_id, fidx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, fidx, Some(len), None, true)
            .unwrap();
    };

    // ==================== P2-1: RAR5-RR + SFV with missing/omitted zero-padding segment ====================
    {
        let rr_src = tmp.path().join("p2_1_rr_src");
        std::fs::create_dir_all(&rr_src).unwrap();
        let mut zpayload = vec![0u8; 64 * 1024];
        for (i, b) in zpayload[..16 * 1024].iter_mut().enumerate() {
            *b = ((i * 53 + 17) & 0xFF) as u8;
        }
        // Bytes [16 KiB .. 48 KiB) remain all zeros so multiple 4096-byte segments are pure zero.
        for (i, b) in zpayload[48 * 1024..].iter_mut().enumerate() {
            *b = ((i * 71 + 29) & 0xFF) as u8;
        }
        let rr_vols = create_rar5_volumes(
            &[("zpayload.bin", zpayload.as_slice())],
            &rr_src,
            &["rr.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        append_rar5_recovery_record(&rr_vols[0], 6).unwrap();
        let rr_bytes = std::fs::read(&rr_vols[0]).unwrap();
        let rr_crc = crc32fast::hash(&rr_bytes);
        let rr_sfv = format!("rr.rar {rr_crc:08x}\r\n").into_bytes();

        let seg_sz = 4096usize;
        let num_segs = rr_bytes.len().div_ceil(seg_sz);
        let zero_seg_idx = (1..(num_segs - 1))
            .find(|&sidx| {
                let start = sidx * seg_sz;
                let end = ((sidx + 1) * seg_sz).min(rr_bytes.len());
                rr_bytes[start..end].iter().all(|&b| b == 0)
            })
            .expect("expected an interior all-zero segment in stored RAR5-RR volume");

        let all_seg_nums: Vec<u32> = (1..=(num_segs as u32)).collect();
        let omitted_seg_nums: Vec<u32> = (1..=(num_segs as u32))
            .filter(|&n| n != (zero_seg_idx as u32 + 1))
            .collect();

        for (mode_tag, omit_mode) in [("drop", false), ("omit", true)] {
            for pp_level in [PostProcessLevel::Unpack, PostProcessLevel::Delete] {
                let pp_tag = match pp_level {
                    PostProcessLevel::Unpack => "unpack",
                    PostProcessLevel::Delete => "delete",
                    _ => unreachable!(),
                };
                let tag = format!("p2_1_zrr_{mode_tag}_{pp_tag}");
                let rar_segs: &[u32] = if omit_mode {
                    &omitted_seg_nums
                } else {
                    &all_seg_nums
                };
                let (cfg, store, mut job) =
                    make_env(&tag, pp_level, &[("rr.rar", rar_segs), ("rr.sfv", &[1])]);
                std::fs::write(job.work_dir.join("rr.rar"), &rr_bytes).unwrap();
                std::fs::write(job.work_dir.join("rr.sfv"), &rr_sfv).unwrap();

                let mut verified_batch = Vec::new();
                let mut verified_bytes = 0u64;
                for sidx in 0..num_segs {
                    if sidx == zero_seg_idx {
                        if !omit_mode {
                            store
                                .mark_segments_state_batch(
                                    &job.nzo_id,
                                    0,
                                    &[(sidx as u32 + 1, SegmentState::Missing, 1)],
                                )
                                .unwrap();
                        }
                        continue;
                    }
                    let start = (sidx * seg_sz) as u64;
                    let len = (((sidx + 1) * seg_sz).min(rr_bytes.len()) - sidx * seg_sz) as u64;
                    let scrc = crc32fast::hash(&rr_bytes[start as usize..(start + len) as usize]);
                    verified_batch.push((sidx as u32 + 1, start, len, scrc));
                    verified_bytes += len;
                }
                store
                    .mark_segments_verified_batch(&job.nzo_id, 0, &verified_batch, verified_bytes)
                    .unwrap();
                store
                    .update_job_file_meta(&job.nzo_id, 0, Some(rr_bytes.len() as u64), None, false)
                    .unwrap();
                mark_intact_1seg(&store, &job.nzo_id, 1, rr_sfv.len() as u64);

                let res = run_post_processing(
                    &cfg,
                    &store,
                    &mut job,
                    "alt.binaries.test",
                    1,
                    10,
                    rr_bytes.len() as u64,
                    None,
                    None,
                    None,
                    &NoopPar2Fetcher,
                    &FaultInjector::new(),
                    Arc::new(AtomicBool::new(false)),
                )
                .await
                .unwrap();

                match res {
                    PostProcResult::Completed { final_dir, .. } => {
                        assert_eq!(
                            std::fs::read(final_dir.join("zpayload.bin")).unwrap(),
                            zpayload,
                            "{tag}: extracted payload mismatch"
                        );
                        if pp_level == PostProcessLevel::Delete {
                            assert!(
                                !final_dir.join("rr.rar").exists(),
                                "{tag}: pp=Delete should remove rr.rar"
                            );
                        } else {
                            assert_eq!(
                                std::fs::read(final_dir.join("rr.rar")).unwrap(),
                                rr_bytes,
                                "{tag}: pp=Unpack should keep intact rr.rar"
                            );
                        }
                        assert!(
                            job.stage_log.iter().any(|s| s.name == "Verify"
                                && s.actions.iter().any(|a| a == "SFV verified 1 file(s)")),
                            "{tag}: expected SFV verified 1 file(s), got {:?}",
                            job.stage_log
                        );
                    }
                    other => panic!("{tag}: expected Completed, got {other:?}"),
                }
            }
        }
    }

    // ==================== P2-2: Flat + subpath SFV for same file in ANY order ====================
    let t1: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 37 + 9) & 0xFF) as u8)
        .collect();
    let t2: Vec<u8> = (0..(12 * 1024))
        .map(|i| ((i * 73 + 19) & 0xFF) as u8)
        .collect();
    let t1_crc = crc32fast::hash(&t1);
    let t2_crc = crc32fast::hash(&t2);

    // 2a. `z_mcd`: `cd1.sfv` (`x.bin`), `cd2.sfv` (`y.bin`), `release.sfv` (`CD1\x.bin`, `CD2\y.bin`)
    //     in both SFV orderings.
    {
        let d = tmp.path().join("p2_2_z_mcd");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        std::fs::write(d.join("y.bin"), &t2).unwrap();
        let cd1 = d.join("cd1.sfv");
        let cd2 = d.join("cd2.sfv");
        let rel = d.join("release.sfv");
        std::fs::write(&cd1, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(&cd2, format!("y.bin {t2_crc:08x}\r\n")).unwrap();
        std::fs::write(
            &rel,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\y.bin {t2_crc:08x}\r\n"),
        )
        .unwrap();

        for (label, order) in [
            ("flat_first", vec![cd1.clone(), cd2.clone(), rel.clone()]),
            ("sub_first", vec![rel.clone(), cd1.clone(), cd2.clone()]),
        ] {
            let rep = verify_sfv_files(&d, &order, &[], true, &HashSet::new()).unwrap();
            assert_eq!(rep.verified_count, 4, "z_mcd {label}");
            assert!(rep.verified_sibling_matches.is_empty(), "z_mcd {label}");
        }
    }

    // 2b. `y_2form_x` / `y_2formr_x` (flat + subpath for `x.bin` in both orders) + full postproc.
    for (tag, first_sfv_name, first_sfv_body, second_sfv_name, second_sfv_body) in [
        (
            "p2_2_y_2form_x",
            "a_flat.sfv",
            format!("x.bin {t1_crc:08x}\r\n"),
            "z_sub.sfv",
            format!("CD1\\x.bin {t1_crc:08x}\r\n"),
        ),
        (
            "p2_2_y_2formr_x",
            "a_sub.sfv",
            format!("CD1\\x.bin {t1_crc:08x}\r\n"),
            "z_flat.sfv",
            format!("x.bin {t1_crc:08x}\r\n"),
        ),
    ] {
        let (cfg, store, mut job) = make_env(
            tag,
            PostProcessLevel::Repair,
            &[
                ("x.bin", &[1]),
                (first_sfv_name, &[1]),
                (second_sfv_name, &[1]),
            ],
        );
        std::fs::write(job.work_dir.join("x.bin"), &t1).unwrap();
        std::fs::write(job.work_dir.join(first_sfv_name), &first_sfv_body).unwrap();
        std::fs::write(job.work_dir.join(second_sfv_name), &second_sfv_body).unwrap();
        mark_intact_1seg(&store, &job.nzo_id, 0, t1.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 1, first_sfv_body.len() as u64);
        mark_intact_1seg(&store, &job.nzo_id, 2, second_sfv_body.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            t1.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match res {
            PostProcResult::Completed { final_dir, .. } => {
                assert_eq!(std::fs::read(final_dir.join("x.bin")).unwrap(), t1);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2c. `y_2form_d2` & `z_2formr_d2`: 4-volume RAR5 with damaged primary `nr.part2.rar` +
    //     intact sibling `nr.part2.1.rar`, and flat + subpath SFVs in BOTH orders across
    //     Repair, Unpack, and Delete.
    {
        let rar_src = tmp.path().join("p2_2_rar_src");
        std::fs::create_dir_all(&rar_src).unwrap();
        let payload: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 61 + 23) & 0xFF) as u8)
            .collect();
        let vol_names = vec![
            "nr.part1.rar".to_string(),
            "nr.part2.rar".to_string(),
            "nr.part3.rar".to_string(),
            "nr.part4.rar".to_string(),
        ];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &rar_src,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let v_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
        let flat_sfv = format!(
            "nr.part1.rar {:08x}\r\nnr.part2.rar {:08x}\r\nnr.part3.rar {:08x}\r\nnr.part4.rar {:08x}\r\n",
            crc32fast::hash(&v_bytes[0]),
            crc32fast::hash(&v_bytes[1]),
            crc32fast::hash(&v_bytes[2]),
            crc32fast::hash(&v_bytes[3]),
        )
        .into_bytes();
        let sub_sfv = format!(
            "sub\\nr.part1.rar {:08x}\r\nsub\\nr.part2.rar {:08x}\r\nsub\\nr.part3.rar {:08x}\r\nsub\\nr.part4.rar {:08x}\r\n",
            crc32fast::hash(&v_bytes[0]),
            crc32fast::hash(&v_bytes[1]),
            crc32fast::hash(&v_bytes[2]),
            crc32fast::hash(&v_bytes[3]),
        )
        .into_bytes();

        let mut damaged_v2 = v_bytes[1].clone();
        // Zero out second 4096-byte segment to simulate a missing segment on disk.
        let hole_end = 8192.min(damaged_v2.len());
        for b in &mut damaged_v2[4096..hole_end] {
            *b = 0;
        }
        assert_ne!(crc32fast::hash(&damaged_v2), crc32fast::hash(&v_bytes[1]));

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
                let pp_tag = match pp_level {
                    PostProcessLevel::Repair => "repair",
                    PostProcessLevel::Unpack => "unpack",
                    PostProcessLevel::Delete => "delete",
                    _ => unreachable!(),
                };
                let tag = format!("p2_2_{order_tag}_{pp_tag}");
                let (cfg, store, mut job) = make_env(
                    &tag,
                    pp_level,
                    &[
                        ("nr.part1.rar", &[1]),
                        ("nr.part2.rar", &[1, 2, 3]),
                        ("nr.part2.rar", &[1]),
                        ("nr.part3.rar", &[1]),
                        ("nr.part4.rar", &[1]),
                        (s1_name, &[1]),
                        (s2_name, &[1]),
                    ],
                );
                std::fs::write(job.work_dir.join("nr.part1.rar"), &v_bytes[0]).unwrap();
                std::fs::write(job.work_dir.join("nr.part2.rar"), &damaged_v2).unwrap();
                std::fs::write(job.work_dir.join("nr.part2.1.rar"), &v_bytes[1]).unwrap();
                std::fs::write(job.work_dir.join("nr.part3.rar"), &v_bytes[2]).unwrap();
                std::fs::write(job.work_dir.join("nr.part4.rar"), &v_bytes[3]).unwrap();
                std::fs::write(job.work_dir.join(s1_name), s1_bytes).unwrap();
                std::fs::write(job.work_dir.join(s2_name), s2_bytes).unwrap();

                mark_intact_1seg(&store, &job.nzo_id, 0, v_bytes[0].len() as u64);
                let tail_len = (v_bytes[1].len() - hole_end) as u64;
                store
                    .mark_segments_verified_batch(
                        &job.nzo_id,
                        1,
                        &[
                            (1, 0, 4096, crc32fast::hash(&v_bytes[1][..4096])),
                            (
                                3,
                                hole_end as u64,
                                tail_len,
                                crc32fast::hash(&v_bytes[1][hole_end..]),
                            ),
                        ],
                        4096 + tail_len,
                    )
                    .unwrap();
                store
                    .mark_segments_state_batch(&job.nzo_id, 1, &[(2, SegmentState::Missing, 1)])
                    .unwrap();
                store
                    .update_job_file_meta(
                        &job.nzo_id,
                        1,
                        Some(v_bytes[1].len() as u64),
                        None,
                        false,
                    )
                    .unwrap();
                mark_intact_1seg(&store, &job.nzo_id, 2, v_bytes[1].len() as u64);
                mark_intact_1seg(&store, &job.nzo_id, 3, v_bytes[2].len() as u64);
                mark_intact_1seg(&store, &job.nzo_id, 4, v_bytes[3].len() as u64);
                mark_intact_1seg(&store, &job.nzo_id, 5, s1_bytes.len() as u64);
                mark_intact_1seg(&store, &job.nzo_id, 6, s2_bytes.len() as u64);

                let res = run_post_processing(
                    &cfg,
                    &store,
                    &mut job,
                    "alt.binaries.test",
                    1,
                    10,
                    payload.len() as u64,
                    None,
                    None,
                    None,
                    &NoopPar2Fetcher,
                    &FaultInjector::new(),
                    Arc::new(AtomicBool::new(false)),
                )
                .await
                .unwrap();

                match res {
                    PostProcResult::Completed { final_dir, .. } => {
                        assert!(
                            !final_dir.join("nr.part2.1.rar").exists(),
                            "{tag}: stray nr.part2.1.rar must not be published"
                        );
                        match pp_level {
                            PostProcessLevel::Repair => {
                                for (i, name) in vol_names.iter().enumerate() {
                                    assert_eq!(
                                        std::fs::read(final_dir.join(name)).unwrap(),
                                        v_bytes[i]
                                    );
                                }
                            }
                            PostProcessLevel::Unpack => {
                                assert_eq!(
                                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                                    payload
                                );
                                for (i, name) in vol_names.iter().enumerate() {
                                    assert_eq!(
                                        std::fs::read(final_dir.join(name)).unwrap(),
                                        v_bytes[i]
                                    );
                                }
                            }
                            PostProcessLevel::Delete => {
                                assert_eq!(
                                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                                    payload
                                );
                                for name in &vol_names {
                                    assert!(!final_dir.join(name).exists());
                                }
                            }
                            _ => unreachable!(),
                        }
                    }
                    other => panic!("{tag}: expected Completed, got {other:?}"),
                }
            }
        }
    }

    // 2d. Obfuscated `y_2form` in BOTH orders (Pass 2 CRC fallback + flat/subpath reuse).
    {
        let d = tmp.path().join("p2_2_obf_2form");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("deadbeef0001.bin"), &t1).unwrap();
        let sfv_flat = d.join("flat.sfv");
        let sfv_sub = d.join("sub.sfv");
        std::fs::write(&sfv_flat, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(&sfv_sub, format!("CD1\\x.bin {t1_crc:08x}\r\n")).unwrap();

        for (label, order) in [
            ("flat_first", vec![sfv_flat.clone(), sfv_sub.clone()]),
            ("sub_first", vec![sfv_sub.clone(), sfv_flat.clone()]),
        ] {
            let rep = verify_sfv_files(&d, &order, &[], true, &HashSet::new()).unwrap();
            assert_eq!(rep.verified_count, 2, "obf_2form {label}");
            assert!(rep.verified_sibling_matches.is_empty(), "obf_2form {label}");
        }
    }

    // 2e. Negative `z_mcd` with missing `CD2\x.bin` having SAME CRC as `CD1\x.bin` MUST FAIL in
    //     both SFV orderings (plus `y_cdsame1`, `w_extra1`, and existing-subdir non-flattening).
    {
        let d = tmp.path().join("p2_2_neg_z_mcd_same_crc");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("x.bin"), &t1).unwrap();
        let cd1 = d.join("cd1.sfv");
        let rel = d.join("release.sfv");
        std::fs::write(&cd1, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(
            &rel,
            format!("CD1\\x.bin {t1_crc:08x}\r\nCD2\\x.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();

        for (label, order) in [
            ("flat_first", vec![cd1.clone(), rel.clone()]),
            ("sub_first", vec![rel.clone(), cd1.clone()]),
        ] {
            let err = verify_sfv_files(&d, &order, &[], true, &HashSet::new())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("SFV target missing: CD2\\x.bin"),
                "z_mcd_neg {label} unexpected err: {err}"
            );
        }

        // `w_extra1`: different leaf (`ghost.bin` + `x.bin`, same CRC) still fails strictly.
        let sfv_w = d.join("w_extra1.sfv");
        std::fs::write(
            &sfv_w,
            format!("ghost.bin {t1_crc:08x}\r\nx.bin {t1_crc:08x}\r\n"),
        )
        .unwrap();
        let err = verify_sfv_files(&d, &[sfv_w], &[], true, &HashSet::new())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SFV target missing: ghost.bin"),
            "w_extra1 unexpected err: {err}"
        );

        // When `dir/CD1` actually exists on disk without `CD1/x.bin`, `CD1\x.bin` must NOT
        // silently reuse flat `dir/x.bin`.
        let d_real_sub = tmp.path().join("p2_2_neg_real_subdir_missing");
        std::fs::create_dir_all(d_real_sub.join("CD1")).unwrap();
        std::fs::write(d_real_sub.join("x.bin"), &t1).unwrap();
        let sfv_flat = d_real_sub.join("a_flat.sfv");
        let sfv_sub = d_real_sub.join("z_sub.sfv");
        std::fs::write(&sfv_flat, format!("x.bin {t1_crc:08x}\r\n")).unwrap();
        std::fs::write(&sfv_sub, format!("CD1\\x.bin {t1_crc:08x}\r\n")).unwrap();
        let err = verify_sfv_files(
            &d_real_sub,
            &[sfv_flat, sfv_sub],
            &[],
            true,
            &HashSet::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("SFV target missing: CD1\\x.bin"),
            "real existing subdir missing target unexpected err: {err}"
        );
    }
}

fn build_stored_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32fast::hash(data);
        let len = data.len() as u32;
        let local_off = out.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory header
        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&0u16.to_le_bytes()); // stored
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
        cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_off = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    // End of central directory record
    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn mark_all_nzb_files_completed(
    store: &Arc<StateStore>,
    nzo_id: &str,
    work_dir: &Path,
    nzb_files: &[&str],
) {
    for (idx, name) in nzb_files.iter().enumerate() {
        let len = std::fs::metadata(work_dir.join(name))
            .map(|m| m.len())
            .unwrap_or(1024)
            .max(1);
        store
            .mark_segments_verified_batch(nzo_id, idx, &[(1, 0, len, 0)], len)
            .unwrap();
        store
            .update_job_file_meta(nzo_id, idx, Some(len), None, true)
            .unwrap();
    }
}

#[test]
fn direct_unpack_reuse_guard_unit_invariants() {
    let tmp = tempfile::tempdir().unwrap();
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    // 1. `logical_path_eq`: works for missing pre-rename paths, `.`/`..` normalization, symlinks,
    //    and platform-appropriate case sensitivity.
    let missing_a = work_dir.join("./sub/../obf_vol1.bin");
    let missing_b = work_dir.join("obf_vol1.bin");
    assert!(logical_path_eq(&work_dir, &missing_a, &missing_b));
    assert!(!logical_path_eq(
        &work_dir,
        &work_dir.join("obf_vol1.bin"),
        &work_dir.join("obf_vol2.bin")
    ));
    let upper = work_dir.join("OBF_VOL1.BIN");
    assert_eq!(
        logical_path_eq(&work_dir, &missing_b, &upper),
        dir_is_case_insensitive(&work_dir)
    );

    #[cfg(unix)]
    {
        let link_work = tmp.path().join("work_symlink");
        std::os::unix::fs::symlink(&work_dir, &link_work).unwrap();
        assert!(logical_path_eq(
            &work_dir,
            &link_work.join("deleted_pre_rename.bin"),
            &work_dir.join("deleted_pre_rename.bin")
        ));
    }

    // 2. `is_archive_or_volume_path`: detects archive/split extensions and magic bytes while
    //    allowing non-archive companions.
    let arch_names = [
        "a.rar",
        "a.part01.rar",
        "a.part2.1.rar",
        "a.r00",
        "a.r99",
        "a.s00",
        "a.s99",
        "a.z01",
        "a.z99",
        "a.zip",
        "a.1.zip",
        "a.7z",
        "a.7z.001",
        "a.7z.002",
        "a.tar",
        "a.gz",
        "a.tgz",
        "a.bz2",
        "a.tbz2",
        "a.xz",
        "a.txz",
        "a.001",
        "a.999",
    ];
    for name in arch_names {
        assert!(
            is_archive_or_volume_path(&work_dir.join(name)),
            "expected archive/volume match for {name}"
        );
    }
    let companion_names = [
        "release.nfo",
        "release.sfv",
        "readme.txt",
        "cover.jpg",
        "sample.mkv",
        "movie.mp4",
        "subs.srt",
        "release.par2",
        "Movie.2025",
    ];
    for name in companion_names {
        assert!(
            !is_archive_or_volume_path(&work_dir.join(name)),
            "unexpected archive/volume match for companion {name}"
        );
    }
    let obf_zip = work_dir.join("obf_no_ext_zip");
    std::fs::write(&obf_zip, build_stored_zip_bytes(&[("x.txt", b"hi")])).unwrap();
    assert!(is_archive_or_volume_path(&obf_zip));
    std::fs::remove_file(&obf_zip).unwrap();

    // 3. `evaluate_direct_unpack_reuse`: verify every safety fallback reason.
    let unpack_staging = work_dir.join("_UNPACK_unit");
    std::fs::create_dir_all(&unpack_staging).unwrap();
    let extracted = unpack_staging.join("payload.bin");
    std::fs::write(&extracted, b"ok-payload").unwrap();

    let src1 = work_dir.join("vol1.rar");
    let src2 = work_dir.join("vol2.rar");
    std::fs::write(&src1, b"dummy1").unwrap();
    std::fs::write(&src2, b"dummy2").unwrap();

    let base_du = ExtractReport {
        format: ArchiveFormat::Rar5,
        extracted_files: vec![extracted.clone()],
        corrupt_files: Vec::new(),
        collision_renames: 0,
        source_volumes: vec![src1.clone()],
        used_password_source: None,
        encrypted: false,
    };
    let make_zc_report = |renames: Vec<(PathBuf, PathBuf)>| Par2RepairReport {
        set_id: "0123456789abcdef0123456789abcdef".into(),
        repaired_slices: 0,
        repaired_files: renames
            .iter()
            .filter_map(|(_, d)| d.file_name().map(|s| s.to_string_lossy().into_owned()))
            .collect(),
        in_place: true,
        verified_after_repair: true,
        disk_read_bytes: 0,
        zero_copy_renames: renames,
        removed_extra_sources: Vec::new(),
        all_zero_copy_renames: true,
        stripes: 0,
        stripe_size: 0,
        read_ms: 0,
        gf_ms: 0,
        write_ms: 0,
        sync_ms: 0,
    };

    assert_eq!(
        evaluate_direct_unpack_reuse(&work_dir, &unpack_staging, &base_du, &[], true, 0, &[])
            .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "rar_repair_occurred"
        }
    );
    assert_eq!(
        evaluate_direct_unpack_reuse(&work_dir, &unpack_staging, &base_du, &[], false, 1, &[])
            .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "par2_or_partial_failure"
        }
    );
    let mut bad_rrep = make_zc_report(vec![]);
    bad_rrep.verified_after_repair = false;
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[bad_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "par2_byte_repair_occurred"
        }
    );
    let mut empty_src_du = base_du.clone();
    empty_src_du.source_volumes.clear();
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &empty_src_du,
            &[],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_sources_empty"
        }
    );
    let staging_touch = make_zc_report(vec![(
        work_dir.join("obf_x"),
        unpack_staging.join("touched.bin"),
    )]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[staging_touch],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "rename_touched_unpack_staging"
        }
    );
    let overwrite_rrep = make_zc_report(vec![(work_dir.join("other_obf"), src1.clone())]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[overwrite_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_overwritten"
        }
    );
    let missing_dst_rrep = make_zc_report(vec![(src1.clone(), work_dir.join("nonexistent.rar"))]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[missing_dst_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_missing"
        }
    );
    let mut two_src_du = base_du.clone();
    two_src_du.source_volumes = vec![work_dir.join("obf_a"), work_dir.join("obf_b")];
    let collide_overwrite_rrep = make_zc_report(vec![
        (work_dir.join("obf_a"), src1.clone()),
        (work_dir.join("obf_b"), src1.clone()),
    ]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &two_src_du,
            &[collide_overwrite_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_overwritten"
        }
    );
    let src1_hardlink = work_dir.join("vol1_hardlink.rar");
    std::fs::hard_link(&src1, &src1_hardlink).unwrap();
    let mut hardlink_du = base_du.clone();
    hardlink_du.source_volumes = vec![src1.clone(), src1_hardlink];
    assert_eq!(
        evaluate_direct_unpack_reuse(&work_dir, &unpack_staging, &hardlink_du, &[], false, 0, &[])
            .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "direct_unpack_source_collision"
        }
    );
    let split_target = work_dir.join("extra.001");
    std::fs::write(&split_target, b"split-part").unwrap();
    let non_du_arch_rrep = make_zc_report(vec![(work_dir.join("obf_split"), split_target)]);
    assert_eq!(
        evaluate_direct_unpack_reuse(
            &work_dir,
            &unpack_staging,
            &base_du,
            &[non_du_arch_rrep],
            false,
            0,
            &[]
        )
        .unwrap(),
        DirectUnpackReuseDecision::Fallback {
            reason: "renamed_archive_not_in_direct_unpack"
        }
    );
}

#[tokio::test]
async fn direct_unpack_reuse_after_zero_copy_par2_rename_positive_and_negative_e2e() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let mut seed: u64 = 0xD1B5_4A32_D192_ED03;
    let payload: Vec<u8> = (0..(48 * 1024usize))
        .map(|_| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as u8
        })
        .collect();
    let vol_names = [
        "movie.part1.rar".to_string(),
        "movie.part2.rar".to_string(),
        "movie.part3.rar".to_string(),
    ];
    let obf_names = ["obf_alpha", "obf_beta", "obf_gamma"];

    // Positive 1 (pp=Delete) & Positive 2 (pp=Unpack):
    // Obfuscated multi-volume RAR + PAR2 + Direct Unpack -> PAR2 pure zero-copy renames ->
    // Direct Unpack reused (sentinel survives!), renamed archives deleted on Delete and kept on Unpack.
    for (tag, pp_level) in [
        ("pos1_delete", PostProcessLevel::Delete),
        ("pos2_unpack", PostProcessLevel::Unpack),
    ] {
        let nzb_files = ["obf_alpha", "obf_beta", "obf_gamma", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        job.pp_level = pp_level;
        store.update_job(&job).unwrap();

        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        let orig_vol_bytes: Vec<Vec<u8>> = vols.iter().map(|p| std::fs::read(p).unwrap()).collect();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_paths: Vec<PathBuf> = obf_names
            .iter()
            .zip(&vols)
            .map(|(obf, canon)| {
                let dst = job.work_dir.join(obf);
                std::fs::rename(canon, &dst).unwrap();
                dst
            })
            .collect();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        for p in &obf_paths {
            assert!(du.feed_volume(p).unwrap());
        }
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"reused-ok").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(used_direct_unpack, "{tag}: expected Direct Unpack reuse");
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 0);
                assert!(par2_repair[0].all_zero_copy_renames);
                assert_eq!(par2_repair[0].disk_read_bytes, 0);
                assert_eq!(par2_repair[0].zero_copy_renames.len(), 3);
                assert!(
                    final_dir.join("du_sentinel.txt").is_file(),
                    "{tag}: sentinel must survive when _UNPACK_ is reused without re-extracting"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                let slog = serde_json::to_string(&job.stage_log).unwrap();
                assert!(
                    slog.contains("zero-copy PAR2 rename"),
                    "{tag}: stage log should mention zero-copy PAR2 rename: {slog}"
                );
                for (i, name) in vol_names.iter().enumerate() {
                    if pp_level == PostProcessLevel::Delete {
                        assert!(
                            !final_dir.join(name).exists(),
                            "{tag}: renamed archive {name} must be deleted at pp=Delete"
                        );
                    } else {
                        assert_eq!(
                            std::fs::read(final_dir.join(name)).unwrap(),
                            orig_vol_bytes[i],
                            "{tag}: renamed archive {name} must be preserved at pp=Unpack"
                        );
                    }
                }
                for obf in obf_names {
                    assert!(!final_dir.join(obf).exists());
                }
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Positive 3: Obfuscated multi-volume RAR + obfuscated companion `.nfo` both renamed by PAR2
    // -> Direct Unpack reused, extracted payload AND renamed `.nfo` published cleanly!
    {
        let tag = "pos3_companion_nfo";
        let nzb_files = ["obf_v1", "obf_v2", "obf_nfo", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        let nfo_bytes = b"Movie.2026.1080p - Release NFO\r\n";
        let nfo_canon = job.work_dir.join("movie.nfo");
        std::fs::write(&nfo_canon, nfo_bytes).unwrap();

        let mut protected = vols.clone();
        protected.push(nfo_canon.clone());
        create_par2_set(&protected, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        let obf_nfo = job.work_dir.join("obf_nfo");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        std::fs::rename(&nfo_canon, &obf_nfo).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"reused-nfo").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                used_direct_unpack,
                ..
            } => {
                assert!(
                    used_direct_unpack,
                    "companion .nfo rename must still reuse Direct Unpack"
                );
                assert!(final_dir.join("du_sentinel.txt").is_file());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("movie.nfo")).unwrap(),
                    nfo_bytes
                );
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 1: Damaged obfuscated RAR volume requiring PAR2 RS slice repair (`repaired_slices > 0`)
    // + stale pre-repair Direct Unpack report -> MUST fall back, delete stale `_UNPACK_`, re-extract!
    {
        let tag = "neg1_rs_repair";
        let nzb_files = ["obf_v1", "obf_v2", "release.par2", "release.vol00+04.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[(0, 4)]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        // Overwrite staged payload with stale bytes + sentinel to prove fallback deletes `_UNPACK_`.
        std::fs::write(unpack_staging.join("payload.bin"), b"stale-pre-repair").unwrap();
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        // Corrupt 1 slice in `obf_v2` so PAR2 RS repair is required.
        let mut dmg = std::fs::read(&obf_v2).unwrap();
        let dmg_end = 8192.min(dmg.len());
        for b in &mut dmg[4096..dmg_end] {
            *b ^= 0xFF;
        }
        std::fs::write(&obf_v2, &dmg).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "RS slice repair must force fallback from Direct Unpack"
                );
                assert_eq!(par2_repair.len(), 1);
                assert!(par2_repair[0].repaired_slices > 0);
                assert!(!par2_repair[0].all_zero_copy_renames);
                assert!(
                    !final_dir.join("du_sentinel.txt").exists(),
                    "stale _UNPACK_ must be deleted on fallback"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 2: Byte-shifted obfuscated RAR volume (`m == 0`, temp-copy reconstruction,
    // `all_zero_copy_renames == false`) + Direct Unpack report -> MUST fall back and re-extract!
    {
        let tag = "neg2_byte_shift";
        let nzb_files = ["obf_v1", "obf_v2", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("payload.bin"), b"stale-shifted").unwrap();
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        // Prepend extra garbage bytes to `obf_v2` so m==0 reconstruction must byte-copy.
        let mut shifted = vec![0x5Au8; 53];
        shifted.extend_from_slice(&std::fs::read(&obf_v2).unwrap());
        std::fs::write(&obf_v2, &shifted).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "byte-shift copy reconstruction must force fallback from Direct Unpack"
                );
                assert_eq!(par2_repair.len(), 1);
                assert_eq!(par2_repair[0].repaired_slices, 0);
                assert!(!par2_repair[0].all_zero_copy_renames);
                assert!(par2_repair[0].disk_read_bytes > 0);
                assert!(!final_dir.join("du_sentinel.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 3: Obfuscated RAR extracted by Direct Unpack + second obfuscated `.zip` revealed
    // by PAR2 zero-copy rename -> MUST fall back and extract BOTH archives!
    {
        let tag = "neg3_second_zip_revealed";
        let nzb_files = ["obf_v1", "obf_v2", "obf_zip", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        let bonus_payload = b"bonus-zip-extracted-content-exact";
        let zip_canon = job.work_dir.join("bonus.zip");
        std::fs::write(
            &zip_canon,
            build_stored_zip_bytes(&[("bonus.txt", bonus_payload)]),
        )
        .unwrap();

        let mut protected = vols.clone();
        protected.push(zip_canon.clone());
        create_par2_set(&protected, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        let obf_zip = job.work_dir.join("obf_zip");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        std::fs::rename(&zip_canon, &obf_zip).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "revealed second archive (.zip) must force fallback from Direct Unpack"
                );
                assert_eq!(par2_repair.len(), 1);
                assert!(par2_repair[0].all_zero_copy_renames);
                assert!(!final_dir.join("du_sentinel.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("bonus.txt")).unwrap(),
                    bonus_payload
                );
                assert!(!final_dir.join("bonus.zip").exists());
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Negative 4: Direct Unpack report whose extracted file in `_UNPACK_` was deleted/missing
    // on disk -> MUST fall back and re-extract cleanly!
    {
        let tag = "neg4_missing_extracted_file";
        let nzb_files = ["obf_v1", "obf_v2", "release.par2"];
        let (cfg, store, mut job) = make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        create_par2_set(&vols, &job.work_dir, "release", 4096, &[]).unwrap();

        let obf_v1 = job.work_dir.join("obf_v1");
        let obf_v2 = job.work_dir.join("obf_v2");
        std::fs::rename(&vols[0], &obf_v1).unwrap();
        std::fs::rename(&vols[1], &obf_v2).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_v1).unwrap());
        assert!(du.feed_volume(&obf_v2).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::remove_file(unpack_staging.join("payload.bin")).unwrap();
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"stale").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                used_direct_unpack,
                ..
            } => {
                assert!(
                    !used_direct_unpack,
                    "missing extracted file in _UNPACK_ must force fallback from Direct Unpack"
                );
                assert!(!final_dir.join("du_sentinel.txt").exists());
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn phase2_streaming_cache_reuse_single_and_multi_set_e2e() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::par2::{create_par2_set, load_par2_files, StreamingPar2Verifier};

    let tmp = tempfile::tempdir().unwrap();

    // 1. Combined Opt 1 + Opt 2: single-set obfuscated 2-volume RAR (> 16 KiB per volume)
    //    with StreamingPar2Verifier + DirectUnpacker -> prefix-only Phase 2 reread AND
    //    Direct Unpack reused after zero-copy PAR2 rename.
    {
        let tag = "combined_opt1_opt2_single_set";
        let payload: Vec<u8> = (0..(96 * 1024))
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let nzb_files = ["obf_vol_a", "obf_vol_b", "release.par2"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let two_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &two_names,
            false,
            None,
        )
        .unwrap();
        let v0_bytes = std::fs::read(&vols[0]).unwrap();
        let v1_bytes = std::fs::read(&vols[1]).unwrap();
        assert!(v0_bytes.len() > 24 * 1024 && v1_bytes.len() > 24 * 1024);

        let par2_paths = create_par2_set(&vols, &job.work_dir, "release", 8192, &[]).unwrap();
        let loaded_sets = load_par2_files(&par2_paths).unwrap();
        let mut sv = StreamingPar2Verifier::default();
        for set in loaded_sets.values() {
            sv.register_set(set);
        }

        let obf_a = job.work_dir.join("obf_vol_a");
        let obf_b = job.work_dir.join("obf_vol_b");
        std::fs::rename(&vols[0], &obf_a).unwrap();
        std::fs::rename(&vols[1], &obf_b).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        // Bind obfuscated aliases and streaming-verify every slice just like download.rs does.
        assert!(sv
            .try_bind_by_prefix("obf_vol_a", &v0_bytes, None)
            .is_some());
        assert!(sv
            .try_bind_by_prefix("obf_vol_b", &v1_bytes, None)
            .is_some());
        sv.feed_contiguous_range("obf_vol_a", 0, &v0_bytes, v0_bytes.len() as u64);
        sv.feed_contiguous_range("obf_vol_b", 0, &v1_bytes, v1_bytes.len() as u64);

        let unpack_staging = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(unpack_staging.clone(), false);
        assert!(du.feed_volume(&obf_a).unwrap());
        assert!(du.feed_volume(&obf_b).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(unpack_staging.join("du_sentinel.txt"), b"reused_ok").unwrap();

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (v0_bytes.len() + v1_bytes.len()) as u64,
            Some(Arc::new(sv)),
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
                par2_verify,
                par2_repair,
                used_direct_unpack,
                ..
            } => {
                assert_eq!(par2_verify.len(), 1);
                assert_eq!(
                    par2_verify[0].disk_reread_bytes,
                    16_384 * 2,
                    "Phase 2 must only read 16 KiB prefixes when streaming cache covers all slices"
                );
                assert!(par2_verify[0]
                    .files
                    .iter()
                    .all(|f| f.verified_without_reread));
                assert_eq!(par2_repair.len(), 1);
                assert!(par2_repair[0].all_zero_copy_renames);
                assert_eq!(par2_repair[0].disk_read_bytes, 0);
                assert!(used_direct_unpack);
                assert_eq!(
                    std::fs::read(final_dir.join("du_sentinel.txt")).unwrap(),
                    b"reused_ok"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 2. Multi-set obfuscated PostProc: two independent PAR2 sets go through
    //    `multi_set && vrep.needs_repair` -> `verify_par2_set_phase2_with_streaming_cancellable`.
    {
        let tag = "multi_set_phase2_streaming_reuse";
        let data_a: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 29 + 3) & 0xff) as u8)
            .collect();
        let data_b: Vec<u8> = (0..(64 * 1024))
            .map(|i| ((i * 53 + 11) & 0xff) as u8)
            .collect();
        let nzb_files = ["obf_alpha", "obf_beta", "set_a.par2", "set_b.par2"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.par2_full_md5_verify = false;
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Repair;

        let alpha_canon = job.work_dir.join("alpha.bin");
        let beta_canon = job.work_dir.join("beta.bin");
        std::fs::write(&alpha_canon, &data_a).unwrap();
        std::fs::write(&beta_canon, &data_b).unwrap();
        let par2_a = create_par2_set(
            std::slice::from_ref(&alpha_canon),
            &job.work_dir,
            "set_a",
            8192,
            &[],
        )
        .unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&beta_canon),
            &job.work_dir,
            "set_b",
            8192,
            &[],
        )
        .unwrap();

        let mut sv = StreamingPar2Verifier::default();
        for p in [&par2_a, &par2_b] {
            for set in load_par2_files(p).unwrap().values() {
                sv.register_set(set);
            }
        }

        std::fs::rename(&alpha_canon, job.work_dir.join("obf_alpha")).unwrap();
        std::fs::rename(&beta_canon, job.work_dir.join("obf_beta")).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        assert!(sv.try_bind_by_prefix("obf_alpha", &data_a, None).is_some());
        assert!(sv.try_bind_by_prefix("obf_beta", &data_b, None).is_some());
        sv.feed_contiguous_range("obf_alpha", 0, &data_a, data_a.len() as u64);
        sv.feed_contiguous_range("obf_beta", 0, &data_b, data_b.len() as u64);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (data_a.len() + data_b.len()) as u64,
            Some(Arc::new(sv)),
            None,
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
                par2_verify,
                par2_repair,
                ..
            } => {
                assert_eq!(par2_verify.len(), 2);
                for vrep in &par2_verify {
                    assert!(
                        vrep.disk_reread_bytes <= 16_384 * 2,
                        "multi-set Phase 2 should read only 16 KiB prefixes (got {})",
                        vrep.disk_reread_bytes
                    );
                    assert!(vrep.files.iter().all(|f| f.verified_without_reread));
                }
                assert_eq!(par2_repair.len(), 2);
                assert!(par2_repair.iter().all(|r| r.all_zero_copy_renames));
                assert_eq!(std::fs::read(final_dir.join("alpha.bin")).unwrap(), data_a);
                assert_eq!(std::fs::read(final_dir.join("beta.bin")).unwrap(), data_b);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // 3. Multi-set negative control: `par2_full_md5_verify = true` MUST NOT trust streaming cache
    //    when on-disk bytes past 16 KiB were tampered.
    {
        let tag = "multi_set_full_md5_detects_tamper";
        let gen_non_repeating = |mut seed: u64, len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    (seed >> 33) as u8
                })
                .collect()
        };
        let data_a = gen_non_repeating(0x1111_2222_3333_4444, 64 * 1024);
        let data_b = gen_non_repeating(0x5555_6666_7777_8888, 64 * 1024);
        let nzb_files = ["obf_alpha", "obf_beta", "set_a.par2", "set_b.par2"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.par2_full_md5_verify = true;
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Repair;

        let alpha_canon = job.work_dir.join("alpha.bin");
        let beta_canon = job.work_dir.join("beta.bin");
        std::fs::write(&alpha_canon, &data_a).unwrap();
        std::fs::write(&beta_canon, &data_b).unwrap();
        let par2_a = create_par2_set(
            std::slice::from_ref(&alpha_canon),
            &job.work_dir,
            "set_a",
            8192,
            &[],
        )
        .unwrap();
        let par2_b = create_par2_set(
            std::slice::from_ref(&beta_canon),
            &job.work_dir,
            "set_b",
            8192,
            &[],
        )
        .unwrap();

        let mut sv = StreamingPar2Verifier::default();
        for p in [&par2_a, &par2_b] {
            for set in load_par2_files(p).unwrap().values() {
                sv.register_set(set);
            }
        }

        // Feed intact bytes into streaming cache, then corrupt disk bytes past 16 KiB in obf_beta.
        assert!(sv.try_bind_by_prefix("obf_alpha", &data_a, None).is_some());
        assert!(sv.try_bind_by_prefix("obf_beta", &data_b, None).is_some());
        sv.feed_contiguous_range("obf_alpha", 0, &data_a, data_a.len() as u64);
        sv.feed_contiguous_range("obf_beta", 0, &data_b, data_b.len() as u64);

        let mut tampered_b = data_b.clone();
        tampered_b[32 * 1024] ^= 0xff;
        std::fs::rename(&alpha_canon, job.work_dir.join("obf_alpha")).unwrap();
        std::fs::remove_file(&beta_canon).unwrap();
        std::fs::write(job.work_dir.join("obf_beta"), &tampered_b).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (data_a.len() + data_b.len()) as u64,
            Some(Arc::new(sv)),
            None,
            None,
            &NoopPar2Fetcher,
            &FaultInjector::new(),
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Failed { .. }),
            "full_md5_verify=true must detect tampered bytes past 16 KiB in multi-set Phase 2, got {res:?}"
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

fn assert_no_hidden_nzbrush_staging_dirs(dir: &Path) {
    if !dir.exists() {
        return;
    }
    let leaked: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(".nzbrush_unpack_")
                || name.starts_with(".nzbrush_publish_")
                || name.starts_with("._nzbrush_tmp_")
            {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    assert!(
        leaked.is_empty(),
        "expected ZERO leftover hidden nzbrush staging dirs in {}, found: {:?}",
        dir.display(),
        leaked
    );
}

#[tokio::test]
async fn opt4_cross_fs_direct_unpack_and_publish_positive_e2e() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::config::CategoryConfig;

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(96 * 1024))
        .map(|i| ((i * 61 + 7) & 0xff) as u8)
        .collect();
    let nfo_bytes = b"Release NFO companion metadata\n";

    // Positive E2E 1: Normal subdir publish (`simulate_different_target_fs = true`)
    // Multi-volume RAR + companion `.nfo` -> extracts directly on `target_base/.nzbrush_unpack_<id>`,
    // stages on `target_base/.nzbrush_publish_<id>`, publishes atomically into `target_base/<job>`,
    // wipes pre-existing stale remote staging dirs, leaves ZERO hidden staging dirs in `target_base`.
    {
        let tag = "opt4_pos1_normal_subdir";
        let nzb_files = ["movie.part1.rar", "movie.part2.rar", "release.nfo"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let vol_names = ["movie.part1.rar".to_string(), "movie.part2.rar".to_string()];
        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        std::fs::write(job.work_dir.join("release.nfo"), nfo_bytes).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        // Pre-seed stale target-FS staging dirs to prove Opt 4 target-FS staging actually executes
        // and wipes prior crashed leftovers.
        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        let stale_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::create_dir_all(&stale_publish).unwrap();
        std::fs::write(stale_unpack.join("stale_unpack.txt"), b"stale-u").unwrap();
        std::fs::write(stale_publish.join("stale_publish.txt"), b"stale-p").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                used_direct_unpack,
                ..
            } => {
                assert!(!used_direct_unpack);
                assert_eq!(final_dir, cfg.complete_dir.join(tag));
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(final_dir.join("release.nfo")).unwrap(),
                    nfo_bytes
                );
                assert!(!final_dir.join("stale_unpack.txt").exists());
                assert!(!final_dir.join("stale_publish.txt").exists());
                assert!(!final_dir.join("movie.part1.rar").exists());
                assert!(!final_dir.join("movie.part2.rar").exists());
                assert!(
                    !job.work_dir.exists(),
                    "work_dir must be removed after commit"
                );
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Positive E2E 2: `omit_subdir = true` (category dir with trailing `*`)
    {
        let tag = "opt4_pos2_omit_subdir";
        let nzb_files = ["ep.part1.rar", "ep.part2.rar", "ep.nfo"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.categories.push(CategoryConfig {
            name: "tv_flat".into(),
            dir: "tv_flat*".into(),
            ..Default::default()
        });
        job.category = "tv_flat".into();
        let target_base = cfg.complete_dir.join("tv_flat");
        std::fs::create_dir_all(&target_base).unwrap();

        let vol_names = ["ep.part1.rar".to_string(), "ep.part2.rar".to_string()];
        create_rar5_volumes(
            &[("episode.mkv", payload.as_slice())],
            &job.work_dir,
            &vol_names,
            false,
            None,
        )
        .unwrap();
        std::fs::write(job.work_dir.join("ep.nfo"), nfo_bytes).unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = target_base.join(format!(".nzbrush_unpack_{safe_id}"));
        let stale_publish = target_base.join(format!(".nzbrush_publish_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::create_dir_all(&stale_publish).unwrap();
        std::fs::write(stale_unpack.join("stale.txt"), b"old").unwrap();
        std::fs::write(stale_publish.join("stale_pub.txt"), b"old").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                assert_eq!(final_dir, target_base);
                assert_eq!(final_files.len(), 2);
                assert_eq!(
                    std::fs::read(target_base.join("episode.mkv")).unwrap(),
                    payload
                );
                assert_eq!(
                    std::fs::read(target_base.join("ep.nfo")).unwrap(),
                    nfo_bytes
                );
                assert!(!target_base.join("stale.txt").exists());
                assert!(!target_base.join("stale_pub.txt").exists());
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&target_base);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }

    // Positive E2E 3: Nested RAR inside RAR (`simulate_different_target_fs = true`)
    {
        let tag = "opt4_pos3_nested_rar";
        let nzb_files = ["outer.part1.rar", "outer.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.recursive_unpack = true;

        let inner_dir = tmp.path().join("opt4_pos3_inner_build");
        let inner_vols = create_rar5_volumes(
            &[("nested_movie.mkv", payload.as_slice())],
            &inner_dir,
            &["inner.part1.rar".to_string(), "inner.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let inner_v1 = std::fs::read(&inner_vols[0]).unwrap();
        let inner_v2 = std::fs::read(&inner_vols[1]).unwrap();

        create_rar5_volumes(
            &[
                ("inner.part1.rar", inner_v1.as_slice()),
                ("inner.part2.rar", inner_v2.as_slice()),
            ],
            &job.work_dir,
            &["outer.part1.rar".to_string(), "outer.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::write(stale_unpack.join("stale.bin"), b"stale").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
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
                assert_eq!(final_files.len(), 1);
                assert_eq!(
                    std::fs::read(final_dir.join("nested_movie.mkv")).unwrap(),
                    payload
                );
                assert!(!final_dir.join("inner.part1.rar").exists());
                assert!(!final_dir.join("stale.bin").exists());
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn opt4_cross_fs_direct_unpack_and_publish_negative_e2e() {
    use nzbrush_core::archive::{create_rar5_volumes, DirectUnpacker};
    use nzbrush_core::config::CategoryConfig;

    let tmp = tempfile::tempdir().unwrap();
    let payload: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 47 + 13) & 0xff) as u8)
        .collect();

    // Negative E2E 1: Unwanted extension inside RAR -> both Pause and Fail clean BOTH
    // `.nzbrush_unpack_*` and `.nzbrush_publish_*` in `target_base` and keep `work_dir` intact.
    for (mode, label) in [
        (UnwantedExtAction::Pause, "opt4_neg1_unwanted_pause"),
        (UnwantedExtAction::Fail, "opt4_neg1_unwanted_fail"),
    ] {
        let nzb_files = ["pack.part1.rar", "pack.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(label), label, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.unwanted_extensions = vec!["exe".into()];
        cfg.unwanted_extensions_mode = mode;

        create_rar5_volumes(
            &[
                ("payload.bin", payload.as_slice()),
                ("malware.exe", b"MZ-fake-exe"),
            ],
            &job.work_dir,
            &["pack.part1.rar".to_string(), "pack.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        let stale_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::create_dir_all(&stale_publish).unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        match mode {
            UnwantedExtAction::Pause => assert!(
                matches!(res, PostProcResult::Paused { .. }),
                "{label}: expected Paused, got {res:?}"
            ),
            UnwantedExtAction::Fail => assert!(
                matches!(res, PostProcResult::Failed { .. }),
                "{label}: expected Failed, got {res:?}"
            ),
            UnwantedExtAction::Off => unreachable!(),
        }
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(
            !cfg.complete_dir.join(label).exists(),
            "{label}: must not publish unwanted output"
        );
        assert!(
            job.work_dir.join("pack.part1.rar").is_file()
                && job.work_dir.join("pack.part2.rar").is_file(),
            "{label}: work_dir archives must stay intact"
        );
    }

    // Negative E2E 2: Wrong password encrypted RAR -> returns Paused, ZERO `.nzbrush_unpack_*`
    // leftover in `target_base`, `work_dir` intact.
    {
        let tag = "opt4_neg2_wrong_password";
        let nzb_files = ["secret.part1.rar", "secret.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.pause_on_pwrar = EncryptedArchivePolicy::Pause;
        job.password = Some("definitely-wrong-password".into());

        create_rar5_volumes(
            &[("secret.bin", payload.as_slice())],
            &job.work_dir,
            &[
                "secret.part1.rar".to_string(),
                "secret.part2.rar".to_string(),
            ],
            false,
            Some("actual-secret-password"),
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        assert!(
            matches!(res, PostProcResult::Paused { .. }),
            "{tag}: expected Paused on wrong password, got {res:?}"
        );
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(job.work_dir.join("secret.part1.rar").is_file());
        assert!(job.work_dir.join("secret.part2.rar").is_file());
    }

    // Negative E2E 3a & 3b: `disk_full_complete` and `fail_at_publish_start` faults ->
    // return error, ZERO `.nzbrush_unpack_*` or `.nzbrush_publish_*` leftover, `work_dir` intact.
    for (fault_kind, tag) in [
        ("disk_full", "opt4_neg3_disk_full"),
        ("fail_at_publish", "opt4_neg3_fail_at_publish"),
        ("fail_after_publish", "opt4_neg3_fail_after_publish"),
    ] {
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        std::fs::create_dir_all(cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}")))
            .unwrap();
        std::fs::create_dir_all(cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}")))
            .unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);
        match fault_kind {
            "disk_full" => faults.disk_full_complete.store(true, Ordering::SeqCst),
            "fail_at_publish" => faults.fail_at_publish_start.store(true, Ordering::SeqCst),
            "fail_after_publish" => faults
                .fail_after_publish_before_commit
                .store(true, Ordering::SeqCst),
            _ => unreachable!(),
        }

        let err = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap_err();

        match fault_kind {
            "disk_full" => {
                assert!(matches!(err, NzbError::DiskFull(_)), "{tag}: got {err:?}");
                assert!(!cfg.complete_dir.join(tag).exists());
            }
            "fail_at_publish" => {
                assert!(matches!(err, NzbError::Storage(_)), "{tag}: got {err:?}");
                assert!(!cfg.complete_dir.join(tag).exists());
            }
            "fail_after_publish" => {
                assert!(matches!(err, NzbError::Storage(_)), "{tag}: got {err:?}");
                assert_eq!(
                    std::fs::read(cfg.complete_dir.join(tag).join("payload.bin")).unwrap(),
                    payload
                );
            }
            _ => unreachable!(),
        }
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(
            job.work_dir.join("rel.part1.rar").is_file()
                && job.work_dir.join("rel.part2.rar").is_file(),
            "{tag}: work_dir archives must stay intact on fault"
        );
    }

    // Negative E2E 3c: Deterministic cancellation right after target-FS unpack dir is created ->
    // returns `Err(Cancelled)`, ZERO `.nzbrush_unpack_*` leftover, `work_dir` intact.
    {
        struct CancelAfterBootstrapFetcher {
            cancel: Arc<AtomicBool>,
        }
        impl Par2VolumeFetcher for CancelAfterBootstrapFetcher {
            async fn fetch_recovery_volumes(
                &self,
                _target_set_id: [u8; 16],
                _needed_slices: usize,
            ) -> Result<Par2RecoveryFetchReport> {
                Ok(Par2RecoveryFetchReport::default())
            }

            async fn fetch_missing_index_volumes(
                &self,
                _existing_set_ids: &HashSet<[u8; 16]>,
            ) -> Result<Par2RecoveryFetchReport> {
                self.cancel.store(true, Ordering::Relaxed);
                Ok(Par2RecoveryFetchReport::default())
            }
        }

        let tag = "opt4_neg3_cancel_unpack";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let stale_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        std::fs::create_dir_all(&stale_unpack).unwrap();
        std::fs::write(stale_unpack.join("stale.txt"), b"must-be-cleaned").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);
        let cancel = Arc::new(AtomicBool::new(false));
        let fetcher = CancelAfterBootstrapFetcher {
            cancel: Arc::clone(&cancel),
        };

        let err = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &fetcher,
            &faults,
            cancel,
        )
        .await
        .unwrap_err();

        assert!(matches!(err, NzbError::Cancelled), "{tag}: got {err:?}");
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        assert!(job.work_dir.join("rel.part1.rar").is_file());
        assert!(job.work_dir.join("rel.part2.rar").is_file());
    }

    // Negative E2E 4a: `target_base` outside `allowed_root_dirs` -> falls back cleanly to local
    // staging during unpack without touching outside path, and fails only at Step 5 security check.
    {
        let tag = "opt4_neg4_outside_allowed_roots";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let base = tmp.path().join(tag);
        let (mut cfg, store, mut job) = make_postproc_test_env(&base, tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.categories.push(CategoryConfig {
            name: "escape".into(),
            dir: "../../escaped_target_opt4".into(),
            ..Default::default()
        });
        job.category = "escape".into();
        let escaped_dir = base.parent().unwrap().join("escaped_target_opt4");
        assert!(!escaped_dir.exists());

        create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let err = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap_err();

        assert!(
            matches!(err, NzbError::SecurityBoundary(_)),
            "{tag}: expected SecurityBoundary at Step 5, got {err:?}"
        );
        assert_eq!(
            job.status,
            JobStatus::Moving,
            "{tag}: unpack must have completed locally and reached Step 5 before boundary check"
        );
        assert!(
            !escaped_dir.exists(),
            "{tag}: must never create directory outside allowed_root_dirs"
        );
    }

    // Negative E2E 4b: Read-only `target_base` -> falls back gracefully to local staging without
    // failing early during unpack (skipped if running with root write privileges).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let tag = "opt4_neg4_readonly_target_base";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        cfg.unwanted_extensions = vec!["exe".into()];
        cfg.unwanted_extensions_mode = UnwantedExtAction::Pause;

        create_rar5_volumes(
            &[
                ("payload.bin", payload.as_slice()),
                ("trigger_pause.exe", b"exe"),
            ],
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        std::fs::set_permissions(&cfg.complete_dir, std::fs::Permissions::from_mode(0o555))
            .unwrap();
        let probe_is_blocked = std::fs::create_dir(cfg.complete_dir.join(".root_probe")).is_err();
        if !probe_is_blocked {
            // Running as root (can bypass 0o555); clean up probe and restore mode.
            let _ = std::fs::remove_dir(cfg.complete_dir.join(".root_probe"));
            let _ =
                std::fs::set_permissions(&cfg.complete_dir, std::fs::Permissions::from_mode(0o755));
        } else {
            let faults = FaultInjector::new();
            faults
                .simulate_different_target_fs
                .store(true, Ordering::SeqCst);

            let res = run_post_processing(
                &cfg,
                &store,
                &mut job,
                "alt.binaries.test",
                1,
                10,
                payload.len() as u64,
                None,
                None,
                None,
                &NoopPar2Fetcher,
                &faults,
                Arc::new(AtomicBool::new(false)),
            )
            .await;

            // Restore writable permissions before assertions/tempdir drop.
            let _ =
                std::fs::set_permissions(&cfg.complete_dir, std::fs::Permissions::from_mode(0o755));

            match res.unwrap() {
                PostProcResult::Paused { stages, .. } => {
                    assert!(
                        stages.iter().any(|s| s.name == "Unpack"),
                        "{tag}: unpack must succeed via local fallback when target_base is read-only"
                    );
                }
                other => {
                    panic!("{tag}: expected Paused after local unpack fallback, got {other:?}")
                }
            }
            assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        }
    }

    // Negative E2E 5: Direct Unpack reused (`used_direct_unpack == true`) -> keeps local
    // `work_dir/_UNPACK_` and publishes cleanly without creating target-FS staging dirs.
    {
        let tag = "opt4_neg5_direct_unpack_reused";
        let nzb_files = ["movie.part1.rar", "movie.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;

        let vols = create_rar5_volumes(
            &[("payload.bin", payload.as_slice())],
            &job.work_dir,
            &["movie.part1.rar".to_string(), "movie.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let local_unpack = job.work_dir.join(format!("_UNPACK_{}", job.nzo_id));
        let mut du = DirectUnpacker::new(local_unpack.clone(), false);
        assert!(du.feed_volume(&vols[0]).unwrap());
        assert!(du.feed_volume(&vols[1]).unwrap());
        let du_rep = du.finish().expect("DirectUnpacker must finish cleanly");
        std::fs::write(local_unpack.join("du_sentinel.txt"), b"local-du-reused").unwrap();

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            payload.len() as u64,
            None,
            Some(du_rep),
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
                used_direct_unpack,
                ..
            } => {
                assert!(
                    used_direct_unpack,
                    "{tag}: Direct Unpack must be reused instead of target-FS re-unpack"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("du_sentinel.txt")).unwrap(),
                    b"local-du-reused"
                );
                assert_eq!(
                    std::fs::read(final_dir.join("payload.bin")).unwrap(),
                    payload
                );
                assert!(!job.work_dir.exists());
                assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
    }
}

#[test]
fn sweep_orphaned_target_fs_staging_dirs_protects_busy_unknown_instances_symlinks_and_files() {
    use nzbrush_core::config::CategoryConfig;

    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("sandbox");
    let mut cfg = Config::with_base_dir(&base);
    let tv_dir = base.join("tv");
    let outside_dir = tmp.path().join("outside_unallowed");
    std::fs::create_dir_all(&cfg.complete_dir).unwrap();
    std::fs::create_dir_all(&tv_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    cfg.categories.push(CategoryConfig {
        name: "tv".into(),
        dir: tv_dir.to_string_lossy().into_owned(),
        ..Default::default()
    });
    cfg.categories.push(CategoryConfig {
        name: "outside".into(),
        dir: "../../outside_unallowed".into(),
        ..Default::default()
    });

    // Orphaned directories owned by THIS instance (must be swept via atomic trash rename).
    let orphan_unpack = cfg.complete_dir.join(".nzbrush_unpack_NZBrush_nzo_old1");
    let orphan_publish = tv_dir.join(".nzbrush_publish_NZBrush_nzo_old2");
    let orphan_trash = tv_dir.join(".nzbrush_trash_NZBrush_nzo_old1.__999_1");
    std::fs::create_dir_all(&orphan_unpack).unwrap();
    std::fs::write(orphan_unpack.join("partial.mkv"), b"junk").unwrap();
    std::fs::create_dir_all(&orphan_publish).unwrap();
    std::fs::write(orphan_publish.join("partial.mkv"), b"junk").unwrap();
    std::fs::create_dir_all(&orphan_trash).unwrap();
    std::fs::write(orphan_trash.join("partial.mkv"), b"junk").unwrap();

    // Unknown job IDs owned by ANOTHER NZBrush instance sharing the NAS mount (must NEVER be touched).
    let foreign_unpack = tv_dir.join(".nzbrush_unpack_NZBrush_nzo_foreign_instance");
    let foreign_publish = cfg
        .complete_dir
        .join(".nzbrush_publish_NZBrush_nzo_foreign_instance");
    let foreign_trash = tv_dir.join(".nzbrush_trash_NZBrush_nzo_foreign_instance.__777_1");
    std::fs::create_dir_all(&foreign_unpack).unwrap();
    std::fs::write(foreign_unpack.join("active.mkv"), b"live-data").unwrap();
    std::fs::create_dir_all(&foreign_publish).unwrap();
    std::fs::write(foreign_publish.join("active.mkv"), b"live-data").unwrap();
    std::fs::create_dir_all(&foreign_trash).unwrap();

    // Busy job staging directories owned by this instance (claim closure rejects -> preserved).
    let busy_unpack = cfg.complete_dir.join(".nzbrush_unpack_NZBrush_nzo_busy");
    let busy_publish = tv_dir.join(".nzbrush_publish_NZBrush_nzo_busy");
    std::fs::create_dir_all(&busy_unpack).unwrap();
    std::fs::create_dir_all(&busy_publish).unwrap();

    // Regular file and unrelated hidden dir (must be preserved).
    let reg_file = cfg
        .complete_dir
        .join(".nzbrush_unpack_NZBrush_nzo_old1_file");
    std::fs::write(&reg_file, b"keep-user-file").unwrap();
    let other_hidden = cfg.complete_dir.join(".other_hidden");
    std::fs::create_dir_all(&other_hidden).unwrap();

    // Outside allowed_root_dirs (must never be touched even if ID is known).
    let outside_orphan = outside_dir.join(".nzbrush_unpack_NZBrush_nzo_old1");
    std::fs::create_dir_all(&outside_orphan).unwrap();

    // Symlink named like a known orphan staging dir pointing to external dir (must never be followed/removed).
    #[cfg(unix)]
    let ext_target = {
        let ext = tmp.path().join("external_user_data");
        std::fs::create_dir_all(&ext).unwrap();
        std::fs::write(ext.join("precious.txt"), b"do-not-delete").unwrap();
        std::os::unix::fs::symlink(&ext, tv_dir.join(".nzbrush_unpack_NZBrush_nzo_sym")).unwrap();
        ext
    };

    let mut known: HashMap<String, String> = HashMap::new();
    for id in [
        "NZBrush_nzo_old1",
        "NZBrush_nzo_old2",
        "NZBrush_nzo_busy",
        "NZBrush_nzo_sym",
    ] {
        known.insert(nzbrush_core::nzb::sanitize_filename(id), id.to_string());
    }
    let mut busy = HashSet::new();
    busy.insert("NZBrush_nzo_busy".to_string());

    let mut claimed_ids: Vec<String> = Vec::new();
    let swept = sweep_orphaned_target_fs_staging_dirs(&cfg, &known, |raw_id, src, trash| {
        if busy.contains(raw_id) {
            return false;
        }
        let Ok(meta) = std::fs::symlink_metadata(src) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        claimed_ids.push(raw_id.to_string());
        std::fs::rename(src, trash).is_ok()
    });
    assert_eq!(swept, 3);
    assert_eq!(claimed_ids.len(), 2);
    assert!(!orphan_unpack.exists());
    assert!(!orphan_publish.exists());
    assert!(!orphan_trash.exists());
    // Foreign instance directories must stay 100% untouched.
    assert_eq!(
        std::fs::read(foreign_unpack.join("active.mkv")).unwrap(),
        b"live-data"
    );
    assert_eq!(
        std::fs::read(foreign_publish.join("active.mkv")).unwrap(),
        b"live-data"
    );
    assert!(foreign_trash.is_dir());
    // Busy directories, regular files, unrelated hidden dirs, outside dirs, symlinks preserved.
    assert!(busy_unpack.is_dir());
    assert!(busy_publish.is_dir());
    assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep-user-file");
    assert!(other_hidden.is_dir());
    assert!(outside_orphan.is_dir());
    #[cfg(unix)]
    {
        assert!(tv_dir.join(".nzbrush_unpack_NZBrush_nzo_sym").is_symlink());
        assert_eq!(
            std::fs::read(ext_target.join("precious.txt")).unwrap(),
            b"do-not-delete"
        );
    }

    // Per-job cleanup removes ONLY the specified job's directories (including trash leftovers)
    // and skips symlinks/files.
    let busy_trash = tv_dir.join(".nzbrush_trash_NZBrush_nzo_busy.__123_1");
    std::fs::create_dir_all(&busy_trash).unwrap();
    let cleaned = cleanup_target_fs_staging_dirs_for_job(&cfg, "NZBrush_nzo_busy");
    assert_eq!(cleaned, 3);
    assert!(!busy_unpack.exists());
    assert!(!busy_publish.exists());
    assert!(!busy_trash.exists());
    assert_eq!(
        std::fs::read(foreign_unpack.join("active.mkv")).unwrap(),
        b"live-data"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            cleanup_target_fs_staging_dirs_for_job(&cfg, "NZBrush_nzo_sym"),
            0
        );
        assert_eq!(
            std::fs::read(ext_target.join("precious.txt")).unwrap(),
            b"do-not-delete"
        );
    }
}

#[tokio::test]
async fn vanished_extracted_or_staging_dir_aborts_instead_of_silent_data_loss() {
    use nzbrush_core::archive::create_rar5_volumes;

    let tmp = tempfile::tempdir().unwrap();
    let payload_a: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    let payload_b: Vec<u8> = (0..(64 * 1024))
        .map(|i| ((i * 59 + 23) & 0xff) as u8)
        .collect();

    // Case 1: Deleting an extracted file while unpack is still running MUST abort with
    // `Err(NzbError::Storage(_))` (NEVER silently `Completed`) and keep RAR sources intact.
    {
        let tag = "vanished_mid_unpack_no_silent_loss";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Delete;
        store.update_job(&job).unwrap();

        let entries_data: Vec<(String, Vec<u8>)> = (0..160)
            .map(|idx| {
                let data = if idx % 2 == 0 {
                    payload_a.clone()
                } else {
                    payload_b.clone()
                };
                (format!("ep_{idx:03}.bin"), data)
            })
            .collect();
        let entry_refs: Vec<(&str, &[u8])> = entries_data
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        create_rar5_volumes(
            &entry_refs,
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let target_unpack = cfg.complete_dir.join(format!(".nzbrush_unpack_{safe_id}"));
        let target_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        let final_dest = cfg.complete_dir.join(tag);
        let stop_watcher = Arc::new(AtomicBool::new(false));
        let deleted_mid_unpack = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_watcher);
        let deleted_c = Arc::clone(&deleted_mid_unpack);
        let watch_target = target_unpack.clone();

        let watcher = std::thread::spawn(move || {
            let ep0 = watch_target.join("ep_000.bin");
            let ep10 = watch_target.join("ep_010.bin");
            let ep_last = watch_target.join("ep_159.bin");
            while !stop_c.load(Ordering::Relaxed) {
                if ep0.is_file()
                    && ep10.is_file()
                    && !ep_last.exists()
                    && !target_publish.exists()
                    && !final_dest.exists()
                    && std::fs::remove_file(&ep0).is_ok()
                {
                    // Confirm removal actually occurred BEFORE extraction reached the last entry.
                    if !ep_last.exists() && !target_publish.exists() && !final_dest.exists() {
                        deleted_c.store(true, Ordering::SeqCst);
                    }
                    break;
                }
                std::thread::yield_now();
            }
        });

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (payload_a.len() * 160) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await;

        stop_watcher.store(true, Ordering::Relaxed);
        let _ = watcher.join();

        assert!(
            deleted_mid_unpack.load(Ordering::SeqCst),
            "watcher must observe and delete ep_000.bin strictly mid-unpack"
        );
        assert!(
            matches!(res, Err(NzbError::Storage(_))),
            "deleting an extracted file mid-unpack must abort with Storage error, got {res:?}"
        );
        assert!(
            job.work_dir.join("rel.part1.rar").is_file()
                && job.work_dir.join("rel.part2.rar").is_file(),
            "RAR sources must remain intact in work_dir when extracted file vanishes"
        );
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
    }

    // Case 2: Deleting a staged file inside `.nzbrush_publish_*` before Step 5 publish finishes
    // MUST abort (NEVER silently return Completed with missing output) and keep RAR sources intact.
    {
        let tag = "vanished_mid_publish_no_silent_loss";
        let nzb_files = ["rel.part1.rar", "rel.part2.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(tag), tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Delete;
        store.update_job(&job).unwrap();

        let entries_data: Vec<(String, Vec<u8>)> = (0..160)
            .map(|idx| {
                let data = if idx % 2 == 0 {
                    payload_a.clone()
                } else {
                    payload_b.clone()
                };
                (format!("pub_{idx:03}.bin"), data)
            })
            .collect();
        let entry_refs: Vec<(&str, &[u8])> = entries_data
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        create_rar5_volumes(
            &entry_refs,
            &job.work_dir,
            &["rel.part1.rar".to_string(), "rel.part2.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let safe_id = nzbrush_core::nzb::sanitize_filename(&job.nzo_id);
        let target_publish = cfg.complete_dir.join(format!(".nzbrush_publish_{safe_id}"));
        let stop_watcher = Arc::new(AtomicBool::new(false));
        let deleted_in_publish = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop_watcher);
        let deleted_c = Arc::clone(&deleted_in_publish);
        let watch_pub = target_publish.clone();

        let watcher = std::thread::spawn(move || {
            let p0 = watch_pub.join("pub_000.bin");
            while !stop_c.load(Ordering::Relaxed) {
                if p0.is_file() && std::fs::remove_file(&p0).is_ok() {
                    deleted_c.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::yield_now();
            }
        });

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(true, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            10,
            (payload_a.len() * 160) as u64,
            None,
            None,
            None,
            &NoopPar2Fetcher,
            &faults,
            Arc::new(AtomicBool::new(false)),
        )
        .await;

        stop_watcher.store(true, Ordering::Relaxed);
        let _ = watcher.join();

        if deleted_in_publish.load(Ordering::SeqCst) {
            assert!(
                matches!(res, Err(NzbError::Storage(_))),
                "deleting a file inside publish staging must abort with Storage error, got {res:?}"
            );
            assert!(
                job.work_dir.join("rel.part1.rar").is_file()
                    && job.work_dir.join("rel.part2.rar").is_file(),
                "RAR sources must stay intact when publish staging loses a file"
            );
            assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
        } else {
            match res.unwrap() {
                PostProcResult::Completed { final_files, .. } => {
                    assert_eq!(final_files.len(), 160);
                }
                other => panic!("unexpected result: {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn nested_par2_clean_verify_and_exact_mutation_tracking() {
    use nzbrush_core::archive::create_rar5_volumes;
    use nzbrush_core::par2::create_par2_set;

    let tmp = tempfile::tempdir().unwrap();
    let mut state: u64 = 0x1234_5678_9abc_def0;
    let payload: Vec<u8> = (0..48 * 1024)
        .map(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 32) as u8
        })
        .collect();

    // Unit verification for `apply_nested_par2_mutations`:
    // Only intentionally removed `.par2`, zero-copy rename sources, and consumed extra sources are
    // dropped; unrelated extracted files remain expected (so concurrent external deletion cannot be
    // masked by a disk rescan after nested repair).
    {
        let base = tmp.path().join("mut_unit");
        let p_par2 = base.join("inner.par2");
        let p_obf = base.join("obf_alias");
        let p_extra = base.join("extra_dup");
        let p_canon = base.join("repaired.bin");
        let p_unrelated = base.join("unrelated.bin");
        let mut expected = vec![
            p_par2.clone(),
            p_obf.clone(),
            p_extra.clone(),
            p_unrelated.clone(),
        ];
        apply_nested_par2_mutations(
            &mut expected,
            NestedPar2Mutations {
                removed_paths: vec![p_par2.clone(), p_obf.clone(), p_extra.clone()],
                added_paths: vec![p_canon.clone()],
            },
        );
        assert!(expected.contains(&p_unrelated));
        assert!(expected.contains(&p_canon));
        assert!(!expected.contains(&p_par2));
        assert!(!expected.contains(&p_obf));
        assert!(!expected.contains(&p_extra));
    }

    // Case 1: Outer archive containing intact payload + nested `.par2` (verifies OK with NO repair).
    // Tested across pp=Delete and pp=Unpack, both local and simulated cross-FS staging.
    for (pp_level, cross_fs) in [
        (PostProcessLevel::Delete, false),
        (PostProcessLevel::Delete, true),
        (PostProcessLevel::Unpack, false),
        (PostProcessLevel::Unpack, true),
    ] {
        let tag = format!("nested_par2_clean_{pp_level:?}_{cross_fs}");
        let src_dir = tmp.path().join(format!("{tag}_src"));
        std::fs::create_dir_all(&src_dir).unwrap();
        let data_file = src_dir.join("payload.bin");
        std::fs::write(&data_file, &payload).unwrap();
        let par2_paths = create_par2_set(
            std::slice::from_ref(&data_file),
            &src_dir,
            "payload",
            8192,
            &[(0, 2)],
        )
        .unwrap();
        let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
        let par2_vol_bytes = std::fs::read(&par2_paths[1]).unwrap();
        let par2_idx_name = par2_paths[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let par2_vol_name = par2_paths[1]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let nzb_files = ["outer.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(&tag), &tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = pp_level;
        store.update_job(&job).unwrap();

        create_rar5_volumes(
            &[
                ("payload.bin", payload.as_slice()),
                (par2_idx_name.as_str(), par2_idx_bytes.as_slice()),
                (par2_vol_name.as_str(), par2_vol_bytes.as_slice()),
            ],
            &job.work_dir,
            &["outer.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(cross_fs, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            4,
            payload.len() as u64,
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
            PostProcResult::Completed { final_files, .. } => {
                let names: Vec<String> = final_files
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                assert!(
                    names.contains(&"payload.bin".to_string()),
                    "{tag}: expected payload.bin in {names:?}"
                );
                assert!(
                    !names.iter().any(|n| n.ends_with(".par2")),
                    "{tag}: verified nested .par2 should be cleaned, got {names:?}"
                );
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
    }

    // Case 2: Outer archive containing an inner RAR + intact inner `.par2` (recursive unpack +
    // clean nested PAR2 deletion without repair).
    for cross_fs in [false, true] {
        let tag = format!("nested_rar_plus_clean_par2_{cross_fs}");
        let inner_dir = tmp.path().join(format!("{tag}_inner"));
        std::fs::create_dir_all(&inner_dir).unwrap();
        create_rar5_volumes(
            &[("episode.mkv", payload.as_slice())],
            &inner_dir,
            &["inner.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        let inner_rar = inner_dir.join("inner.rar");
        let par2_paths = create_par2_set(
            std::slice::from_ref(&inner_rar),
            &inner_dir,
            "inner",
            8192,
            &[(0, 2)],
        )
        .unwrap();
        let inner_rar_bytes = std::fs::read(&inner_rar).unwrap();
        let par2_idx_bytes = std::fs::read(&par2_paths[0]).unwrap();
        let par2_idx_name = par2_paths[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let nzb_files = ["outer.rar"];
        let (mut cfg, store, mut job) =
            make_postproc_test_env(&tmp.path().join(&tag), &tag, &nzb_files);
        cfg.deobfuscate_final_filenames = false;
        job.pp_level = PostProcessLevel::Delete;
        store.update_job(&job).unwrap();

        create_rar5_volumes(
            &[
                ("inner.rar", inner_rar_bytes.as_slice()),
                (par2_idx_name.as_str(), par2_idx_bytes.as_slice()),
            ],
            &job.work_dir,
            &["outer.rar".to_string()],
            false,
            None,
        )
        .unwrap();
        mark_all_nzb_files_completed(&store, &job.nzo_id, &job.work_dir, &nzb_files);

        let faults = FaultInjector::new();
        faults
            .simulate_different_target_fs
            .store(cross_fs, Ordering::SeqCst);

        let res = run_post_processing(
            &cfg,
            &store,
            &mut job,
            "alt.binaries.test",
            1,
            4,
            payload.len() as u64,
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
            PostProcResult::Completed { final_files, .. } => {
                let names: Vec<String> = final_files
                    .iter()
                    .filter_map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                    .collect();
                assert_eq!(names, vec!["episode.mkv".to_string()]);
            }
            other => panic!("{tag}: expected Completed, got {other:?}"),
        }
        assert_no_hidden_nzbrush_staging_dirs(&cfg.complete_dir);
    }
}
